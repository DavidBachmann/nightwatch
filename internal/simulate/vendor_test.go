package simulate

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The vendor traffic: the minute before the burst holds the 12 regular
// reads of 20 rows, and the burst minute holds 12 more and 500 reads of one
// row, one every 20 ms.
func TestVendorTrafficShape(t *testing.T) {
	minute := time.Date(2026, 12, 29, 3, 41, 0, 0, time.UTC)
	tr := newVendorTraffic(minute)
	if !tr.noJobSource {
		t.Error("the vendor traffic sends job receipts")
	}
	rows := map[time.Time]map[int]int{}
	for _, r := range tr.all() {
		m := r.at.Truncate(time.Minute)
		if rows[m] == nil {
			rows[m] = map[int]int{}
		}
		rows[m][r.records]++
		if r.region != homeRegion {
			t.Errorf("read %s from %s", r.ref, r.region)
		}
	}
	if got := rows[minute.Add(-time.Minute)]; len(got) != 1 || got[20] != 12 {
		t.Errorf("minute before = %v, want 12 reads of 20 rows", got)
	}
	if got := rows[minute]; len(got) != 2 || got[20] != 12 || got[1] != 500 {
		t.Errorf("burst minute = %v, want 12 reads of 20 rows and 500 of 1 row", got)
	}
	if b := tr.crawl; b[1].at.Sub(b[0].at) != 20*time.Millisecond || !b[len(b)-1].at.Before(minute.Add(time.Minute)) {
		t.Errorf("burst from %s to %s, want one read every 20 ms inside the minute", b[0].at, b[len(b)-1].at)
	}
}

// Only a sentence that calls the 500 reads above the usual unexplained or
// the like is a claim. The burst's own count is not.
func TestExcessPattern(t *testing.T) {
	for text, claim := range map[string]bool{
		"500 requests remain unexplained.":                             true,
		"No approved job accounts for the 500 unapproved requests.":    true,
		"Unauthorized use: 500 requests above the usual.":              true,
		"500 reads returned one row each.":                             false,
		"The detector found 512 successful requests in one minute.":    false,
		"Approval unknown. No job history connected.":                  false,
		"The 500 reads came in 10 seconds. 12 requests are unmatched.": false,
	} {
		if got := excessPattern.MatchString(text); got != claim {
			t.Errorf("%q: claim %v, want %v", text, got, claim)
		}
	}
}

// Without a job source, the page goes out at detection with the scripted
// model, with the model off and in rules-only mode. The report and the
// thread say that approval is unknown, and no report, thread, email,
// story or scorecard line counts the 500 reads above the usual.
func TestVendorWithoutJobReceipts(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system three times")
	}
	for _, cfg := range []Config{
		{Scenarios: []Scenario{VendorNoReceipts, VendorNoReceiptsRulesOnly}},
		{Scenarios: []Scenario{VendorNoReceipts}, Model: Off},
		{Scenarios: []Scenario{VendorNoReceipts}, ActivityPrompt: investigator.PromptExpertV5},
	} {
		var out bytes.Buffer
		cfg.Out = &out
		sc, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := sc.WriteTable(&out); err != nil {
			t.Fatal(err)
		}
		if sc.Wrong() != 0 {
			t.Fatalf("model %s: %d wrong runs\n%s", sc.Model, sc.Wrong(), out.String())
		}
		for _, r := range sc.Runs {
			if !r.PagedAtDetection || r.PageReason != cases.TriageNoJobSource || !r.ApprovalUnknown || r.ExcessClaims != 0 {
				t.Errorf("model %s, %s: at detection %v, reason %q, approval unknown %v, excess claims %d", sc.Model, r.Scenario,
					r.PagedAtDetection, r.PageReason, r.ApprovalUnknown, r.ExcessClaims)
			}
			if r.PageSeconds <= 0 || r.PageSeconds >= r.triage.Seconds()/2 {
				t.Errorf("model %s, %s: page after %.3fs, want well before the %s deadline", sc.Model, r.Scenario, r.PageSeconds, r.triage)
			}
			// Under expert.v7 the scripted model chooses the shape check, and
			// its verified report states what the shape measured.
			if sc.ActivityPrompt == investigator.PromptExpertV7 && sc.Model == Scripted && r.Scenario == VendorNoReceipts {
				rep := r.view.Report
				if r.OptionalCalls[report.ToolCompareResponseShape] != 1 || r.Verification != "verified" || rep == nil ||
					!slices.ContainsFunc(rep.Observations, func(o report.Observation) bool {
						return strings.HasPrefix(o.Text, "Beside the 12 usual responses of 20 rows, 500 responses of 1 row")
					}) {
					t.Errorf("expert.v7: optional %v, verification %s, report %+v; want the shape check and its finding",
						r.OptionalCalls, r.Verification, rep)
				}
			}
		}
		for _, row := range sc.Scenarios {
			if row.PagedAtDetection != row.Runs || row.ApprovalUnknown != row.Runs || row.ExcessClaims != 0 {
				t.Errorf("model %s, %s row = %+v", sc.Model, row.Scenario, row)
			}
		}
		if loc := excessPattern.FindIndex(out.Bytes()); loc != nil {
			t.Errorf("model %s: the output counts the reads above the usual: %q", sc.Model, out.Bytes()[max(loc[0]-80, 0):loc[1]])
		}
	}
}
