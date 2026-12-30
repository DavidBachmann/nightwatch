package detector

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

const accessChangesToken = "evidence-changes-token-0123456789"

var accessChangesKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))

// historyStory is the unlinked guest read from fly-ams, after the worker's
// jobs moved from fly-iad to fly-ams at minute -18. handovers lists the
// minutes before the signal at which a handover took effect, and coveredTo
// how many minutes before the signal the change source's coverage ends; 0
// means now. With delayed set, a checkpoint covers the time up to minute
// -30, the handovers follow, and a last checkpoint covers the time up to
// now; the handovers arrive only when the returned function runs.
type historyStory struct {
	handovers []int
	coveredTo int
	delayed   bool
}

// newHistoryEvidence runs an evidence service with a gateway and a change
// source, and loads the story. The returned function delivers the delayed
// handovers.
func newHistoryEvidence(t *testing.T, s historyStory) (*accessEvidence, func()) {
	t.Helper()
	cfg := evidence.Config{
		ListenAddr:   "127.0.0.1:0",
		DatabasePath: filepath.Join(t.TempDir(), "evidence.db"),
		Credentials: []evidence.Credential{{
			CredentialRef: accessCredential, ExpectedRegions: []string{"fly-iad"}, DatasetScope: "guests.records",
		}},
		ReceiptSources: []evidence.ReceiptSource{{Name: "guest-api", TokenEnv: "RECEIPT_TOKEN", Token: accessReceiptToken}},
		Scheduler: evidence.Scheduler{TokenEnv: "SCHED_TOKEN", PublicKeyEnv: "SCHED_KEY", Token: accessSchedToken,
			PublicKey: base64.StdEncoding.EncodeToString(accessSchedulerKey.Public().(ed25519.PublicKey))},
		Installation: "nw-demo",
		Gateway:      evidence.Gateway{TokenEnv: "GATEWAY_TOKEN", Token: accessGatewayToken},
		Changes: evidence.Changes{TokenEnv: "CHANGES_TOKEN", PublicKeyEnv: "CHANGES_KEY", Token: accessChangesToken,
			PublicKey: base64.StdEncoding.EncodeToString(accessChangesKey.Public().(ed25519.PublicKey))},
		GrantCallBudget:  20,
		MaxGrantLifetime: evidence.Duration(time.Hour),
		DetectorTokenEnv: "DETECTOR_TOKEN",
		DetectorToken:    accessDetectorToken,
		GrantKeyEnv:      "GRANT_KEY",
		GrantKey:         string(grantKey),
	}
	logs := &listenWriter{addr: make(chan string, 1)}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- evidence.Run(runCtx, cfg, slog.New(slog.NewTextHandler(logs, nil))) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	a := &accessEvidence{t: t, minute: time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute)}
	select {
	case addr := <-logs.addr:
		a.base = "http://" + addr
	case err := <-done:
		t.Fatalf("evidence service stopped: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("evidence service did not start")
	}
	var err error
	if a.ev, err = client.New(client.Config{BaseURL: a.base}); err != nil {
		t.Fatal(err)
	}

	var receipts []map[string]any
	add := func(request, region string, at time.Time) {
		receipts = append(receipts, map[string]any{
			"request_ref": request, "credential_ref": accessCredential, "integration_ref": "thumbnail-worker",
			"region_ref": region, "observed_at": at, "outcome": "success", "record_refs": []string{"rec-" + request},
		})
	}
	for m := -60; m <= -2; m += 2 {
		switch {
		case m <= -21:
			add(fmt.Sprintf("req-hour-%d", -m), "fly-iad", a.minute.Add(time.Duration(m)*time.Minute))
		case m >= -18:
			add(fmt.Sprintf("req-hour-%d", -m), "fly-ams", a.minute.Add(time.Duration(m)*time.Minute))
		}
	}
	add("req-guest-2", "fly-ams", a.minute.Add(15*time.Second))
	a.post("/v1/receipts", accessReceiptToken, map[string]any{"receipts": receipts})

	now := time.Now().UTC().Add(-time.Second)
	through := now
	if s.coveredTo > 0 {
		through = a.minute.Add(-time.Duration(s.coveredTo) * time.Minute)
	}
	checkpoint := func(at time.Time) receipt.ChangeRecord {
		return receipt.ChangeRecord{Kind: receipt.ChangeCheckpoint, ChangeRef: "chk-" + at.Format("1504"), EffectiveAt: at, CoverageThrough: at}
	}
	var records []receipt.ChangeRecord
	if s.delayed {
		records = append(records, checkpoint(a.minute.Add(-30*time.Minute)))
	}
	first := len(records)
	for i, m := range s.handovers {
		at := a.minute.Add(-time.Duration(m) * time.Minute)
		records = append(records, receipt.ChangeRecord{Kind: receipt.ChangeHandover, ChangeRef: fmt.Sprintf("chg-%d", i+1),
			EffectiveAt: at, CoverageThrough: at, FromOwner: "team-media", ToOwner: "team-guests"})
	}
	handovers := len(records)
	records = append(records, checkpoint(through))
	var late []receipt.Envelope
	for i, r := range records {
		r.Installation, r.Environment, r.CredentialRef, r.Sequence, r.SignedAt = "nw-demo", "demo", accessCredential, int64(i+1), now
		env, err := receipt.SignChangeRecord(accessChangesKey, r)
		if err != nil {
			t.Fatal(err)
		}
		if s.delayed && i >= first && i < handovers {
			late = append(late, env)
			continue
		}
		a.post("/v1/changes", accessChangesToken, env)
	}
	if got, err := a.ev.WithToken(accessDetectorToken).Signal(ctx, accessCaseID, a.signal()); err != nil || got != "E1" {
		t.Fatalf("signal = %q, %v", got, err)
	}
	return a, func() {
		for _, env := range late {
			a.post("/v1/changes", accessChangesToken, env)
		}
	}
}

// historyTool calls a tool with a grant that allows the access recipe's
// tools.
func (a *accessEvidence) historyTool(name string, args any) client.Envelope {
	a.t.Helper()
	token, err := grant.Mint(grantKey, grant.Claims{
		CaseID: accessCaseID, Role: "investigator", Tools: grantTools(investigator.RecipeAccess),
		WindowStart: a.minute.Add(-time.Hour), WindowEnd: a.minute.Add(time.Minute),
		ExpiresAt: time.Now().Add(10 * time.Minute), JTI: "jti-history",
	})
	if err != nil {
		a.t.Fatal(err)
	}
	raw, _ := json.Marshal(args)
	env, err := a.ev.WithToken(token).Tool(ctx, name, accessCaseID, raw)
	if err != nil {
		a.t.Fatal(err)
	}
	return env
}

// gatherHistory makes the flowchart's calls: link_request for the signal
// window, then compare_activity and ownership_history over the approved
// interval.
func (a *accessEvidence) gatherHistory() {
	a.t.Helper()
	approved := map[string]time.Time{"window_start": a.minute.Add(-time.Hour), "window_end": a.minute.Add(time.Minute)}
	a.historyTool(report.ToolLinkRequest, a.window())
	a.historyTool(report.ToolCompareActivity, approved)
	a.historyTool(report.ToolOwnershipHistory, approved)
}

// reportFrom is the report of an investigator that read the strict
// projections of ev: the rule-based report over them, as a model report.
func (a *accessEvidence) reportFrom(t *testing.T, ev Evidence) investigator.Result {
	t.Helper()
	f := report.BuildAccessFacts(factsSignal(a.signal(), "E1"), evidenceItems(mustRows(t, ev)))
	r := report.DeterministicAccess(f)
	r.Source = report.SourceModel
	return investigator.Result{JobID: "inst.7", Status: investigator.StatusReported, AccessReport: &r}
}

// editRows changes every row of a tool.
func editRows(ev Evidence, tool string, edit func(row *client.OperatorEvidence)) tamperedEvidence {
	return tamperedEvidence{inner: ev, edit: func(rows []client.OperatorEvidence) []client.OperatorEvidence {
		for i := range rows {
			if rows[i].Tool == tool {
				edit(&rows[i])
			}
		}
		return rows
	}}
}

func replaceJSON(raw json.RawMessage, old, new string) json.RawMessage {
	return json.RawMessage(strings.ReplaceAll(string(raw), old, new))
}

func TestHistoryCheckAcceptsAHandoverFocus(t *testing.T) {
	a, _ := newHistoryEvidence(t, historyStory{handovers: []int{20}})
	a.gatherHistory()
	res := a.reportFrom(t, a.ev.WithToken(accessDetectorToken))
	if f := res.AccessReport.Focus; f.Kind != report.FocusHandover || f.ChangeRef != "H1" || f.ReviewMinutes() != 21 {
		t.Fatalf("focus = %+v, want handover H1 for 21 minutes", f)
	}
	c := a.check(t, nil, a.signal(), res)
	if c.Verification != cases.Verified || c.Displayed == nil || c.Displayed.Focus.Kind != report.FocusHandover {
		t.Errorf("check = %+v, want the handover focus verified", c)
	}
	// The page text names the assessment and the missing evidence, never the
	// focus.
	if s := accessSymptom(c); strings.Contains(s, "handover") || strings.Contains(s, "H1") {
		t.Errorf("page text = %q, want no focus in it", s)
	}
}

// TestHistoryCheckRejectsAFocusItsFactsDoNotPermit tampers with the rows
// that decide the focus, in the way that would carry a handover focus. The
// investigator saw the tampered strict projections. The detector derives the
// facts again from the operator projections, rejects the report and shows
// the rule-based report with the focus that its own facts permit.
func TestHistoryCheckRejectsAFocusItsFactsDoNotPermit(t *testing.T) {
	type tamper func(a *accessEvidence, ev Evidence) Evidence
	for _, c := range []struct {
		name  string
		story historyStory
		edit  tamper
	}{
		{"handover time moved before the region change", historyStory{handovers: []int{10}},
			func(a *accessEvidence, ev Evidence) Evidence {
				return editRows(ev, report.ToolOwnershipHistory, func(row *client.OperatorEvidence) {
					real := a.minute.Add(-10 * time.Minute).Format(time.RFC3339Nano)
					row.Strict = replaceJSON(row.Strict, real, a.minute.Add(-20*time.Minute).Format(time.RFC3339Nano))
				})
			}},
		{"region change moved after the handover", historyStory{handovers: []int{10}},
			func(a *accessEvidence, ev Evidence) Evidence {
				return editRows(ev, report.ToolCompareActivity, func(row *client.OperatorEvidence) {
					real := a.minute.Add(-18 * time.Minute).Format(time.RFC3339Nano)
					row.Strict = replaceJSON(row.Strict, `"first_new_region_at":"`+real, `"first_new_region_at":"`+a.minute.Add(-5*time.Minute).Format(time.RFC3339Nano))
				})
			}},
		{"region change moved in both projections", historyStory{handovers: []int{10}},
			func(a *accessEvidence, ev Evidence) Evidence {
				return editRows(ev, report.ToolCompareActivity, func(row *client.OperatorEvidence) {
					real := a.minute.Add(-18 * time.Minute).Format(time.RFC3339Nano)
					moved := a.minute.Add(-5 * time.Minute).Format(time.RFC3339Nano)
					row.Strict = replaceJSON(row.Strict, `"first_new_region_at":"`+real, `"first_new_region_at":"`+moved)
					row.Operator = replaceJSON(row.Operator, `"first_new_region_at":"`+real, `"first_new_region_at":"`+moved)
				})
			}},
		{"partial coverage called complete", historyStory{handovers: []int{20}, coveredTo: 30},
			func(_ *accessEvidence, ev Evidence) Evidence {
				return editRows(ev, report.ToolOwnershipHistory, func(row *client.OperatorEvidence) {
					row.Coverage = "complete"
				})
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, _ := newHistoryEvidence(t, c.story)
			a.gatherHistory()
			forged := c.edit(a, a.ev.WithToken(accessDetectorToken))
			res := a.reportFrom(t, forged)
			if res.AccessReport.Focus.Kind != report.FocusHandover {
				t.Fatalf("the tampered rows carry focus %s, not a handover, so this test proves nothing", res.AccessReport.Focus.Kind)
			}
			check := a.check(t, forged, a.signal(), res)
			if check.Verification != cases.Rejected || !slices.Contains(check.Problems, "focus") {
				t.Errorf("check = %+v, want the focus rejected", check)
			}
			if check.Displayed == nil || check.Displayed.Source != report.SourceDeterministic ||
				check.Displayed.Focus.Kind != report.FocusMissingEvidence {
				t.Errorf("displayed = %+v, want the rule-based report with focus missing_evidence", check.Displayed)
			}
		})
	}
}

// TestHistoryCheckWaitsForTheDelayedHandover delivers the last checkpoint
// before the handover that it covers. Until the handover arrives, the
// history is partial: the focus that the detector permits is missing_evidence,
// and it rejects a report that claims no transfer. After the handover
// arrives and the investigator asks again, the detector verifies the handover
// focus with the new owner and the shorter review.
func TestHistoryCheckWaitsForTheDelayedHandover(t *testing.T) {
	a, deliver := newHistoryEvidence(t, historyStory{handovers: []int{20}, delayed: true})
	a.gatherHistory()
	res := a.reportFrom(t, a.ev.WithToken(accessDetectorToken))
	if f := res.AccessReport.Focus; f.Kind != report.FocusMissingEvidence {
		t.Fatalf("focus before the handover = %+v, want missing_evidence", f)
	}
	noTransfer := *res.AccessReport
	noTransfer.Focus = report.FocusClaim{Kind: report.FocusUnexplained, ReviewStart: a.minute.Add(-time.Hour),
		ReviewEnd: a.minute.Add(time.Minute), Evidence: []string{"E3", "E4"}}
	c := a.check(t, nil, a.signal(), investigator.Result{JobID: "inst.7", Status: investigator.StatusReported, AccessReport: &noTransfer})
	if c.Verification != cases.Rejected || !slices.Contains(c.Problems, "focus") ||
		c.Displayed == nil || c.Displayed.Focus.Kind != report.FocusMissingEvidence {
		t.Errorf("claim of no transfer = %+v, want it rejected", c)
	}

	deliver()
	approved := map[string]time.Time{"window_start": a.minute.Add(-time.Hour), "window_end": a.minute.Add(time.Minute)}
	a.historyTool(report.ToolOwnershipHistory, approved)
	res = a.reportFrom(t, a.ev.WithToken(accessDetectorToken))
	f := res.AccessReport.Focus
	if f.Kind != report.FocusHandover || f.ChangeRef != "H1" || f.OwnerRef != "P2" || f.SkipOwnerRef != "P1" ||
		!f.ReviewStart.Equal(a.minute.Add(-20*time.Minute)) || f.ReviewMinutes() != 21 || !slices.Equal(f.Evidence, []string{"E3", "E5"}) {
		t.Fatalf("focus after the handover = %+v", f)
	}
	if c := a.check(t, nil, a.signal(), res); c.Verification != cases.Verified {
		t.Errorf("handover after reconciliation = %+v, want verified", c)
	}
	if c := a.check(t, nil, a.signal(), investigator.Result{JobID: "inst.7", Status: investigator.StatusReported, AccessReport: &noTransfer}); c.Verification != cases.Rejected {
		t.Errorf("claim of no transfer after the handover = %+v, want it rejected", c)
	}
}

// TestHistoryCheckNeedsCompleteCoverage leaves the change source's coverage
// short of the window end. A report that claims the handover anyway fails,
// and the focus that the detector permits is missing_evidence.
func TestHistoryCheckNeedsCompleteCoverage(t *testing.T) {
	a, _ := newHistoryEvidence(t, historyStory{handovers: []int{20}, coveredTo: 30})
	a.gatherHistory()
	res := a.reportFrom(t, a.ev.WithToken(accessDetectorToken))
	if res.AccessReport.Focus.Kind != report.FocusMissingEvidence {
		t.Fatalf("focus over partial coverage = %+v, want missing_evidence", res.AccessReport.Focus)
	}
	if c := a.check(t, nil, a.signal(), res); c.Verification != cases.Verified {
		t.Errorf("correct report = %+v, want verified", c)
	}
	res.AccessReport.Focus = report.FocusClaim{Kind: report.FocusHandover, ChangeRef: "H1", ReviewStart: a.minute.Add(-20 * time.Minute),
		ReviewEnd: a.minute.Add(time.Minute), Evidence: []string{"E3", "E4"}}
	c := a.check(t, nil, a.signal(), res)
	if c.Verification != cases.Rejected || !slices.Contains(c.Problems, "focus") ||
		c.Displayed == nil || c.Displayed.Focus.Kind != report.FocusMissingEvidence {
		t.Errorf("check = %+v, want the handover rejected and missing_evidence shown", c)
	}
}

// TestHistoryItemsDropAClampedWindow checks that a clamped compare row
// loses its window, so it never holds the approved interval.
func TestHistoryItemsDropAClampedWindow(t *testing.T) {
	a, _ := newHistoryEvidence(t, historyStory{})
	wide := map[string]time.Time{"window_start": a.minute.Add(-2 * time.Hour), "window_end": a.minute.Add(time.Minute)}
	a.historyTool(report.ToolLinkRequest, a.window())
	a.historyTool(report.ToolCompareActivity, wide)
	items, _ := accessItems(accessCaseID, a.signal(), mustRows(t, a.ev.WithToken(accessDetectorToken)))
	cmp := items[len(items)-1]
	if cmp.Tool != report.ToolCompareActivity || cmp.Status != "ok" || !cmp.WindowStart.IsZero() {
		t.Errorf("clamped item = %+v, want an ok row without a window", cmp)
	}
	if f := report.BuildAccessFacts(factsSignal(a.signal(), "E1"), items); f.Timeline != nil {
		t.Errorf("timeline = %+v, want none from a clamped row", f.Timeline)
	}
}

// TestHistoryAgreementUnitCases feeds the agreement checks projections that
// contradict themselves.
func TestHistoryAgreementUnitCases(t *testing.T) {
	sig := client.Signal{CredentialRef: accessCredential}
	w := historyWindow{Start: time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 28, 3, 1, 0, 0, time.UTC)}
	at := func(m int) string { return w.Start.Add(time.Duration(m) * time.Minute).Format(time.RFC3339) }
	ws, we := w.Start.Format(time.RFC3339), w.End.Format(time.RFC3339)
	history := func(through, entries string) string {
		return `{"credential_ref":"cred-thumb","window":{"start":"` + ws + `","end":"` + we + `"},"coverage":"complete",` +
			`"coverage_through":"` + through + `","sequence_through":2,"sequence_max":2,"handovers":1,"entries":[` + entries + `]}`
	}
	entry := func(ref, from, fromRef, to, toRef string) string {
		return `{"handover_ref":"H1","change_ref":"` + ref + `","effective_at":"` + at(40) + `","from_owner":"` + from +
			`","from_owner_ref":"` + fromRef + `","to_owner":"` + to + `","to_owner_ref":"` + toRef + `","signed_at":"` + at(41) + `"}`
	}
	strict := `{"handovers":1,"entries":[{"handover_ref":"H1","at":"` + at(40) + `","from_owner_ref":"P1","to_owner_ref":"P2"}]}`
	for _, c := range []struct {
		name     string
		operator string
		coverage string
		want     bool
	}{
		{"agrees", history(at(70), entry("chg-1", "a", "P1", "b", "P2")), "complete", true},
		{"coverage short of the end", history(at(50), entry("chg-1", "a", "P1", "b", "P2")), "complete", false},
		{"row coverage differs", history(at(70), entry("chg-1", "a", "P1", "b", "P2")), "partial", false},
		{"one ref for two owners", history(at(70), entry("chg-1", "a", "P1", "b", "P1")), "complete", false},
		{"no change ref", history(at(70), entry("", "a", "P1", "b", "P2")), "complete", false},
	} {
		if got := historyProjectionsAgree(json.RawMessage(strict), json.RawMessage(c.operator), c.coverage, sig, w); got != c.want {
			t.Errorf("%s: agree = %v, want %v", c.name, got, c.want)
		}
	}
	// A repeated call that waited says so in both projections.
	waited := func(projection string) json.RawMessage {
		return json.RawMessage(strings.Replace(projection, `"handovers":1,`, `"handovers":1,"waited":true,"waited_ms":900,`, 1))
	}
	operator := history(at(70), entry("chg-1", "a", "P1", "b", "P2"))
	if !historyProjectionsAgree(waited(strict), waited(operator), "complete", sig, w) {
		t.Error("a wait in both projections: agree = false, want true")
	}
	if historyProjectionsAgree(waited(strict), json.RawMessage(operator), "complete", sig, w) {
		t.Error("a wait in the strict projection only: agree = true, want false")
	}

	activityStrict := `{"observed_requests":3,"expected_requests":0,"regions_observed":2,"regions_expected":1,"new_region_refs":["R1"],"first_new_region_at":"` + at(30) + `"}`
	activity := func(firstNew, amsExpected string) string {
		return `{"credential_ref":"cred-thumb","window":{"start":"` + ws + `","end":"` + we + `"},"observed_requests":3,"expected_requests":0,` +
			`"expected_per_minute":0,"expected_regions":["fly-iad"],"regions_total":2,"first_new_region_at":"` + firstNew + `","regions":[` +
			`{"ref":"R1","region":"fly-ams","requests":1,"first_seen":"` + at(30) + `","expected":` + amsExpected + `},` +
			`{"region":"fly-iad","requests":2,"first_seen":"` + at(1) + `","expected":true}]}`
	}
	for _, c := range []struct {
		name     string
		operator string
		want     bool
	}{
		{"agrees", activity(at(30), "false"), true},
		{"time differs from first_seen", activity(at(35), "false"), false},
		{"new region called expected", activity(at(30), "true"), false},
	} {
		if got := activityProjectionsAgree(json.RawMessage(activityStrict), json.RawMessage(c.operator), sig, w); got != c.want {
			t.Errorf("activity %s: agree = %v, want %v", c.name, got, c.want)
		}
	}
}
