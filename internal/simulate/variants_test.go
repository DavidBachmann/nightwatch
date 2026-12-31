package simulate

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// preregistered is the expected outcome of every variant of the handover
// experiment, for the owner's flowchart (scripted) and the shipped fallback
// (off). docs/experiments.md holds the same table. A change of any outcome
// must change both, on purpose.
var preregistered = []preregisteredRow{
	{"V0", HandoverNone, Scripted, "link,compare,history", "unexplained", 61, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "", "", 0},
	{"V1", HandoverBefore, Scripted, "link,compare,history", "handover", 21, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "P2", "P1", 0},
	{"V2", HandoverAfter, Scripted, "link,compare,history", "unexplained", 61, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "P2", "", 0},
	{"V3", HistoryOff, Scripted, "link,compare,history", "missing_evidence", 61, []string{"link_lookup"}, "", "", 0},
	{"V4", NoNewRegion, Scripted, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 0},
	{"V5", UploadWorker, Scripted, "link,job", "job_scope", 61, []string{"link_lookup", "job_scope"}, "", "", 0},
	{"V6", CheckpointFirst, Scripted, "link,compare,history,history", "handover", 21, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "P2", "P1", 0},
	{"C1", HandoverOnAClock, Scripted, "link,compare,history,history", "handover", 21, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "P2", "P1", 0},
	{"C2", HandoverWithheld, Scripted, "link,compare,history,history", "missing_evidence", 61, []string{"link_lookup"}, "", "", 0},
	{"V0", HandoverNone, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V1", HandoverBefore, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V2", HandoverAfter, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V3", HistoryOff, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V4", NoNewRegion, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V5", UploadWorker, Off, "link,job", "job_scope", 61, []string{"link_lookup", "job_scope"}, "", "", 0},
	{"V6", CheckpointFirst, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"C1", HandoverOnAClock, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"C2", HandoverWithheld, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
}

// Short waits for the tests. The timed handover must arrive after the first
// history answer, which comes well under a second after intake, and before
// the repeated call's wait ends.
const (
	testReleaseDelay = 3 * time.Second
	testHistoryWait  = 6 * time.Second
)

// checkRow compares one run with its pre-registered row. The first
// ownership_history call must answer at once, and only a repeated one may
// wait.
func checkRow(t *testing.T, r RunResult, want preregisteredRow) {
	t.Helper()
	switch {
	case r.Error != "":
		t.Fatalf("run failed: %s", r.Error)
	case r.Scenario != want.scenario:
		t.Errorf("scenario = %s, want %s", r.Scenario, want.scenario)
	}
	if c := shortCalls(r.AccessCalls); c != want.calls || r.Focus != want.focus || r.ReviewMinutes != want.review ||
		!slices.Equal(r.Settled, want.settled) || r.OwnerRef != want.owner || r.SkipOwnerRef != want.skip || r.WastedCalls != want.wasted {
		t.Errorf("run = calls %s, focus %s for %d minutes, settled %v, owner %q skip %q, wasted %d\nwant  calls %s, focus %s for %d minutes, settled %v, owner %q skip %q, wasted %d",
			c, r.Focus, r.ReviewMinutes, r.Settled, r.OwnerRef, r.SkipOwnerRef, r.WastedCalls,
			want.calls, want.focus, want.review, want.settled, want.owner, want.skip, want.wasted)
	}
	if !r.Correct || !r.Paged || r.Verification != "verified" || r.RuleBased() != (want.mode == Off) {
		t.Errorf("correct %v, paged %v, verification %s, rule-based %v", r.Correct, r.Paged, r.Verification, r.RuleBased())
	}
	if r.firstHistoryWaited() {
		t.Errorf("the first ownership_history call waited: %+v", r.Timing)
	}
	if len(r.Timing) != len(r.AccessCalls) {
		t.Errorf("timing = %+v, want one entry per call %v", r.Timing, r.AccessCalls)
	}
}

// lookupRow returns the pre-registered row of a variant and a mode.
func lookupRow(t *testing.T, variant string, mode ModelMode) preregisteredRow {
	t.Helper()
	i := slices.IndexFunc(preregistered, func(p preregisteredRow) bool { return p.variant == variant && p.mode == mode })
	if i < 0 {
		t.Fatalf("no row for %s/%s", mode, variant)
	}
	return preregistered[i]
}

// preregisteredRow is one row of the table.
type preregisteredRow struct {
	variant     string
	scenario    Scenario
	mode        ModelMode
	calls       string
	focus       string
	review      int
	settled     []string
	owner, skip string
	wasted      int
}

// syncBuffer is a log sink that several goroutines write to.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestVariants runs every variant once with the owner's flowchart and once
// with the model off, end to end on loopback, and checks each run against
// the pre-registered table. No owner, change ref or region name may reach a
// page or a log line of any role.
func TestVariants(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system eighteen times")
	}
	var logs syncBuffer
	got := map[string]RunResult{}
	var pages []string
	for _, mode := range []ModelMode{Scripted, Off} {
		var out bytes.Buffer
		sc, err := Run(context.Background(), Config{Model: mode, Scenarios: Variants(), Out: &out,
			Log:          slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			releaseDelay: testReleaseDelay, historyWait: testHistoryWait})
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range sc.Runs {
			got[string(mode)+"/"+r.Variant] = r
			for _, d := range r.view.Deliveries {
				if d.Kind == "page" {
					pages = append(pages, d.Symptom)
				}
			}
			for _, m := range r.emails {
				if m.ID != r.caseFile.ID {
					pages = append(pages, m.Subject+"\n"+m.Text)
				}
			}
		}
		var table bytes.Buffer
		if err := sc.WriteTable(&table); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(table.String(), "VARIANT") || !strings.Contains(table.String(), "v6-checkpoint-first") ||
			!strings.Contains(table.String(), "Timing, in seconds") {
			t.Errorf("%s table lacks the access rows:\n%s", mode, table.String())
		}
	}

	for _, want := range preregistered {
		name := string(want.mode) + "/" + want.variant
		t.Run(name, func(t *testing.T) {
			r, ok := got[name]
			if !ok {
				t.Fatal("no run")
			}
			checkRow(t, r, want)
		})
	}
	checkHeldCalls(t, got)

	private := append(slices.Clone(owners), "chg-", "chk-", workerReadRegion)
	for _, p := range pages {
		for _, v := range private {
			if strings.Contains(p, v) {
				t.Errorf("a page holds %q: %q", v, p)
			}
		}
	}
	for _, v := range private {
		if strings.Contains(logs.String(), v) {
			t.Errorf("the logs hold %q", v)
		}
	}
	if len(pages) < len(preregistered) || !strings.Contains(logs.String(), "tool call") {
		t.Errorf("checked %d pages and %d bytes of logs without tool calls, so this test proves nothing", len(pages), len(logs.String()))
	}
}

// TestVariantTableMatchesTheCode checks that the pre-registered table and
// the variants in the code name the same outcomes, without a run.
func TestVariantTableMatchesTheCode(t *testing.T) {
	for _, want := range preregistered {
		v, ok := lookupVariant(want.scenario)
		if !ok || v.id != want.variant {
			t.Errorf("%s: no variant %s in the code", want.scenario, want.variant)
			continue
		}
		o := v.outcome(want.mode)
		if shortCalls(o.calls) != want.calls || string(o.focus) != want.focus || o.reviewMinutes != want.review ||
			!slices.Equal(o.settled, want.settled) || o.owner != want.owner || o.skip != want.skip {
			t.Errorf("%s/%s: code expects %+v", want.mode, want.variant, o)
		}
	}
	if n := len(Variants()); n*2 != len(preregistered) {
		t.Errorf("%d variants in the code, %d rows in the table", n, len(preregistered))
	}
}

// checkHeldCalls checks the timing of the scripted comparison runs. In C1
// the evidence service holds the repeated history call until the timed
// handover arrives; in C2 it holds it for the whole history wait. In V6 the
// late handover follows the first answer, so it can also arrive before the
// repeated call, which then has nothing to wait for.
func checkHeldCalls(t *testing.T, got map[string]RunResult) {
	t.Helper()
	for _, v := range []string{"V6", "C1", "C2"} {
		r := got[string(Scripted)+"/"+v]
		if len(r.Timing) != 4 {
			t.Errorf("%s timing = %+v, want four calls", v, r.Timing)
			continue
		}
		first, again := r.Timing[2], r.Timing[3]
		if first.Waited || v != "V6" && (!again.Waited || r.HeldSeconds <= 0) {
			t.Errorf("%s history calls = %+v then %+v, want only the second held", v, first, again)
		}
		switch held := time.Duration(again.WaitedMS) * time.Millisecond; v {
		case "V6":
			if again.Coverage != "complete" {
				t.Errorf("V6 repeated call = %+v, want the late handover in its answer", again)
			}
		case "C1":
			// The answer time adds a wait that is cut to whole milliseconds.
			const cut = 0.01
			if again.Coverage != "complete" || r.ChangeSeconds == 0 || held >= testHistoryWait ||
				again.AnsweredSeconds < testReleaseDelay.Seconds()-cut {
				t.Errorf("C1 held call = %+v, change at %.1f s; want it held until the handover at %s", again, r.ChangeSeconds, testReleaseDelay)
			}
		case "C2":
			// The service measures the hold in whole milliseconds on its own
			// clock, so a full wait can read a millisecond short.
			if again.Coverage != "partial" || r.ChangeSeconds != 0 || held < testHistoryWait-50*time.Millisecond {
				t.Errorf("C2 held call = %+v, want it held for the whole %s", again, testHistoryWait)
			}
		}
	}
}

// TestComparisonOrderDoesNotChangeTheRows runs C1 and C2 with the
// flowchart first and with the fallback first. Each run gets its own
// installation, so neither policy inherits the other's history answers: the
// first ownership_history call of every run answers at once, and the rows
// stay the pre-registered ones in both orders.
func TestComparisonOrderDoesNotChangeTheRows(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system eight times")
	}
	for _, order := range [][]ModelMode{{Scripted, Off}, {Off, Scripted}} {
		for _, mode := range order {
			sc, err := Run(context.Background(), Config{Model: mode, Scenarios: []Scenario{HandoverOnAClock, HandoverWithheld},
				releaseDelay: testReleaseDelay, historyWait: testHistoryWait})
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range sc.Runs {
				t.Run(fmt.Sprintf("%s first/%s/%s", order[0], mode, r.Variant), func(t *testing.T) {
					checkRow(t, r, lookupRow(t, r.Variant, mode))
				})
			}
		}
	}
}
