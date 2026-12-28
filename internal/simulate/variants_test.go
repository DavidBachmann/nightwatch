package simulate

import (
	"bytes"
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
)

// preregistered is the expected outcome of every variant of the handover
// experiment, for the owner's flowchart (scripted) and the shipped fallback
// (off). docs/simulate.md holds the same table. A change of any outcome
// must change both, on purpose.
var preregistered = []struct {
	variant     string
	scenario    Scenario
	mode        ModelMode
	calls       string
	focus       string
	review      int
	settled     []string
	owner, skip string
	wasted      int
}{
	{"V0", HandoverNone, Scripted, "link,compare,history", "unexplained", 61, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "", "", 0},
	{"V1", HandoverBefore, Scripted, "link,compare,history", "handover", 21, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "P2", "P1", 0},
	{"V2", HandoverAfter, Scripted, "link,compare,history", "unexplained", 61, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "P2", "", 0},
	{"V3", HistoryOff, Scripted, "link,compare,history", "missing_evidence", 61, []string{"link_lookup"}, "", "", 0},
	{"V4", NoNewRegion, Scripted, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 0},
	{"V5", UploadWorker, Scripted, "link,job", "job_scope", 61, []string{"link_lookup", "job_scope"}, "", "", 0},
	{"V6", CheckpointFirst, Scripted, "link,compare,history,history", "handover", 21, []string{"link_lookup", "hour_timeline", "identity_lookup"}, "P2", "P1", 0},
	{"V0", HandoverNone, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V1", HandoverBefore, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V2", HandoverAfter, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V3", HistoryOff, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V4", NoNewRegion, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
	{"V5", UploadWorker, Off, "link,job", "job_scope", 61, []string{"link_lookup", "job_scope"}, "", "", 0},
	{"V6", CheckpointFirst, Off, "link,compare", "missing_evidence", 61, []string{"link_lookup"}, "", "", 1},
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
		t.Skip("starts the whole system fourteen times")
	}
	var logs syncBuffer
	got := map[string]RunResult{}
	var pages []string
	for _, mode := range []ModelMode{Scripted, Off} {
		var out bytes.Buffer
		sc, err := Run(context.Background(), Config{Model: mode, Scenarios: Variants(), Out: &out,
			Log: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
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
		if !strings.Contains(table.String(), "VARIANT") || !strings.Contains(table.String(), "v6-checkpoint-first") {
			t.Errorf("%s table lacks the access rows:\n%s", mode, table.String())
		}
	}

	for _, want := range preregistered {
		name := string(want.mode) + "/" + want.variant
		t.Run(name, func(t *testing.T) {
			r, ok := got[name]
			switch {
			case !ok:
				t.Fatal("no run")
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
		})
	}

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
	if len(pages) < 14 || !strings.Contains(logs.String(), "tool call") {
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
