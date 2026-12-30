package detector

import (
	"net/http"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

// investigatorRuns are the ways an investigator can spend the hold. Each
// respond function answers the first call; a later call, after the rule
// decided the page, fails at once.
func investigatorRuns(h *harness) map[string]func(int, investigator.Job, http.ResponseWriter, *http.Request) {
	reply := answer(modelAnswer("reported", controlReport()))
	after := func(d time.Duration) func(int, investigator.Job, http.ResponseWriter, *http.Request) {
		return func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
			if n > 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			h.clock.Advance(d)
			reply(n, job, w, r)
		}
	}
	return map[string]func(int, investigator.Job, http.ResponseWriter, *http.Request){
		"answers at once": after(0),
		"takes 5 s":       after(5 * time.Second),
		"takes 50 s":      after(50 * time.Second),
		"fails at once": func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		},
		// The investigator holds the call past the detector's cut, and answers
		// only when the detector gives up on it.
		"never answers": func(n int, _ investigator.Job, w http.ResponseWriter, r *http.Request) {
			if n > 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			h.clock.Set(h.w.holdTimes(triageDeadline).cutoff.Add(time.Second))
			<-r.Context().Done()
		},
	}
}

// The page decision depends only on when the receipt arrives: before the
// rule's final check, the page is dropped; after it, the page goes out at
// the deadline. Rules-only mode and agent mode decide the same, whatever
// the investigator does and however long it takes.
func TestPageDecisionIgnoresTheInvestigator(t *testing.T) {
	probe := newHarness(t, alwaysAccept, func(c *config.Config) { c.Notifier.TriageDeadline = config.Duration(2 * time.Minute) })
	final := probe.w.holdTimes(triageDeadline).final.Sub(complete)
	if final != 115*time.Second {
		t.Fatalf("final check at %s of the hold, want 115s", final)
	}
	for _, arrival := range []time.Duration{112 * time.Second, final - time.Second, final + time.Second, 118 * time.Second} {
		drop := arrival < final
		modes := []string{"rules only"}
		for name := range investigatorRuns(probe) {
			modes = append(modes, name)
		}
		for _, mode := range modes {
			t.Run(arrival.String()+" "+mode, func(t *testing.T) {
				h := newHarness(t, alwaysAccept, func(c *config.Config) {
					c.Notifier.TriageDeadline = config.Duration(2 * time.Minute)
					if mode == "rules only" {
						c.Notifier.TriageMode = config.TriageModeRulesOnly
					}
				})
				h.evaluateSpike()
				h.evidence.setRows(demoRows(true))
				h.evidence.mu.Lock()
				h.evidence.signedNow = func() int {
					if h.clock.Now().Before(complete.Add(arrival)) {
						return syncReads
					}
					return spikeReads
				}
				h.evidence.mu.Unlock()
				if respond, ok := investigatorRuns(h)[mode]; ok {
					h.investigator.setRespond(respond)
				}
				started := time.Now()
				h.holdToDeadline()
				if took := time.Since(started); took > 5*time.Second {
					t.Errorf("the hold took %s of real time, want the page decided within a few seconds", took)
				}

				d := h.record(42).Deliveries[0]
				_, msgs := h.notifier.calls()
				switch {
				case drop && (d.TriageHold != cases.TriageDropped || len(msgs) != 0):
					t.Errorf("first page = %+v, pages %d; want it dropped for a receipt before the final check", d, len(msgs))
				case !drop && (d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageDeadline ||
					!d.TriageDecidedAt.Equal(triageDeadline) || len(msgs) == 0):
					t.Errorf("first page = %+v, pages %d; want it sent at the deadline for a receipt after the final check", d, len(msgs))
				}
				if n := len(h.investigator.received()); mode == "rules only" && n != 0 {
					t.Errorf("investigator calls = %d, want none in rules-only mode", n)
				}
			})
		}
	}
}

// The grid of the rule's checks starts with the hold, so the investigator's
// run time never moves a check.
func TestRuleGridFollowsTheHold(t *testing.T) {
	h := newHarness(t, alwaysAccept, func(c *config.Config) { c.Notifier.TriageDeadline = config.Duration(2 * time.Minute) })
	ht := h.w.holdTimes(triageDeadline)
	if !ht.start.Equal(complete) || ht.interval != 10*time.Second || !ht.cutoff.Equal(complete.Add(105*time.Second)) {
		t.Fatalf("hold times = %+v", ht)
	}
	for _, tt := range []struct{ now, want time.Duration }{
		{0, 10 * time.Second},
		{5 * time.Second, 10 * time.Second},
		{10 * time.Second, 20 * time.Second},
		{57 * time.Second, 60 * time.Second},
		{108 * time.Second, 110 * time.Second},
		{111 * time.Second, 115 * time.Second},
		{115 * time.Second, 115 * time.Second},
	} {
		if got := ht.nextCheck(complete.Add(tt.now)).Sub(complete); got != tt.want {
			t.Errorf("next check after %s = %s, want %s", tt.now, got, tt.want)
		}
	}
	// A short hold scales the leads and the interval down.
	short := newHarness(t, alwaysAccept, func(c *config.Config) { c.Notifier.TriageDeadline = config.Duration(8 * time.Second) })
	until := complete.Add(8 * time.Second)
	st := short.w.holdTimes(until)
	if st.interval != 2*time.Second || !st.final.Equal(until.Add(-time.Second)) || !st.cutoff.Equal(until.Add(-3*time.Second)) {
		t.Errorf("short hold times = %+v", st)
	}
	if got := newHarness(t, alwaysAccept).w.ruleRecheck(); got != 10*time.Second {
		t.Errorf("recheck under the default deadline = %s, want 10s", got)
	}
}
