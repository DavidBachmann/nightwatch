package watchman

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

// The case of a held harness opens at complete, so its first page waits
// until triageDeadline.
var triageDeadline = complete.Add(2 * time.Minute)

const openSymptom = "An integration exceeded its normal read volume. Investigation is running."

// heldHarness holds the first page of a critical case for two minutes and
// opens the demo spike as NW-42. The evidence is that of the attack, or of
// the control run with a signed backfill receipt.
func heldHarness(t *testing.T, control bool) *harness {
	t.Helper()
	h := newHarness(t, alwaysAccept, func(c *config.Config) { c.Notifier.TriageDeadline = config.Duration(2 * time.Minute) })
	h.evaluateSpike()
	h.evidence.setRows(demoRows(control))
	return h
}

// requireNoPageSent runs a delivery tick and checks that no page went out.
func (h *harness) requireNoPageSent(why string) {
	h.t.Helper()
	h.w.deliverDue(ctx)
	if keys, _ := h.notifier.calls(); len(keys) != 0 {
		h.t.Errorf("%s: %d pages sent, want none", why, len(keys))
	}
}

// The investigator runs at once while the page waits. A checked finding of
// suspected misuse releases the page at once, and the one page says it.
func TestHeldPageCarriesCheckedFinding(t *testing.T) {
	h := heldHarness(t, false)
	h.requireNoPageSent("before the investigator answered")
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.clock.Advance(20 * time.Second)
	h.dispatch()

	rec := h.record(42)
	want := "An integration exceeded its normal read volume. Investigation finished: suspected misuse of an integration " +
		"credential, confidence high. Human review needed."
	if len(rec.Deliveries) != 1 || rec.Deliveries[0].Symptom != want || rec.Deliveries[0].TriageReason != cases.TriageNotExplained {
		t.Fatalf("deliveries = %+v, want one page with the checked finding", rec.Deliveries)
	}
	h.w.deliverDue(ctx)
	if _, msgs := h.notifier.calls(); len(msgs) != 1 || msgs[0].UpdateNo != 1 || msgs[0].Symptom != want {
		t.Errorf("pages = %+v, want update 1 with the finding and no update 2", msgs)
	}

	// Watchman checks at detection and at the decision, each time with the
	// request refs of its own events for the case.
	checks := h.evidence.requestChecks()
	if len(checks) != 2 {
		t.Fatalf("request checks = %d, want 2", len(checks))
	}
	for _, refs := range checks {
		if len(refs) != spikeReads || !slices.IsSorted(refs) || !strings.HasPrefix(refs[0], "req-spike-") {
			t.Errorf("checked %d refs starting %.3q, want the %d case requests from Watchman's events", len(refs), refs, spikeReads)
		}
	}

	v := h.caseJSON("/v1/incidents/NW-42")
	if ph := v.PageHold; ph == nil || ph.State != "released" || ph.Outcome != OutcomePage || ph.Reason != cases.TriageNotExplained {
		t.Errorf("page hold = %+v, want released with the finding", ph)
	}
	if r := v.RuleComparison; r == nil || r.AtDetection == nil || r.AtDetection.Outcome != OutcomePage ||
		r.AtDecision == nil || r.AtDecision.Outcome != OutcomePage || r.AtDecision.EvidenceID != "E9" {
		t.Errorf("rule comparison = %+v, want a page at detection and at the decision", r)
	}
	if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Verified || r.Confidence != "high" {
		t.Errorf("result = %+v; Watchman's own check row must not change the facts of the report", r)
	}
}

// A checked, approved backfill sends no page and no update. The case says
// it was explained, with the evidence behind it.
func TestExplainedBackfillSendsNoPage(t *testing.T) {
	h := heldHarness(t, true)
	h.investigator.setRespond(answer(modelAnswer("reported", controlReport())))
	h.clock.Advance(20 * time.Second)
	decided := h.clock.Now()
	h.dispatch()
	h.clock.Set(triageDeadline.Add(time.Hour))
	h.requireNoPageSent("after the explained result and the deadline")

	rec := h.record(42)
	if rec.Incident.State != cases.StateResolved || rec.Incident.Assessment != "attributed_to_approved_job" ||
		rec.Incident.ResolvedBy != "watchman" || !strings.Contains(rec.Incident.Resolution, "(evidence E6, E9). No page went out.") {
		t.Errorf("incident = %+v, want it resolved as explained", rec.Incident)
	}
	if len(rec.Deliveries) != 1 || rec.Deliveries[0].TriageHold != cases.TriageDropped {
		t.Fatalf("deliveries = %+v, want the first page dropped", rec.Deliveries)
	}
	found := false
	for _, a := range rec.Audit {
		found = found || a.Action == cases.AuditPageTriage && a.Result == "dropped: "+cases.TriageText(cases.TriageExplained)+" Evidence: E6, E9."
	}
	if !found {
		t.Errorf("audit = %+v, want the drop with its evidence", rec.Audit)
	}

	v := h.caseJSON("/v1/incidents/NW-42")
	ph := v.PageHold
	if ph == nil || ph.State != "dropped" || ph.Outcome != OutcomeNoPage || ph.Reason != cases.TriageExplained ||
		!slices.Equal(ph.Evidence, []string{"E6", "E9"}) || ph.DecidedAt == nil || !ph.DecidedAt.Equal(decided) {
		t.Errorf("page hold = %+v, want dropped as explained by E6 and E9", ph)
	}
	if r := v.RuleComparison; r == nil || r.AtDetection.Outcome != OutcomeNoPage || r.AtDecision.Outcome != OutcomeNoPage {
		t.Errorf("rule comparison = %+v, want no page at detection and at the decision", r)
	}
	if d := v.Deliveries[0]; d.Status != "dropped" || len(d.Holds) != 0 {
		t.Errorf("delivery = %+v, want it shown as dropped", d)
	}
	var md strings.Builder
	RenderMarkdown(&md, v)
	if !strings.Contains(md.String(), "Explained, no page sent") || !strings.Contains(md.String(), "Evidence: E6, E9.") {
		t.Errorf("case file lacks the explanation:\n%s", md.String())
	}
	if health := h.health(); health["failed_deliveries"] != float64(0) {
		t.Errorf("health = %v, want no failed delivery for a dropped page", health)
	}
}

// The report and the facts say an approved job explains every request, but
// Watchman's own check by request ref finds one case request unsigned. The
// page goes out.
func TestOwnCheckMustAgree(t *testing.T) {
	h := heldHarness(t, true)
	h.evidence.setSigned(spikeReads - 1)
	h.investigator.setRespond(answer(modelAnswer("reported", controlReport())))
	h.dispatch()

	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageCheckShort {
		t.Errorf("first page = %+v, want released because the own check disagrees", d)
	}
	if k := rec.DecisionCheck; k == nil || k.Accounted() || k.Signed != spikeReads-1 {
		t.Errorf("decision check = %+v, want one unsigned request", k)
	}
}

// Every outcome other than a checked explanation releases the page at once.
func TestHeldPageReleasedAtOnce(t *testing.T) {
	deterministic := controlReport()
	deterministic["source"] = "deterministic"
	for _, tt := range []struct {
		name    string
		control bool
		status  string
		report  map[string]any
		setup   func(*harness)
		reason  string
	}{
		{"suspected misuse", false, "reported", attackReport(), nil, cases.TriageNotExplained},
		{"rule-based report", true, "needs_human", deterministic, nil, cases.TriageRuleBased},
		{"rejected report", false, "reported", controlReport(), nil, cases.TriageRejected},
		{"unverified answer", true, "reported", controlReport(), func(h *harness) { h.evidence.setListDown(true) }, cases.TriageUnverified},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := heldHarness(t, tt.control)
			if tt.setup != nil {
				tt.setup(h)
			}
			h.investigator.setRespond(answer(modelAnswer(tt.status, tt.report)))
			h.dispatch()
			rec := h.record(42)
			if len(rec.Deliveries) != 1 || rec.Deliveries[0].TriageReason != tt.reason ||
				!strings.HasPrefix(rec.Deliveries[0].Symptom, "An integration exceeded its normal read volume. Investigation finished") {
				t.Fatalf("deliveries = %+v, want one page released for %s with the finding", rec.Deliveries, tt.reason)
			}
			h.w.deliverDue(ctx)
			if keys, _ := h.notifier.calls(); len(keys) != 1 {
				t.Errorf("pages sent = %d, want 1", len(keys))
			}
		})
	}
}

// When the investigator cannot be woken, the page goes out at once with
// its first text, and Watchman still records what a fixed rule would do.
func TestFailedWakeReleasesPageAtOnce(t *testing.T) {
	h := heldHarness(t, false)
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	h.dispatch()
	h.w.deliverDue(ctx)
	if _, msgs := h.notifier.calls(); len(msgs) != 1 || msgs[0].Symptom != openSymptom || msgs[0].UpdateNo != 1 {
		t.Fatalf("pages = %+v, want the first page at once", msgs)
	}
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageReason != cases.TriageJobFailed {
		t.Errorf("first page = %+v, want released for the failed attempt", d)
	}
	if k := rec.DecisionCheck; k == nil || !k.RuleWouldPage() || k.Signed != syncReads || rec.DetectionCheck == nil {
		t.Errorf("scheduler check = %+v, want a fixed rule that pages", k)
	}
}

// Without a checked answer by the deadline, the page goes out with its
// first text. The finding follows as update 2.
func TestDeadlineReleasesPageThenUpdate(t *testing.T) {
	h := heldHarness(t, false)
	h.clock.Set(triageDeadline.Add(-time.Second))
	h.requireNoPageSent("before the deadline")
	h.clock.Set(triageDeadline)
	h.w.deliverDue(ctx)
	if _, msgs := h.notifier.calls(); len(msgs) != 1 || msgs[0].Symptom != openSymptom {
		t.Fatalf("pages = %+v, want the first page at the deadline", msgs)
	}
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	h.w.deliverDue(ctx)
	_, msgs := h.notifier.calls()
	if len(msgs) != 2 || msgs[1].UpdateNo != 2 || !strings.HasPrefix(msgs[1].Symptom, "Investigation finished") {
		t.Errorf("pages = %+v, want update 2 with the finding", msgs)
	}
	if ph := h.caseJSON("/v1/incidents/NW-42").PageHold; ph == nil || ph.Reason != cases.TriageDeadline ||
		!strings.HasPrefix(PageHoldText(*ph), "Sent at the triage deadline.") {
		t.Errorf("page hold = %+v, want released at the deadline", ph)
	}
}

// A page whose deadline passed while Watchman was down goes out when
// Watchman starts again.
func TestRestartReleasesPageAfterDeadline(t *testing.T) {
	h := heldHarness(t, false)
	h.restartWatchman()
	h.clock.Set(triageDeadline.Add(10 * time.Minute))
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		h.w.Run(runCtx)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, msgs := h.notifier.calls(); len(msgs) > 0 {
			if len(msgs) != 1 || msgs[0].Symptom != openSymptom {
				t.Errorf("pages = %+v, want the first page after the restart", msgs)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first page was not sent after the restart")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	if !strings.Contains(h.logs.String(), "released pages whose triage deadline passed while Watchman was down") {
		t.Error("the release at startup was not logged")
	}
	d := h.record(42).Deliveries[0]
	if d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageDeadline || !d.TriageDecidedAt.Equal(h.clock.Now()) {
		t.Errorf("first page = %+v, want released at startup", d)
	}
}

// joinNextMinute posts a crawl in the minute after the spike and evaluates
// it, so the window joins NW-42 while its page waits.
func (h *harness) joinNextMinute() {
	h.t.Helper()
	next := minute.Add(time.Minute)
	h.mustPost(readEvents("crawl2", 600, next, "region-7")...)
	h.clock.Set(next.Add(70 * time.Second))
	h.w.evaluateWindows(ctx)
	if incs := h.incidents(); len(incs) != 1 || incs[0].Version != 2 {
		h.t.Errorf("incidents = %+v, want the next minute joined to NW-42", incs)
	}
}

// Minute 1 is a signed backfill; a crawl in minute 2 joins the case during
// the hold. Watchman's check covers every window of the case, so the page
// goes out.
func TestLaterWindowJoiningTheCasePages(t *testing.T) {
	h := heldHarness(t, true)
	send := answer(modelAnswer("reported", controlReport()))
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		h.joinNextMinute()
		send(n, job, w, r)
	})
	h.dispatch()
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageCheckShort {
		t.Errorf("first page = %+v, want it released because the check covers the crawl", d)
	}
	if k := rec.DecisionCheck; k == nil || k.Requests != spikeReads+600 || k.Accounted() {
		t.Errorf("decision check = %+v, want the requests of both windows", k)
	}
}

// The crawl joins after the decision check but before the result is
// stored. The store refuses the drop, Watchman checks again with both
// windows, and the page goes out.
func TestCaseChangeAfterCheckChecksAgain(t *testing.T) {
	h := heldHarness(t, true)
	h.investigator.setRespond(answer(modelAnswer("reported", controlReport())))
	h.evidence.mu.Lock()
	h.evidence.checkHook = func(earlier int) {
		// The first check runs at detection, the second at the decision.
		if earlier == 1 {
			h.joinNextMinute()
		}
	}
	h.evidence.mu.Unlock()
	h.dispatch()
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageCheckShort {
		t.Errorf("first page = %+v, want it released after the fresh check", d)
	}
	if n := len(h.evidence.requestChecks()); n != 3 {
		t.Errorf("request checks = %d, want detection, the refused decision and the fresh check", n)
	}
	if !strings.Contains(h.logs.String(), "the case changed after the scheduler check") {
		t.Error("the fresh check was not logged")
	}
}

// A drop resolves the case, so a later surge on the same credential opens a
// new case under the triage hold.
func TestSurgeAfterDropOpensNewCase(t *testing.T) {
	h := heldHarness(t, true)
	h.investigator.setRespond(answer(modelAnswer("reported", controlReport())))
	h.dispatch()
	next := minute.Add(time.Minute)
	h.mustPost(readEvents("crawl2", 600, next, "region-7")...)
	h.clock.Set(next.Add(70 * time.Second))
	h.w.evaluateWindows(ctx)
	incs := h.incidents()
	if len(incs) != 2 || incs[0].State != cases.StateResolved || incs[1].State != cases.StateInvestigating {
		t.Fatalf("incidents = %+v, want NW-42 resolved and a new case open", incs)
	}
	if d := h.record(incs[1].ID).Deliveries; len(d) != 1 || d[0].TriageHold != cases.TriageHeld {
		t.Errorf("new case pages = %+v, want its first page under the triage hold", d)
	}
}

// rulesOnlyHarness is a held harness in rules-only mode with the control
// evidence, while only the sync job's requests are signed.
func rulesOnlyHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t, alwaysAccept, func(c *config.Config) {
		c.Notifier.TriageDeadline = config.Duration(2 * time.Minute)
		c.Notifier.TriageMode = config.TriageModeRulesOnly
	})
	h.evaluateSpike()
	h.evidence.setRows(demoRows(true))
	h.evidence.setSigned(syncReads)
	return h
}

// In rules-only mode, no investigator runs. The fixed rule checks again
// while the page waits, and drops the page once every case request has a
// signed receipt.
func TestRulesOnlyDropsWhenReceiptsArrive(t *testing.T) {
	h := rulesOnlyHarness(t)
	h.dispatch()
	h.requireNoPageSent("while the rule waits")
	if j := h.record(42).Jobs[0]; j.Status != cases.JobPending || j.Attempts != 0 {
		t.Fatalf("job = %+v, want it waiting for the next check, attempt not counted", j)
	}
	h.clock.Advance(h.w.ruleRecheck() - time.Second)
	h.dispatch()
	h.evidence.setSigned(spikeReads)
	h.clock.Advance(time.Second)
	h.dispatch()

	rec := h.record(42)
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("investigator calls = %d, want none in rules-only mode", n)
	}
	if rec.Deliveries[0].TriageHold != cases.TriageDropped || rec.Deliveries[0].TriageReason != cases.TriageRuleExplained ||
		rec.Incident.State != cases.StateResolved || rec.Jobs[0].Status != cases.JobDone {
		t.Errorf("record = %+v, want the page dropped by the rule and the case resolved", rec)
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	if r := v.RuleComparison; r == nil || r.AtDetection.Outcome != OutcomePage || r.AtDecision.Outcome != OutcomeNoPage {
		t.Errorf("rule comparison = %+v, want a page at detection and none at the decision", r)
	}
	h.clock.Set(triageDeadline.Add(time.Minute))
	h.requireNoPageSent("after the drop")
}

// Without every signature by the deadline, the deadline releases the page
// in rules-only mode too.
func TestRulesOnlyReleasesAtDeadline(t *testing.T) {
	h := rulesOnlyHarness(t)
	for h.clock.Now().Before(triageDeadline) {
		h.dispatch()
		h.clock.Advance(h.w.ruleRecheck())
	}
	h.dispatch()
	h.w.deliverDue(ctx)
	if _, msgs := h.notifier.calls(); len(msgs) != 1 || msgs[0].Symptom != openSymptom {
		t.Fatalf("pages = %+v, want the first page at the deadline", msgs)
	}
	rec := h.record(42)
	if rec.Incident.State != cases.StateNeedsHuman || rec.Jobs[0].Status != cases.JobDone || rec.Deliveries[0].TriageReason != cases.TriageDeadline {
		t.Errorf("record = %+v, want the case for a person and the page released at the deadline", rec)
	}
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("investigator calls = %d, want none in rules-only mode", n)
	}
	// The case names Watchman's rule, never the investigator, and shows
	// the first and the last recheck with a count between them.
	v := h.caseJSON("/v1/incidents/NW-42")
	rechecks, more := 0, false
	for _, e := range v.Timeline {
		if strings.Contains(e.Text, "investigator") || e.Source == "Investigator" {
			t.Errorf("timeline entry %+v names the investigator in rules-only mode", e)
		}
		if strings.HasPrefix(e.Text, "Rule check ") {
			rechecks++
		}
		more = more || strings.HasSuffix(e.Text, "more rule checks ran.")
	}
	if rechecks != 2 || !more {
		t.Errorf("timeline has %d rule checks, more line %v; want the first, the last and a count", rechecks, more)
	}
}

// In rules-only mode, a failed signal registration releases the page with
// a reason about the rule check, not about the investigator.
func TestRulesOnlyFailedCheckReleasesPage(t *testing.T) {
	h := rulesOnlyHarness(t)
	h.evidence.setDown(true)
	h.dispatch()
	d := h.record(42).Deliveries[0]
	if d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageCheckFailed {
		t.Errorf("first page = %+v, want it released because the rule check could not run", d)
	}
}
