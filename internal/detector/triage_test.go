package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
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

// holdToDeadline runs the fixed rule's checks on its grid, the final check
// and the step at the triage deadline, then a delivery tick.
func (h *harness) holdToDeadline() {
	h.t.Helper()
	for {
		h.dispatch()
		now := h.clock.Now()
		if !now.Before(triageDeadline) {
			break
		}
		h.clock.Set(h.nextRuleStep(now))
	}
	h.w.deliverDue(ctx)
}

// nextRuleStep is the time of the rule's next step after now: a grid
// point, the final check or the deadline.
func (h *harness) nextRuleStep(now time.Time) time.Time {
	ht := h.w.holdTimes(triageDeadline)
	if !now.Before(ht.final) {
		return triageDeadline
	}
	return ht.nextCheck(now)
}

// nextGridCheck moves the clock to the rule's next step and runs it.
func (h *harness) nextGridCheck() {
	h.t.Helper()
	h.clock.Set(h.nextRuleStep(h.clock.Now()))
	h.dispatch()
}

// caseInvestigation reads the investigation of NW-42 from the case's
// live.json, as the case page's script does.
func (h *harness) caseInvestigation() *Investigation {
	h.t.Helper()
	status, _, body := h.operatorCall(http.MethodGet, "/cases/NW-42/live.json", "basic "+operatorToken, "")
	var l CaseLive
	if status != http.StatusOK || json.Unmarshal([]byte(body), &l) != nil || l.Investigation == nil {
		h.t.Fatalf("GET live.json = %d %s, want the investigation", status, body)
	}
	return l.Investigation
}

// requirePage checks that exactly one page went out, as update 1, with the
// text want.
func (h *harness) requirePage(want string) {
	h.t.Helper()
	if _, msgs := h.notifier.calls(); len(msgs) != 1 || msgs[0].UpdateNo != 1 || msgs[0].Symptom != want {
		h.t.Fatalf("pages = %+v, want one page with %q", msgs, want)
	}
}

const attackFinding = "An integration exceeded its normal read volume. Investigation finished: suspected misuse of an " +
	"integration credential, confidence high. Human review needed."

// The investigator works while the page waits. Its checked finding goes on
// the held page, but the page goes out only at the deadline, by the fixed
// rule, and carries the finding.
func TestAttackPagesAtTheDeadlineWithTheFinding(t *testing.T) {
	h := heldHarness(t, false)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.clock.Advance(20 * time.Second)
	h.dispatch()
	h.requireNoPageSent("after the checked finding")

	rec := h.record(42)
	if d := rec.Deliveries[0]; len(rec.Deliveries) != 1 || d.TriageHold != cases.TriageHeld || d.Symptom != attackFinding {
		t.Fatalf("deliveries = %+v, want the page held with the finding", rec.Deliveries)
	}
	if j := rec.Jobs[0]; j.Status != cases.JobPending || j.Result == nil || j.Attempts != 1 {
		t.Fatalf("job = %+v, want it pending for the rule with the answer and one attempt", j)
	}
	// The attempt must end before the rule's final check at 115 s of the
	// hold: the detector cuts the call at 105 s, and the job deadline leaves 1 s
	// for the answer to travel. The claim came at 20 s.
	if calls := h.investigator.received(); len(calls) != 1 || calls[0].job.DeadlineSeconds != 84 {
		t.Fatalf("investigator calls = %+v, want one with an 84 s deadline", calls)
	}
	inv := h.caseInvestigation()
	if inv.Handoff == nil || inv.Handoff.State != HandoffWaiting || inv.Rule == nil || inv.Rule.State != RuleHeld ||
		inv.Rule.Text != "The detector holds the page until 03:44:10 UTC, so a late receipt can still explain the requests." ||
		inv.Rule.Until == nil || !inv.Rule.Until.Equal(triageDeadline) || inv.Hold.State != "held" {
		t.Errorf("investigation = handoff %+v, rule %+v, hold %+v; want the handoff waiting under the hold", inv.Handoff, inv.Rule, inv.Hold)
	}
	page := h.mustOperatorPage("/cases/NW-42")
	for _, want := range []string{`data-handoff="waiting"`, `id="inv-rule" class="inv-rule" data-rule="held"`, `data-hold="held"`} {
		if !strings.Contains(page, want) {
			t.Errorf("case page lacks %s", want)
		}
	}

	h.holdToDeadline()
	h.requirePage(attackFinding)
	rec = h.record(42)
	if d := rec.Deliveries[0]; d.TriageReason != cases.TriageDeadline || !d.TriageDecidedAt.Equal(triageDeadline) {
		t.Errorf("first page = %+v, want it released at the deadline", d)
	}
	if rec.Incident.State != cases.StateNeedsHuman || rec.Incident.Assessment != "suspected_misuse" || rec.Jobs[0].Status != cases.JobDone {
		t.Errorf("incident = %+v, job = %+v; want the case for a person with the investigator's assessment", rec.Incident, rec.Jobs[0])
	}
	if n := len(h.investigator.received()); n != 1 {
		t.Errorf("investigator calls = %d, want 1: the rule's checks never wake it", n)
	}
	for _, refs := range h.evidence.requestChecks() {
		if len(refs) != spikeReads || !slices.IsSorted(refs) || !strings.HasPrefix(refs[0], "req-spike-") {
			t.Errorf("checked %d refs starting %.3q, want the %d case requests from the detector's events", len(refs), refs, spikeReads)
		}
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	if ph := v.PageHold; ph == nil || ph.State != "released" || ph.Reason != cases.TriageDeadline {
		t.Errorf("page hold = %+v, want released at the deadline", ph)
	}
	if r := v.RuleComparison; r == nil || r.AtDetection == nil || r.AtDetection.Outcome != OutcomePage ||
		r.AtDecision == nil || r.AtDecision.Outcome != OutcomePage {
		t.Errorf("rule comparison = %+v, want a page at detection and at the decision", r)
	}
	if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Verified || r.Confidence != "high" {
		t.Errorf("result = %+v; the detector's own check rows must not change the facts of the report", r)
	}
	inv = h.caseInvestigation()
	if inv.Rule == nil || inv.Rule.State != RuleReleased || inv.Rule.Text != "The page went out at the deadline with these findings." ||
		inv.Handoff == nil || inv.Handoff.State == HandoffWaiting {
		t.Errorf("investigation = rule %+v, handoff %+v; want the release with the findings", inv.Rule, inv.Handoff)
	}
}

// When the detector's own check at detection finds a signed receipt for every
// request, the rule drops the page at once and no investigator runs.
func TestApprovedBackfillDropsAtDetection(t *testing.T) {
	h := heldHarness(t, true)
	h.dispatch()
	if n := len(h.investigator.received()); n != 0 {
		t.Fatalf("investigator calls = %d, want none", n)
	}
	h.clock.Set(triageDeadline.Add(time.Hour))
	h.dispatch()
	h.requireNoPageSent("after the drop at detection and the deadline")

	rec := h.record(42)
	if rec.Incident.State != cases.StateResolved || rec.Incident.ResolvedBy != "Detector" ||
		!strings.Contains(rec.Incident.Resolution, "and no model ran (evidence E2). No page went out.") {
		t.Errorf("incident = %+v, want it resolved by the rule", rec.Incident)
	}
	if d := rec.Deliveries[0]; len(rec.Deliveries) != 1 || d.TriageHold != cases.TriageDropped || d.TriageReason != cases.TriageRuleExplained ||
		!slices.Equal(d.TriageEvidence, []string{"E2"}) {
		t.Fatalf("deliveries = %+v, want the first page dropped by the rule", rec.Deliveries)
	}
	if j := rec.Jobs[0]; j.Status != cases.JobDone || j.Result != nil {
		t.Errorf("job = %+v, want it done without an answer", j)
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	if r := v.RuleComparison; r == nil || r.AtDetection.Outcome != OutcomeNoPage || r.AtDecision.Outcome != OutcomeNoPage {
		t.Errorf("rule comparison = %+v, want no page at detection and at the decision", r)
	}
	if ph := v.PageHold; ph == nil || ph.State != "dropped" || ph.Outcome != OutcomeNoPage || !ph.DecidedAt.Equal(complete) {
		t.Errorf("page hold = %+v, want dropped at detection", ph)
	}
	inv := h.caseInvestigation()
	if inv.Rule == nil || inv.Rule.State != RuleDetection ||
		inv.Rule.Text != "The detector's receipt check explains every request, so no investigation ran." || inv.Handoff != nil {
		t.Errorf("investigation = rule %+v, handoff %+v; want the drop at detection", inv.Rule, inv.Handoff)
	}
	if health := h.health(); health["failed_deliveries"] != float64(0) {
		t.Errorf("health = %v, want no failed delivery for a dropped page", health)
	}
}

// The model failed and the rule-based report took over, on work whose
// receipts all arrived by the time the investigation ended. The rule's
// check after the investigation drops the page: a model failure never
// pages by itself.
func TestModelFailureOnReceiptedWorkSendsNoPage(t *testing.T) {
	h := heldHarness(t, true)
	h.evidence.setSigned(syncReads)
	fallback := controlReport()
	fallback["source"] = "deterministic"
	send := answer(modelAnswer("needs_human", fallback))
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		h.evidence.setSigned(-1)
		send(n, job, w, r)
	})
	h.holdToDeadline()
	h.requireNoPageSent("after the fallback on receipted work")

	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageDropped || d.TriageReason != cases.TriageRecheckExplained {
		t.Errorf("first page = %+v, want it dropped by the rule's later check", d)
	}
	if r := rec.Jobs[0].Result; rec.Incident.State != cases.StateResolved || r == nil || !strings.Contains(string(r.Report), "deterministic") {
		t.Errorf("incident = %+v, result = %+v; want the case resolved with the rule-based report on record", rec.Incident, r)
	}
	if !strings.Contains(rec.Incident.Resolution, "Explained by the fixed rule before the deadline") {
		t.Errorf("resolution = %q", rec.Incident.Resolution)
	}
}

// A signed receipt that arrives during the investigation or after it, but
// before the deadline, drops the page at the rule's next check. The
// investigator's report stays on the case.
func TestLateReceiptDropsAtTheNextCheck(t *testing.T) {
	for _, during := range []bool{true, false} {
		t.Run(map[bool]string{true: "during the investigation", false: "after the investigation"}[during], func(t *testing.T) {
			h := heldHarness(t, true)
			h.evidence.setSigned(syncReads)
			send := answer(modelAnswer("reported", controlReport()))
			h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
				if during {
					h.evidence.setSigned(-1)
				}
				send(n, job, w, r)
			})
			h.dispatch()
			if d := h.record(42).Deliveries[0]; d.TriageHold != cases.TriageHeld {
				t.Fatalf("first page = %+v, want it held until the rule's next check", d)
			}
			if !during {
				h.evidence.setSigned(-1)
			}
			h.nextGridCheck()
			rec := h.record(42)
			if d := rec.Deliveries[0]; d.TriageHold != cases.TriageDropped || d.TriageReason != cases.TriageRecheckExplained ||
				!d.TriageDecidedAt.Before(triageDeadline) {
				t.Fatalf("first page = %+v, want it dropped before the deadline", d)
			}
			if rec.Incident.State != cases.StateResolved || rec.Incident.Assessment != "attributed_to_approved_job" ||
				rec.Jobs[0].Result == nil || rec.Jobs[0].Status != cases.JobDone {
				t.Errorf("record = %+v, want the case resolved with the report kept", rec)
			}
			h.clock.Set(triageDeadline.Add(time.Minute))
			h.requireNoPageSent("after the drop")
			inv := h.caseInvestigation()
			if inv.Rule == nil || inv.Rule.State != RuleDropped || inv.Handoff == nil || inv.Handoff.State != HandoffReport ||
				inv.Handoff.Differs != "" {
				t.Errorf("investigation = rule %+v, handoff %+v; want the drop and the report", inv.Rule, inv.Handoff)
			}
		})
	}
}

// A receipt that arrives after the deadline changes nothing: the page went
// out at the deadline.
func TestLateReceiptAfterTheDeadlineDoesNotDrop(t *testing.T) {
	h := heldHarness(t, true)
	h.evidence.setSigned(syncReads)
	h.investigator.setRespond(answer(modelAnswer("reported", controlReport())))
	h.holdToDeadline()
	h.evidence.setSigned(-1)
	h.clock.Advance(time.Minute)
	h.dispatch()
	h.w.deliverDue(ctx)

	_, msgs := h.notifier.calls()
	if len(msgs) != 1 || msgs[0].UpdateNo != 1 {
		t.Fatalf("pages = %+v, want the first page only", msgs)
	}
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageDeadline {
		t.Errorf("first page = %+v, want it released at the deadline", d)
	}
	if rec.Incident.State != cases.StateNeedsHuman || rec.Jobs[0].Status != cases.JobDone {
		t.Errorf("incident = %+v, job = %+v; want the case for a person", rec.Incident, rec.Jobs[0])
	}
	if n := len(h.evidence.requestChecks()); n > maxRuleChecks+2 {
		t.Errorf("request checks = %d, want at most %d", n, maxRuleChecks+2)
	}
}

// An investigator that cannot be woken never changes the decision. The
// rule keeps the page until the deadline, and the page carries the detector's
// counts. Then the investigation runs again, and its finding follows as an
// update.
func TestInvestigatorOutagePagesAtTheDeadline(t *testing.T) {
	h := heldHarness(t, false)
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	h.dispatch()
	h.requireNoPageSent("after the failed wake")
	h.nextGridCheck()
	rec := h.record(42)
	counts := "An integration exceeded its normal read volume. The investigation could not finish. The detector's receipt check: " +
		"signed job receipts account for 12 of 859 case requests. Human review needed."
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageHeld || d.Symptom != counts {
		t.Fatalf("first page = %+v, want it held with the detector's counts", d)
	}
	if j := rec.Jobs[0]; j.Status != cases.JobPending || j.Attempts != 1 {
		t.Fatalf("job = %+v, want one counted attempt", j)
	}
	h.holdToDeadline()
	h.requirePage(counts)
	if n := len(h.investigator.received()); n != 1 {
		t.Errorf("investigator calls = %d, want 1 during the hold", n)
	}
	inv := h.caseInvestigation()
	if inv.Rule == nil || inv.Rule.State != RuleReleased || inv.Rule.Text != "The page went out at the deadline with the detector's counts." {
		t.Errorf("rule = %+v, want the release with the detector's counts", inv.Rule)
	}

	// The job is due again at once, without a held page.
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	h.w.deliverDue(ctx)
	_, msgs := h.notifier.calls()
	if len(msgs) != 2 || msgs[1].UpdateNo != 2 || !strings.HasPrefix(msgs[1].Symptom, "Investigation finished") {
		t.Errorf("pages = %+v, want update 2 with the finding", msgs)
	}
	if j := h.record(42).Jobs[0]; j.Status != cases.JobDone || j.Attempts != 2 {
		t.Errorf("job = %+v, want it done after its second attempt", j)
	}
}

// A rejected report and a fallback report never change the decision: the
// page goes out at the deadline while receipts are missing, and the rule
// drops it when every receipt arrived.
func TestRejectedAndFallbackReportsDoNotDecide(t *testing.T) {
	fallback := attackReport()
	fallback["source"] = "deterministic"
	for _, tt := range []struct {
		name   string
		status string
		report map[string]any
		check  cases.Verification
	}{
		{"rejected report", "reported", controlReport(), cases.Rejected},
		{"fallback report", "needs_human", fallback, cases.Verified},
	} {
		for _, receipted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, receipted %v", tt.name, receipted), func(t *testing.T) {
				h := heldHarness(t, false)
				h.investigator.setRespond(answer(modelAnswer(tt.status, tt.report)))
				h.dispatch()
				if r := h.record(42).Jobs[0].Result; r == nil || r.Verification != tt.check {
					t.Fatalf("result = %+v, want the detector's check %s", r, tt.check)
				}
				h.requireNoPageSent("after the answer")
				if receipted {
					h.evidence.setSigned(spikeReads)
				}
				h.holdToDeadline()
				d := h.record(42).Deliveries[0]
				_, msgs := h.notifier.calls()
				switch {
				case receipted && (d.TriageHold != cases.TriageDropped || len(msgs) != 0):
					t.Errorf("first page = %+v, pages %d; want the rule's drop", d, len(msgs))
				case !receipted && (d.TriageReason != cases.TriageDeadline || len(msgs) != 1 ||
					!strings.HasPrefix(msgs[0].Symptom, "An integration exceeded its normal read volume. Investigation finished")):
					t.Errorf("first page = %+v, pages %+v; want a page at the deadline with the checked finding", d, msgs)
				}
			})
		}
	}
}

// The investigator's checked report says suspected misuse, but every
// receipt arrived before the deadline. The rule drops the page. The case
// keeps the report and shows the disagreement plainly.
func TestReportThatDisagreesWithADropIsShown(t *testing.T) {
	h := heldHarness(t, false)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	h.evidence.setSigned(spikeReads)
	h.holdToDeadline()
	h.requireNoPageSent("after the drop")

	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageDropped || d.TriageReason != cases.TriageRecheckExplained {
		t.Fatalf("first page = %+v, want the rule's drop", d)
	}
	if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Verified || rec.Incident.Assessment != "suspected_misuse" ||
		rec.Incident.State != cases.StateResolved {
		t.Errorf("incident = %+v, result = %+v; want the checked report kept on the resolved case", rec.Incident, r)
	}
	want := "The investigator's assessment differs. The detector's receipt check explained every request, so no page went out."
	inv := h.caseInvestigation()
	if inv.Handoff == nil || inv.Handoff.State != HandoffReport || inv.Handoff.Differs != want || inv.Rule == nil ||
		inv.Rule.State != RuleDropped {
		t.Errorf("investigation = handoff %+v, rule %+v; want the disagreement shown with no page", inv.Handoff, inv.Rule)
	}
	page := h.mustOperatorPage("/cases/NW-42")
	if !strings.Contains(page, `id="handoff-differs"`) || !strings.Contains(page, `data-rule="dropped"`) {
		t.Error("case page lacks the disagreement or the rule's drop")
	}
	if th, _ := h.threadJSON("NW-42"); slices.ContainsFunc(th.Messages, func(m ThreadMessage) bool { return m.Kind == ThreadDecision }) {
		t.Errorf("thread = %+v, want no decision message without a page", th.Messages)
	}
}

// A restart during the hold keeps the recorded report, never wakes the
// investigator again, and the page still goes out at the deadline.
func TestRestartDuringTheHoldKeepsTheReport(t *testing.T) {
	h := heldHarness(t, false)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	h.restartDetector()
	if n, err := h.store.ReleaseLeases(ctx, h.clock.Now()); err != nil || n != 0 {
		t.Fatalf("released leases = %d, %v; want none: the job waits for the rule", n, err)
	}
	h.holdToDeadline()

	h.requirePage(attackFinding)
	if k := h.record(42).DecisionCheck; k == nil || !k.CheckedAt.Equal(h.w.holdTimes(triageDeadline).final) {
		t.Errorf("decision check = %+v, want the rule's final check on the hold's own schedule", k)
	}
	if n := len(h.investigator.received()); n != 1 {
		t.Errorf("investigator calls = %d, want 1", n)
	}
	rec := h.record(42)
	if r := rec.Jobs[0].Result; r == nil || rec.Jobs[0].Status != cases.JobDone || rec.Incident.Assessment != "suspected_misuse" {
		t.Errorf("job = %+v, incident = %+v; want the report kept and the job done", rec.Jobs[0], rec.Incident)
	}
}

// A restart while the investigator's attempt holds the lease releases the
// claim. The next claim wakes the investigator for the same job, which
// returns its stored answer, so the page still waits for the rule.
func TestRestartDuringTheAttemptWaitsForTheRule(t *testing.T) {
	h := heldHarness(t, false)
	if _, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), time.Minute); err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	h.restartDetector()
	if n, err := h.store.ReleaseLeases(ctx, h.clock.Now()); err != nil || n != 1 {
		t.Fatalf("released leases = %d, %v; want the attempt", n, err)
	}
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	h.requireNoPageSent("after the answer")
	h.holdToDeadline()
	h.requirePage(attackFinding)
}

// The crawl joins the case during the check at detection. The store
// refuses the drop, so the investigator runs, and the rule's later checks
// cover both windows: the page goes out at the deadline.
func TestCaseChangeAtDetectionRunsTheInvestigator(t *testing.T) {
	h := heldHarness(t, true)
	h.investigator.setRespond(answer(modelAnswer("reported", controlReport())))
	h.evidence.mu.Lock()
	h.evidence.checkHook = func(earlier int) {
		if earlier == 0 {
			h.joinNextMinute()
		}
	}
	h.evidence.mu.Unlock()
	h.dispatch()
	if !strings.Contains(h.logs.String(), "the case changed after the check at detection") {
		t.Error("the refused drop was not logged")
	}
	if n := len(h.investigator.received()); n != 1 {
		t.Fatalf("investigator calls = %d, want 1", n)
	}
	h.holdToDeadline()
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageDeadline {
		t.Errorf("first page = %+v, want it released at the deadline", d)
	}
	if k := rec.DecisionCheck; k == nil || k.Requests != spikeReads+600 || k.Accounted() {
		t.Errorf("decision check = %+v, want the requests of both windows", k)
	}
}

// The report and the facts say an approved job explains every request, but
// the detector's own check by request ref finds one case request unsigned. The
// report never drops a page, so the page goes out at the deadline.
func TestOwnCheckMustAgree(t *testing.T) {
	h := heldHarness(t, true)
	h.evidence.setSigned(spikeReads - 1)
	h.investigator.setRespond(answer(modelAnswer("reported", controlReport())))
	h.holdToDeadline()

	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageReleased || d.TriageReason != cases.TriageDeadline {
		t.Errorf("first page = %+v, want it released at the deadline", d)
	}
	if k := rec.DecisionCheck; k == nil || k.Accounted() || k.Signed != spikeReads-1 {
		t.Errorf("decision check = %+v, want one unsigned request", k)
	}
	if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Verified || rec.Incident.Assessment != "attributed_to_approved_job" {
		t.Errorf("result = %+v, incident %+v; want the verified report kept", r, rec.Incident)
	}
}

// A case about one read keeps the rules-only behavior: its page goes out at
// once, even when the detector's check accounts for every request, and the
// access investigation follows and updates the case.
func TestAccessCasePagesAtOnce(t *testing.T) {
	h := heldHarness(t, true)
	c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	subject := cases.CaseSubject{RequestRef: "req-spike-0", Operation: "GET /v1/guests/{id}"}
	if err := h.store.FreezeJobRecipe(ctx, c, investigator.RecipeAccess, subject, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := h.store.ReleaseJob(ctx, c, "test", h.clock.Now(), h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	var holdAtWake cases.TriageHold
	send := answer(map[string]any{
		"status": "reported", "trace": demoTrace(), "usage": map[string]any{},
		"access_report": report.AccessReport{Assessment: report.AssessmentLinkedAccess, Summary: "The read belongs to job W1.",
			Link: report.LinkClaim{Requests: 1, Linked: 1, JobRefs: []string{"W1"}, UploadRefs: []string{"U1"}}},
	})
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		holdAtWake = h.record(42).Deliveries[0].TriageHold
		send(n, job, w, r)
	})
	h.dispatch()
	h.w.deliverDue(ctx)

	if holdAtWake != cases.TriageReleased {
		t.Errorf("hold when the investigator woke = %q, want the page released already", holdAtWake)
	}
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageReason != cases.TriageAccessCase || !d.TriageDecidedAt.Equal(complete) {
		t.Errorf("first page = %+v, want it released at once because the case is about one read", d)
	}
	_, msgs := h.notifier.calls()
	if len(msgs) != 2 || msgs[0].Symptom != openSymptom || msgs[1].UpdateNo != 2 {
		t.Errorf("pages = %+v, want the first page at once and the access finding as update 2", msgs)
	}
	if calls := h.investigator.received(); len(calls) != 1 || calls[0].job.Recipe != investigator.RecipeAccess ||
		calls[0].job.DeadlineSeconds != 300 {
		t.Errorf("investigator calls = %+v, want one access job with the configured deadline", calls)
	}
	if k := rec.DecisionCheck; k == nil || !k.Accounted() || rec.Jobs[0].Status != cases.JobDone {
		t.Errorf("decision check = %+v, job = %+v; want the accounted check and the job done", k, rec.Jobs[0])
	}
}

// A signal that the evidence service cannot register releases the page at
// once, as in rules-only mode: the rule cannot check either.
func TestFailedSignalReleasesPageAtOnce(t *testing.T) {
	h := heldHarness(t, false)
	h.evidence.setDown(true)
	h.dispatch()
	h.w.deliverDue(ctx)
	h.requirePage(openSymptom)
	if d := h.record(42).Deliveries[0]; d.TriageReason != cases.TriageJobFailed {
		t.Errorf("first page = %+v, want it released for the failed attempt", d)
	}
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("investigator calls = %d, want none", n)
	}
}

// Without a dispatch before the deadline, the page goes out with its first
// text. The finding follows as update 2.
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

// A page whose deadline passed while the detector was down goes out when
// the detector starts again.
func TestRestartReleasesPageAfterDeadline(t *testing.T) {
	h := heldHarness(t, false)
	h.restartDetector()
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
	if !strings.Contains(h.logs.String(), "released pages whose triage deadline passed while the detector was down") {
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
	// The case names the detector's rule, never the investigator, and shows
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
