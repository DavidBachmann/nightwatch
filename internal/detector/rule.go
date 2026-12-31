package detector

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
)

// The timing of the detector's fixed rule under the triage hold. The rule
// checks on a grid that starts with the hold, and once more in a final
// check before the deadline. A receipt counts when it reaches the evidence
// service before the final check starts. The times depend only on the
// hold, never on the investigator, so the decision is the same in agent
// mode and in rules-only mode.
const (
	// The grid's checks lie at least minRuleRecheck apart, and about
	// maxRuleChecks fit in one hold.
	minRuleRecheck = 5 * time.Second
	maxRuleChecks  = 12
	// finalCheckLead is how long before the deadline the final check
	// starts. It covers one scheduler check, so a drop lands before the
	// store releases the page at the deadline.
	finalCheckLead = 5 * time.Second
	// answerLead is how long before the final check the detector cuts the
	// investigator's call. It covers the detector's check of the answer: one
	// evidence call of at most client.DefaultTimeout.
	answerLead = client.DefaultTimeout
	// callMargin is the time between the investigator's own job deadline
	// and the detector's cut of the call, for the answer to travel.
	callMargin = time.Second
	// clockPoll is how often a wait on the detector's clock looks at it.
	clockPoll = 100 * time.Millisecond
)

// holdTimes are the fixed times of one triage hold: its start and its
// deadline, the cut of the investigator's call, the final check, and the
// grid's interval. A hold shorter than the leads scales them down, so a
// short hold still has room for an investigation and several checks.
type holdTimes struct {
	start, cutoff, final, deadline time.Time
	interval                       time.Duration
}

func (w *Detector) holdTimes(heldUntil time.Time) holdTimes {
	d := w.triageDeadline
	final := heldUntil.Add(-min(finalCheckLead, d/8))
	return holdTimes{start: heldUntil.Add(-d), cutoff: final.Add(-min(answerLead, d/4)), final: final, deadline: heldUntil,
		interval: w.ruleRecheck()}
}

// nextCheck is the first grid point after now, or the final check when that
// comes first.
func (h holdTimes) nextCheck(now time.Time) time.Time {
	k := max(now.Sub(h.start)/h.interval+1, 1)
	if next := h.start.Add(k * h.interval); next.Before(h.final) {
		return next
	}
	return h.final
}

// ruleRecheck is the interval of the rule's grid. It bounds one hold to
// about maxRuleChecks checks, and so the evidence and audit rows that the
// checks write. The interval is at least minRuleRecheck, except under a
// deadline shorter than four such intervals, where it is a quarter of the
// deadline, so a short hold still gets several checks.
func (w *Detector) ruleRecheck() time.Duration {
	floor := minRuleRecheck
	if w.triageDeadline < 4*minRuleRecheck {
		floor = w.triageDeadline / 4
	}
	return max(floor, w.triageDeadline/maxRuleChecks)
}

// untilClock returns a context that ends when the detector's clock reaches at.
// The detector's clock times the hold, so the context follows it. A timer of
// the same length on the system clock stands behind it.
func (w *Detector) untilClock(ctx context.Context, at time.Time) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(ctx, at.Sub(w.clock.Now()))
	go func() {
		t := time.NewTicker(clockPoll)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if !w.clock.Now().Before(at) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

// decideByRule runs one step of the detector's fixed rule for a held page: in
// rules-only mode, where no Expert runs, and in agent mode after the
// investigator's attempt for the held page ended. The investigator's
// answer never takes part. Before the final check, a check on the grid
// drops the page when the detector's own check accounts for every request, and
// otherwise waits for the next grid point. The final check may drop the
// page too; otherwise the page waits for the deadline, where the rule
// releases it without another drop. det is the check that this attempt
// made at detection, or nil. A drop whose check saw an older version of
// the case checks again at once. A check that finds no job source
// connected releases the page at once, in both modes. In rules-only mode,
// a case about one read (access) releases its page at once. In agent mode,
// a page without a recorded answer carries the detector's counts from the
// latest check. A sign-in failure case never holds its page, so the rule
// only ends its job, without a check.
func (w *Detector) decideByRule(ctx context.Context, c cases.JobClaim, det *cases.SchedulerCheck, access bool) {
	now := w.clock.Now()
	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID}
	if signInJob(c) {
		d := cases.PageDecision{Reason: cases.TriageSignInCase}
		err := w.store.FinishRuleJob(context.WithoutCancel(ctx), c, d, nil, cases.StateNeedsHuman, now)
		if err == nil {
			w.log.Info("rules only: the case is about failed sign-ins, so its page went out at detection and no investigation runs", attrs...)
		}
		w.logRuleError(err, attrs)
		return
	}
	if access {
		check := w.ruleCheck(ctx, c, det)
		d := cases.PageDecision{Reason: cases.TriageAccessCase}
		err := w.store.FinishRuleJob(context.WithoutCancel(ctx), c, d, &check, cases.StateNeedsHuman, now)
		if err == nil {
			w.log.Warn("rules only: the case is about one read, so its page goes out", attrs...)
		}
		w.logRuleError(err, attrs)
		return
	}
	if !c.PageHeld() {
		w.finishAtDeadline(ctx, c)
		return
	}
	h := w.holdTimes(c.HeldUntil)
	final := !now.Before(h.final)
	switch {
	case !now.Before(h.deadline):
		w.finishAtDeadline(ctx, c)
		return
	case final:
		// The final check must answer before the deadline, or it counts
		// for nothing.
		var cancel context.CancelFunc
		ctx, cancel = w.untilClock(ctx, h.deadline)
		defer cancel()
		det = nil
	}
	check := w.ruleCheck(ctx, c, det)
	ctx = context.WithoutCancel(ctx)
	now = w.clock.Now()
	var err error
	if check.Status == cases.CheckNotConnected {
		// No receipt can ever arrive, so a wait for one has no use.
		d := cases.PageDecision{Reason: cases.TriageNoJobSource}
		if err = w.store.FinishRuleJob(ctx, c, d, &check, cases.StateNeedsHuman, now); err == nil {
			w.log.Warn("no job history is connected, so the fixed rule pages without waiting for the deadline", attrs...)
		}
		w.logRuleError(err, attrs)
		return
	}
	if check.Accounted() && check.EvidenceID != "" {
		explained := cases.TriageRecheckExplained
		if w.rulesOnly {
			explained = cases.TriageRuleExplained
		}
		d := cases.PageDecision{Drop: true, Reason: explained, Evidence: []string{check.EvidenceID}, Version: check.Version}
		err = w.store.FinishRuleJob(ctx, c, d, &check, cases.StateReported, now)
		switch {
		case errors.Is(err, cases.ErrCaseChanged):
			err = w.store.RecheckRuleJob(ctx, c, cases.RuleWait{Check: &check, DueAt: now}, now)
		case err == nil:
			w.log.Info("the fixed rule accounts for every request, so no page goes out", attrs...)
		}
		w.logRuleError(err, attrs)
		return
	}
	wait := cases.RuleWait{Check: &check, DueAt: h.nextCheck(now)}
	if final {
		wait.Final, wait.DueAt = true, h.deadline
		w.log.Warn("the fixed rule's final check does not account for every request, so the page goes out at the deadline", attrs...)
	}
	if !w.rulesOnly && !c.Answered {
		wait.Symptom = countsSymptom(check)
	}
	w.logRuleError(w.store.RecheckRuleJob(ctx, c, wait, now), attrs)
}

// ruleCheck returns det as the rule's check, or a fresh check.
func (w *Detector) ruleCheck(ctx context.Context, c cases.JobClaim, det *cases.SchedulerCheck) cases.SchedulerCheck {
	var check cases.SchedulerCheck
	if det != nil {
		check = *det
	} else {
		check = w.checkScheduler(ctx, c, cases.StageDecision)
	}
	check.Stage = cases.StageDecision
	return check
}

// finishAtDeadline releases the page at the deadline, or ends the job of a
// page that left the hold already. It never drops: the final check had the
// last chance. It checks for the case's record only when the case has no
// decision check yet, as when the detector was down at the final check.
func (w *Detector) finishAtDeadline(ctx context.Context, c cases.JobClaim) {
	var check *cases.SchedulerCheck
	if !c.CheckedAtDecision {
		k := w.checkScheduler(ctx, c, cases.StageDecision)
		check = &k
	}
	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID}
	err := w.store.FinishRuleJob(context.WithoutCancel(ctx), c, cases.PageDecision{Reason: cases.TriageDeadline}, check,
		cases.StateNeedsHuman, w.clock.Now())
	if err == nil {
		w.log.Warn("the deadline passed before the fixed rule could account for every request, so the page goes out", attrs...)
	}
	w.logRuleError(err, attrs)
}

// awaitRule leaves the held page to the rule's next check on the grid,
// after the investigator's attempt ended. When the final check is due
// already, the rule runs at once.
func (w *Detector) awaitRule(ctx context.Context, c cases.JobClaim) {
	now := w.clock.Now()
	if !c.PageHeld() || !now.Before(w.holdTimes(c.HeldUntil).final) {
		w.decideByRule(ctx, c, nil, false)
		return
	}
	wait := cases.RuleWait{DueAt: w.holdTimes(c.HeldUntil).nextCheck(now)}
	w.logRuleError(w.store.RecheckRuleJob(context.WithoutCancel(ctx), c, wait, now), []any{"case_id", c.CaseID(), "job_id", c.ID})
}

func (w *Detector) logRuleError(err error, attrs []any) {
	if err != nil {
		w.log.Error("record the fixed rule's decision", append(attrs, "err", err)...)
	}
}

// countsSymptom is the text of a held page in agent mode when the
// investigator's attempt gave no answer: the detector's own counts. It is
// fixed text with counts, so no model text reaches a page.
func countsSymptom(check cases.SchedulerCheck) string {
	const failed = "The investigation could not finish."
	if check.Status != statusOK {
		return failed + " The detector's receipt check got no answer. Open the case and decide what to do."
	}
	return fmt.Sprintf("%s The detector's receipt check: signed job receipts account for %s of %s case requests. Open the case and decide what to do.",
		failed, thousands(check.Signed), thousands(check.Requests))
}
