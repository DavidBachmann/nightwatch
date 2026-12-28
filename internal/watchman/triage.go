package watchman

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

const (
	statusOK = "ok"
	// evidenceKindCheck marks the evidence row of Watchman's own scheduler
	// check. The investigator never saw it, so no report rests on it.
	evidenceKindCheck = "check"
	// The fixed rule in rules-only mode checks again at least
	// minRuleRecheck apart, and about maxRuleChecks times per hold.
	minRuleRecheck = 5 * time.Second
	maxRuleChecks  = 12
	// maxCheckRetries bounds the fresh checks after the case changed under
	// a drop. Then the page goes out.
	maxCheckRetries = 2
)

// ownCheckRow reports an evidence row that Watchman's own scheduler check
// produced.
func ownCheckRow(r client.OperatorEvidence) bool { return r.Kind == evidenceKindCheck }

// checkScheduler sends the request refs of the case's reads, as Watchman's
// own events list them for every window of the case, to the evidence
// service, and gets back how many have a response receipt and how many a
// signed job receipt covers. The answer never passes through the
// investigator, and it compares request refs, never totals. The check
// keeps the incident version it saw. A check without a usable answer has
// status cases.CheckNoAnswer, and it accounts for nothing.
func (w *Watchman) checkScheduler(ctx context.Context, c cases.JobClaim, stage cases.CheckStage) cases.SchedulerCheck {
	check := cases.SchedulerCheck{Stage: stage, Status: cases.CheckNoAnswer}
	m, err := w.store.CaseRequests(ctx, c.IncidentID)
	check.Requests, check.Reads, check.Version = len(m.Refs), m.Reads, m.Version
	if err != nil || len(m.Refs) == 0 {
		w.log.Warn("scheduler check has no case requests, so Watchman cannot drop the page", "case_id", c.CaseID(), "err", err)
		check.CheckedAt = w.clock.Now()
		return check
	}
	res, err := w.evidence.CheckRequests(ctx, c.CaseID(), client.RequestCheck{
		WindowStart: m.WindowStart, WindowEnd: m.WindowEnd, RequestRefs: m.Refs,
	})
	check.CheckedAt = w.clock.Now()
	if err != nil {
		w.log.Warn("scheduler check got no answer, so Watchman cannot drop the page",
			"case_id", c.CaseID(), "stage", stage, "err", err)
		return check
	}
	d := res.Data
	if res.Status != statusOK || d.Requests != len(m.Refs) || d.Coverage != res.Coverage || !knownCoverage(report.Coverage(d.Coverage)) ||
		d.WithReceipt < 0 || d.WithReceipt > d.Requests || d.Signed < 0 || d.Signed > d.Requests {
		return check
	}
	if evidenceIDPattern.MatchString(res.EvidenceID) {
		check.EvidenceID = res.EvidenceID
	}
	check.Status, check.Coverage, check.WithReceipt, check.Signed = statusOK, d.Coverage, d.WithReceipt, d.Signed
	return check
}

func knownCoverage(c report.Coverage) bool {
	return c == report.CoverageComplete || c == report.CoveragePartial || c == report.CoverageNone
}

// checkAtDetection records what a fixed rule would do at detection, before
// the investigator wakes, unless an earlier attempt did. It returns the
// check, or nil when it did not run.
func (w *Watchman) checkAtDetection(ctx context.Context, c cases.JobClaim) *cases.SchedulerCheck {
	if c.Step != cases.StepInvestigate || c.CheckedAtDetection {
		return nil
	}
	check := w.checkScheduler(ctx, c, cases.StageDetection)
	if ctx.Err() != nil {
		return nil
	}
	if err := w.store.RecordSchedulerCheck(ctx, c.IncidentID, check, w.clock.Now()); err != nil {
		w.log.Error("record scheduler check", "case_id", c.CaseID(), "stage", check.Stage, "err", err)
	}
	return &check
}

// pageDecision decides the first page that waits under the triage hold.
// Watchman drops it only when all of these hold: the report passed
// Watchman's check, the model wrote it, the case needs no person, the
// report attributes the activity to an approved job, the facts show
// complete scheduler coverage with no unmatched request, and Watchman's
// own check finds a response receipt and a signed job receipt for every
// request of the case. Anything else releases the page at once.
func pageDecision(o cases.JobOutcome, rep *report.Report, facts *report.Facts, check cases.SchedulerCheck) cases.PageDecision {
	release := func(reason string) cases.PageDecision { return cases.PageDecision{Reason: reason} }
	switch {
	case o.Verification == cases.Unverified:
		return release(cases.TriageUnverified)
	case o.Verification == cases.Rejected:
		return release(cases.TriageRejected)
	case rep == nil || facts == nil:
		// An access report or a missing report never explains a case.
		return release(cases.TriageNotExplained)
	case rep.Source != report.SourceModel:
		return release(cases.TriageRuleBased)
	case o.State != cases.StateReported || rep.Assessment != report.AssessmentAttributed ||
		facts.Jobs == nil || facts.Jobs.Coverage != report.CoverageComplete || facts.Jobs.Unmatched != 0:
		return release(cases.TriageNotExplained)
	case !check.Accounted() || check.EvidenceID == "":
		return release(cases.TriageCheckShort)
	}
	return cases.PageDecision{Drop: true, Reason: cases.TriageExplained, Evidence: []string{facts.Jobs.EvidenceID, check.EvidenceID},
		Version: check.Version}
}

// decidePage runs Watchman's own scheduler check at the decision, when the
// case's first page waits under the triage hold or the case has no
// decision check yet, and puts the check and the decision about the page
// into the outcome. A check that a shutdown cut short decides nothing and
// stays off the record.
func (w *Watchman) decidePage(ctx context.Context, c cases.JobClaim, rep *report.Report, facts *report.Facts, o *cases.JobOutcome) {
	if !c.PageHeld() && c.CheckedAtDecision {
		return
	}
	check := w.checkScheduler(ctx, c, cases.StageDecision)
	o.Page = pageDecision(*o, rep, facts, check)
	if ctx.Err() == nil {
		o.Check = &check
	}
}

// recordResult records the job result. When a later window joined the case
// after the decision check, the store refuses the drop, and Watchman checks
// again with the case as it is now. After maxCheckRetries fresh checks the
// page goes out.
func (w *Watchman) recordResult(ctx context.Context, c cases.JobClaim, rep *report.Report, facts *report.Facts,
	o *cases.JobOutcome) error {
	for tries := 0; ; tries++ {
		err := w.store.RecordJobResult(ctx, c, *o, w.clock.Now())
		if !errors.Is(err, cases.ErrCaseChanged) {
			return err
		}
		w.log.Warn("the case changed after the scheduler check, so Watchman checks again", "case_id", c.CaseID())
		check := w.checkScheduler(ctx, c, cases.StageDecision)
		o.Check, o.Page = &check, pageDecision(*o, rep, facts, check)
		if tries+1 >= maxCheckRetries && o.Page.Drop {
			o.Page = cases.PageDecision{Reason: cases.TriageCaseChanging}
		}
	}
}

// recordRuleCheck runs and records the decision check of a case whose
// attempt failed, so the case still shows what a fixed rule would have
// done. The store has already released the page. A check without an
// answer stays off the record while a later attempt can check again.
func (w *Watchman) recordRuleCheck(ctx context.Context, c cases.JobClaim) {
	check := w.checkScheduler(ctx, c, cases.StageDecision)
	if check.Status == cases.CheckNoAnswer && c.Attempt < maxJobAttempts {
		return
	}
	if err := w.store.RecordSchedulerCheck(ctx, c.IncidentID, check, w.clock.Now()); err != nil {
		w.log.Error("record scheduler check", "case_id", c.CaseID(), "err", err)
	}
}

// decideByRule decides the held page in rules-only mode, where no Expert
// runs. The fixed rule drops the page as soon as Watchman's own check
// accounts for every request of the case. Until then it checks again at the
// recheck interval, and at the deadline it releases the page. det is the
// check that this attempt made at detection, or nil. A drop whose check saw
// an older version of the case checks again at once. A case about one read
// (access) releases its page at once: receipts can show which job made the
// read, never why, so the fixed rule never drops that page.
func (w *Watchman) decideByRule(ctx context.Context, c cases.JobClaim, det *cases.SchedulerCheck, access bool) {
	var check cases.SchedulerCheck
	if det != nil {
		check = *det
	} else {
		check = w.checkScheduler(ctx, c, cases.StageDecision)
	}
	check.Stage = cases.StageDecision
	ctx = context.WithoutCancel(ctx)
	now := w.clock.Now()
	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID}
	var err error
	switch {
	case access:
		d := cases.PageDecision{Reason: cases.TriageAccessCase}
		if err = w.store.FinishRuleJob(ctx, c, d, check, cases.StateNeedsHuman, now); err == nil {
			w.log.Warn("rules only: the case is about one read, so its page goes out", attrs...)
		}
	case check.Accounted() && check.EvidenceID != "":
		d := cases.PageDecision{Drop: true, Reason: cases.TriageRuleExplained, Evidence: []string{check.EvidenceID},
			Version: check.Version}
		err = w.store.FinishRuleJob(ctx, c, d, check, cases.StateReported, now)
		switch {
		case errors.Is(err, cases.ErrCaseChanged):
			err = w.store.RecheckRuleJob(ctx, c, check, now, now)
		case err == nil:
			w.log.Info("rules only: the fixed rule accounts for every request, so no page goes out", attrs...)
		}
	case !c.PageHeld() || !now.Before(c.HeldUntil):
		d := cases.PageDecision{Reason: cases.TriageDeadline}
		if err = w.store.FinishRuleJob(ctx, c, d, check, cases.StateNeedsHuman, now); err == nil {
			w.log.Warn("rules only: the deadline passed before the fixed rule could account for every request", attrs...)
		}
	default:
		next := now.Add(w.ruleRecheck())
		if c.HeldUntil.Before(next) {
			next = c.HeldUntil
		}
		err = w.store.RecheckRuleJob(ctx, c, check, next, now)
	}
	if err != nil {
		w.log.Error("record the fixed rule's decision", append(attrs, "err", err)...)
	}
}

// ruleRecheck is how long the fixed rule waits between checks in
// rules-only mode. It bounds one hold to about maxRuleChecks checks, and so
// the evidence and audit rows that the checks write.
func (w *Watchman) ruleRecheck() time.Duration {
	return max(minRuleRecheck, w.triageDeadline/maxRuleChecks)
}

// releaseHolds releases the pages whose triage deadline passed while
// Watchman was down.
func (w *Watchman) releaseHolds(ctx context.Context) {
	n, err := w.store.ReleaseDueHolds(ctx, w.clock.Now())
	switch {
	case err != nil:
		w.log.Error("release pages at startup whose triage deadline passed", "err", err)
	case n > 0:
		w.log.Warn("released pages whose triage deadline passed while Watchman was down", "pages", n)
	}
}

// logPageDecision logs the decision about a page under the triage hold, for
// a claim that saw one. When the deadline passed first, the store released
// the page at the deadline instead, and its audit says so.
func (w *Watchman) logPageDecision(c cases.JobClaim, d cases.PageDecision) {
	if c.PageHeld() {
		w.log.Info("triage decision", "case_id", c.CaseID(), "drop", d.Drop, "reason", d.Reason,
			"evidence", strings.Join(d.Evidence, ","))
	}
}
