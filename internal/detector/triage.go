package detector

import (
	"context"
	"errors"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

const (
	statusOK      = "ok"
	statusMissing = "missing"
	// evidenceKindCheck marks the evidence row of the detector's own scheduler
	// check. The investigator never saw it, so no report rests on it.
	evidenceKindCheck = "check"
)

// ownCheckRow reports an evidence row that the detector's own scheduler check
// produced.
func ownCheckRow(r client.OperatorEvidence) bool { return r.Kind == evidenceKindCheck }

// checkScheduler sends the request refs of the case's reads, as the detector's
// own events list them for every window of the case, to the evidence
// service, and gets back how many have a response receipt and how many a
// signed job receipt covers. The answer never passes through the
// investigator, and it compares request refs, never totals. The check
// keeps the incident version it saw. A check without a usable answer has
// status cases.CheckNoAnswer, and it accounts for nothing.
func (w *Detector) checkScheduler(ctx context.Context, c cases.JobClaim, stage cases.CheckStage) cases.SchedulerCheck {
	check := cases.SchedulerCheck{Stage: stage, Status: cases.CheckNoAnswer}
	m, err := w.store.CaseRequests(ctx, c.IncidentID)
	check.Requests, check.Reads, check.Version = len(m.Refs), m.Reads, m.Version
	if err != nil || len(m.Refs) == 0 {
		w.log.Warn("scheduler check has no case requests, so the detector cannot drop the page", "case_id", c.CaseID(), "err", err)
		check.CheckedAt = w.clock.Now()
		return check
	}
	res, err := w.evidence.CheckRequests(ctx, c.CaseID(), client.RequestCheck{
		WindowStart: m.WindowStart, WindowEnd: m.WindowEnd, RequestRefs: m.Refs,
	})
	check.CheckedAt = w.clock.Now()
	if err != nil {
		w.log.Warn("scheduler check got no answer, so the detector cannot drop the page",
			"case_id", c.CaseID(), "stage", stage, "err", err)
		return check
	}
	if notConnected(res) {
		// A definite answer: the evidence service has no job source, so no
		// receipt can ever account for a request.
		if evidenceIDPattern.MatchString(res.EvidenceID) {
			check.EvidenceID = res.EvidenceID
		}
		check.Status = cases.CheckNotConnected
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

// notConnected reports the evidence service's answer that no job source is
// connected. Every field must match, so a malformed answer counts as no
// answer. The answer can only make a page go out sooner, never drop one.
func notConnected(res client.RequestCheckResult) bool {
	return res.Status == statusMissing && res.ErrorCode == report.CodeJobSourceNotConnected &&
		res.Coverage == string(report.CoverageNone) && res.Data == (client.RequestCheckCounts{})
}

func knownCoverage(c report.Coverage) bool {
	return c == report.CoverageComplete || c == report.CoveragePartial || c == report.CoverageNone
}

// checkAtDetection records what a fixed rule would do at detection, before
// the investigator wakes, unless an earlier attempt did. A sign-in failure
// case gets no check: no receipt can explain a failed sign-in, and the
// evidence service refuses a request check for a case without a
// credential. It returns the check, or nil when it did not run.
func (w *Detector) checkAtDetection(ctx context.Context, c cases.JobClaim) *cases.SchedulerCheck {
	if c.Step != cases.StepInvestigate || c.CheckedAtDetection || !checksScheduler(c) {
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

// settleAtDetection applies the fixed rule at detection in agent mode,
// while the case's first page waits under the triage hold and before the
// investigator wakes. When the detector's own check accounts for every request,
// the rule drops the page, as in rules-only mode, and no investigator runs.
// A case about one read releases its page at once: receipts can show which
// job made the read, never why, so the fixed rule never drops that page.
// When the check finds no job source connected, no receipt can ever
// arrive, so the page leaves the hold at once too. Each investigation
// follows and updates the case. So does the
// investigation of a counted baseline window, whose page the store
// releases at once instead of a drop. It reports whether the attempt is
// over, and whether the page left the hold. det is the check that this
// attempt made at detection, or nil.
func (w *Detector) settleAtDetection(ctx context.Context, c cases.JobClaim, det *cases.SchedulerCheck, access bool) (done, left bool) {
	var d cases.PageDecision
	if det == nil && c.NoJobSource {
		// An earlier attempt found no job source at detection but ended
		// before it released the page, so this attempt asks again.
		check := w.checkScheduler(ctx, c, cases.StageDecision)
		det = &check
	}
	switch {
	case access:
		d = cases.PageDecision{Reason: cases.TriageAccessCase}
		if det == nil {
			check := w.checkScheduler(ctx, c, cases.StageDecision)
			det = &check
		}
	case det != nil && det.Status == cases.CheckNotConnected:
		d = cases.PageDecision{Reason: cases.TriageNoJobSource}
	case det != nil && det.Accounted() && det.EvidenceID != "":
		d = cases.PageDecision{Drop: true, Reason: cases.TriageRuleExplained, Evidence: []string{det.EvidenceID},
			Version: det.Version}
	default:
		return false, false
	}
	check := *det
	check.Stage = cases.StageDecision
	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID}
	left, dropped, err := w.store.SettleAtDetection(context.WithoutCancel(ctx), c, d, check, w.clock.Now())
	switch {
	case errors.Is(err, cases.ErrCaseChanged):
		w.log.Warn("the case changed after the check at detection, so the investigator runs", attrs...)
		return false, false
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job not sent: a later claim owns the job or it has finished", attrs...)
		return true, false
	case err != nil:
		// The lease runs out, and a later attempt checks again.
		w.log.Error("record the fixed rule's decision at detection", append(attrs, "err", err)...)
		return true, false
	case dropped:
		w.log.Info("the fixed rule accounts for every request at detection, so no page goes out and no investigator runs", attrs...)
		return true, true
	case left:
		w.log.Warn("the page left the hold at once; the investigation follows", append(attrs, "reason", d.Reason)...)
	}
	return false, left
}

// releaseHolds releases the pages whose triage deadline passed while
// the detector was down.
func (w *Detector) releaseHolds(ctx context.Context) {
	n, err := w.store.ReleaseDueHolds(ctx, w.clock.Now())
	switch {
	case err != nil:
		w.log.Error("release pages at startup whose triage deadline passed", "err", err)
	case n > 0:
		w.log.Warn("released pages whose triage deadline passed while the detector was down", "pages", n)
	}
}

// logPageDecision logs the decision about a page under the triage hold, for
// a claim that saw one. When the deadline passed first, the store released
// the page at the deadline instead, and its audit says so.
func (w *Detector) logPageDecision(c cases.JobClaim, d cases.PageDecision) {
	if c.PageHeld() {
		w.log.Info("triage decision", "case_id", c.CaseID(), "drop", d.Drop, "reason", d.Reason,
			"evidence", strings.Join(d.Evidence, ","))
	}
}
