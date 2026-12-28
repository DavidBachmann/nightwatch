package watchman

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/tracing"
)

const (
	maxJobAttempts = 3
	// The backoff outlasts a restart of the evidence service or of the
	// investigator's service, so a short outage does not fail a case. The
	// second try waits 30 to 60 seconds, the third 60 to 120 seconds.
	jobRetryBase = 60 * time.Second
	// callSlack is how long the investigator call may outlast the job
	// deadline: the investigator still has to answer.
	callSlack = 30 * time.Second
	// grantSlack keeps the grant valid for the last tool call and for the
	// clock difference between Watchman and the evidence service.
	grantSlack = 60 * time.Second
	// The grant window: the hour before the signal, for the baseline, and
	// ten minutes after it, for activity that continues.
	grantLookback  = 60 * time.Minute
	grantLookahead = 10 * time.Minute
	// grantRole is the only grant role the evidence service lets call
	// tools.
	grantRole = "investigator"
	// maxReasonBytes bounds a failure reason in the job row and the audit
	// log.
	maxReasonBytes = 300
)

// dispatchPolicy is the timing of one job attempt.
type dispatchPolicy struct {
	deadline time.Duration
	timeout  time.Duration
	lease    time.Duration
}

func newDispatchPolicy(deadline time.Duration) dispatchPolicy {
	timeout := deadline + callSlack
	return dispatchPolicy{
		deadline: deadline,
		timeout:  timeout,
		// An attempt is two evidence calls of at most 10 seconds and the
		// investigator call. Twice the call timeout covers that, so only a
		// crashed attempt makes a job due again early.
		lease: 2 * timeout,
	}
}

// grantTools returns the evidence tools a job's grant allows. They match the
// tools of the investigator's recipe.
func grantTools(recipe string) []string {
	switch recipe {
	case investigator.RecipeTriage:
		return []string{report.ToolCompareActivity, report.ToolMatchJobs}
	case investigator.RecipeAccess:
		return []string{report.ToolLinkRequest, report.ToolJobActivity, report.ToolCompareActivity, report.ToolOwnershipHistory}
	}
	return []string{report.ToolIdentityHistory, report.ToolCompareActivity, report.ToolGetDeployment,
		report.ToolMatchJobs, report.ToolSummarizeExposure, report.ToolCheckAdvisory}
}

// jobRecipe picks the recipe of a job. A case that names exactly one
// request gets the access investigation, whatever its step.
func jobRecipe(step cases.Step, namesRequest bool) string {
	switch {
	case namesRequest:
		return investigator.RecipeAccess
	case step == cases.StepTriage:
		return investigator.RecipeTriage
	}
	return investigator.RecipeActivity
}

// recipeRole is the role that runs a recipe: the Guard runs the triage,
// and the Expert every investigation.
func recipeRole(recipe string) string {
	if recipe == investigator.RecipeTriage {
		return investigator.RoleGuard
	}
	return investigator.RoleExpert
}

// chooseRecipe returns the job's recipe and the request that its signal
// names. The first attempt chooses them from the case as it is then and
// freezes them on the job. Every later attempt reuses them, so a read that
// joins the case between two attempts changes neither the recipe nor the
// signal that Watchman registers, which the evidence service would refuse
// for a window that it holds already.
func (w *Watchman) chooseRecipe(ctx context.Context, c cases.JobClaim) (string, cases.CaseSubject, error) {
	if c.Recipe != "" {
		return c.Recipe, c.Subject, nil
	}
	subject, ok, err := w.store.CaseSubject(ctx, c.IncidentID)
	if err != nil {
		return "", cases.CaseSubject{}, fmt.Errorf("read the case's request: %w", err)
	}
	if !ok {
		subject = cases.CaseSubject{}
	}
	recipe := jobRecipe(c.Step, subject.RequestRef != "")
	if err := w.store.FreezeJobRecipe(ctx, c, recipe, subject, w.clock.Now()); err != nil {
		return "", cases.CaseSubject{}, err
	}
	return recipe, subject, nil
}

// dispatchDue claims due jobs while a job slot is free and runs each in its
// own goroutine. Each claim is a short transaction, and no transaction is
// open while a job waits on another service.
func (w *Watchman) dispatchDue(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case w.jobSlots <- struct{}{}:
		default:
			return
		}
		c, ok, err := w.store.ClaimJob(ctx, w.clock.Now(), w.dispatch.lease)
		if err != nil || !ok {
			<-w.jobSlots
			if err != nil && ctx.Err() == nil {
				w.log.Error("claim job", "err", err)
			}
			return
		}
		w.running.Add(1)
		go func() {
			defer w.running.Done()
			defer func() { <-w.jobSlots }()
			w.runJob(ctx, c)
		}()
	}
}

// runJob runs one attempt: it registers the signal, mints the grant, wakes
// the investigator, checks the answer against evidence that Watchman fetches
// itself, and records the outcome.
func (w *Watchman) runJob(ctx context.Context, c cases.JobClaim) {
	w.log.Info("job claimed", "case_id", c.CaseID(), "job_id", c.ID, "step", c.Step, "attempt", c.Attempt)
	recipe, subject, err := w.chooseRecipe(ctx, c)
	switch {
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job not sent: a later claim owns the job or it has finished", "case_id", c.CaseID(), "job_id", c.ID)
		return
	case err != nil:
		w.jobFailed(ctx, c, err)
		return
	}
	sig := jobSignal(c, subject)

	evidenceID, err := w.evidence.Signal(ctx, c.CaseID(), sig)
	if err != nil {
		w.jobFailed(ctx, c, fmt.Errorf("register the signal: %w", err))
		return
	}
	det := w.checkAtDetection(ctx, c)
	if w.rulesOnly && c.Step == cases.StepInvestigate {
		w.decideByRule(ctx, c, det, recipe == investigator.RecipeAccess)
		return
	}
	job, err := w.newJob(c, sig, evidenceID, recipe)
	if err != nil {
		w.jobFailed(ctx, c, err)
		return
	}
	// The send time goes on record first: after a restart, it tells how
	// long the investigator may still run this job.
	sentAt := w.clock.Now()
	switch err := w.store.MarkJobSent(ctx, c, sentAt); {
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job not sent: a later claim owns the job or it has finished", "case_id", c.CaseID(), "job_id", c.ID)
		return
	case err != nil:
		w.jobFailed(ctx, c, fmt.Errorf("record the send: %w", err))
		return
	}
	res, err := w.investigator.Run(ctx, job)
	if err != nil {
		w.traceAttempt(c, job, sentAt, nil, "", runFailure(ctx, err))
		w.jobFailed(ctx, c, fmt.Errorf("run the job: %w", err))
		return
	}
	if err := checkAnswer(job, res); err != nil {
		failure := tracing.FailureInvalidAnswer
		if res.Status == investigator.StatusFailed {
			failure = tracing.FailureInvestigator
		}
		w.traceAttempt(c, job, sentAt, &res, "", failure)
		w.jobFailed(ctx, c, fmt.Errorf("run the job: %w", err))
		return
	}
	var (
		outcome cases.JobOutcome
		rep     *report.Report
		facts   *report.Facts
	)
	if job.Recipe == investigator.RecipeAccess {
		outcome, err = w.checkAccess(ctx, c, sig, evidenceID, res)
	} else {
		rep = res.Report
		outcome, facts, err = w.checkResult(ctx, c, factsSignal(sig, evidenceID), res)
	}
	if err != nil {
		w.traceAttempt(c, job, sentAt, &res, "", tracing.FailureCanceled)
		w.jobFailed(ctx, c, err)
		return
	}
	// An access report never explains a case away, so its page always goes
	// out.
	if c.Step == cases.StepInvestigate {
		w.decidePage(ctx, c, rep, facts, &outcome)
	}

	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID, "attempt", c.Attempt, "status", res.Status,
		"verification", outcome.Verification, "state", outcome.State}
	// The result is in hand, so it is recorded even during shutdown.
	err = w.recordResult(context.WithoutCancel(ctx), c, rep, facts, &outcome)
	failure := ""
	switch {
	case errors.Is(err, cases.ErrStaleFence):
		failure = tracing.FailureDiscarded
	case err != nil:
		failure = tracing.FailureNotRecorded
	}
	w.traceAttempt(c, job, sentAt, &res, outcome.Verification, failure)
	switch {
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job result discarded: a later claim owns the job or it has finished", attrs...)
	case err != nil:
		// The lease runs out and a later attempt gets the stored result
		// from the investigator.
		w.log.Error("record job result", append(attrs, "err", err)...)
	case outcome.Verification == cases.Rejected:
		w.log.Warn("investigator report rejected by Watchman's check; the deterministic report replaces it",
			append(attrs, "problems", len(outcome.Problems))...)
		w.logPageDecision(c, outcome.Page)
	default:
		w.log.Info("job result recorded", attrs...)
		w.logPageDecision(c, outcome.Page)
	}
}

// traceAttempt hands an attempt that reached the investigator to the
// tracer, so every model and tool call is traced, whatever the outcome. res
// is nil when Watchman has no answer. failure is empty when Watchman
// recorded the result.
func (w *Watchman) traceAttempt(c cases.JobClaim, job investigator.Job, sentAt time.Time,
	res *investigator.Result, v cases.Verification, failure string) {
	a := tracing.Attempt{
		CaseID: c.CaseID(), JobID: job.JobID, Attempt: c.Attempt, Role: job.Role, Recipe: job.Recipe,
		Verification: string(v), Failure: failure, SentAt: sentAt, EndedAt: w.clock.Now(),
	}
	if res != nil {
		a.Answered, a.Status, a.Trace, a.Usage = true, res.Status, res.Trace, res.Usage
	}
	w.tracer.RecordAttempt(a)
}

// runFailure names the reason the investigator call returned no answer.
func runFailure(ctx context.Context, err error) string {
	switch {
	case ctx.Err() != nil:
		return tracing.FailureCanceled
	case jobRunning(err):
		return tracing.FailureJobRunning
	case errors.Is(err, context.DeadlineExceeded):
		return tracing.FailureTimeout
	}
	return tracing.FailureNoResult
}

// jobSignal returns the signal of a job: the window and the counts that the
// job froze when it was queued, and the request that its first attempt
// chose. So every attempt registers the same signal. A case about one
// request names it, so the evidence service links only that request. A
// baseline case names the operation of its break.
func jobSignal(c cases.JobClaim, subject cases.CaseSubject) client.Signal {
	s := c.Signal
	operation := s.Operation
	if subject.RequestRef != "" {
		operation = subject.Operation
	}
	return client.Signal{
		Code:             string(s.Signal),
		Service:          s.Key.Service,
		Environment:      s.Key.Environment,
		IntegrationRef:   s.Key.IntegrationRef,
		CredentialRef:    s.Key.CredentialRef,
		WindowStart:      s.WindowStart,
		WindowEnd:        s.WindowEnd(),
		ObservedRequests: s.Reads,
		ExpectedRequests: s.ExpectedRequests,
		RegionsObserved:  s.Regions,
		RegionsExpected:  s.ExpectedRegions,
		RequestRef:       subject.RequestRef,
		Operation:        operation,
	}
}

func factsSignal(s client.Signal, evidenceID string) report.Signal {
	return report.Signal{
		EvidenceID:       evidenceID,
		IntegrationRef:   s.IntegrationRef,
		WindowStart:      s.WindowStart,
		WindowEnd:        s.WindowEnd,
		ObservedRequests: s.ObservedRequests,
		ExpectedRequests: s.ExpectedRequests,
		RegionsObserved:  s.RegionsObserved,
		RegionsExpected:  s.RegionsExpected,
	}
}

// newJob mints a fresh grant for this attempt and builds the request body.
// The job ID stays the same across attempts.
func (w *Watchman) newJob(c cases.JobClaim, sig client.Signal, evidenceID, recipe string) (investigator.Job, error) {
	jti, err := newJTI()
	if err != nil {
		return investigator.Job{}, err
	}
	token, err := grant.Mint(w.grantKey, grant.Claims{
		CaseID:      c.CaseID(),
		Role:        grantRole,
		Tools:       grantTools(recipe),
		WindowStart: sig.WindowStart.Add(-grantLookback),
		WindowEnd:   sig.WindowEnd.Add(grantLookahead),
		ExpiresAt:   w.clock.Now().Add(w.dispatch.deadline + grantSlack),
		JTI:         jti,
	})
	if err != nil {
		return investigator.Job{}, fmt.Errorf("mint the grant: %w", err)
	}
	return investigator.Job{
		JobID:  c.Key(),
		CaseID: c.CaseID(),
		Role:   recipeRole(recipe),
		Recipe: recipe,
		Signal: investigator.Signal{
			Code:             sig.Code,
			EvidenceID:       evidenceID,
			Service:          sig.Service,
			Environment:      sig.Environment,
			IntegrationRef:   sig.IntegrationRef,
			CredentialRef:    sig.CredentialRef,
			WindowStart:      sig.WindowStart,
			WindowEnd:        sig.WindowEnd,
			ObservedRequests: sig.ObservedRequests,
			ExpectedRequests: sig.ExpectedRequests,
			RegionsObserved:  sig.RegionsObserved,
			RegionsExpected:  sig.RegionsExpected,
		},
		Grant:           token,
		DeadlineSeconds: int(w.dispatch.deadline / time.Second),
	}, nil
}

func newJTI() (string, error) {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		return "", fmt.Errorf("grant ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// checkAnswer accepts a result for this job with a known status and the
// answer its recipe needs. Its errors are fixed text, so nothing from the
// response reaches the job row or the audit log.
func checkAnswer(job investigator.Job, res investigator.Result) error {
	switch {
	case res.JobID != job.JobID:
		return errors.New("the result names another job")
	case res.Status == investigator.StatusFailed:
		return errors.New("the investigator answered status failed")
	case res.Status != investigator.StatusReported && res.Status != investigator.StatusNeedsHuman:
		return errors.New("the result has an unknown status")
	case job.Recipe == investigator.RecipeAccess && res.AccessReport == nil:
		return errors.New("the result has no access report")
	case job.Recipe == investigator.RecipeActivity && res.Report == nil:
		return errors.New("the result has no report")
	case job.Recipe == investigator.RecipeTriage && res.Triage == nil:
		return errors.New("the result has no triage")
	}
	return nil
}

// jobFailed records a failed attempt. A shutdown releases the claim without
// counting the attempt. So does an investigator that still runs the job that
// an earlier attempt sent, as after a Watchman restart: the next try waits
// until that run must have ended. The last attempt moves the incident to
// needs_human. A counted failure releases a page under the triage hold at
// once, and then Watchman checks the scheduler itself for the rule
// comparison, if the case has no decision check yet.
func (w *Watchman) jobFailed(ctx context.Context, c cases.JobClaim, cause error) {
	interrupted := ctx.Err() != nil
	ctx = context.WithoutCancel(ctx)
	now := w.clock.Now()
	runEnd := c.LastSentAt.Add(w.dispatch.timeout)
	stillRunning := jobRunning(cause) && !c.LastSentAt.IsZero() && now.Before(runEnd)
	reason := cause.Error()
	if len(reason) > maxReasonBytes {
		reason = reason[:maxReasonBytes]
	}
	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID, "attempt", c.Attempt}

	var err error
	counted := false
	switch {
	case interrupted:
		if err = w.store.ReleaseJob(ctx, c, reason, now, now); err == nil {
			w.log.Warn("job interrupted by shutdown, attempt not counted", attrs...)
		}
	case stillRunning:
		if err = w.store.DeferJob(ctx, c, reason, runEnd, now); err == nil {
			w.log.Warn("investigator still runs the job, attempt not counted", append(attrs, "next_try", runEnd)...)
		}
	case c.Attempt >= maxJobAttempts:
		counted = true
		if err = w.store.FailJob(ctx, c, reason, failureSymptom(c.Step), now); err == nil {
			w.log.Error("job failed: it used up its attempts, so the case needs a human", append(attrs, "err", cause)...)
		}
	default:
		counted = true
		nextTry := now.Add(backoff(c.Attempt, jobRetryBase, 2*jobRetryBase, rand.Float64()))
		if err = w.store.ScheduleJobRetry(ctx, c, reason, nextTry, now); err == nil {
			w.log.Warn("job attempt failed, retry scheduled", append(attrs, "next_try", nextTry, "err", cause)...)
		}
	}
	switch {
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job failure discarded: a later claim owns the job or it has finished", attrs...)
	case err != nil:
		w.log.Error("record job failure", append(attrs, "err", err)...)
	case counted:
		w.logPageDecision(c, cases.PageDecision{Reason: cases.TriageJobFailed})
		if c.Step == cases.StepInvestigate && !c.CheckedAtDecision {
			w.recordRuleCheck(ctx, c)
		}
	}
}

// The update texts. They are fixed per outcome and never hold model text.
// The confidence level comes from Watchman's check, never from the model.
func reportSymptom(a report.Assessment, level report.Level, state cases.State, v cases.Verification) string {
	if v == cases.Unverified {
		return "Investigation finished, but Watchman could not check the report. Human review needed."
	}
	text := "Investigation finished: " + assessmentPhrase(a) + confidenceClause(string(level)) + "."
	if v == cases.Rejected {
		text += " Watchman did not accept the investigator's report."
	}
	if state == cases.StateNeedsHuman {
		return text + " Human review needed."
	}
	return text + " Review the case when you can."
}

func assessmentPhrase(a report.Assessment) string {
	switch a {
	case report.AssessmentSuspectedMisuse:
		return "suspected misuse of an integration credential"
	case report.AssessmentAttributed:
		return "an approved job accounts for the activity"
	case report.AssessmentInsufficientEvidence:
		return "the evidence cannot settle the case"
	case report.AssessmentNoIssueObserved:
		return "no issue observed"
	case report.AssessmentLinkedAccess:
		return "the read is linked to a job, but the access is still unexpected and its cause is unknown"
	case report.AssessmentUnlinkedAccess:
		return "no verified link ties the read to a job, so the credential's other uses need a review"
	}
	return "the case needs review"
}

// triageSymptom returns "" when the triage needs no person: a checked
// observe decision.
func triageSymptom(d report.Decision, state cases.State, v cases.Verification) string {
	switch {
	case v == cases.Unverified:
		return "Triage finished, but Watchman could not check the result. Human review needed."
	case v == cases.Rejected:
		return "Triage finished, but Watchman did not accept the result. Human review needed."
	case d == report.DecisionObserve && state == cases.StateReported:
		return ""
	case d == report.DecisionEscalate:
		return "Triage finished: the activity needs a closer look. Human review needed."
	case d == report.DecisionObserve:
		return "Triage finished: the activity matches approved work. Human review needed."
	}
	return "Triage finished: the evidence cannot settle the case. Human review needed."
}

func failureSymptom(step cases.Step) string {
	if step == cases.StepTriage {
		return "Triage could not finish. Human review needed."
	}
	return "The investigation could not finish. Human review needed."
}
