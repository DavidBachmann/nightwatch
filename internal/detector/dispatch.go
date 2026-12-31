package detector

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

const (
	// MaxJobAttempts is how often the detector may run one job.
	MaxJobAttempts = 3
	// The backoff outlasts a restart of the evidence service or of the
	// investigator's service, so a short outage does not fail a case. The
	// second try waits 30 to 60 seconds, the third 60 to 120 seconds.
	jobRetryBase = 60 * time.Second
	// callSlack is how long the investigator call may outlast the job
	// deadline: the investigator still has to answer.
	callSlack = 30 * time.Second
	// grantSlack keeps the grant valid for the last tool call and for the
	// clock difference between the detector and the evidence service.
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
	case investigator.RecipeSignIn:
		return []string{report.ToolSessionsStarted, report.ToolSessionActivity}
	case investigator.RecipeWatch, investigator.RecipeAsk:
		return []string{report.ToolSummarizeRequests, report.ToolComparePeriods}
	}
	return []string{report.ToolIdentityHistory, report.ToolCompareActivity, report.ToolGetDeployment,
		report.ToolMatchJobs, report.ToolSummarizeExposure, report.ToolCheckAdvisory, report.ToolCompareResponseShape}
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

// signInJob reports a job of a sign-in failure case. Such a case names no
// credential, and no receipt can explain its failed sign-ins.
func signInJob(c cases.JobClaim) bool { return c.Signal.Signal == detect.BaselineSignInFailures }

// watchJob reports a job of a watch case.
func watchJob(c cases.JobClaim) bool { return c.Signal.Signal == detect.WatchMatch }

// checksScheduler reports whether the detector's own scheduler check has a
// say about the job's case. A receipt explains neither a failed sign-in
// nor a match that an operator asked about.
func checksScheduler(c cases.JobClaim) bool { return !signInJob(c) && !watchJob(c) }

// chooseRecipe returns the job's recipe and the request that its signal
// names. The first attempt chooses them from the case as it is then and
// freezes them on the job. Every later attempt reuses them, so a read that
// joins the case between two attempts changes neither the recipe nor the
// signal that the detector registers, which the evidence service would refuse
// for a window that it holds already. A sign-in failure case gets the
// sign-in recipe, and a watch case the watch recipe. Neither signal names a
// request.
func (w *Detector) chooseRecipe(ctx context.Context, c cases.JobClaim) (string, cases.CaseSubject, error) {
	if c.Recipe != "" {
		return c.Recipe, c.Subject, nil
	}
	var subject cases.CaseSubject
	var recipe string
	switch {
	case signInJob(c):
		recipe = investigator.RecipeSignIn
	case watchJob(c):
		recipe = investigator.RecipeWatch
	default:
		s, ok, err := w.store.CaseSubject(ctx, c.IncidentID)
		if err != nil {
			return "", cases.CaseSubject{}, fmt.Errorf("read the case's request: %w", err)
		}
		if ok {
			subject = s
		}
		recipe = jobRecipe(c.Step, subject.RequestRef != "")
	}
	if err := w.store.FreezeJobRecipe(ctx, c, recipe, subject, w.clock.Now()); err != nil {
		return "", cases.CaseSubject{}, err
	}
	return recipe, subject, nil
}

// dispatchDue claims due jobs while a job slot is free and runs each in its
// own goroutine. Each claim is a short transaction, and no transaction is
// open while a job waits on another service.
func (w *Detector) dispatchDue(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case w.jobSlots <- struct{}{}:
		default:
			return
		}
		claim := w.store.ClaimJob
		if w.watchJobs.Load() >= maxWatchJobs {
			claim = w.store.ClaimOtherJob
		}
		c, ok, err := claim(ctx, w.clock.Now(), w.dispatch.lease)
		if err != nil || !ok {
			<-w.jobSlots
			if err != nil && ctx.Err() == nil {
				w.log.Error("claim job", "err", err)
			}
			return
		}
		w.running.Add(1)
		if watchJob(c) {
			w.watchJobs.Add(1)
		}
		go func() {
			defer w.running.Done()
			defer func() {
				if watchJob(c) {
					w.watchJobs.Add(-1)
				}
				<-w.jobSlots
			}()
			w.runJob(ctx, c)
		}()
	}
}

// runJob runs one attempt: it registers the signal, mints the grant, wakes
// the investigator, checks the answer against evidence that the detector fetches
// itself, and records the outcome.
//
// While the first page of a critical case waits under the triage hold in
// agent mode, the detector's fixed rule decides the page and the investigator
// uses the wait. The rule drops the page at detection when the detector's own
// check accounts for every request, and then no investigator runs.
// Otherwise the investigator runs, the detector records its checked answer
// without a page decision, and the rule takes over the held page: it drops
// the page once its check accounts for every request, and releases it at
// the deadline. A failed attempt hands the page to the rule too. A claim
// after that runs only the rule.
func (w *Detector) runJob(ctx context.Context, c cases.JobClaim) {
	if c.RuleClaim && !w.rulesOnly {
		w.decideByRule(ctx, c, nil, false)
		return
	}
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
	if watchJob(c) {
		w.runWatchJob(ctx, c, recipe)
		return
	}
	sig := jobSignal(c, subject)

	w.wakeEvidence(ctx, c)
	evidenceID, err := w.evidence.Signal(ctx, c.CaseID(), sig)
	if err != nil {
		w.jobFailed(ctx, c, fmt.Errorf("register the signal: %w", err))
		return
	}
	det := w.checkAtDetection(ctx, c)
	access := recipe == investigator.RecipeAccess
	if w.rulesOnly && c.Step == cases.StepInvestigate {
		w.decideByRule(ctx, c, det, access)
		return
	}
	held := c.Step == cases.StepInvestigate && c.PageHeld()
	if held {
		done, left := w.settleAtDetection(ctx, c, det, access)
		if done {
			return
		}
		if left {
			// The page went out at once, so the investigation runs like a
			// job without a held page and updates the case.
			held, c.HeldUntil = false, time.Time{}
		}
	}
	deadline, runCtx := w.dispatch.deadline, ctx
	if held {
		// The investigator's call ends before the rule's final check, so
		// its run time can never delay that check.
		h := w.holdTimes(c.HeldUntil)
		left := (h.cutoff.Sub(w.clock.Now()) - callMargin).Truncate(time.Second)
		if left < time.Second {
			w.handToRule(ctx, c, errors.New("no time is left for an investigation before the rule's final check"), false)
			return
		}
		deadline = min(deadline, left)
		var cancel context.CancelFunc
		runCtx, cancel = w.untilClock(ctx, h.cutoff)
		defer cancel()
	}
	var basis signInBasis
	if recipe == investigator.RecipeSignIn {
		basis = w.signInBasisOf(ctx, c)
	}
	grantFrom, grantTo := sig.WindowStart.Add(-grantLookback), sig.WindowEnd.Add(grantLookahead)
	job, err := w.newJob(c, sig, evidenceID, recipe, deadline, grantFrom, grantTo)
	if err != nil {
		w.attemptFailed(ctx, c, held, err)
		return
	}
	job.Signal.SuccessfulSignIns = basis.successes
	res, sent, err := w.sendJob(ctx, runCtx, c, job)
	switch {
	case !sent:
		return
	case err != nil:
		w.attemptFailed(ctx, c, held, err)
		return
	}
	if !held {
		// The evidence service can stop during a long run. A held page gets no
		// extra wait here, because the rule's final check must come in time.
		w.wakeEvidence(ctx, c)
	}
	var outcome cases.JobOutcome
	switch {
	case access:
		outcome, err = w.checkAccess(ctx, c, sig, evidenceID, res)
	case recipe == investigator.RecipeSignIn:
		outcome, err = w.checkSignIn(ctx, c, sig, evidenceID, basis, res)
	default:
		outcome, _, err = w.checkResult(ctx, c, factsSignal(sig, evidenceID), res)
	}
	if err != nil {
		w.jobFailed(ctx, c, err)
		return
	}
	if !held && c.Step == cases.StepInvestigate && !c.CheckedAtDecision && checksScheduler(c) {
		// The case shows what a fixed rule would do at the time of the
		// answer.
		check := w.checkScheduler(ctx, c, cases.StageDecision)
		if ctx.Err() == nil {
			outcome.Check = &check
		}
	}

	if w.recordOutcome(ctx, c, outcome, held) && held {
		c.Answered = true
		w.awaitRule(ctx, c)
	}
}

// wakeEvidence waits until the evidence service runs, so the calls that
// follow keep their short timeouts. For a held page, the wait ends when the
// investigator's time does. A failure ends no job: the next call then
// reports it.
func (w *Detector) wakeEvidence(ctx context.Context, c cases.JobClaim) {
	if c.Step == cases.StepInvestigate && c.PageHeld() {
		var cancel context.CancelFunc
		ctx, cancel = w.untilClock(ctx, w.holdTimes(c.HeldUntil).cutoff)
		defer cancel()
	}
	if err := w.evidence.Wake(ctx); err != nil {
		w.log.Warn("the evidence service did not start in time", "case_id", c.CaseID(), "err", err)
	}
}

// sendJob sends the job to the investigator and returns its usable answer.
// runCtx bounds the call. sent is false when a later claim owns the job or
// it has finished, and then the attempt is over.
func (w *Detector) sendJob(ctx, runCtx context.Context, c cases.JobClaim, job investigator.Job) (res investigator.Result, sent bool, err error) {
	// The send time goes on record first: after a restart, it tells how
	// long the investigator may still run this job.
	switch err := w.store.MarkJobSent(ctx, c, w.clock.Now()); {
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job not sent: a later claim owns the job or it has finished", "case_id", c.CaseID(), "job_id", c.ID)
		return investigator.Result{}, false, nil
	case err != nil:
		return investigator.Result{}, true, fmt.Errorf("record the send: %w", err)
	}
	if res, err = w.investigator.Run(runCtx, job); err == nil {
		err = checkAnswer(job, res)
	}
	if err != nil {
		return investigator.Result{}, true, fmt.Errorf("run the job: %w", err)
	}
	return res, true, nil
}

// recordOutcome records the checked answer of an attempt, and reports
// whether the store took it. held says that the case's first page waited
// under the triage hold.
func (w *Detector) recordOutcome(ctx context.Context, c cases.JobClaim, outcome cases.JobOutcome, held bool) bool {
	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID, "attempt", c.Attempt, "status", outcome.Status,
		"verification", outcome.Verification, "state", outcome.State}
	// The result is in hand, so it is recorded even during shutdown.
	record := w.store.RecordJobResult
	if held {
		record = w.store.RecordInvestigation
	}
	switch err := record(context.WithoutCancel(ctx), c, outcome, w.clock.Now()); {
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job result discarded: a later claim owns the job or it has finished", attrs...)
		return false
	case err != nil:
		// The lease runs out and a later attempt gets the stored result
		// from the investigator.
		w.log.Error("record job result", append(attrs, "err", err)...)
		return false
	case outcome.Verification == cases.Rejected:
		w.log.Warn("investigator report rejected by the detector's check; the deterministic report replaces it",
			append(attrs, "problems", len(outcome.Problems))...)
	default:
		w.log.Info("job result recorded", attrs...)
	}
	return true
}

// attemptFailed records a failed attempt after the detector registered the
// signal. An attempt whose page waits under the triage hold leaves the page
// to the fixed rule: a failure counts, an investigator that still runs the
// job of an earlier attempt does not, and the page stays held for the rule.
// A shutdown and every failure without a held page go to jobFailed.
func (w *Detector) attemptFailed(ctx context.Context, c cases.JobClaim, held bool, cause error) {
	if !held || ctx.Err() != nil {
		w.jobFailed(ctx, c, cause)
		return
	}
	_, running := runningUntil(c, cause, w.clock.Now(), w.dispatch.timeout)
	w.handToRule(ctx, c, cause, !running)
}

// handToRule leaves the held page to the fixed rule without an answer, and
// waits for the rule's next check. The investigation runs again after the
// rule decided the page.
func (w *Detector) handToRule(ctx context.Context, c cases.JobClaim, cause error, counted bool) {
	ctx = context.WithoutCancel(ctx)
	attrs := []any{"case_id", c.CaseID(), "job_id", c.ID, "attempt", c.Attempt, "counted", counted}
	switch err := w.store.HandJobToRule(ctx, c, failureReason(cause), counted, w.clock.Now()); {
	case errors.Is(err, cases.ErrStaleFence):
		w.log.Warn("job failure discarded: a later claim owns the job or it has finished", attrs...)
	case err != nil:
		w.log.Error("record job failure", append(attrs, "err", err)...)
	default:
		w.log.Warn("no answer during the hold, so the fixed rule decides the held page; the investigation runs again after that",
			append(attrs, "err", cause)...)
		w.awaitRule(ctx, c)
	}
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

// newJob mints a fresh grant for this attempt and builds the request body,
// with the job deadline that the investigator enforces itself. The grant
// covers from up to to. The job ID stays the same across attempts.
func (w *Detector) newJob(c cases.JobClaim, sig client.Signal, evidenceID, recipe string, deadline time.Duration,
	from, to time.Time) (investigator.Job, error) {
	return w.buildJob(c.Key(), c.CaseID(), sig, evidenceID, recipe, deadline, from, to)
}

func (w *Detector) buildJob(jobID, caseID string, sig client.Signal, evidenceID, recipe string, deadline time.Duration,
	from, to time.Time) (investigator.Job, error) {
	jti, err := newJTI()
	if err != nil {
		return investigator.Job{}, err
	}
	expires := w.clock.Now().Add(w.dispatch.deadline + grantSlack)
	token, err := grant.Mint(w.grantKey, grant.Claims{
		CaseID:      caseID,
		Role:        grantRole,
		Tools:       grantTools(recipe),
		WindowStart: from,
		WindowEnd:   grantWindowEnd(recipe, to, expires),
		ExpiresAt:   expires,
		JTI:         jti,
	})
	if err != nil {
		return investigator.Job{}, fmt.Errorf("mint the grant: %w", err)
	}
	return investigator.Job{
		JobID:  jobID,
		CaseID: caseID,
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
		DeadlineSeconds: int(deadline / time.Second),
	}, nil
}

// grantWindowEnd is the end of a grant's window. The session tools take
// the case's signal window, clamped to the grant window, and session_activity
// counts a session's requests up to the time of the call, such as an export
// a minute after the window. So the window of a sign-in grant runs at least
// to the grant's expiry, and the signal window is never clamped.
func grantWindowEnd(recipe string, end, expires time.Time) time.Time {
	if recipe == investigator.RecipeSignIn && expires.After(end) {
		return expires
	}
	return end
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
	case job.Recipe == investigator.RecipeSignIn && res.SignInReport == nil:
		return errors.New("the result has no sign-in report")
	case job.Recipe == investigator.RecipeWatch && res.WatchReport == nil:
		return errors.New("the result has no watch report")
	case job.Recipe == investigator.RecipeAsk && res.Answer == nil:
		return errors.New("the result has no answer")
	}
	return nil
}

// jobFailed records a failed attempt. A shutdown releases the claim without
// counting the attempt. So does an investigator that still runs the job that
// an earlier attempt sent, as after a detector restart: the next try waits
// until that run must have ended. The last attempt moves the incident to
// needs_human. A counted failure here releases a page under the triage hold
// at once, as when the signal could not be registered, and then the detector
// checks the scheduler itself for the rule comparison, if the case has no
// decision check yet.
func (w *Detector) jobFailed(ctx context.Context, c cases.JobClaim, cause error) {
	interrupted := ctx.Err() != nil
	ctx = context.WithoutCancel(ctx)
	now := w.clock.Now()
	runEnd, stillRunning := runningUntil(c, cause, now, w.dispatch.timeout)
	reason := failureReason(cause)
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
	case c.Attempt >= MaxJobAttempts:
		counted = true
		symptom := failureSymptom(c.Step)
		if watchJob(c) {
			symptom = w.watchFailureSymptom(ctx, c)
		}
		if err = w.store.FailJob(ctx, c, reason, symptom, now); err == nil {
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
		if c.Step == cases.StepInvestigate && !c.CheckedAtDecision && checksScheduler(c) {
			w.recordRuleCheck(ctx, c)
		}
	}
}

// runningUntil reports whether the investigator still runs the job that an
// earlier attempt sent, as after a detector restart, and until when that
// run may last.
func runningUntil(c cases.JobClaim, cause error, now time.Time, timeout time.Duration) (time.Time, bool) {
	runEnd := c.LastSentAt.Add(timeout)
	return runEnd, jobRunning(cause) && !c.LastSentAt.IsZero() && now.Before(runEnd)
}

// failureReason bounds the text of a failure for the job row and the audit
// log.
func failureReason(cause error) string {
	reason := cause.Error()
	if len(reason) > maxReasonBytes {
		reason = reason[:maxReasonBytes]
	}
	return reason
}

// recordRuleCheck runs and records the decision check of a case whose
// attempt failed, so the case still shows what a fixed rule would have
// done. The store has already released the page. A check without an
// answer stays off the record while a later attempt can check again.
func (w *Detector) recordRuleCheck(ctx context.Context, c cases.JobClaim) {
	check := w.checkScheduler(ctx, c, cases.StageDecision)
	if check.Status == cases.CheckNoAnswer && c.Attempt < MaxJobAttempts {
		return
	}
	if err := w.store.RecordSchedulerCheck(ctx, c.IncidentID, check, w.clock.Now()); err != nil {
		w.log.Error("record scheduler check", "case_id", c.CaseID(), "err", err)
	}
}

// The update texts. They are fixed per outcome and never hold model text.
// The confidence level comes from the detector's check, never from the model.
func reportSymptom(a report.Assessment, level report.Level, shape *report.Shape, state cases.State, v cases.Verification) string {
	if v == cases.Unverified {
		return "Investigation finished, but the detector could not check the report. " + reviewStep(cases.StateNeedsHuman)
	}
	confidence := ""
	if clause := confidenceClause(string(level)); clause != "" {
		confidence = " (" + strings.TrimPrefix(clause, ", ") + ")"
	}
	pattern := ""
	if v == cases.Verified {
		pattern = patternText(a, shape)
	}
	return "Investigation finished" + findingText(assessmentPhrase(a)+confidence+".", v) + pattern + " " + reviewStep(state)
}

// rejectedReport comes before the detector's own finding when the report
// failed its check.
const rejectedReport = "the AI's report failed the detector's check. From the evidence alone: "

// patternText is one sentence about the usual requests that went on beside a
// new group of another response size, or "" without that pattern. A longer
// page would pass the notifier's limit, so only a verified report gets it.
func patternText(a report.Assessment, s *report.Shape) string {
	if s == nil || !needsPerson(a) || s.RegularInNewSpan == nil || *s.RegularInNewSpan == 0 || s.NewResponses <= s.RegularCurrent {
		return ""
	}
	usual := "The usual request"
	if s.RegularCurrent > 1 {
		usual = "The usual " + thousands(s.RegularCurrent) + " requests"
	}
	return fmt.Sprintf(" %s went on while %s new ones arrived, so a second program may be using the same key.",
		usual, thousands(s.NewResponses))
}

// findingText continues "Investigation finished" with the finding. After a
// rejected report, the finding is the detector's own.
func findingText(finding string, v cases.Verification) string {
	if v == cases.Rejected {
		return ", but " + rejectedReport + finding
	}
	return ": " + finding
}

// reviewStep tells the reader what to do with a case in this state.
func reviewStep(state cases.State) string {
	if state == cases.StateNeedsHuman {
		return "Open the case and decide what to do."
	}
	return "Review the case when you can."
}

func assessmentPhrase(a report.Assessment) string {
	switch a {
	case report.AssessmentSuspectedMisuse:
		return "this key may be misused"
	case report.AssessmentAttributed:
		return "an approved job explains the requests"
	case report.AssessmentInsufficientEvidence:
		return "it is unclear whether this use is normal"
	case report.AssessmentNoIssueObserved:
		return "no problem was found"
	case report.AssessmentLinkedAccess:
		return "the read is linked to a job, but the access is unexpected and its cause is unknown"
	case report.AssessmentUnlinkedAccess:
		return "no verified link ties the read to a job. Check what else this key did"
	case report.AssessmentPossibleTakeover:
		return "someone may have taken over an account. A session that started during the surge used an operation " +
			"new to its account, and got records"
	case report.AssessmentNoUnusualSessions:
		return "no checked session used an operation that is new to its account"
	case report.AssessmentSessionsUnknown:
		return "it is unknown what the sessions that started during the surge did"
	case report.AssessmentNeedsAttention:
		return "the match needs a person's attention"
	case report.AssessmentMatchesHistory:
		return "the match fits the earlier use in the logs"
	case report.AssessmentCannotTell:
		return "the logs cannot answer the question"
	}
	return "the case needs review"
}

// triageSymptom returns "" when the triage needs no person: a checked
// observe decision.
func triageSymptom(d report.Decision, state cases.State, v cases.Verification) string {
	switch {
	case v == cases.Unverified:
		return "Triage finished, but the detector could not check the result. Open the case and decide what to do."
	case v == cases.Rejected:
		return "Triage finished, but the detector did not accept the result. Open the case and decide what to do."
	case d == report.DecisionObserve && state == cases.StateReported:
		return ""
	case d == report.DecisionEscalate:
		return "Triage finished: the activity needs a closer look. Open the case and decide what to do."
	case d == report.DecisionObserve:
		return "Triage finished: the activity matches approved work. Open the case and decide what to do."
	}
	return "Triage finished: the evidence cannot settle the case. Open the case and decide what to do."
}

func failureSymptom(step cases.Step) string {
	if step == cases.StepTriage {
		return "Triage could not finish. Open the case and decide what to do."
	}
	return "The investigation could not finish. Open the case and decide what to do."
}
