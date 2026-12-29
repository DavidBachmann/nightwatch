package investigator

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/report"
)

// fallbackReport ends an Expert job without the model. It calls the
// required tools that have not answered for the signal window, at once, and
// builds the deterministic report. A result for another window does not
// count, so the report always rests on the signal window. Without a single
// answer from the evidence service, the job fails.
func (j *jobRun) fallbackReport(ctx context.Context, reason string) Result {
	j.addTrace(TraceEntry{Kind: TraceFallback, Name: "deterministic", Status: reason})
	j.s.log.Info("job falls back to the deterministic report", "job_id", j.job.JobID, "case_id", j.job.CaseID, "reason", reason)

	// Errors are impossible: windowArgs has only times.
	window, _ := json.Marshal(windowArgs{WindowStart: j.job.Signal.WindowStart.UTC(), WindowEnd: j.job.Signal.WindowEnd.UTC()})
	var calls []pendingCall
	for _, tool := range report.RequiredTools() {
		if !j.answeredForSignal(tool) {
			calls = append(calls, pendingCall{tool: tool, args: window, origin: j.fallbackOrigin()})
		}
	}
	if len(calls) > 0 && ctx.Err() == nil {
		for _, f := range j.fetchAll(ctx, calls) {
			j.record(f)
		}
	}
	if len(j.gathered) == 0 {
		j.s.log.Error("job failed: the evidence service did not answer", "job_id", j.job.JobID, "case_id", j.job.CaseID)
		return j.result(StatusFailed)
	}

	f := j.facts()
	r := report.Deterministic(f)
	if ps := report.Validate(r, f); ps != nil {
		// The templates cite only gathered evidence, so this is a bug.
		j.s.log.Error("deterministic report breaks a rule", "job_id", j.job.JobID, "problems", problemSummary(ps))
	}
	j.report = &r
	return j.result(StatusNeedsHuman)
}

// fallbackAccessReport ends an access job without the model. It calls
// link_request for the signal window unless it has answered, and then takes
// the recipe's branch: job_activity for the linked job when the case's
// request is linked, and compare_activity for the signal window otherwise,
// or when job_activity found that the link changed. Without a single answer
// from the evidence service, the job fails.
func (j *jobRun) fallbackAccessReport(ctx context.Context, reason string) Result {
	j.addTrace(TraceEntry{Kind: TraceFallback, Name: "deterministic", Status: reason})
	j.s.log.Info("job falls back to the deterministic report", "job_id", j.job.JobID, "case_id", j.job.CaseID, "reason", reason)

	// Errors are impossible: windowArgs has only times.
	window, _ := json.Marshal(windowArgs{WindowStart: j.job.Signal.WindowStart.UTC(), WindowEnd: j.job.Signal.WindowEnd.UTC()})
	gather := func(calls []pendingCall) {
		if len(calls) > 0 && ctx.Err() == nil {
			for _, f := range j.fetchAll(ctx, calls) {
				j.record(f)
			}
		}
	}
	if !j.answeredForSignal(toolLinkRequest) {
		gather([]pendingCall{{tool: toolLinkRequest, args: window, origin: j.fallbackOrigin()}})
	}
	if f := j.accessFacts(); f.FullyLinked() {
		var calls []pendingCall
		for _, ref := range f.LinkedJobRefs() {
			if _, ok := f.Jobs[ref]; !ok {
				// Errors are impossible: jobRefArgs has one string.
				args, _ := json.Marshal(jobRefArgs{JobRef: ref})
				calls = append(calls, pendingCall{tool: toolJobActivity, args: args, origin: j.fallbackOrigin()})
			}
		}
		gather(calls)
	}
	// job_activity may have found that the link changed.
	if !j.accessFacts().FullyLinked() && !j.answeredForSignal(toolCompareActivity) {
		gather([]pendingCall{{tool: toolCompareActivity, args: window, origin: j.fallbackOrigin()}})
	}
	if len(j.gathered) == 0 {
		j.s.log.Error("job failed: the evidence service did not answer", "job_id", j.job.JobID, "case_id", j.job.CaseID)
		return j.result(StatusFailed)
	}

	f := j.accessFacts()
	r := report.DeterministicAccess(f)
	if ps := report.ValidateAccess(r, f); ps != nil {
		// The templates cite only gathered evidence, so this is a bug.
		j.s.log.Error("deterministic access report breaks a rule", "job_id", j.job.JobID, "problems", problemSummary(ps))
	}
	j.access = &r
	return j.result(StatusNeedsHuman)
}

// fallbackSignInReport ends a sign-in job without the model. It calls
// sessions_started unless it has answered, then follows the listed
// sessions whose accounts have the fewest earlier sessions, with the
// session calls that the job has left. Without a single answer from the
// evidence service, the job fails.
func (j *jobRun) fallbackSignInReport(ctx context.Context, reason string) Result {
	j.addTrace(TraceEntry{Kind: TraceFallback, Name: "deterministic", Status: reason})
	j.s.log.Info("job falls back to the deterministic report", "job_id", j.job.JobID, "case_id", j.job.CaseID, "reason", reason)

	gather := func(calls []pendingCall) {
		if len(calls) > 0 && ctx.Err() == nil {
			for _, f := range j.fetchAll(ctx, calls) {
				j.record(f)
			}
		}
	}
	if !j.answeredForSignal(toolSessionsStarted) {
		gather([]pendingCall{{tool: toolSessionsStarted, args: json.RawMessage(`{}`), origin: j.fallbackOrigin()}})
	}
	if f := j.facts(); f.Sessions != nil {
		var calls []pendingCall
		left := report.MaxFollowedSessions - j.toolUses[toolSessionActivity]
		for _, e := range fewestEarlierFirst(f.Sessions.Entries) {
			if len(calls) >= left {
				break
			}
			if _, followed := f.SessionActivity[e.SessionRef]; followed {
				continue
			}
			// Errors are impossible: sessionRefArgs has one string.
			args, _ := json.Marshal(sessionRefArgs{SessionRef: e.SessionRef})
			calls = append(calls, pendingCall{tool: toolSessionActivity, args: args, origin: j.fallbackOrigin()})
		}
		j.toolUses[toolSessionActivity] += len(calls)
		gather(calls)
	}
	if len(j.gathered) == 0 {
		j.s.log.Error("job failed: the evidence service did not answer", "job_id", j.job.JobID, "case_id", j.job.CaseID)
		return j.result(StatusFailed)
	}

	f := j.facts()
	r := report.DeterministicSignIn(f)
	if ps := report.ValidateSignIn(r, f); ps != nil {
		// The templates cite only gathered evidence, so this is a bug.
		j.s.log.Error("deterministic sign-in report breaks a rule", "job_id", j.job.JobID, "problems", problemSummary(ps))
	}
	j.signIn = &r
	return j.result(StatusNeedsHuman)
}

// fewestEarlierFirst orders the sessions by the earlier sessions of their
// accounts, fewest first. Sessions with equal counts keep their order of
// start.
func fewestEarlierFirst(entries []report.StartedSession) []report.StartedSession {
	out := slices.Clone(entries)
	slices.SortStableFunc(out, func(a, b report.StartedSession) int { return a.EarlierSessions - b.EarlierSessions })
	return out
}

// fallbackTriage ends a Guard job without the model's triage.
func (j *jobRun) fallbackTriage(reason string) Result {
	j.addTrace(TraceEntry{Kind: TraceFallback, Name: "insufficient_evidence", Status: reason})
	j.s.log.Info("guard job falls back to insufficient_evidence", "job_id", j.job.JobID, "case_id", j.job.CaseID, "reason", reason)
	ids := j.facts().EvidenceIDs
	j.triage = &report.Triage{
		Decision:   report.DecisionInsufficientEvidence,
		Hypothesis: "The guard model gave no valid triage, so a person must review the signal.",
		Missing:    []string{"A triage from the guard model."},
		Evidence:   slices.Clone(ids[:min(len(ids), report.MaxCitations)]),
	}
	return j.result(StatusNeedsHuman)
}
