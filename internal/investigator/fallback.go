package investigator

import (
	"cmp"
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
// sessions_started unless it has answered. When that list shows fewer
// sessions with a new operation than the window counts, it lists those
// sessions with the filter new_operation, so it can reach one past the
// first 20. Then it follows the listed sessions in ruleOrder, with the
// session calls that the job has left, and writes the rule's judgment.
// Without a single answer from the evidence service, the job fails.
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
	if newOperationsUnlisted(j.facts()) {
		// Errors are impossible: sessionsStartedArgs has one string.
		args, _ := json.Marshal(sessionsStartedArgs{Filter: report.FilterNewOperation})
		gather([]pendingCall{{tool: toolSessionsStarted, args: args, origin: j.fallbackOrigin()}})
	}
	if f := j.facts(); f.Sessions != nil {
		var calls []pendingCall
		left := report.MaxFollowedSessions - j.toolUses[toolSessionActivity]
		for _, e := range ruleOrder(f.SessionLists) {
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
	r := report.BuildSignIn(report.RuleSignInJudgment(f), f, report.SourceDeterministic)
	if ps := report.ValidateSignIn(r, f); ps != nil {
		// The templates cite only gathered evidence, so this is a bug.
		j.s.log.Error("deterministic sign-in report breaks a rule", "job_id", j.job.JobID, "problems", problemSummary(ps))
	}
	j.signIn = &r
	return j.result(StatusNeedsHuman)
}

// newOperationsUnlisted reports a list of every session that counts more
// sessions with a new operation than it lists, while no filtered list has
// answered.
func newOperationsUnlisted(f report.Facts) bool {
	s := f.Sessions
	if s == nil || s.Filter != report.FilterAll ||
		slices.ContainsFunc(f.SessionLists, func(l report.SessionsStarted) bool { return l.Filter != report.FilterAll }) {
		return false
	}
	listed := 0
	for _, e := range s.Entries {
		if e.NewOperationSoFar == report.AnswerYes {
			listed++
		}
	}
	return s.NewOperationSessions > listed
}

// ruleOrder is the order in which the rule follows the listed sessions of
// every list: new_operation_so_far yes first, then unknown, then no, and
// within each the accounts with the fewest earlier sessions first, then
// the order of start. A session in several lists counts once, with its
// latest snapshot.
func ruleOrder(lists []report.SessionsStarted) []report.StartedSession {
	latest := map[string]report.StartedSession{}
	var out []report.StartedSession
	for _, l := range lists {
		for _, e := range l.Entries {
			if _, seen := latest[e.SessionRef]; !seen {
				out = append(out, e)
			}
			latest[e.SessionRef] = e
		}
	}
	for i, e := range out {
		out[i] = latest[e.SessionRef]
	}
	rank := map[string]int{report.AnswerYes: 0, report.AnswerUnknown: 1, report.AnswerNo: 2}
	slices.SortStableFunc(out, func(a, b report.StartedSession) int {
		return cmp.Or(cmp.Compare(rank[a.NewOperationSoFar], rank[b.NewOperationSoFar]),
			cmp.Compare(a.EarlierSessions, b.EarlierSessions), a.StartedAt.Compare(b.StartedAt))
	})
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
