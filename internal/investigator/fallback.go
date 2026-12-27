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
			calls = append(calls, pendingCall{tool: tool, args: window})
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
