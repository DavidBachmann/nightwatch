package detector

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// evidenceKindTool marks an evidence row that a tool call produced. Other
// rows, such as the signal, are citable but never facts.
const evidenceKindTool = "tool"

// checkResult checks the investigator's answer against evidence that
// the detector fetches itself, with the same report.BuildFacts the investigator
// uses. The investigator is less trusted than the detector: if it were
// compromised, it could return a fabricated report. A report that fails
// the check stays on record, and operators see the deterministic report
// instead. The detector computes the confidence of the displayed report from
// the same facts. An answer that the detector could not check gets no
// displayed report and no confidence, so none of its text reaches a view.
// It also returns the facts of the check, or nil when the detector could not
// check the answer. An error means the check was cut short by shutdown.
func (w *Detector) checkResult(ctx context.Context, c cases.JobClaim, signal report.Signal, res investigator.Result) (cases.JobOutcome, *report.Facts, error) {
	o := cases.JobOutcome{
		Status: res.Status,
		Report: marshalPresent(res.Report),
		Triage: marshalPresent(res.Triage),
		Trace:  marshalPresent(res.Trace),
		Usage:  marshalPresent(res.Usage),
		// The name came from the provider, through the investigator.
		ResponseModel: creditedModel(res.ResponseModel),
	}
	rows, err := w.evidence.Evidence(ctx, c.CaseID())
	if err != nil {
		if ctx.Err() != nil {
			return cases.JobOutcome{}, nil, fmt.Errorf("fetch the evidence: %w", err)
		}
		w.log.Warn("evidence service did not answer, so the investigator's answer stays unverified",
			"case_id", c.CaseID(), "job_id", c.ID, "err", err)
		o.Verification, o.State = cases.Unverified, cases.StateNeedsHuman
		if c.Step == cases.StepTriage {
			o.Symptom = triageSymptom("", o.State, o.Verification)
		} else {
			o.Symptom = reportSymptom("", "", nil, o.State, o.Verification)
		}
		return o, nil, nil
	}
	facts := report.BuildFacts(signal, evidenceItems(rows))

	if c.Step == cases.StepTriage {
		o.Verification, o.State = cases.Verified, cases.StateNeedsHuman
		if problems := report.ValidateTriage(*res.Triage, facts); problems != nil {
			o.Verification, o.Problems = cases.Rejected, problemFields(problems)
		} else if res.Status == investigator.StatusReported && res.Triage.Decision == report.DecisionObserve {
			o.State = cases.StateReported
		}
		o.Symptom = triageSymptom(res.Triage.Decision, o.State, o.Verification)
		return o, &facts, nil
	}

	shown := ownRuleReport(*res.Report, facts)
	o.Verification, o.State = cases.Verified, cases.StateNeedsHuman
	if problems := report.Validate(shown, facts); problems != nil {
		shown = report.Deterministic(facts)
		o.Verification, o.Problems = cases.Rejected, problemFields(problems)
	} else if res.Status == investigator.StatusReported && !needsPerson(shown.Assessment) {
		o.State = cases.StateReported
	}
	level, reasons := report.Confidence(facts, shown.Assessment)
	o.DisplayedReport = marshalPresent(&shown)
	o.Assessment = string(shown.Assessment)
	o.Confidence, o.ConfidenceReasons = string(level), reasons
	o.Symptom = reportSymptom(shown.Assessment, level, facts.Shape, o.State, o.Verification)
	return o, &facts, nil
}

// ownRuleReport returns r, or the detector's own rule-based report when r
// claims to be one. So nobody can sign free text with that source.
func ownRuleReport(r report.Report, f report.Facts) report.Report {
	if r.Source == report.SourceDeterministic {
		return report.Deterministic(f)
	}
	return r
}

// needsPerson reports the assessments that a person must act on, even when
// the report passed every check.
func needsPerson(a report.Assessment) bool {
	return a == report.AssessmentSuspectedMisuse || a == report.AssessmentInsufficientEvidence
}

// evidenceItems turns the rows of the operator projection into report
// items. The window of each item is the effective window the evidence
// service stored, which is the window the tool actually used. The rows of
// the detector's own scheduler checks stay out: the investigator never saw
// them, so its report cannot rest on them.
func evidenceItems(rows []client.OperatorEvidence) []report.EvidenceItem {
	items := make([]report.EvidenceItem, 0, len(rows))
	for _, r := range rows {
		if ownCheckRow(r) {
			continue
		}
		it := report.EvidenceItem{EvidenceID: r.EvidenceID, Status: r.Status, Coverage: r.Coverage, ErrorCode: r.ErrorCode,
			Truncated: r.Truncated, Data: r.Strict}
		if r.Kind == evidenceKindTool {
			it.Tool = r.Tool
			it.WindowStart, it.WindowEnd = effectiveWindow(r.Request)
			if requestTool(r.Tool) {
				it.Args = callArgs(r)
			}
		}
		items = append(items, it)
	}
	return items
}

// effectiveWindow reads request.effective.window. It returns zero times for
// a row without one, and BuildFacts then never makes a windowed fact of it.
func effectiveWindow(request json.RawMessage) (time.Time, time.Time) {
	var r struct {
		Effective struct {
			Window struct {
				Start time.Time `json:"start"`
				End   time.Time `json:"end"`
			} `json:"window"`
		} `json:"effective"`
	}
	if json.Unmarshal(request, &r) != nil {
		return time.Time{}, time.Time{}
	}
	return r.Effective.Window.Start, r.Effective.Window.End
}

// problemFields returns the field of each problem, without repeats. Fields
// are JSON paths such as observations[0].evidence[1], so they hold no text
// from the report.
func problemFields(problems []report.Problem) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range problems {
		if !seen[p.Field] {
			seen[p.Field] = true
			out = append(out, p.Field)
		}
	}
	return out
}

// marshalPresent encodes v, or returns nil for a nil pointer or slice.
func marshalPresent[T any](v T) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return nil
	}
	return b
}
