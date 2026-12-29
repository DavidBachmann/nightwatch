package watchman

import (
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// patternChecked ends the handoff's check line when Watchman's check passed
// a model report that rests on a compare_response_shape result.
const patternChecked = "Watchman verified the request counts."

// InvestigationPattern is the response pattern of the case window beside
// the window of the same length before it, as /live.json and the case page
// carry it under case.investigation.pattern. It comes from the current
// attempt's compare_response_shape result for the signal window, through
// report.BuildFacts, so every number is a count of measured responses that
// the evidence service returned. None of it is the model's words.
//
// Offsets are whole seconds after the start of their window, which is
// IntervalSeconds long. A chart draws EarlierRegular and CurrentRegular as
// marks on two time axes of that length, and NewPerSecond as bars of
// BucketSeconds width on the case window's axis. RegularRows and NewRows
// are the rows per response of the regular and the new group, or null
// when the comparison found none. Partial is set when the answer had a
// gap, such as responses without a row count or a receipt feed that had
// not delivered the whole window. Verified is set only when Watchman's
// check passed a model report while this result existed; then every
// number in that report's summary, observations and hypotheses is one
// that the facts hold.
type InvestigationPattern struct {
	EvidenceID      string                     `json:"evidence_id"`
	IntervalSeconds int                        `json:"interval_seconds"`
	BucketSeconds   int                        `json:"bucket_seconds"`
	RegularRows     *int                       `json:"regular_rows"`
	NewRows         *int                       `json:"new_rows"`
	EarlierRegular  []int                      `json:"earlier_regular"`
	CurrentRegular  []int                      `json:"current_regular"`
	NewPerSecond    [][2]int                   `json:"new_per_second"`
	Counts          InvestigationPatternCounts `json:"counts"`
	Text            string                     `json:"text"`
	Partial         bool                       `json:"partial"`
	Verified        bool                       `json:"verified"`
}

// InvestigationPatternCounts are the checked counts of a pattern.
// RegularInNewSpan counts the regular responses from the first to the last
// new response, at RegularInNewSpanOffsets, and is null without both
// groups. NewFirstOffset and NewLastOffset are null without a new group.
type InvestigationPatternCounts struct {
	Responses               int   `json:"responses"`
	EarlierResponses        int   `json:"earlier_responses"`
	RegularEarlier          int   `json:"regular_earlier"`
	RegularCurrent          int   `json:"regular_current"`
	NewResponses            int   `json:"new_responses"`
	NewFirstOffset          *int  `json:"new_first_offset"`
	NewLastOffset           *int  `json:"new_last_offset"`
	NewSpanSeconds          int   `json:"new_span_seconds"`
	RegularInNewSpan        *int  `json:"regular_in_new_span"`
	RegularInNewSpanOffsets []int `json:"regular_in_new_span_offsets"`
}

// investigationPattern is the pattern of the facts f of the current
// attempt, or nil without a compare_response_shape fact.
func investigationPattern(f report.Facts, current []client.OperatorEvidence, v CaseView) *InvestigationPattern {
	s := f.Shape
	if s == nil {
		return nil
	}
	text, partial := shapeFinding(*s)
	i := slices.IndexFunc(current, func(r client.OperatorEvidence) bool { return r.EvidenceID == s.EvidenceID })
	p := &InvestigationPattern{
		EvidenceID: s.EvidenceID, IntervalSeconds: s.IntervalSeconds, BucketSeconds: s.BucketSeconds,
		RegularRows: s.RegularRows, NewRows: s.NewRows,
		EarlierRegular: s.EarlierRegularOffsets, CurrentRegular: s.RegularOffsets, NewPerSecond: s.NewPerSecond,
		Counts: InvestigationPatternCounts{
			Responses: s.Responses, EarlierResponses: s.EarlierResponses,
			RegularEarlier: s.RegularEarlier, RegularCurrent: s.RegularCurrent,
			NewResponses: s.NewResponses, NewSpanSeconds: s.NewSpanSeconds,
			RegularInNewSpan: s.RegularInNewSpan, RegularInNewSpanOffsets: s.RegularInNewSpanOffsets,
		},
		Text:     text,
		Partial:  partial || i < 0 || current[i].Coverage != "complete",
		Verified: v.Report != nil && v.Report.Source == report.SourceModel && v.Verification == string(cases.Verified),
	}
	if s.NewRows != nil {
		first, last := s.NewFirstOffset, s.NewLastOffset
		p.Counts.NewFirstOffset, p.Counts.NewLastOffset = &first, &last
	}
	return p
}
