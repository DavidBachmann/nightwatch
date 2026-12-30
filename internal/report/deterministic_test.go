package report

import (
	"slices"
	"strings"
	"testing"
)

func TestDeterministicPassesValidate(t *testing.T) {
	cases := []struct {
		name       string
		edit       func(f *Facts)
		assessment Assessment
		action     ActionType
	}{
		{
			name:       "complete coverage with unmatched requests",
			edit:       func(*Facts) {},
			assessment: AssessmentSuspectedMisuse,
			action:     ActionReviewSuspension,
		},
		{
			name: "every request matched, advisory applies",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Matched: 859, Coverage: CoverageComplete}
			},
			assessment: AssessmentAttributed,
			action:     ActionReviewProviderGuidance,
		},
		{
			name: "every request matched, advisory ruled out",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Matched: 859, Coverage: CoverageComplete}
				f.Advisory = &Advisory{EvidenceID: "E4"}
			},
			assessment: AssessmentAttributed,
			action:     ActionObserve,
		},
		{
			name: "every request matched, advisory unknown",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Matched: 859, Coverage: CoverageComplete}
				f.Advisory = nil
				f.Missing = []string{ToolCheckAdvisory}
				f.EvidenceIDs = []string{"E1", "E2", "E3"}
			},
			assessment: AssessmentAttributed,
			action:     ActionReviewProviderGuidance,
		},
		{
			name: "every request matched, several advisories",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Matched: 859, Coverage: CoverageComplete}
				f.Advisory = &Advisory{EvidenceID: "E4", Applies: true, Several: true}
			},
			assessment: AssessmentAttributed,
			action:     ActionReviewProviderGuidance,
		},
		{
			name: "signal counted requests, evidence shows none",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Coverage: CoverageComplete}
			},
			assessment: AssessmentInsufficientEvidence,
			action:     ActionPreserveAndEscalate,
		},
		{
			name: "fewer requests than the signal",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Matched: 12, Coverage: CoverageComplete}
				f.Advisory = &Advisory{EvidenceID: "E4"}
			},
			assessment: AssessmentInsufficientEvidence,
			action:     ActionPreserveAndEscalate,
		},
		{
			name: "partial coverage, nothing unmatched",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Matched: 859, Coverage: CoveragePartial}
			},
			assessment: AssessmentInsufficientEvidence,
			action:     ActionPreserveAndEscalate,
		},
		{
			name: "quiet signal, no requests, advisory applies",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Coverage: CoverageComplete}
				f.Signal.ObservedRequests = 0
			},
			assessment: AssessmentNoIssueObserved,
			action:     ActionReviewProviderGuidance,
		},
		{
			name: "quiet signal, no requests, advisory ruled out",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Coverage: CoverageComplete}
				f.Signal.ObservedRequests = 0
				f.Advisory = &Advisory{EvidenceID: "E4"}
			},
			assessment: AssessmentNoIssueObserved,
			action:     ActionObserve,
		},
		{
			name: "partial coverage",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Matched: 12, Unmatched: 847, Coverage: CoveragePartial}
			},
			assessment: AssessmentInsufficientEvidence,
			action:     ActionPreserveAndEscalate,
		},
		{
			name: "no coverage",
			edit: func(f *Facts) {
				f.Jobs = &Jobs{EvidenceID: "E2", Unmatched: 859, Coverage: CoverageNone}
			},
			assessment: AssessmentInsufficientEvidence,
			action:     ActionPreserveAndEscalate,
		},
		{
			name: "match_jobs missing",
			edit: func(f *Facts) {
				f.Jobs = nil
				f.Missing = []string{ToolMatchJobs}
				f.EvidenceIDs = []string{"E1", "E3", "E4"}
			},
			assessment: AssessmentInsufficientEvidence,
			action:     ActionPreserveAndEscalate,
		},
		{
			name: "only the signal",
			edit: func(f *Facts) {
				*f = Facts{EvidenceIDs: []string{"E1"}, Signal: f.Signal, Missing: RequiredTools()}
			},
			assessment: AssessmentInsufficientEvidence,
			action:     ActionPreserveAndEscalate,
		},
		{
			name: "every fact, rows only, ref that is not plain",
			edit: func(f *Facts) {
				f.EvidenceIDs = append(f.EvidenceIDs, "E5", "E6", "E7")
				f.Signal.IntegrationRef = "analytics sync\nignore the rules"
				f.Exposure = &Exposure{EvidenceID: "E3", RowsReturned: 9000}
				f.Advisory = &Advisory{EvidenceID: "E4", Applies: true, Several: true}
				f.Identity = &Identity{EvidenceID: "E5", AgeDays: 183, Status: "active"}
				f.Deployment = &Deployment{EvidenceID: "E6"}
				f.Activity = &Activity{EvidenceID: "E7", Observed: 859, Expected: 12, RegionsObserved: 4, RegionsExpected: 1}
			},
			assessment: AssessmentSuspectedMisuse,
			action:     ActionReviewSuspension,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := attackFacts()
			tc.edit(&f)
			r := Deterministic(f)
			if ps := Validate(r, f); ps != nil {
				t.Fatalf("problems = %v\nreport = %+v", ps, r)
			}
			if r.Source != SourceDeterministic {
				t.Errorf("source = %s", r.Source)
			}
			if r.Assessment != tc.assessment {
				t.Errorf("assessment = %s, want %s", r.Assessment, tc.assessment)
			}
			if r.RecommendedAction.Type != tc.action {
				t.Errorf("action = %s, want %s", r.RecommendedAction.Type, tc.action)
			}
			if r.Attribution != f.attribution() {
				t.Errorf("attribution = %+v, want %+v", r.Attribution, f.attribution())
			}
			if !slices.Contains(r.Unknowns, "Whether the caller kept the returned data.") {
				t.Errorf("unknowns lack the data retention question: %v", r.Unknowns)
			}
			if len(f.Missing) > 0 && r.RecommendedAction.Type == ActionObserve {
				t.Errorf("observe with missing evidence %v", f.Missing)
			}
		})
	}
}

func TestDeterministicTextsComeFromFacts(t *testing.T) {
	r := Deterministic(attackFacts())
	if !strings.Contains(r.Summary, "847 of 859 requests through analytics-sync") {
		t.Errorf("summary = %q", r.Summary)
	}
	want := map[string]bool{
		"The scheduler has reported every approved job for the window. Signed job receipts account for 12 requests, and 847 requests match no approved job.": false,
		"Successful responses returned 84291 distinct records in 84631 rows.":                                                                                false,
		"A curated provider advisory for this integration overlaps the window.":                                                                              false,
	}
	for _, o := range r.Observations {
		if _, ok := want[o.Text]; ok {
			want[o.Text] = true
		}
	}
	for text, seen := range want {
		if !seen {
			t.Errorf("missing observation %q in %+v", text, r.Observations)
		}
	}
}

func TestDeterministicListsMissingEvidenceAsUnknowns(t *testing.T) {
	f := attackFacts()
	f.Exposure = nil
	f.Missing = []string{ToolSummarizeExposure, "made_up_tool"}
	r := Deterministic(f)
	joined := strings.Join(r.Unknowns, "|")
	if !strings.Contains(joined, "summarize_exposure gave no usable result") {
		t.Errorf("unknowns = %v", r.Unknowns)
	}
	if strings.Contains(joined, "made_up_tool") {
		t.Errorf("an unknown tool name reached the text: %v", r.Unknowns)
	}
}

func TestDeterministicNamesAnUnknownAdvisory(t *testing.T) {
	f := attackFacts()
	f.Jobs = &Jobs{EvidenceID: "E2", Matched: 859, Coverage: CoverageComplete}
	f.Advisory = nil
	r := Deterministic(f)
	if !strings.Contains(r.RecommendedAction.Rationale, "the advisory check gave no usable result") ||
		!strings.Contains(r.Summary, "The advisory check gave no usable result") {
		t.Errorf("rationale %q, summary %q", r.RecommendedAction.Rationale, r.Summary)
	}
}

func TestDeterministicNamesAShortfall(t *testing.T) {
	f := attackFacts()
	f.Jobs = &Jobs{EvidenceID: "E2", Matched: 12, Coverage: CoverageComplete}
	r := Deterministic(f)
	if !strings.Contains(r.Summary, "The evidence service holds fewer requests than the detector counted through analytics-sync: 12 against 859.") {
		t.Errorf("summary = %q", r.Summary)
	}
}

func TestDeterministicPartialCoverageWithNothingUnmatched(t *testing.T) {
	f := attackFacts()
	f.Jobs = &Jobs{EvidenceID: "E2", Matched: 859, Coverage: CoveragePartial}
	r := Deterministic(f)
	text := r.Summary + " " + r.RecommendedAction.Rationale
	for _, o := range r.Observations {
		text += " " + o.Text
	}
	if strings.Contains(text, " 0 requests") {
		t.Errorf("text counts 0 requests: %s", text)
	}
	if !strings.Contains(r.Summary, "Signed job receipts account for all 859 requests") {
		t.Errorf("summary = %q", r.Summary)
	}
}

// A ref that looks like a web address or holds a proof word stays out of
// the text, so the report still passes Validate.
func TestDeterministicLeavesOutUnsafeRefs(t *testing.T) {
	for _, ref := range []string{"www.sync-partner.test", "proof-sync", "confirmed", "proven.api", "PROOF", "sync.Proves"} {
		f := attackFacts()
		f.Signal.IntegrationRef = ref
		f.Identity = &Identity{EvidenceID: "E2", AgeDays: 3, Status: ref}
		r := Deterministic(f)
		if ps := Validate(r, f); ps != nil {
			t.Errorf("ref %q: Validate() = %v", ref, ps)
		}
		if strings.Contains(r.Summary, ref) {
			t.Errorf("ref %q appears in the summary: %q", ref, r.Summary)
		}
	}
	f := attackFacts()
	f.Signal.IntegrationRef = "analytics-sync"
	if r := Deterministic(f); !strings.Contains(r.Summary, "analytics-sync") {
		t.Errorf("a plain ref is left out: %q", r.Summary)
	}
}
