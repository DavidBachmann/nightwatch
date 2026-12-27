package report

import (
	"fmt"
	"slices"
	"testing"
)

// demoFacts holds a fact from every tool for the demo signal: 859 requests
// against a baseline of 12.
func demoFacts(jobs *Jobs) Facts {
	return Facts{
		EvidenceIDs: []string{"E1", "E2", "E3", "E4", "E5", "E6", "E7"},
		Signal: Signal{EvidenceID: "E1", IntegrationRef: "analytics-sync", WindowStart: signalStart, WindowEnd: signalEnd,
			ObservedRequests: 859, ExpectedRequests: 12, RegionsObserved: 3, RegionsExpected: 1},
		Identity:   &Identity{EvidenceID: "E2", AgeDays: 183, Status: "active"},
		Activity:   &Activity{EvidenceID: "E3", Observed: 859, Expected: 12, RegionsObserved: 3, RegionsExpected: 1},
		Deployment: &Deployment{EvidenceID: "E4"},
		Jobs:       jobs,
		Exposure:   &Exposure{EvidenceID: "E6", DistinctRecords: new(84291), RowsReturned: 84291},
		Advisory:   &Advisory{EvidenceID: "E7", Applies: true},
	}
}

func TestConfidenceOfTheDemoRuns(t *testing.T) {
	tests := []struct {
		name       string
		facts      Facts
		assessment Assessment
		level      Level
		reasons    []string
	}{
		{
			name:       "attack",
			facts:      demoFacts(&Jobs{EvidenceID: "E5", Matched: 12, Unmatched: 847, Coverage: CoverageComplete}),
			assessment: AssessmentSuspectedMisuse,
			level:      LevelHigh,
			reasons:    []string{reasonCoverageComplete, reasonCountsMatch, reasonExcessUnmatched, reasonChecksAnswered},
		},
		{
			name:       "control",
			facts:      demoFacts(&Jobs{EvidenceID: "E5", Matched: 859, Coverage: CoverageComplete}),
			assessment: AssessmentAttributed,
			level:      LevelHigh,
			reasons:    []string{reasonCoverageComplete, reasonCountsMatch, reasonAllMatched, reasonChecksAnswered},
		},
		{
			name: "control without the advisory and the identity history",
			facts: func() Facts {
				f := demoFacts(&Jobs{EvidenceID: "E5", Matched: 859, Coverage: CoverageComplete})
				f.Advisory, f.Identity = nil, nil
				return f
			}(),
			assessment: AssessmentAttributed,
			level:      LevelMedium,
			reasons:    []string{reasonNoIdentity, reasonNoAdvisory},
		},
		{
			name:       "approved jobs explain part of the surge",
			facts:      demoFacts(&Jobs{EvidenceID: "E5", Matched: 500, Unmatched: 359, Coverage: CoverageComplete}),
			assessment: AssessmentSuspectedMisuse,
			level:      LevelMedium,
			reasons:    []string{reasonExcessMatched},
		},
		{
			name:       "partial coverage",
			facts:      demoFacts(&Jobs{EvidenceID: "E5", Matched: 12, Unmatched: 847, Coverage: CoveragePartial}),
			assessment: AssessmentInsufficientEvidence,
			level:      LevelLow,
			reasons:    []string{reasonUnsettled, reasonCoveragePartial},
		},
		{
			name:       "lost receipts",
			facts:      demoFacts(&Jobs{EvidenceID: "E5", Matched: 12, Unmatched: 400, Coverage: CoverageComplete}),
			assessment: AssessmentInsufficientEvidence,
			level:      LevelLow,
			reasons:    []string{reasonUnsettled, reasonShortfall},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			level, reasons := Confidence(tt.facts, tt.assessment)
			if level != tt.level || !slices.Equal(reasons, tt.reasons) {
				t.Errorf("Confidence() = %s %q, want %s %q", level, reasons, tt.level, tt.reasons)
			}
		})
	}
}

// TestConfidenceOverTheFactSpace checks every combination of scheduler
// coverage, matched and unmatched counts, signal count, activity count,
// supporting checks and assessment against an oracle that restates the
// rules. It never allows high when coverage is incomplete or a shortfall
// exists.
func TestConfidenceOverTheFactSpace(t *testing.T) {
	jobsCases := []*Jobs{nil}
	for _, c := range []Coverage{CoverageComplete, CoveragePartial, CoverageNone} {
		for _, matched := range []int{0, 12, 500, 859, 900} {
			for _, unmatched := range []int{0, 359, 847, 859} {
				jobsCases = append(jobsCases, &Jobs{EvidenceID: "E5", Matched: matched, Unmatched: unmatched, Coverage: c})
			}
		}
	}
	activities := []*Activity{nil, {EvidenceID: "E3", Observed: 859}, {EvidenceID: "E3", Observed: 400}, {EvidenceID: "E3", Observed: 900}}
	advisories := []*Advisory{nil, {EvidenceID: "E7", Applies: true}, {EvidenceID: "E7", Applies: true, Several: true}, {EvidenceID: "E7"}}
	exposures := []*Exposure{nil, {EvidenceID: "E6", DistinctRecords: new(84291), RowsReturned: 84291}, {EvidenceID: "E6", RowsReturned: 9000}}
	identities := []*Identity{nil, {EvidenceID: "E2", AgeDays: 183, Status: "active"}}
	deployments := []*Deployment{nil, {EvidenceID: "E4"}}
	assessments := []Assessment{AssessmentSuspectedMisuse, AssessmentAttributed, AssessmentInsufficientEvidence,
		AssessmentNoIssueObserved, "confirmed_theft"}

	known := map[string]bool{}
	for _, r := range []string{reasonUnsettled, reasonUnfit, reasonNoJobs, reasonCoveragePartial, reasonCoverageNone,
		reasonShortfall, reasonMoreRequests, reasonExcessMatched, reasonNothingMatched, reasonNoActivity, reasonNoIdentity,
		reasonNoDeployment, reasonNoExposure, reasonRowsOnly, reasonNoAdvisory, reasonSeveralAdvisories,
		reasonCoverageComplete, reasonCountsMatch, reasonChecksAnswered, reasonExcessUnmatched, reasonAllMatched,
		reasonNoneOutside} {
		known[r] = true
	}

	counts := map[Level]int{}
	for _, jobs := range jobsCases {
		for _, observed := range []int{0, 859} {
			for _, activity := range activities {
				// Whether an assessment fits depends on the counts alone, so
				// Validate runs once per count combination.
				fits := map[Assessment]bool{}
				for _, a := range assessments {
					f := demoFacts(jobs)
					f.Signal.ObservedRequests, f.Activity = observed, activity
					fits[a] = assessmentFits(f, a)
				}
				for _, advisory := range advisories {
					for _, exposure := range exposures {
						for _, identity := range identities {
							for _, deployment := range deployments {
								f := demoFacts(jobs)
								f.Signal.ObservedRequests = observed
								f.Activity, f.Advisory, f.Exposure, f.Identity, f.Deployment = activity, advisory, exposure, identity, deployment
								for _, a := range assessments {
									level, reasons := Confidence(f, a)
									counts[level]++
									want := oracleLevel(f, a, fits[a])
									if level != want {
										t.Fatalf("Confidence(%s) = %s %q, want %s\nfacts = %s", a, level, reasons, want, describe(f))
									}
									incomplete := jobs == nil || jobs.Coverage != CoverageComplete
									short := (jobs != nil && jobs.Matched+jobs.Unmatched < observed) || (activity != nil && activity.Observed < observed)
									if (incomplete || short) && level == LevelHigh {
										t.Fatalf("high with incomplete coverage or a shortfall: %s, %s", a, describe(f))
									}
									if len(reasons) == 0 {
										t.Fatalf("no reasons for %s: %s, %s", level, a, describe(f))
									}
									for _, r := range reasons {
										if !known[r] {
											t.Fatalf("reason %q is not a fixed reason", r)
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if counts[LevelHigh] == 0 || counts[LevelMedium] == 0 || counts[LevelLow] == 0 {
		t.Errorf("levels seen = %v, want every level at least once", counts)
	}
}

// assessmentFits asks Validate whether assessment a fits the facts.
func assessmentFits(f Facts, a Assessment) bool {
	r := validReport()
	r.Assessment = a
	r.Attribution = f.attribution()
	return !slices.Contains(fields(Validate(r, f)), "assessment")
}

// oracleLevel restates the confidence rules without the package helpers.
func oracleLevel(f Facts, a Assessment, fits bool) Level {
	j, s := f.Jobs, f.Signal.ObservedRequests
	switch {
	case a == AssessmentInsufficientEvidence, !fits, j == nil, j.Coverage != CoverageComplete,
		j.Matched+j.Unmatched < s, f.Activity != nil && f.Activity.Observed < s:
		return LevelLow
	}
	exact := j.Matched+j.Unmatched == s && f.Activity != nil && f.Activity.Observed == s
	checks := f.Identity != nil && f.Deployment != nil && f.Exposure != nil && f.Exposure.DistinctRecords != nil &&
		f.Advisory != nil && !f.Advisory.Several
	follows := true
	switch a {
	case AssessmentSuspectedMisuse:
		// With exact counts, this says that no request above the baseline
		// matched an approved job.
		follows = j.Matched <= f.Signal.ExpectedRequests
	case AssessmentAttributed:
		follows = j.Matched > 0
	}
	if exact && checks && follows {
		return LevelHigh
	}
	return LevelMedium
}

func describe(f Facts) string {
	out := fmt.Sprintf("signal %d", f.Signal.ObservedRequests)
	if j := f.Jobs; j != nil {
		out += fmt.Sprintf(", jobs %s %d/%d", j.Coverage, j.Matched, j.Unmatched)
	}
	if f.Activity != nil {
		out += fmt.Sprintf(", activity %d", f.Activity.Observed)
	}
	for _, c := range []struct {
		name    string
		present bool
	}{{"identity", f.Identity != nil}, {"deployment", f.Deployment != nil}, {"exposure", f.Exposure != nil}, {"advisory", f.Advisory != nil}} {
		if !c.present {
			out += ", no " + c.name
		}
	}
	return out
}
