package report

import "slices"

// Level is how far the evidence tables carry a report's assessment.
type Level string

// The confidence levels.
const (
	LevelHigh   Level = "high"
	LevelMedium Level = "medium"
	LevelLow    Level = "low"
)

// The reasons that Confidence gives. They are fixed texts, so a view can
// show them as they are.
const (
	reasonUnsettled         = "The report says that the evidence cannot settle the case."
	reasonUnfit             = "The assessment does not fit the evidence."
	reasonNoJobs            = "The scheduler gave no usable result for the signal window."
	reasonNoJobSource       = "No job history is connected, so approval is unknown."
	reasonCoveragePartial   = "The scheduler covers only part of the signal window."
	reasonCoverageNone      = "The scheduler has not reported coverage for the signal window."
	reasonShortfall         = "The evidence holds fewer requests than the signal counted."
	reasonMoreRequests      = "The evidence holds more requests than the signal counted."
	reasonExcessMatched     = "Approved jobs account for some of the requests above the baseline."
	reasonNothingMatched    = "No request matched an approved job."
	reasonNoActivity        = "The activity count for the signal window is unknown."
	reasonNoIdentity        = "The identity history is unknown."
	reasonNoDeployment      = "The deployment history is unknown."
	reasonNoExposure        = "The number of records returned is unknown."
	reasonRowsOnly          = "Some responses did not list their records."
	reasonNoAdvisory        = "The advisory check gave no usable result."
	reasonSeveralAdvisories = "More than one provider advisory overlaps the window."

	reasonCoverageComplete = "Scheduler coverage is complete."
	reasonCountsMatch      = "The evidence counts match the signal."
	reasonChecksAnswered   = "Every supporting check answered."
	reasonExcessUnmatched  = "No approved job accounts for the requests above the baseline."
	reasonAllMatched       = "Approved jobs account for every request."
	reasonNoneOutside      = "No request falls outside the approved jobs."
)

// Confidence rates how far the facts carry assessment a and gives fixed
// reasons. Code sets the level, never a model. Where the rules leave room,
// the level is the lower one.
//
// The level is low when one of these is true:
//   - the assessment is insufficient_evidence or does not fit the facts;
//   - scheduler coverage for the signal window is not complete or unknown;
//   - the evidence holds fewer requests than the signal counted.
//
// Otherwise the level is medium when one of these is true:
//   - the evidence holds more requests than the signal counted;
//   - for suspected_misuse, approved jobs account for some requests above
//     the baseline;
//   - for attributed_to_approved_job, no request matched an approved job;
//   - a result of compare_activity, get_identity_history, get_deployment,
//     summarize_exposure or check_advisory is missing or partial. Partial
//     means rows without distinct records, or several advisories.
//
// Otherwise the level is high.
func Confidence(f Facts, a Assessment) (Level, []string) {
	var low []string
	if a == AssessmentInsufficientEvidence {
		low = append(low, reasonUnsettled)
	} else if allowed, _ := allowedAssessments(f); !slices.Contains(allowed, a) {
		low = append(low, reasonUnfit)
	}
	switch {
	case f.Jobs == nil && f.JobSourceMissing:
		low = append(low, reasonNoJobSource)
	case f.Jobs == nil:
		low = append(low, reasonNoJobs)
	case f.Jobs.Coverage == CoveragePartial:
		low = append(low, reasonCoveragePartial)
	case f.Jobs.Coverage != CoverageComplete:
		low = append(low, reasonCoverageNone)
	}
	if f.shortfall() {
		low = append(low, reasonShortfall)
	}
	if len(low) > 0 {
		return LevelLow, low
	}

	var medium []string
	want := f.Signal.ObservedRequests
	if f.Jobs.Matched+f.Jobs.Unmatched != want || (f.Activity != nil && f.Activity.Observed != want) {
		medium = append(medium, reasonMoreRequests)
	}
	switch a {
	case AssessmentSuspectedMisuse:
		if f.Jobs.Unmatched < max(0, want-f.Signal.ExpectedRequests) {
			medium = append(medium, reasonExcessMatched)
		}
	case AssessmentAttributed:
		if f.Jobs.Matched == 0 {
			medium = append(medium, reasonNothingMatched)
		}
	}
	if f.Activity == nil {
		medium = append(medium, reasonNoActivity)
	}
	if f.Identity == nil {
		medium = append(medium, reasonNoIdentity)
	}
	if f.Deployment == nil {
		medium = append(medium, reasonNoDeployment)
	}
	switch {
	case f.Exposure == nil:
		medium = append(medium, reasonNoExposure)
	case f.Exposure.DistinctRecords == nil:
		medium = append(medium, reasonRowsOnly)
	}
	switch {
	case f.Advisory == nil:
		medium = append(medium, reasonNoAdvisory)
	case f.Advisory.Several:
		medium = append(medium, reasonSeveralAdvisories)
	}
	if len(medium) > 0 {
		return LevelMedium, medium
	}

	high := []string{reasonCoverageComplete, reasonCountsMatch}
	switch a {
	case AssessmentSuspectedMisuse:
		high = append(high, reasonExcessUnmatched)
	case AssessmentAttributed:
		high = append(high, reasonAllMatched)
	default:
		high = append(high, reasonNoneOutside)
	}
	return LevelHigh, append(high, reasonChecksAnswered)
}
