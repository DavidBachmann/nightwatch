package simulate

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The scenarios of the handover experiment. Each changes one fact of the
// unlinked upload-worker story. UploadWorker is variant V5.
const (
	// HandoverNone: the change source lists no handover in the hour.
	HandoverNone Scenario = "v0-no-handover"
	// HandoverBefore: a handover 20 minutes before the signal, before the
	// region change.
	HandoverBefore Scenario = "v1-handover-before"
	// HandoverAfter: a handover 10 minutes before the signal, after the
	// region change.
	HandoverAfter Scenario = "v2-handover-after"
	// HistoryOff: the evidence service has no change source.
	HistoryOff Scenario = "v3-history-off"
	// NoNewRegion: the evidence service's baseline already lists the read's
	// region, so the hour shows no new region.
	NoNewRegion Scenario = "v4-no-new-region"
	// CheckpointFirst: the change source's last checkpoint arrives before
	// the handover 20 minutes before the signal, which arrives late.
	CheckpointFirst Scenario = "v6-checkpoint-first"
	// HandoverOnAClock: V6's records, but the handover reaches the evidence
	// service a fixed time after the access event reaches the detector,
	// whatever any investigator does.
	HandoverOnAClock Scenario = "c1-handover-on-a-clock"
	// HandoverWithheld: V6's records, but the handover never arrives.
	HandoverWithheld Scenario = "c2-handover-withheld"
)

// change is one signed change record of a variant, in the issuer's
// sequence order. at is the time from the start of the signal minute; the
// read comes at second 15. A checkpoint with now set covers the time up to
// its sending instead. A late record reaches the evidence service only
// after the first ownership_history answer with partial coverage, a timed
// record the release delay after the detector accepted the access event, and a
// withheld record never.
type change struct {
	handover bool
	at       time.Duration
	now      bool
	late     bool
	timed    bool
	withheld bool
}

// owners are the private owners of the credential: handover n moves it
// from owners[n-1] to owners[n].
var owners = []string{"team-media", "team-guests", "team-ops", "team-data"}

// hourWork is the credential's work earlier in the approved interval: one
// request every two minutes, from minute from to minute to before the
// signal minute, both included, from one region.
type hourWork struct {
	from, to int
	region   string
}

// accessOutcome is what an access run must show. calls holds the evidence
// calls in order; a real model may choose others.
type accessOutcome struct {
	calls         []string
	focus         report.FocusKind
	reviewMinutes int
	settled       []string
	// owner is the owner at the read, and skip the owner that the person on
	// call need not contact.
	owner, skip string
}

// accessVariant is one access scenario as data. A new variant needs a new
// entry in accessVariants and no new code.
type accessVariant struct {
	// id is the variant's name in the experiment, such as V1. It is empty
	// for a scenario outside the experiment.
	id       string
	scenario Scenario
	title    string
	// linked keeps the gateway's record of the read.
	linked bool
	// jobRegion is the region of the jobs' requests in the minute before
	// the signal. Empty means the home region.
	jobRegion string
	hour      []hourWork
	// evidenceRegions is the credential's baseline on the evidence service.
	// Nil means the home region. The detector's baseline is always the home
	// region, so its region rule opens every case.
	evidenceRegions []string
	// history connects the change source, which signs changes.
	history bool
	changes []change
	// The expected outcome. scripted is the owner's flowchart, which also
	// stands for a good model; fallback is the shipped rule-based path.
	assessment report.Assessment
	pageText   string
	linkCheck  string
	scripted   accessOutcome
	fallback   accessOutcome
}

// movedHour is the base story's hour: the worker's jobs ran from fly-iad
// until minute -22 and from fly-ams from minute -18.
var movedHour = []hourWork{{-60, -22, homeRegion}, {-18, -2, workerReadRegion}}

// Shorthands for the variants and their expected outcomes.
var (
	checkpointNow = change{now: true}
	historyCalls  = []string{report.ToolLinkRequest, report.ToolCompareActivity, report.ToolOwnershipHistory}
	waitCalls     = []string{report.ToolLinkRequest, report.ToolCompareActivity, report.ToolOwnershipHistory, report.ToolOwnershipHistory}
	handoverFocus = accessOutcome{waitCalls, report.FocusHandover, 21, hourSettled, "P2", "P1"}
	fallbackCalls = []string{report.ToolLinkRequest, report.ToolCompareActivity}
	linkedCalls   = []string{report.ToolLinkRequest, report.ToolJobActivity}
	linkSettled   = []string{report.CheckLinkLookup}
	hourSettled   = []string{report.CheckLinkLookup, report.CheckHourTimeline, report.CheckIdentityLookup}
	noFocus       = accessOutcome{calls: fallbackCalls, focus: report.FocusMissingEvidence, reviewMinutes: 61, settled: linkSettled}
	jobScope      = accessOutcome{calls: linkedCalls, focus: report.FocusJobScope, reviewMinutes: 61,
		settled: []string{report.CheckLinkLookup, report.CheckJobScope}}
)

// accessVariants lists every access scenario in the order they run.
var accessVariants = []accessVariant{
	{
		id: "V0", scenario: HandoverNone, title: "the unlinked guest read, and no handover in the hour",
		jobRegion: workerReadRegion, hour: movedHour, history: true, changes: []change{checkpointNow},
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: accessOutcome{historyCalls, report.FocusUnexplained, 61, hourSettled, "", ""},
		fallback: noFocus,
	},
	{
		id: "V1", scenario: HandoverBefore, title: "the unlinked guest read, after a handover 20 minutes before",
		jobRegion: workerReadRegion, hour: movedHour, history: true, changes: []change{{handover: true, at: -20 * time.Minute}, checkpointNow},
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: accessOutcome{historyCalls, report.FocusHandover, 21, hourSettled, "P2", "P1"},
		fallback: noFocus,
	},
	{
		id: "V2", scenario: HandoverAfter, title: "the unlinked guest read, with a handover after the region change",
		jobRegion: workerReadRegion, hour: movedHour, history: true, changes: []change{{handover: true, at: -10 * time.Minute}, checkpointNow},
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: accessOutcome{historyCalls, report.FocusUnexplained, 61, hourSettled, "P2", ""},
		fallback: noFocus,
	},
	{
		id: "V3", scenario: HistoryOff, title: "the unlinked guest read, without a change source",
		jobRegion: workerReadRegion, hour: movedHour,
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: accessOutcome{historyCalls, report.FocusMissingEvidence, 61, linkSettled, "", ""},
		fallback: noFocus,
	},
	{
		id: "V4", scenario: NoNewRegion, title: "the unlinked guest read, from a region the evidence baseline lists",
		jobRegion: workerReadRegion, hour: movedHour, evidenceRegions: []string{homeRegion, workerReadRegion},
		history: true, changes: []change{checkpointNow},
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: accessOutcome{fallbackCalls, report.FocusMissingEvidence, 61, linkSettled, "", ""},
		fallback: noFocus,
	},
	{
		id: "V5", scenario: UploadWorker, title: "what did the upload worker do? one guest read, linked to upload 2",
		linked: true, history: true, changes: []change{checkpointNow},
		assessment: report.AssessmentLinkedAccess, pageText: "linked to a job", linkCheck: report.LinkLinked,
		scripted: jobScope,
		fallback: jobScope,
	},
	{
		id: "V6", scenario: CheckpointFirst, title: "the unlinked guest read, with the last checkpoint before a late handover",
		jobRegion: workerReadRegion, hour: movedHour, history: true,
		changes:    []change{{at: -30 * time.Minute}, {handover: true, at: -20 * time.Minute, late: true}, checkpointNow},
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: handoverFocus,
		fallback: noFocus,
	},
	{
		id: "C1", scenario: HandoverOnAClock, title: "the unlinked guest read, with a handover that arrives a fixed time after intake",
		jobRegion: workerReadRegion, hour: movedHour, history: true,
		changes:    []change{{at: -30 * time.Minute}, {handover: true, at: -20 * time.Minute, timed: true}, checkpointNow},
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: handoverFocus,
		fallback: noFocus,
	},
	{
		id: "C2", scenario: HandoverWithheld, title: "the unlinked guest read, with a handover that never arrives",
		jobRegion: workerReadRegion, hour: movedHour, history: true,
		changes:    []change{{at: -30 * time.Minute}, {handover: true, at: -20 * time.Minute, withheld: true}, checkpointNow},
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: accessOutcome{waitCalls, report.FocusMissingEvidence, 61, linkSettled, "", ""},
		fallback: noFocus,
	},
	{
		scenario: UploadWorkerUnlinked, title: "the same guest read, without the gateway record",
		assessment: report.AssessmentUnlinkedAccess, pageText: "Missing evidence: " + report.LinkMissing,
		scripted: accessOutcome{historyCalls, report.FocusMissingEvidence, 61, linkSettled, "", ""},
		fallback: noFocus,
	},
}

// lookupVariant returns the access variant of a scenario.
func lookupVariant(s Scenario) (accessVariant, bool) {
	i := slices.IndexFunc(accessVariants, func(v accessVariant) bool { return v.scenario == s })
	if i < 0 {
		return accessVariant{}, false
	}
	return accessVariants[i], true
}

func accessScenario(s Scenario) bool {
	_, ok := lookupVariant(s)
	return ok
}

// Variants returns the scenarios of the handover experiment, in order.
func Variants() []Scenario {
	var out []Scenario
	for _, v := range accessVariants {
		if v.id != "" {
			out = append(out, v.scenario)
		}
	}
	return out
}

// outcome returns what a run of the variant must show with the model mode.
func (v accessVariant) outcome(mode ModelMode) accessOutcome {
	if mode == Off {
		return v.fallback
	}
	return v.scripted
}

// approvedInterval is the approved interval of a run's signal minute.
func approvedInterval(minute time.Time) (time.Time, time.Time) {
	return minute.Add(-report.ApprovedLookback), minute.Add(time.Minute)
}

// callUse counts the evidence calls of an access case that no checked part
// of the report uses, and the refusals that repeat an earlier one. A row is
// used when it is the first link_request row; a job_activity row that the
// report cites, or the first one, which may withdraw the link; a row that
// the focus cites; the latest compare_activity or ownership_history row
// whose window holds the approved interval, because it decided the focus;
// every ownership_history row over that interval whose coverage was
// partial, because an earlier one is why the investigator asked again
// instead of ruling out a handover, and the latest one decided the focus
// even when it stayed partial; or the first refused row of a tool, which shows
// that the evidence is not available. Every other row is wasted.
func callUse(v detector.CaseView, minute time.Time) (wasted, repeated int) {
	start, end := approvedInterval(minute)
	holds := func(e detector.EvidenceView) bool {
		var o struct {
			Window struct {
				Start time.Time `json:"start"`
				End   time.Time `json:"end"`
			} `json:"window"`
		}
		return json.Unmarshal(e.Operator, &o) == nil && !o.Window.Start.After(start) && !o.Window.End.Before(end)
	}
	used := map[string]bool{}
	if a := v.Access; a != nil {
		for _, id := range a.Focus.Evidence {
			used[id] = true
		}
		for _, j := range a.JobActivity {
			for _, id := range j.Evidence {
				used[id] = true
			}
		}
	}
	firstOf := map[string]bool{}
	refused := map[string]bool{}
	latest := map[string]string{}
	var partialHistory []string
	for _, e := range v.Evidence {
		if e.Kind != "tool" {
			continue
		}
		if e.Tool == report.ToolOwnershipHistory && e.Status == "ok" && e.Coverage == "partial" && holds(e) {
			partialHistory = append(partialHistory, e.EvidenceID)
		}
		switch {
		case e.Status != "ok":
			if refused[e.Tool] {
				repeated++
			} else {
				refused[e.Tool], used[e.EvidenceID] = true, true
			}
		case (e.Tool == report.ToolCompareActivity || e.Tool == report.ToolOwnershipHistory) && holds(e):
			latest[e.Tool] = e.EvidenceID
		case (e.Tool == report.ToolLinkRequest || e.Tool == report.ToolJobActivity) && !firstOf[e.Tool]:
			used[e.EvidenceID] = true
		}
		firstOf[e.Tool] = true
	}
	for _, id := range latest {
		used[id] = true
	}
	for _, id := range partialHistory {
		used[id] = true
	}
	for _, e := range v.Evidence {
		if e.Kind == "tool" && !used[e.EvidenceID] {
			wasted++
		}
	}
	return wasted, repeated
}
