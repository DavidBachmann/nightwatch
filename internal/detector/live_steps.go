package detector

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// LiveStep is one step of a case as the live view shows it, from the
// store's own records. The view always lists every step in the same order,
// so a step that has not happened yet shows as pending. State is pending,
// active, done or failed. Tone names the meaning of its color: plain,
// healthy, explained, unexplained or gap. At is when the step happened,
// and Until the deadline of a step that waits for one. Short is a few
// words for narrow layouts.
type LiveStep struct {
	Name  string     `json:"name"`
	State string     `json:"state"`
	Tone  string     `json:"tone"`
	Label string     `json:"label"`
	At    *time.Time `json:"at,omitempty"`
	Until *time.Time `json:"until,omitempty"`
	Text  string     `json:"text"`
	Short string     `json:"short"`
}

// The states of a LiveStep.
const (
	LiveStepPending = "pending"
	LiveStepActive  = "active"
	LiveStepDone    = "done"
	LiveStepFailed  = "failed"
)

// liveStepNames are the steps of a case in the order the view lists them.
// The page names each step's state in a data-step-<name> attribute.
var liveStepNames = []string{"surge", "hold", "investigator", "evidence", "check", "page", "resolution"}

// liveStepLabels are the labels of the steps before they happen.
var liveStepLabels = map[string]string{
	"surge": "Surge detected", "hold": "Alert held", "investigator": "Investigator", "evidence": "Evidence",
	"check": "Receipt check", "page": "Alert", "resolution": "Resolved",
}

// liveStep is a pending step with its default label.
func liveStep(name, text, short string) LiveStep {
	return LiveStep{Name: name, State: LiveStepPending, Tone: "plain", Label: liveStepLabels[name], Text: text, Short: short}
}

func clockSecond(t time.Time) string { return t.UTC().Format("15:04:05") }

// liveSteps builds the steps of the live view's case from its record and
// the parts of the view that liveCase already built.
func liveSteps(rec cases.CaseRecord, lc *LiveCase) []LiveStep {
	page, hasPage := firstPage(rec.Deliveries)
	check := checkStep(lc.Check, lc.Investigator)
	if signInCaseRecord(rec) {
		check = signInCheckStep()
	}
	return []LiveStep{
		surgeStep(rec.Incident, lc),
		holdStep(rec, page, hasPage),
		investigatorStep(rec, lc.Investigator),
		evidenceStep(lc.Investigator),
		check,
		pageStep(rec, page, hasPage),
		resolutionStep(rec.Incident, approvedContainment(rec.Containment)),
	}
}

// approvedContainment reports whether an operator approved the action c,
// and no one cancelled it.
func approvedContainment(c *cases.Containment) bool {
	if c == nil || c.ApprovedAt.IsZero() {
		return false
	}
	switch c.State {
	case cases.ContainmentApproved, cases.ContainmentRunning, cases.ContainmentDone, cases.ContainmentFailed:
		return true
	}
	return false
}

// signInCheckStep is the receipt check of a case of failed sign-ins:
// The detector runs none, because no signed job receipt can explain a failed
// sign-in.
func signInCheckStep() LiveStep {
	s := liveStep("check", "Not needed. No signed job receipt can explain a failed sign-in.", "not needed")
	s.State = LiveStepDone
	return s
}

func firstPage(ds []cases.Delivery) (cases.Delivery, bool) {
	i := slices.IndexFunc(ds, func(d cases.Delivery) bool { return d.Kind == cases.KindPage })
	if i < 0 {
		return cases.Delivery{}, false
	}
	return ds[i], true
}

// auditTime returns the time of the first audit row with action on target
// whose result starts with prefix, or the last such row when last is set.
func auditTime(rec cases.CaseRecord, action, target, prefix string, last bool) (time.Time, bool) {
	var at time.Time
	found := false
	for _, a := range rec.Audit {
		if a.Action != action || (target != "" && a.Target != target) || !strings.HasPrefix(a.Result, prefix) {
			continue
		}
		at, found = a.At, true
		if !last {
			break
		}
	}
	return at, found
}

func surgeStep(inc cases.Incident, lc *LiveCase) LiveStep {
	s := liveStep("surge", "", "")
	s.State, s.At = LiveStepDone, optionalTime(inc.OpenedAt)
	if inc.Fingerprint.Signal != detect.BaselineVolumeSurge {
		s.Label = "Baseline break"
	}
	if lc.Window == nil {
		s.Text, s.Short = lc.Title+".", "opened"
		return s
	}
	win := fmt.Sprintf("%s to %s UTC", clockMinute(lc.Window.Start), clockMinute(lc.Window.End))
	threshold := lc.Window.Baseline.Threshold
	if inc.Fingerprint.Signal == detect.BaselineSignInFailures {
		s.Label = "Sign-in failures"
		usual := "the usual count was not known"
		short := thousands(lc.Observed) + " failed"
		if lc.Usual != nil {
			usual, short = "usually "+thousands(*lc.Usual), thousands(lc.Observed)+", usual "+thousands(*lc.Usual)
		}
		s.Text = fmt.Sprintf("%s failed sign-ins in %s, %s. A case needs %s.", thousands(lc.Observed), win, usual, cases.Thousands(threshold))
		s.Short = short
		return s
	}
	if lc.Usual == nil {
		s.Text = fmt.Sprintf("%s successful in %s. The baseline was still learning, so a surge needs %s.", thousands(lc.Observed), win,
			cases.Thousands(threshold))
		s.Short = thousands(lc.Observed) + " successful"
		return s
	}
	s.Text = fmt.Sprintf("%s successful in %s, usually %s. A surge needs %s.", thousands(lc.Observed), win, thousands(*lc.Usual),
		cases.Thousands(threshold))
	s.Short = thousands(lc.Observed) + ", usual " + thousands(*lc.Usual)
	return s
}

func holdStep(rec cases.CaseRecord, d cases.Delivery, ok bool) LiveStep {
	s := liveStep("hold", "No alert is queued yet.", "no alert yet")
	if !ok {
		return s
	}
	queued, _ := auditTime(rec, cases.AuditPageQueued, d.Key(), "", false)
	s.At = optionalTime(queued)
	held := fmt.Sprintf("Held from %s", clockSecond(queued))
	switch d.TriageHold {
	case "":
		s.State, s.Label, s.Text, s.Short = LiveStepDone, "Alert not held", "Not held. The alert went to the notifier at once.", "not held"
	case cases.TriageHeld:
		s.State, s.Until = LiveStepActive, optionalTime(d.TriageUntil)
		s.Text = fmt.Sprintf("The detector holds the alert until %s UTC, so a late receipt can still explain the requests.",
			clockSecond(d.TriageUntil))
		s.Short = "until " + clockSecond(d.TriageUntil)
		if checkingJobSource(rec, d) {
			s.Until, s.Text, s.Short = nil, checkingText, "checking"
		}
	case cases.TriageReleased:
		s.State = LiveStepDone
		s.Text = fmt.Sprintf("%s to %s UTC, then released. %s", held, clockSecond(d.TriageDecidedAt), cases.TriageText(d.TriageReason))
		s.Short = "released"
	case cases.TriageDropped:
		s.State = LiveStepDone
		s.Text = fmt.Sprintf("%s to %s UTC, then dropped. %s", held, clockSecond(d.TriageDecidedAt), cases.TriageText(d.TriageReason))
		s.Short = "dropped"
		if explainedDrop(d) {
			s.Tone = toneExplained
		}
	}
	return s
}

// explainedDrop reports a page that the triage hold dropped because
// approved, signed work accounts for every request.
func explainedDrop(d cases.Delivery) bool {
	switch d.TriageReason {
	case cases.TriageExplained, cases.TriageRuleExplained, cases.TriageRecheckExplained:
		return d.TriageHold == cases.TriageDropped
	}
	return false
}

// checkingJobSource reports a page under the triage hold before any
// scheduler check of the case is on record. Until then the detector does not
// know whether a job source is connected. Without one, the page leaves the
// hold at once, so the views show no deadline yet. A check without an
// answer ends this state too, because the page then waits for later checks.
func checkingJobSource(rec cases.CaseRecord, d cases.Delivery) bool {
	return d.TriageHold == cases.TriageHeld && rec.DetectionCheck == nil && rec.DecisionCheck == nil
}

// checkingText says what the detector does with a page while checkingJobSource
// holds.
const checkingText = "The detector checks whether job history is connected. Without it, the alert goes out at once."

func investigatorStep(rec cases.CaseRecord, li LiveInvestigator) LiveStep {
	s := liveStep("investigator", li.Text, "")
	if len(rec.Jobs) == 0 {
		s.Short = "none"
		return s
	}
	j := rec.Jobs[len(rec.Jobs)-1]
	claimed, wasClaimed := time.Time{}, false
	for _, a := range rec.Audit {
		if a.Action == cases.AuditJobClaimed && !a.At.Before(j.CreatedAt) {
			claimed, wasClaimed = a.At, true
			break
		}
	}
	woken := ""
	if wasClaimed {
		woken = fmt.Sprintf("Woken at %s UTC. ", clockSecond(claimed))
	}
	switch li.State {
	case LiveJobQueued:
		s.State, s.At, s.Short = LiveStepActive, optionalTime(j.CreatedAt), "starting"
	case LiveJobRunning:
		s.State, s.At, s.Short = LiveStepActive, li.Since, "working"
		s.Text = woken + "Waiting for its answer."
		if jobStarting(li) {
			s.Short, s.Text = "starting", li.Text
		}
	case LiveJobWaiting:
		s.State, s.At, s.Short = LiveStepActive, li.Since, "next attempt due"
		s.Text = woken + li.Text
	case LiveJobDone:
		s.At = li.Since
		switch cases.Verification(li.Verification) {
		case cases.Verified:
			s.State, s.Short = LiveStepDone, "answer verified"
			s.Text = woken + "The detector checked the answer against the evidence and verified it."
		case cases.Rejected:
			s.State, s.Tone, s.Short = LiveStepFailed, toneGap, "answer rejected"
			s.Text = woken + "The detector rejected the answer and shows the deterministic report instead."
		case cases.Unverified:
			s.State, s.Tone, s.Short = LiveStepFailed, toneGap, "answer unchecked"
			s.Text = woken + "The detector could not check the answer against the evidence."
		default:
			s.State, s.Tone, s.Short = LiveStepFailed, toneGap, "no answer"
			if d, ok := firstPage(rec.Deliveries); ok && explainedDrop(d) && j.Result == nil {
				s.State, s.Tone, s.Short = LiveStepDone, "plain", "not needed"
			}
		}
	case LiveJobFailed:
		s.State, s.Tone, s.Short = LiveStepFailed, toneGap, "failed"
	case LiveJobCancelled:
		s.State, s.Short = LiveStepFailed, "cancelled"
	}
	return s
}

func evidenceStep(li LiveInvestigator) LiveStep {
	s := liveStep("evidence", "No queries yet.", "none yet")
	n := len(li.Queries)
	running := li.State == LiveJobQueued || li.State == LiveJobRunning || li.State == LiveJobWaiting
	switch {
	case li.State == LiveJobNone:
		s.Text, s.Short = "No investigation runs for this case.", "none"
		return s
	case n == 0 && li.EvidenceError != "":
		s.State, s.Tone, s.Text, s.Short = LiveStepFailed, toneGap, li.EvidenceError, "not known"
		return s
	case n == 0 && running:
		return s
	case n == 0:
		s.State, s.Text, s.Short = LiveStepDone, "The investigator made no evidence query.", "none"
		return s
	}
	last := li.Queries[n-1]
	s.At = optionalTime(last.At)
	s.State = LiveStepDone
	if running {
		s.State = LiveStepActive
	}
	queries := "1 query"
	if n > 1 {
		queries = fmt.Sprintf("%d queries", n)
	}
	label := last.Label
	if label == "" {
		label = last.Tool
	}
	s.Text, s.Short = fmt.Sprintf("%s. The latest: %s.", queries, label), queries
	if li.EvidenceError != "" {
		s.Tone = toneGap
		s.Text += " " + li.EvidenceError
	}
	return s
}

func checkStep(c *LiveCheck, li LiveInvestigator) LiveStep {
	s := liveStep("check", "The detector checks the case's requests against signed scheduler receipts.", "not yet")
	if c == nil {
		return s
	}
	s.At = optionalTime(c.CheckedAt)
	if c.NotConnected {
		s.State, s.Tone, s.Short = LiveStepDone, toneGap, "not connected"
		s.Text = "No job history is connected, so no request can be checked against approved jobs. " + report.ApprovalUnknown
		return s
	}
	if !c.Answered {
		s.State, s.Tone, s.Text, s.Short = LiveStepFailed, toneGap, c.Text, "no answer"
		return s
	}
	s.State, s.Tone = LiveStepDone, toneExplained
	s.Short = "all explained"
	if c.Unexplained > 0 {
		s.Tone, s.Short = toneUnexplained, thousands(c.Unexplained)+" unexplained"
	}
	s.Text = matchedText(c.Matched) + " " + unexplainedText(c.Unexplained)
	if c.Unchecked > 0 {
		s.Text += fmt.Sprintf(" The detector could not check %s of them by request ID.", thousands(c.Unchecked))
	}
	// The check at detection runs first. The fixed rule checks again once
	// the investigation ends, until the deadline.
	if c.Stage == string(cases.StageDetection) && (li.State == LiveJobQueued || li.State == LiveJobRunning || li.State == LiveJobWaiting) {
		s.State = LiveStepActive
		s.Text = "At detection: " + s.Text + " The detector checks again after the investigation."
	}
	return s
}

func pageStep(rec cases.CaseRecord, d cases.Delivery, ok bool) LiveStep {
	s := liveStep("page", "No alert is queued.", "none")
	if !ok {
		return s
	}
	key := d.Key()
	switch {
	case checkingJobSource(rec, d):
		s.Text, s.Short = "Waits until the detector knows whether job history is connected.", "held"
	case d.TriageHold == cases.TriageHeld:
		s.Text, s.Short = "Goes out at the deadline, unless a late receipt explains every request.", "held"
	case d.TriageHold == cases.TriageDropped:
		s.State, s.Label, s.At = LiveStepDone, "Alert not sent", optionalTime(d.TriageDecidedAt)
		s.Text, s.Short = "Not sent. "+cases.TriageText(d.TriageReason), "not sent"
		if explainedDrop(d) {
			s.Tone, s.Short = toneExplained, "explained"
			s.Text = "Not sent. The detector's check found approved, signed work for every request."
		}
	case d.Status == cases.DeliveryAccepted:
		at, _ := auditTime(rec, cases.AuditDeliveryResult, key, "accepted", true)
		s.State, s.Tone, s.Label, s.At = LiveStepDone, toneHealthy, "Alert accepted", optionalTime(at)
		s.Text, s.Short = "Sent. The notifier's provider accepted the alert.", "at "+clockSecond(at)
	case d.Status == cases.DeliveryFailed:
		at, _ := auditTime(rec, cases.AuditDeliveryResult, key, "", true)
		s.State, s.Tone, s.Label, s.At = LiveStepFailed, toneUnexplained, "Alert failed", optionalTime(at)
		s.Text, s.Short = fmt.Sprintf("Failed after %d attempts. No person got this alert.", d.Attempts), "failed"
		if d.MayHaveArrived() {
			s.Label, s.Text, s.Short = "Alert unconfirmed", unconfirmedPage, "unconfirmed"
		}
	default:
		at := d.TriageDecidedAt
		if at.IsZero() {
			at, _ = auditTime(rec, cases.AuditPageQueued, key, "", false)
		}
		s.State, s.Label, s.At = LiveStepActive, "Alert sent", optionalTime(at)
		s.Text, s.Short = "Released. The notifier is sending the alert.", "sending"
	}
	return s
}

// resolutionStep is the last step. contained marks a case with an
// approved containment: an operator acted on it, so the step does not say
// that no operator has acknowledged it.
func resolutionStep(inc cases.Incident, contained bool) LiveStep {
	s := liveStep("resolution", "Open. No operator has acknowledged the case.", "open")
	if contained {
		s.Text = "Open. The case stays open for review after the approved containment."
	}
	switch {
	case !inc.ResolvedAt.IsZero():
		s.State, s.At, s.Short = LiveStepDone, optionalTime(inc.ResolvedAt), "by "+inc.ResolvedBy
		s.Text = fmt.Sprintf("By %s: %s", inc.ResolvedBy, inc.Resolution)
	case !inc.AcknowledgedAt.IsZero():
		s.State, s.Label, s.At, s.Short = LiveStepActive, "Acknowledged", optionalTime(inc.AcknowledgedAt), "by "+inc.AcknowledgedBy
		s.Text = fmt.Sprintf("By %s. The case stays open until someone resolves it.", inc.AcknowledgedBy)
	}
	return s
}
