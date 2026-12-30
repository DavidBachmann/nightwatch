package ocsf

import (
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// schemaVersion is the OCSF schema version of the event.
const schemaVersion = "1.10.0"

const (
	classUID     = 2005
	className    = "Incident Finding"
	categoryUID  = 2
	categoryName = "Findings"
)

// enum is an OCSF enum value with its caption.
type enum struct {
	id      int
	caption string
}

var (
	activityCreate = enum{1, "Create"}
	activityUpdate = enum{2, "Update"}
	activityClose  = enum{3, "Close"}

	statusNew        = enum{1, "New"}
	statusInProgress = enum{2, "In Progress"}
	statusResolved   = enum{4, "Resolved"}

	severityUnknown = enum{0, "Unknown"}

	// ruleAnalytic is the analytic type_id 1, Rule: the detect rules are
	// fixed thresholds.
	ruleAnalytic = enum{1, "Rule"}
)

var severities = map[detect.Severity]enum{
	detect.Critical: {5, "Critical"},
	detect.Moderate: {3, "Medium"},
}

var confidences = map[report.Level]enum{
	report.LevelHigh:   {3, "High"},
	report.LevelMedium: {2, "Medium"},
	report.LevelLow:    {1, "Low"},
}

// verdicts follow the rule that no assessment claims confirmed theft, so
// suspected misuse is Suspicious and never True Positive.
var verdicts = map[report.Assessment]enum{
	report.AssessmentSuspectedMisuse:      {4, "Suspicious"},
	report.AssessmentAttributed:           {5, "Benign"},
	report.AssessmentInsufficientEvidence: {7, "Insufficient Data"},
	report.AssessmentNoIssueObserved:      {5, "Benign"},
}

// operators is the assignee group of every case. OCSF requires an assignee
// or an assignee group, and the event carries no operator names.
const operators = "Nightwatch operators"

// IncidentFinding is an OCSF Incident Finding event. Times are milliseconds
// since the Unix epoch.
type IncidentFinding struct {
	ClassUID        int           `json:"class_uid"`
	ClassName       string        `json:"class_name"`
	CategoryUID     int           `json:"category_uid"`
	CategoryName    string        `json:"category_name"`
	ActivityID      int           `json:"activity_id"`
	ActivityName    string        `json:"activity_name"`
	TypeUID         int           `json:"type_uid"`
	TypeName        string        `json:"type_name"`
	Time            int64         `json:"time"`
	StartTime       int64         `json:"start_time,omitempty"`
	EndTime         int64         `json:"end_time,omitempty"`
	ResolvedTime    int64         `json:"resolved_time,omitempty"`
	SeverityID      int           `json:"severity_id"`
	Severity        string        `json:"severity"`
	StatusID        int           `json:"status_id"`
	Status          string        `json:"status"`
	StatusCode      string        `json:"status_code,omitempty"`
	ConfidenceID    int           `json:"confidence_id,omitempty"`
	Confidence      string        `json:"confidence,omitempty"`
	VerdictID       int           `json:"verdict_id,omitempty"`
	Verdict         string        `json:"verdict,omitempty"`
	Message         string        `json:"message,omitempty"`
	Desc            string        `json:"desc,omitempty"`
	AssigneeGroup   Group         `json:"assignee_group"`
	FindingInfoList []FindingInfo `json:"finding_info_list"`
	Metadata        Metadata      `json:"metadata"`
	Unmapped        *Unmapped     `json:"unmapped,omitempty"`
}

// Group is an OCSF group.
type Group struct {
	Name string `json:"name"`
}

// FindingInfo is an OCSF finding_info object.
type FindingInfo struct {
	UID           string         `json:"uid"`
	Title         string         `json:"title,omitempty"`
	CreatedTime   int64          `json:"created_time,omitempty"`
	Analytic      *Analytic      `json:"analytic,omitempty"`
	Attacks       []Attack       `json:"attacks,omitempty"`
	RelatedEvents []RelatedEvent `json:"related_events,omitempty"`
}

// Analytic is an OCSF analytic object.
type Analytic struct {
	Name   string `json:"name"`
	TypeID int    `json:"type_id"`
	Type   string `json:"type"`
}

// Attack is an OCSF attack object.
type Attack struct {
	Technique    *Technique `json:"technique,omitempty"`
	SubTechnique *Technique `json:"sub_technique,omitempty"`
}

// Technique is an OCSF technique or sub_technique object.
type Technique struct {
	UID  string `json:"uid"`
	Name string `json:"name,omitempty"`
}

// RelatedEvent is an OCSF related_event object. It names one evidence row.
type RelatedEvent struct {
	UID         string `json:"uid"`
	Title       string `json:"title,omitempty"`
	CreatedTime int64  `json:"created_time,omitempty"`
}

// Metadata is an OCSF metadata object.
type Metadata struct {
	Version string  `json:"version"`
	Product Product `json:"product"`
}

// Product is an OCSF product object.
type Product struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// Unmapped holds Nightwatch fields that have no OCSF attribute. The
// references name the integration and credential, so a SIEM can tell which
// credential a case is about; they are opaque names that operators already
// see, not secrets.
type Unmapped struct {
	Service           string          `json:"service,omitempty"`
	Environment       string          `json:"environment,omitempty"`
	IntegrationRef    string          `json:"integration_ref,omitempty"`
	CredentialRef     string          `json:"credential_ref,omitempty"`
	Verification      string          `json:"verification,omitempty"`
	ConfidenceReasons []string        `json:"confidence_reasons,omitempty"`
	RecommendedAction *Recommendation `json:"recommended_action,omitempty"`
}

// Recommendation is the recommended action of a verified report.
type Recommendation struct {
	Type      string `json:"type"`
	Rationale string `json:"rationale,omitempty"`
	Impact    string `json:"impact,omitempty"`
}

// FromCase returns the case as an OCSF Incident Finding. version is the
// Nightwatch version that the event names as its product version.
func FromCase(v detector.CaseView, version string) IncidentFinding {
	activity, status := lifecycle(v)
	severity, ok := severities[detect.Severity(v.Severity)]
	if !ok {
		severity = severityUnknown
	}
	e := IncidentFinding{
		ClassUID:      classUID,
		ClassName:     className,
		CategoryUID:   categoryUID,
		CategoryName:  categoryName,
		ActivityID:    activity.id,
		ActivityName:  activity.caption,
		TypeUID:       classUID*100 + activity.id,
		TypeName:      className + ": " + activity.caption,
		Time:          millis(eventTime(v, activity)),
		StartTime:     millis(v.FirstSeen),
		EndTime:       millis(v.LastSeen),
		SeverityID:    severity.id,
		Severity:      severity.caption,
		StatusID:      status.id,
		Status:        status.caption,
		StatusCode:    v.State,
		Message:       v.Title,
		AssigneeGroup: Group{Name: operators},
		Metadata:      Metadata{Version: schemaVersion, Product: Product{Name: "Nightwatch", Version: version}},
	}
	if v.Resolved != nil {
		e.ResolvedTime = millis(v.Resolved.At)
	}

	info := FindingInfo{UID: v.CaseID, Title: v.Title, CreatedTime: millis(v.OpenedAt)}
	if v.Signal != "" {
		info.Analytic = &Analytic{Name: v.Signal, TypeID: ruleAnalytic.id, Type: ruleAnalytic.caption}
	}
	for _, t := range v.Techniques {
		info.Attacks = append(info.Attacks, attack(t))
	}
	for _, ev := range v.Evidence {
		info.RelatedEvents = append(info.RelatedEvents, RelatedEvent{UID: ev.EvidenceID, Title: ev.Label, CreatedTime: millis(ev.CollectedAt)})
	}
	e.FindingInfoList = []FindingInfo{info}

	// A rejected answer leaves the deterministic report on view, so its
	// assessment and confidence are code-set. An unverified answer has
	// neither.
	u := Unmapped{
		Service: v.Service, Environment: v.Environment, IntegrationRef: v.IntegrationRef, CredentialRef: v.CredentialRef,
		Verification: v.Verification,
	}
	if v.Verification == string(cases.Verified) || v.Verification == string(cases.Rejected) {
		if c, ok := confidences[report.Level(v.Confidence)]; ok {
			e.ConfidenceID, e.Confidence = c.id, c.caption
			u.ConfidenceReasons = v.ConfidenceReasons
		}
		if vd, ok := verdicts[report.Assessment(v.Assessment)]; ok {
			e.VerdictID, e.Verdict = vd.id, vd.caption
		}
	}
	if r := v.Report; r != nil && v.Verification == string(cases.Verified) {
		e.Desc = r.Summary
		u.RecommendedAction = &Recommendation{
			Type: string(r.RecommendedAction.Type), Rationale: r.RecommendedAction.Rationale, Impact: r.RecommendedAction.Impact,
		}
	}
	e.Unmapped = &u
	return e
}

// lifecycle maps the case to the OCSF activity and status. OCSF calls an
// incident New until someone is assigned to it, and Nightwatch has an
// operator only once one acknowledges the case.
func lifecycle(v detector.CaseView) (activity, status enum) {
	state := cases.State(v.State)
	switch {
	case state == cases.StateResolved:
		return activityClose, statusResolved
	case v.Acknowledged != nil:
		return activityUpdate, statusInProgress
	case state == cases.StateTriaging || state == cases.StateInvestigating:
		return activityCreate, statusNew
	}
	return activityUpdate, statusNew
}

// eventTime is when the case was opened, last changed or closed, as the
// activity requires. The view holds no change time, so an update takes the
// latest time the view records.
func eventTime(v detector.CaseView, activity enum) time.Time {
	switch {
	case activity == activityCreate:
		return v.OpenedAt
	case activity == activityClose && v.Resolved != nil:
		return v.Resolved.At
	}
	latest := v.OpenedAt
	if a := v.Acknowledged; a != nil && a.At.After(latest) {
		latest = a.At
	}
	for _, t := range v.Timeline {
		if t.At.After(latest) {
			latest = t.At
		}
	}
	return latest
}

// attack splits an ATT&CK sub-technique, such as T1550.001 "Use Alternate
// Authentication Material: Application Access Token", into its parent
// technique and the sub-technique, as OCSF wants them.
func attack(t detect.Technique) Attack {
	parent, _, sub := strings.Cut(t.ID, ".")
	if !sub {
		return Attack{Technique: &Technique{UID: t.ID, Name: t.Name}}
	}
	a := Attack{Technique: &Technique{UID: parent}, SubTechnique: &Technique{UID: t.ID, Name: t.Name}}
	if parentName, subName, ok := strings.Cut(t.Name, ": "); ok {
		a.Technique.Name, a.SubTechnique.Name = parentName, subName
	}
	return a
}

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}
