package ocsf

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

const testVersion = "v1.4.0"

func at(hhmmss string) time.Time {
	t, err := time.Parse(time.DateTime, "2026-12-27 "+hhmmss)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func evidenceRow(id, label, collected string) detector.EvidenceView {
	return detector.EvidenceView{
		EvidenceID: id, Kind: "tool", Label: label, Status: "ok", Coverage: "complete", CollectedAt: at(collected),
		Strict:   json.RawMessage(`{"matched_requests": 12, "unmatched_requests": 847}`),
		Operator: json.RawMessage(`{"owner": "data-team@example.test", "approved_by": "ops-lead@example.test"}`),
	}
}

// resolvedAttack is the demo attack after a verified report, an
// acknowledgement and a resolution.
func resolvedAttack() detector.CaseView {
	return detector.CaseView{
		CaseID: "NW-42", Title: "Suspected integration credential misuse", State: "resolved", StatusLabel: "RESOLVED",
		Severity: "critical", Signal: string(detect.ReadSurge), Service: "analytics", Environment: "demo",
		IntegrationRef: "analytics-sync", CredentialRef: "cred-17",
		FirstSeen: at("03:41:00"), LastSeen: at("03:41:00"), OpenedAt: at("03:42:10"),
		Assessment: string(report.AssessmentSuspectedMisuse), Confidence: string(report.LevelHigh),
		ConfidenceReasons: []string{
			"Scheduler coverage is complete.", "The evidence counts match the signal.",
			"No approved job accounts for the requests above the baseline.", "Every supporting check answered.",
		},
		Techniques:   detect.ReadSurge.Techniques(),
		Impact:       "Pausing the connection will delay analytics updates.",
		NextStep:     "None. The case is resolved.",
		Verification: "verified",
		Problems:     []string{},
		Acknowledged: &detector.OperatorAction{By: "dana", At: at("03:45:00")},
		Resolved:     &detector.OperatorAction{By: "dana", At: at("04:20:00"), Reason: "Rotated cred-17 with the integration owner."},
		Report: &report.Report{
			Assessment: report.AssessmentSuspectedMisuse,
			Summary: "No approved job accounts for 847 of 859 requests through analytics-sync, and scheduler coverage is complete. " +
				"The evidence cannot identify the caller.",
			Observations: []report.Observation{
				{Text: "Signed job receipts account for 12 requests, and 847 requests match no approved job.", Evidence: []string{"E5"}},
			},
			Hypotheses: []report.Hypothesis{{
				Text: "Someone outside the approved jobs used the credential.", Status: report.HypothesisSupported, Evidence: []string{"E5"},
				WouldDistinguish: "Provider access logs that identify the client behind the unmatched requests.",
			}},
			Unknowns: []string{"Who sent the requests."},
			RecommendedAction: report.Action{
				Type: report.ActionReviewSuspension, Rationale: "847 requests match no approved job while coverage is complete.",
				Impact: "Pausing the connection will delay analytics updates.", Evidence: []string{"E5", "E6"},
			},
			Attribution: report.Attribution{MatchedRequests: 12, UnmatchedRequests: 847, Coverage: report.CoverageComplete},
			Source:      report.SourceModel,
		},
		Timeline: []detector.TimelineEntry{
			{At: at("03:42:10"), Source: "Detector", Text: "Opened the case: critical integration_read_surge."},
			{At: at("03:42:12"), Source: "Notifier", Text: "Page 1: accepted by slack."},
			{At: at("03:43:06"), Source: "analytics-sync", Text: "analytics-sync made 859 requests in the signal window against a baseline of 12.", EvidenceID: "E1", Status: "ok"},
			{At: at("03:43:20"), Source: "Investigator", Text: "Job attempt 1 answered reported; the detector's check: verified."},
			{At: at("03:45:00"), Source: "dana", Text: "Acknowledged the case."},
			{At: at("04:20:00"), Source: "dana", Text: "Resolved the case: Rotated cred-17 with the integration owner."},
			{At: at("04:20:05"), Source: "Notifier", Text: "Case file export: accepted."},
		},
		Evidence: []detector.EvidenceView{
			{EvidenceID: "E1", Kind: "signal", Label: "Signal", Status: "ok", Coverage: "complete", CollectedAt: at("03:43:06"),
				Strict: json.RawMessage(`{"observed_requests": 859}`), Operator: json.RawMessage(`{"received_at": "2026-12-27T03:42:10Z"}`)},
			evidenceRow("E2", "Identity audit", "03:43:07"),
			evidenceRow("E3", "Activity", "03:43:08"),
			evidenceRow("E4", "Deployment history", "03:43:09"),
			evidenceRow("E5", "Scheduler", "03:43:10"),
			evidenceRow("E6", "Access ledger", "03:43:11"),
			evidenceRow("E7", "Provider notice", "03:43:12"),
		},
		Gaps:     []string{},
		Unknowns: []string{"Who sent the requests."},
	}
}

// openCase is a moderate case that the Guard is still triaging, with no
// answer yet.
func openCase() detector.CaseView {
	return detector.CaseView{
		CaseID: "NW-43", Title: "Unusual integration activity", State: "triaging", StatusLabel: "TRIAGING",
		Severity: "moderate", Signal: string(detect.UnusualActivity), Service: "analytics", Environment: "demo",
		IntegrationRef: "analytics-sync", CredentialRef: "cred-17",
		FirstSeen: at("05:10:00"), LastSeen: at("05:12:00"), OpenedAt: at("05:11:08"),
		Techniques:        detect.UnusualActivity.Techniques(),
		ConfidenceReasons: []string{},
		NextStep:          "Wait for the investigation. The evidence so far is below.",
		Problems:          []string{},
		Timeline: []detector.TimelineEntry{
			{At: at("05:11:08"), Source: "Detector", Text: "Opened the case: moderate unusual_integration_activity."},
			{At: at("05:11:08"), Source: "Detector", Text: "Queued the triage job."},
			{At: at("05:11:09"), Source: "analytics-sync", Text: "The detector registered the signal.", EvidenceID: "E1", Status: "ok"},
			{At: at("05:13:08"), Source: "Detector", Text: "Updated the case: window 2026-12-27T05:12:00Z fired, version 2."},
		},
		Evidence: []detector.EvidenceView{
			{EvidenceID: "E1", Kind: "signal", Label: "Signal", Status: "ok", Coverage: "complete", CollectedAt: at("05:11:09"),
				Strict: json.RawMessage(`{"observed_requests": 41}`), Operator: json.RawMessage(`{}`)},
		},
	}
}

func marshal(t *testing.T, v detector.CaseView) []byte {
	t.Helper()
	b, err := json.MarshalIndent(FromCase(v, testVersion), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestGolden(t *testing.T) {
	for _, tt := range []struct {
		file string
		view detector.CaseView
	}{
		{"resolved_attack.json", resolvedAttack()},
		{"open_case.json", openCase()},
	} {
		t.Run(tt.file, func(t *testing.T) {
			got := marshal(t, tt.view)
			path := filepath.Join("testdata", tt.file)
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v; run go test -run %s -update to create it", err, t.Name())
			}
			if string(got) != string(want) {
				t.Errorf("%s differs from the golden file; run with -update after checking the change.\ngot:\n%s", tt.file, got)
			}
		})
	}
}

// objectRule holds what OCSF 1.10.0 requires of one object in the event:
// required attributes, and sets of attributes of which at least one must be
// present. Sources: https://schema.ocsf.io/1.10.0/classes/incident_finding
// with no profiles, and the object pages it links to.
type objectRule struct {
	required   []string
	atLeastOne [][]string
}

// schemaRules key each rule by its path in the event; "[]" marks an array.
var schemaRules = map[string]objectRule{
	"": {
		required: []string{
			"activity_id", "category_uid", "class_uid", "finding_info_list", "metadata",
			"severity_id", "status_id", "time", "type_uid",
		},
		atLeastOne: [][]string{{"assignee", "assignee_group"}},
	},
	"metadata":                                    {required: []string{"product", "version"}},
	"metadata.product":                            {atLeastOne: [][]string{{"name", "uid"}}},
	"assignee_group":                              {atLeastOne: [][]string{{"name", "uid"}}},
	"finding_info_list[]":                         {required: []string{"uid"}},
	"finding_info_list[].analytic":                {required: []string{"type_id"}, atLeastOne: [][]string{{"name", "uid"}}},
	"finding_info_list[].attacks[]":               {atLeastOne: [][]string{{"tactic", "technique", "sub_technique"}}},
	"finding_info_list[].attacks[].technique":     {atLeastOne: [][]string{{"name", "uid"}}},
	"finding_info_list[].attacks[].sub_technique": {atLeastOne: [][]string{{"name", "uid"}}},
	"finding_info_list[].related_events[]":        {required: []string{"uid"}},
}

// objectsAt returns the objects at path in the decoded event. A missing
// optional object yields none.
func objectsAt(node any, path string) []map[string]any {
	if path == "" {
		if m, ok := node.(map[string]any); ok {
			return []map[string]any{m}
		}
		return nil
	}
	head, rest, _ := strings.Cut(path, ".")
	name, isArray := strings.CutSuffix(head, "[]")
	m, ok := node.(map[string]any)
	if !ok {
		return nil
	}
	child, ok := m[name]
	if !ok {
		return nil
	}
	if !isArray {
		return objectsAt(child, rest)
	}
	var out []map[string]any
	items, _ := child.([]any)
	for _, item := range items {
		out = append(out, objectsAt(item, rest)...)
	}
	return out
}

func TestRequiredAttributes(t *testing.T) {
	views := map[string]detector.CaseView{"resolved attack": resolvedAttack(), "open case": openCase()}
	checked := map[string]int{}
	for name, v := range views {
		var event map[string]any
		if err := json.Unmarshal(marshal(t, v), &event); err != nil {
			t.Fatal(err)
		}
		for path, rule := range schemaRules {
			for _, obj := range objectsAt(event, path) {
				checked[path]++
				for _, attr := range rule.required {
					if _, ok := obj[attr]; !ok {
						t.Errorf("%s: %q lacks the required attribute %s", name, path, attr)
					}
				}
				for _, set := range rule.atLeastOne {
					if !hasAny(obj, set) {
						t.Errorf("%s: %q has none of %v", name, path, set)
					}
				}
			}
		}
		if event["class_uid"] != float64(2005) || event["category_uid"] != float64(2) {
			t.Errorf("%s: class_uid %v, category_uid %v; want 2005 and 2", name, event["class_uid"], event["category_uid"])
		}
		if want := 2005*100 + event["activity_id"].(float64); event["type_uid"] != want {
			t.Errorf("%s: type_uid %v, want class_uid * 100 + activity_id = %v", name, event["type_uid"], want)
		}
		if got := event["metadata"].(map[string]any)["version"]; got != "1.10.0" {
			t.Errorf("%s: metadata.version = %v, want 1.10.0", name, got)
		}
	}
	for path := range schemaRules {
		if checked[path] == 0 {
			t.Errorf("no event has an object at %q, so its rule never ran", path)
		}
	}
}

func hasAny(obj map[string]any, attrs []string) bool {
	for _, a := range attrs {
		if _, ok := obj[a]; ok {
			return true
		}
	}
	return false
}

// An answer that the detector could not check adds no report text and no
// verdict or confidence. A rejected answer adds no report text either, but
// keeps the code-set verdict and confidence of the deterministic report.
func TestUncheckedAnswerAddsNoReportText(t *testing.T) {
	for _, tt := range []struct {
		verification string
		codeSet      bool
	}{{"unverified", false}, {"rejected", true}} {
		t.Run(tt.verification, func(t *testing.T) {
			v := resolvedAttack()
			v.State, v.StatusLabel, v.Resolved, v.Acknowledged = "needs_human", "HUMAN REVIEW", nil, nil
			v.Verification = tt.verification
			out := string(marshal(t, v))

			r := v.Report
			for _, text := range []string{
				r.Summary, r.RecommendedAction.Rationale, r.RecommendedAction.Impact, string(r.RecommendedAction.Type),
				r.Observations[0].Text, r.Hypotheses[0].Text, r.Unknowns[0], `"desc"`, `"recommended_action"`,
			} {
				if strings.Contains(out, text) {
					t.Errorf("the event holds %q from the %s answer:\n%s", text, tt.verification, out)
				}
			}
			for _, field := range []string{`"verdict_id"`, `"confidence_id"`, `"confidence_reasons"`} {
				if strings.Contains(out, field) != tt.codeSet {
					t.Errorf("the event has %s: %v, want %v:\n%s", field, !tt.codeSet, tt.codeSet, out)
				}
			}
			if !strings.Contains(out, `"verification": "`+tt.verification+`"`) {
				t.Errorf("the event does not record the %s check:\n%s", tt.verification, out)
			}
		})
	}
}

// The event holds no evidence data, operator names, resolution reason or
// report text beyond the summary and the recommendation.
func TestNoPrivateText(t *testing.T) {
	v := resolvedAttack()
	out := string(marshal(t, v))
	for _, text := range []string{
		"data-team@example.test", "ops-lead@example.test", "observed_requests", "dana", v.Resolved.Reason,
		v.Report.Observations[0].Text, v.Report.Hypotheses[0].Text, v.Report.Unknowns[0], "Page 1",
	} {
		if strings.Contains(out, text) {
			t.Errorf("the event holds %q:\n%s", text, out)
		}
	}
}

func TestLifecycle(t *testing.T) {
	ack := &detector.OperatorAction{By: "dana", At: at("03:45:00")}
	for _, tt := range []struct {
		state            string
		acknowledged     *detector.OperatorAction
		activity, status enum
		time             time.Time
	}{
		{"investigating", nil, activityCreate, statusNew, at("03:42:10")},
		{"triaging", nil, activityCreate, statusNew, at("03:42:10")},
		{"investigating", ack, activityUpdate, statusInProgress, at("04:20:05")},
		{"needs_human", nil, activityUpdate, statusNew, at("04:20:05")},
		{"reported", ack, activityUpdate, statusInProgress, at("04:20:05")},
		{"resolved", ack, activityClose, statusResolved, at("04:20:00")},
	} {
		v := resolvedAttack()
		v.State, v.Acknowledged = tt.state, tt.acknowledged
		if tt.state != "resolved" {
			v.Resolved = nil
		}
		e := FromCase(v, testVersion)
		if e.ActivityID != tt.activity.id || e.StatusID != tt.status.id || e.Time != tt.time.UnixMilli() {
			t.Errorf("%s, acknowledged %t: activity %d, status %d, time %d; want %d, %d, %d", tt.state, tt.acknowledged != nil,
				e.ActivityID, e.StatusID, e.Time, tt.activity.id, tt.status.id, tt.time.UnixMilli())
		}
	}
}
