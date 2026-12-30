package investigator

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The vendor key's minute: 22 reads of 20 records beside 49 single-record
// reads from second 20 to second 29. The minute before holds 12 reads of 20
// records.
const (
	vendorRegular = 22
	vendorBurst   = 49
	vendorTotal   = vendorRegular + vendorBurst
)

// noJobSource answers every match_jobs call as an evidence service without
// a job source does. The call still reaches the service first, so the
// ledger keeps its row and its evidence ID.
type noJobSource struct{}

func (noJobSource) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil || r.URL.Path != "/v1/tools/"+toolMatchJobs {
		return resp, err
	}
	defer resp.Body.Close()
	var env client.Envelope
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(client.Envelope{Status: "missing", EvidenceID: env.EvidenceID, CollectedAt: env.CollectedAt,
		Coverage: "none", Data: json.RawMessage(`{}`), ErrorCode: "job_source_not_connected",
		Gaps: []client.Gap{{Code: "job_source_not_connected", Detail: "No job source is connected."}}})
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// seedVendor posts the vendor key's receipts and the case signal.
func (e *env) seedVendor() {
	e.t.Helper()
	var receipts []responseReceipt
	add := func(ref string, at time.Time, rows int) {
		receipts = append(receipts, responseReceipt{RequestRef: ref, CredentialRef: credentialRef, IntegrationRef: integration,
			RegionRef: "fly-iad", ObservedAt: at, Outcome: "success", RowCount: &rows})
	}
	for i := range 12 {
		add(fmt.Sprintf("before-%02d", i), e.minute.Add(-time.Minute+time.Duration(i)*5*time.Second), 20)
	}
	for i := range vendorRegular {
		add(fmt.Sprintf("during-%02d", i), e.minute.Add(time.Duration(i)*2700*time.Millisecond), 20)
	}
	for i := range vendorBurst {
		add(fmt.Sprintf("burst-%02d", i), e.minute.Add(20*time.Second+time.Duration(i)*10*time.Second/vendorBurst), 1)
	}
	add("after-00", e.minute.Add(time.Minute), 20)
	e.postEvidence("/v1/receipts", receiptToken, map[string]any{"receipts": receipts})
	ev, err := client.New(client.Config{BaseURL: e.evidence})
	if err != nil {
		e.t.Fatal(err)
	}
	id, err := ev.WithToken(detectorToken).Signal(context.Background(), caseID, e.vendorSignal())
	if err != nil || id != "E1" {
		e.t.Fatalf("signal = %q, %v", id, err)
	}
}

func (e *env) vendorSignal() client.Signal {
	return client.Signal{Code: "integration_read_surge", Service: "analytics", Environment: "demo",
		IntegrationRef: integration, CredentialRef: credentialRef, WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute),
		ObservedRequests: vendorTotal, ExpectedRequests: 12, RegionsObserved: 1, RegionsExpected: 1}
}

// vendorJob is an Expert job whose grant reaches 60 minutes back and allows
// compare_response_shape, as the detector's grant does.
func (e *env) vendorJob(jobID string) Job {
	e.t.Helper()
	job := e.job(jobID, RoleExpert)
	job.Signal.ObservedRequests, job.Signal.RegionsObserved = vendorTotal, 1
	token, err := grant.Mint([]byte(grantKey), grant.Claims{
		CaseID: caseID, Role: "investigator", Tools: append(slices.Clone(allTools), toolCompareResponseShape),
		WindowStart: e.minute.Add(-time.Hour), WindowEnd: e.minute.Add(10 * time.Minute),
		ExpiresAt: time.Now().Add(10 * time.Minute), JTI: "jti-" + jobID,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	job.Grant = token
	return job
}

// vendorSubmission describes the minute with measured numbers only. E6 is
// the compare_response_shape result of the third turn; E2 and E3 are the
// opening pair in either order.
func vendorSubmission() submission {
	return submission{
		Assessment: report.AssessmentInsufficientEvidence,
		Summary: fmt.Sprintf("The credential made %d successful reads in one minute against a usual 12. "+
			"A second pattern of %d single-record reads appeared beside %d larger reads.", vendorTotal, vendorBurst, vendorRegular),
		Observations: []report.Observation{
			{Text: fmt.Sprintf("%d reads of 1 record each arrived in 10 seconds.", vendorBurst), Evidence: []string{"E6"}},
			{Text: fmt.Sprintf("%d reads of 20 records continued, and 4 of them fell inside the new reads.", vendorRegular), Evidence: []string{"E6"}},
			{Text: "No job history is connected, so approval is unknown.", Evidence: []string{"E2", "E3"}},
		},
		Hypotheses: []report.Hypothesis{
			{Text: "A second client on the same key read records one at a time.", Status: report.HypothesisOpen, Evidence: []string{"E6"},
				WouldDistinguish: "The partner's own request log for the key."},
			{Text: "Approved work that no connected source reports made the new reads.", Status: report.HypothesisOpen,
				Evidence: []string{"E2", "E3"}, WouldDistinguish: "A job history for the credential."},
		},
		Unknowns: []string{"Who sent the single-record reads."},
		RecommendedAction: report.Action{Type: report.ActionPreserveAndEscalate, Rationale: "Approval of the new reads is unknown.",
			Impact: "A person reviews the case.", Evidence: []string{"E2", "E3", "E6"}},
		Attribution: report.Attribution{Coverage: report.CoverageNone},
	}
}

// TestInvestigatesASurgeWithoutJobHistory: match_jobs answers that no job
// source is connected. The job goes on, the model chooses the shape
// comparison, and its report states only measured numbers.
func TestInvestigatesASurgeWithoutJobHistory(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p, evidenceHTTP: &http.Client{Transport: noJobSource{}}})
	e.seedVendor()
	w := e.window()
	p.Push(toolTurn(call("c1", toolMatchJobs, w), call("c2", toolCompareActivity, w)),
		toolTurn(call("c3", toolSummarizeExposure, w), call("c4", toolCheckAdvisory, w)),
		toolTurn(call("c5", toolCompareResponseShape, w)),
		submit("s1", vendorSubmission()))

	res, raw := e.run(e.vendorJob("job-vendor"))

	if res.Status != StatusReported || res.Report == nil || res.Report.Assessment != report.AssessmentInsufficientEvidence ||
		res.Report.Source != report.SourceModel {
		t.Fatalf("result = %s", raw)
	}
	if fb := entries(res, TraceFallback); len(fb) != 0 {
		t.Errorf("fallback = %+v; a missing job source is not a failure", fb)
	}
	reqs := p.Requests()
	if reqs[0].System != expertPrompt {
		t.Error("the job did not get the expert prompt")
	}
	for _, r := range lastResults(t, reqs[1]) {
		if r.CallID == "c1" && !strings.Contains(string(r.Content), `"error_code":"job_source_not_connected"`) {
			t.Errorf("match_jobs result = %s", r.Content)
		}
	}
	shape := lastResults(t, reqs[3])
	if len(shape) != 1 || shape[0].IsError || !strings.Contains(string(shape[0].Content), `"new_responses":49`) ||
		!strings.Contains(string(shape[0].Content), `"regular_in_new_span":4`) {
		t.Errorf("shape result = %+v", shape)
	}
	want := map[string]client.Origin{
		toolMatchJobs:            modelCall(1, needRequired, PromptExpert),
		toolCompareActivity:      modelCall(1, needRequired, PromptExpert),
		toolSummarizeExposure:    modelCall(2, needRequired, PromptExpert),
		toolCheckAdvisory:        modelCall(2, needRequired, PromptExpert),
		toolCompareResponseShape: modelCall(3, needOptional, PromptExpert),
	}
	if got := origins(t, e.ledger(caseID)); !mapsEqual(got, want) {
		t.Errorf("origins = %+v, want %+v", got, want)
	}
}

// TestRejectsTheUsualCountSubtracted: 71 reads against a usual 12 do not
// make 59 unusual reads. The checker names the number, and the repaired
// report passes.
func TestRejectsTheUsualCountSubtracted(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p, evidenceHTTP: &http.Client{Transport: noJobSource{}}})
	e.seedVendor()
	w := e.window()
	wrong := vendorSubmission()
	wrong.Summary = fmt.Sprintf("The credential made %d reads against a usual 12, so %d reads were unusual.", vendorTotal, vendorTotal-12)
	p.Push(toolTurn(call("c1", toolMatchJobs, w), call("c2", toolCompareActivity, w)),
		toolTurn(call("c3", toolSummarizeExposure, w), call("c4", toolCheckAdvisory, w)),
		toolTurn(call("c5", toolCompareResponseShape, w)),
		submit("s1", wrong), submit("s2", vendorSubmission()))

	res, raw := e.run(e.vendorJob("job-subtract"))

	if res.Status != StatusReported || res.Report == nil || res.Report.Summary != vendorSubmission().Summary {
		t.Fatalf("result = %s", raw)
	}
	rejected := lastResults(t, p.Requests()[4])
	if len(rejected) != 1 || !rejected[0].IsError || !strings.Contains(string(rejected[0].Content), `"field":"summary"`) ||
		!strings.Contains(string(rejected[0].Content), fmt.Sprintf("states %d", vendorTotal-12)) {
		t.Errorf("rejection = %+v", rejected)
	}
}

func TestShapeComparisonIsTheModelsChoice(t *testing.T) {
	if r := activityRecipe(); !r.allows(toolCompareResponseShape) || !slices.Equal(r.opening, []string{toolMatchJobs, toolCompareActivity}) {
		t.Errorf("recipe = %+v", r)
	}
	// The prompt says what the comparison answers, never that the model
	// must call it.
	for _, line := range strings.Split(expertPrompt, "\n") {
		if strings.Contains(line, "Call compare_response_shape") || strings.Contains(line, "call compare_response_shape") {
			t.Errorf("the prompt prescribes the comparison: %q", line)
		}
	}
	if !strings.Contains(expertPrompt, "job_source_not_connected") {
		t.Error("the prompt does not explain a missing job source")
	}
}

func TestShapeViewKeepsTheBounds(t *testing.T) {
	groups := make([]map[string]any, 9)
	for i := range groups {
		groups[i] = map[string]any{"kind": "rows", "rows": i, "responses": 1, "per_second": make([][2]int, 200), "label": "secret"}
	}
	groups[0]["kind"] = "made-up"
	raw, _ := json.Marshal(map[string]any{
		"current": map[string]any{"groups": groups, "regular_offsets": make([]int, 300)},
		"pattern": map[string]any{"regular_in_new_span_offsets": make([]int, 300), "note": "secret"},
	})
	v, ok := dataView(toolCompareResponseShape, raw)
	if !ok {
		t.Fatal("view failed")
	}
	s := v.(shapeView)
	if len(s.Current.Groups) != maxShapeGroups || s.Current.Groups[0].Kind != "rows" || len(s.Current.Groups[0].PerSecond) != maxShapeBuckets ||
		len(s.Current.RegularOffsets) != maxShapeOffsets || len(s.Pattern.RegularInNewSpanOffsets) != maxShapeOffsets {
		t.Errorf("view = %d groups, first %q, %d buckets, %d offsets", len(s.Current.Groups), s.Current.Groups[0].Kind,
			len(s.Current.Groups[0].PerSecond), len(s.Current.RegularOffsets))
	}
	if b, _ := json.Marshal(v); strings.Contains(string(b), "secret") || strings.Contains(string(b), "made-up") {
		t.Errorf("view keeps an unknown value: %s", b)
	}
}
