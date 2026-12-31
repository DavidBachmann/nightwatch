package detector

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const (
	accessCaseID        = "NW-50"
	otherCaseID         = "NW-51"
	accessCredential    = "cred-thumb"
	accessDetectorToken = "evidence-detector-token-0123456789"
	accessGatewayToken  = "evidence-gateway-token-0123456789"
	accessSchedToken    = "evidence-scheduler-token-0123456789"
	accessReceiptToken  = "evidence-receipt-token-0123456789"
)

var accessSchedulerKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))

// listenWriter passes the listen address from the evidence service's log
// line to a channel.
type listenWriter struct {
	once sync.Once
	addr chan string
}

var listenPattern = regexp.MustCompile(`addr=(\S+)`)

func (w *listenWriter) Write(p []byte) (int, error) {
	if m := listenPattern.FindSubmatch(p); m != nil && bytes.Contains(p, []byte("listening")) {
		w.once.Do(func() { w.addr <- string(m[1]) })
	}
	return len(p), nil
}

// accessVariant picks the thumbnail worker's evidence.
type accessVariant int

const (
	// accessLinked: the gateway attaches job 2 to the guest read, and the
	// scheduler's job record says that upload 2 created job 2.
	accessLinked accessVariant = iota
	// accessNoGatewayRecord: the gateway has no record of the guest read.
	accessNoGatewayRecord
	// accessReadMissing: the guest read is not in the evidence. A fully
	// linked thumbnail request of job 2 is, on the same credential in the
	// same minute.
	accessReadMissing
	// accessNoSources: the evidence service has no gateway and no job
	// records, only the response receipts and the signal.
	accessNoSources
	// accessNewRegion: as accessNoGatewayRecord, and the read came from a
	// region outside the credential's baseline.
	accessNewRegion
)

// accessEvidence is a real evidence service with the thumbnail worker's
// case. Its signal names the guest read: its private request ID and
// operation.
type accessEvidence struct {
	t      *testing.T
	base   string
	minute time.Time
	ev     *client.Client
}

func newAccessEvidence(t *testing.T, variant accessVariant) *accessEvidence {
	t.Helper()
	cfg := evidence.Config{
		ListenAddr:   "127.0.0.1:0",
		DatabasePath: filepath.Join(t.TempDir(), "evidence.db"),
		Credentials: []evidence.Credential{{
			CredentialRef: accessCredential, ExpectedRegions: []string{"fly-iad"}, DatasetScope: "guests.records",
		}},
		ReceiptSources: []evidence.ReceiptSource{{Name: "guest-api", TokenEnv: "RECEIPT_TOKEN", Token: accessReceiptToken}},
		Scheduler: evidence.Scheduler{TokenEnv: "SCHED_TOKEN", PublicKeyEnv: "SCHED_KEY", Token: accessSchedToken,
			PublicKey: base64.StdEncoding.EncodeToString(accessSchedulerKey.Public().(ed25519.PublicKey))},
		Installation:     "nw-demo",
		Gateway:          evidence.Gateway{TokenEnv: "GATEWAY_TOKEN", Token: accessGatewayToken},
		GrantCallBudget:  20,
		MaxGrantLifetime: evidence.Duration(time.Hour),
		DetectorTokenEnv: "DETECTOR_TOKEN",
		DetectorToken:    accessDetectorToken,
		GrantKeyEnv:      "GRANT_KEY",
		GrantKey:         string(grantKey),
	}
	if variant == accessNoSources {
		cfg.Gateway = evidence.Gateway{}
	}
	logs := &listenWriter{addr: make(chan string, 1)}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- evidence.Run(runCtx, cfg, slog.New(slog.NewTextHandler(logs, nil))) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	a := &accessEvidence{t: t, minute: time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute)}
	select {
	case addr := <-logs.addr:
		a.base = "http://" + addr
	case err := <-done:
		t.Fatalf("evidence service stopped: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("evidence service did not start")
	}
	var err error
	if a.ev, err = client.New(client.Config{BaseURL: a.base}); err != nil {
		t.Fatal(err)
	}

	var receipts, gateway []map[string]any
	region := "fly-iad"
	add := func(request, operation string, at time.Time, record string, withGateway bool) {
		receipts = append(receipts, map[string]any{
			"request_ref": request, "credential_ref": accessCredential, "integration_ref": "thumbnail-worker",
			"region_ref": region, "observed_at": at, "outcome": "success", "record_refs": []string{record},
		})
		if withGateway {
			gateway = append(gateway, a.gatewayRecord(request, "job-2", operation, at))
		}
	}
	sources := variant != accessNoSources
	add("req-upload-2", "GET /v1/uploads/{id}", a.minute.Add(-20*time.Second), "upload-rec-2", sources)
	add("req-thumb-2", "PUT /v1/uploads/{id}/thumbnail", a.minute.Add(-10*time.Second), "upload-rec-2", sources)
	switch variant {
	case accessLinked:
		add("req-guest-2", "GET /v1/guests/{id}", a.minute.Add(15*time.Second), "guest-0042", true)
	case accessNoGatewayRecord, accessNoSources:
		add("req-guest-2", "GET /v1/guests/{id}", a.minute.Add(15*time.Second), "guest-0042", false)
	case accessNewRegion:
		region = "fly-ams"
		add("req-guest-2", "GET /v1/guests/{id}", a.minute.Add(15*time.Second), "guest-0042", false)
	case accessReadMissing:
		add("req-thumb-3", "PUT /v1/uploads/{id}/thumbnail", a.minute.Add(20*time.Second), "upload-rec-2", true)
	}
	a.post("/v1/receipts", accessReceiptToken, map[string]any{"receipts": receipts})
	if sources {
		a.post("/v1/gateway/records", accessGatewayToken, map[string]any{"records": gateway})
		env, err := receipt.SignJobRecord(accessSchedulerKey, receipt.JobRecord{
			Installation: "nw-demo", Environment: "demo", Service: "guest-api", JobRef: "job-2",
			PrincipalRef: "thumbnail-worker", UploadRef: "upload-2",
			CreatedAt: a.minute.Add(-30 * time.Second), SignedAt: a.minute.Add(-29 * time.Second),
		})
		if err != nil {
			t.Fatal(err)
		}
		a.post("/v1/scheduler/jobs", accessSchedToken, env)
	}

	for _, id := range []string{accessCaseID, otherCaseID} {
		if got, err := a.ev.WithToken(accessDetectorToken).Signal(ctx, id, a.signal()); err != nil || got != "E1" {
			t.Fatalf("signal for %s = %q, %v", id, got, err)
		}
	}
	return a
}

func (a *accessEvidence) gatewayRecord(request, job, operation string, at time.Time) map[string]any {
	return map[string]any{
		"installation": "nw-demo", "environment": "demo", "service": "guest-api", "request_ref": request,
		"credential_ref": accessCredential, "principal_ref": "thumbnail-worker", "job_ref": job,
		"operation": operation, "observed_at": at,
	}
}

func (a *accessEvidence) post(path, token string, body any) {
	a.t.Helper()
	data, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, a.base+path, bytes.NewReader(data))
	if err != nil {
		a.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		a.t.Fatalf("POST %s = %d %s", path, resp.StatusCode, out)
	}
}

// signal is the signal that the detector registers. It names the guest read.
func (a *accessEvidence) signal() client.Signal {
	return client.Signal{
		Code: "new_caller", Service: "guest-api", Environment: "demo", IntegrationRef: "thumbnail-worker",
		CredentialRef: accessCredential, WindowStart: a.minute, WindowEnd: a.minute.Add(time.Minute),
		ObservedRequests: 1, ExpectedRequests: 0, RegionsObserved: 1, RegionsExpected: 1,
		RequestRef: "req-guest-2", Operation: "GET /v1/guests/{id}",
	}
}

// tool calls an evidence tool for a case, as the investigator does.
func (a *accessEvidence) tool(caseID, name string, args any) client.Envelope {
	a.t.Helper()
	token, err := grant.Mint(grantKey, grant.Claims{
		CaseID: caseID, Role: "investigator",
		Tools:       []string{report.ToolLinkRequest, report.ToolJobActivity, report.ToolCompareActivity},
		WindowStart: a.minute.Add(-time.Hour), WindowEnd: a.minute.Add(time.Minute),
		ExpiresAt: time.Now().Add(10 * time.Minute), JTI: "jti-" + caseID,
	})
	if err != nil {
		a.t.Fatal(err)
	}
	raw, _ := json.Marshal(args)
	env, err := a.ev.WithToken(token).Tool(ctx, name, caseID, raw)
	if err != nil {
		a.t.Fatal(err)
	}
	return env
}

func (a *accessEvidence) window() map[string]time.Time {
	return map[string]time.Time{"window_start": a.minute, "window_end": a.minute.Add(time.Minute)}
}

// investigate runs the recipe for the case as the investigator would: it
// follows a link with job_activity, and otherwise compares the credential's
// activity. between runs before job_activity, so a test can change the
// records. It returns a report that passes the investigator's own check on
// the envelopes it got. Another case gathers six rows first, so its
// evidence IDs run past this case's.
func (a *accessEvidence) investigate(between func()) investigator.Result {
	a.t.Helper()
	for range 5 {
		a.tool(otherCaseID, report.ToolCompareActivity, a.window())
	}
	w := a.signal()
	item := func(tool string, env client.Envelope) report.EvidenceItem {
		return report.EvidenceItem{EvidenceID: env.EvidenceID, Tool: tool, WindowStart: w.WindowStart, WindowEnd: w.WindowEnd,
			Status: env.Status, Coverage: env.Coverage, ErrorCode: env.ErrorCode, Data: env.Data}
	}
	link := a.tool(accessCaseID, report.ToolLinkRequest, a.window())
	items := []report.EvidenceItem{item(report.ToolLinkRequest, link)}
	facts := report.BuildAccessFacts(factsSignal(w, "E1"), items)
	if jobs := facts.LinkedJobRefs(); facts.FullyLinked() {
		if between != nil {
			between()
		}
		items = append(items, item(report.ToolJobActivity, a.tool(accessCaseID, report.ToolJobActivity, map[string]string{"job_ref": jobs[0]})))
		facts = report.BuildAccessFacts(factsSignal(w, "E1"), items)
	}
	if !facts.FullyLinked() {
		items = append(items, item(report.ToolCompareActivity, a.tool(accessCaseID, report.ToolCompareActivity, a.window())))
		facts = report.BuildAccessFacts(factsSignal(w, "E1"), items)
	}
	r := report.DeterministicAccess(facts)
	r.Source = report.SourceModel
	if ps := report.ValidateAccess(r, facts); ps != nil {
		a.t.Fatalf("the investigator's report fails its own check: %v", ps)
	}
	return investigator.Result{JobID: "inst.7", Status: investigator.StatusReported, AccessReport: &r}
}

func accessDetector(ev Evidence) *Detector {
	return &Detector{evidence: ev, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// check runs the detector's check. A nil ev reads the real evidence service.
func (a *accessEvidence) check(t *testing.T, ev Evidence, sig client.Signal, res investigator.Result) accessCheck {
	t.Helper()
	if ev == nil {
		ev = a.ev.WithToken(accessDetectorToken)
	}
	c, err := accessDetector(ev).checkAccessResult(ctx, accessCaseID, sig, "E1", res)
	if err != nil {
		t.Fatal(err)
	}
	if c.State != cases.StateNeedsHuman {
		t.Errorf("state = %s, want needs_human", c.State)
	}
	return c
}

// staleLink makes a report claim the link of job W1 and upload U1.
func staleLink(r *report.AccessReport) {
	r.Link.Linked, r.Link.JobRefs, r.Link.UploadRefs, r.Link.Evidence = 1, []string{"W1"}, []string{"U1"}, r.Link.Evidence[:1]
	r.Assessment, r.RecommendedAction.Type = report.AssessmentLinkedAccess, report.ActionReviewJobAccess
	r.MissingEvidence = []string{report.MissingJobActivity}
}

func TestAccessCheckAcceptsAReportThatTheEvidenceCarries(t *testing.T) {
	for variant, want := range map[accessVariant]report.Assessment{
		accessLinked:          report.AssessmentLinkedAccess,
		accessNoGatewayRecord: report.AssessmentUnlinkedAccess,
	} {
		a := newAccessEvidence(t, variant)
		c := a.check(t, nil, a.signal(), a.investigate(nil))
		if c.Verification != cases.Verified || c.Displayed == nil || c.Displayed.Source != report.SourceModel || c.Displayed.Assessment != want {
			t.Errorf("variant %d: check = %+v, want verified %s", variant, c, want)
		}
	}
}

// TestAccessCheckRejectsWhatTheEvidenceDoesNotShow changes one claim of a
// valid report at a time. The detector rejects each one and shows the
// rule-based report instead.
func TestAccessCheckRejectsWhatTheEvidenceDoesNotShow(t *testing.T) {
	tests := []struct {
		name    string
		variant accessVariant
		edit    func(r *report.AccessReport)
		field   string
	}{
		{"a link the tools do not show", accessNoGatewayRecord, staleLink, "link"},
		{"a wrong job count", accessLinked, func(r *report.AccessReport) { r.JobActivity[0].Requests = 1 }, "job_activity[0]"},
		{"an evidence ID from another case", accessLinked, func(r *report.AccessReport) {
			r.Observations[0].Evidence = []string{"E6"}
		}, "observations[0].evidence[0]"},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			a := newAccessEvidence(t, c.variant)
			res := a.investigate(nil)
			c.edit(res.AccessReport)
			check := a.check(t, nil, a.signal(), res)
			if check.Verification != cases.Rejected || !slices.Contains(check.Problems, c.field) {
				t.Errorf("check = %+v, want rejected with %s", check, c.field)
			}
			if check.Displayed == nil || check.Displayed.Source != report.SourceDeterministic {
				t.Errorf("displayed = %+v, want the rule-based report", check.Displayed)
			}
		})
	}
}

// TestAccessCheckLinksOnlyTheCaseRequest leaves the guest read out of the
// evidence and adds a fully linked thumbnail request on the same credential
// in the same minute. The evidence gives no upload, and the detector rejects a
// report that attributes the read to the thumbnail request's job.
func TestAccessCheckLinksOnlyTheCaseRequest(t *testing.T) {
	a := newAccessEvidence(t, accessReadMissing)
	res := a.investigate(nil)
	r := res.AccessReport
	if r.Link.Requests != 0 || len(r.Link.UploadRefs) != 0 || len(r.JobActivity) != 0 {
		t.Fatalf("report = %+v, want no request and no upload", r)
	}
	if c := a.check(t, nil, a.signal(), res); c.Verification != cases.Verified || c.Displayed.Assessment != report.AssessmentUnlinkedAccess {
		t.Errorf("check = %+v", c)
	}
	staleLink(r)
	r.Link.Requests = 1
	if c := a.check(t, nil, a.signal(), res); c.Verification != cases.Rejected || !slices.Contains(c.Problems, "link") {
		t.Errorf("check of the thumbnail attribution = %+v, want the link rejected", c)
	}
}

// TestAccessCheckVerifiesTheRequestAndOperation restores the guest read.
// The detector accepts the link only when the evidence row names the exact
// private request ID and operation of the detector's own signal.
func TestAccessCheckVerifiesTheRequestAndOperation(t *testing.T) {
	a := newAccessEvidence(t, accessLinked)
	res := a.investigate(nil)
	if c := a.check(t, nil, a.signal(), res); c.Verification != cases.Verified {
		t.Fatalf("check = %+v, want the link accepted", c)
	}
	for name, edit := range map[string]func(*client.Signal){
		"another request ID": func(s *client.Signal) { s.RequestRef = "req-thumb-2" },
		"another operation":  func(s *client.Signal) { s.Operation = "PUT /v1/uploads/{id}/thumbnail" },
		"no request":         func(s *client.Signal) { s.RequestRef, s.Operation = "", "" },
	} {
		sig := a.signal()
		edit(&sig)
		if c := a.check(t, nil, sig, res); c.Verification != cases.Rejected || !slices.Contains(c.Problems, "link") ||
			c.Displayed.Assessment != report.AssessmentUnlinkedAccess {
			t.Errorf("%s: check = %+v, want the link rejected", name, c)
		}
	}

	// A row whose operator projection names another request does not count
	// either, even when its strict projection is unchanged.
	swapped := tamperedEvidence{inner: a.ev.WithToken(accessDetectorToken), edit: func(rows []client.OperatorEvidence) []client.OperatorEvidence {
		for i, row := range rows {
			if row.Tool == report.ToolLinkRequest {
				rows[i].Operator = json.RawMessage(strings.ReplaceAll(string(row.Operator), `"req-guest-2"`, `"req-thumb-2"`))
			}
		}
		return rows
	}}
	if c := a.check(t, swapped, a.signal(), res); c.Verification != cases.Rejected {
		t.Errorf("check with another request in the operator projection = %+v", c)
	}
}

// editOperator returns evidence whose operator projection of tool rows is
// changed by edit. The strict projections stay as the service wrote them.
func (a *accessEvidence) editOperator(tool string, edit func(string) string) Evidence {
	return tamperedEvidence{inner: a.ev.WithToken(accessDetectorToken), edit: func(rows []client.OperatorEvidence) []client.OperatorEvidence {
		for i, row := range rows {
			if row.Tool == tool {
				rows[i].Operator = json.RawMessage(edit(string(row.Operator)))
			}
		}
		return rows
	}}
}

// TestAccessCheckAppliesTheTimeRule moves the times in the operator
// projection of a linked row past the rule's limits. The detector derives
// time_mismatch, so the row is no fact and the linked report fails.
func TestAccessCheckAppliesTheTimeRule(t *testing.T) {
	a := newAccessEvidence(t, accessLinked)
	res := a.investigate(nil)
	stamp := func(t time.Time) string { return `"` + t.UTC().Format(time.RFC3339Nano) + `"` }
	read := a.minute.Add(15 * time.Second)
	for name, edit := range map[string]func(string) string{
		"gateway time 50 minutes early": func(s string) string {
			return strings.Replace(s, `"gateway_observed_at":`+stamp(read), `"gateway_observed_at":`+stamp(read.Add(-50*time.Minute)), 1)
		},
		"job created 105 s after the read": func(s string) string {
			return strings.Replace(s, `"job_created_at":`+stamp(a.minute.Add(-30*time.Second)), `"job_created_at":`+stamp(read.Add(105*time.Second)), 1)
		},
	} {
		ev := a.editOperator(report.ToolLinkRequest, func(s string) string {
			out := edit(s)
			if out == s {
				t.Fatalf("%s: the edit found nothing to change in %s", name, s)
			}
			return out
		})
		if c := a.check(t, ev, a.signal(), res); c.Verification != cases.Rejected || !slices.Contains(c.Problems, "link") {
			t.Errorf("%s: check = %+v, want the link rejected", name, c)
		}
	}
}

// TestAccessCheckMatchesTheJobAndScope checks that a job_activity row names
// the job of the link that issued its job ref, and that both rows come
// from the environment and service of the detector's signal.
func TestAccessCheckMatchesTheJobAndScope(t *testing.T) {
	a := newAccessEvidence(t, accessLinked)
	res := a.investigate(nil)
	otherJob := a.editOperator(report.ToolJobActivity, func(s string) string {
		return strings.Replace(s, `"job":"job-2"`, `"job":"job-1"`, 1)
	})
	if c := a.check(t, otherJob, a.signal(), res); c.Verification != cases.Rejected || !slices.Contains(c.Problems, "job_activity[0]") {
		t.Errorf("job_activity for another job = %+v, want the job count rejected", c)
	}
	for name, edit := range map[string]func(*client.Signal){
		"another environment": func(s *client.Signal) { s.Environment = "staging" },
		"another service":     func(s *client.Signal) { s.Service = "booking-api" },
	} {
		sig := a.signal()
		edit(&sig)
		if c := a.check(t, nil, sig, res); c.Verification != cases.Rejected || !slices.Contains(c.Problems, "link") {
			t.Errorf("%s: check = %+v, want the link rejected", name, c)
		}
	}
}

// TestAccessCheckRejectsAStaleLink adds a second gateway record for the read
// after link_request succeeds. job_activity withholds the job, and the detector
// rejects a report that still attributes the read to job 2 and upload 2.
func TestAccessCheckRejectsAStaleLink(t *testing.T) {
	a := newAccessEvidence(t, accessLinked)
	res := a.investigate(func() {
		a.post("/v1/gateway/records", accessGatewayToken, map[string]any{"records": []any{
			a.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", a.minute.Add(15*time.Second)),
		}})
	})
	r := res.AccessReport
	if r.Assessment != report.AssessmentUnlinkedAccess || !slices.Contains(r.MissingEvidence, report.MissingLinkChanged) {
		t.Fatalf("report after the change = %+v", r)
	}
	if c := a.check(t, nil, a.signal(), res); c.Verification != cases.Verified {
		t.Errorf("check of the unlinked report = %+v", c)
	}

	staleLink(r)
	c := a.check(t, nil, a.signal(), res)
	if c.Verification != cases.Rejected || !slices.Contains(c.Problems, "link") || c.Displayed.Assessment != report.AssessmentUnlinkedAccess ||
		!slices.Contains(c.Displayed.MissingEvidence, report.MissingLinkChanged) {
		t.Errorf("check of the stale link = %+v, want it rejected", c)
	}
}

// TestAccessCheckRegionExperiment replays the agency experiment of the
// investigator tests against the detector's check. Without a link, the agent
// compares the credential's activity in the signal window. It widens the
// comparison to the approved interval only when the first comparison shows
// a new region, and it cites the wider result. The detector accepts both
// reports.
func TestAccessCheckRegionExperiment(t *testing.T) {
	for variant, wantCalls := range map[accessVariant]int{accessNoGatewayRecord: 2, accessNewRegion: 3} {
		a := newAccessEvidence(t, variant)
		res := a.investigate(nil)
		rows := mustRows(t, a.ev.WithToken(accessDetectorToken))
		first := rows[len(rows)-1]
		var cmp struct {
			NewRegionRefs []string `json:"new_region_refs"`
		}
		if first.Tool != report.ToolCompareActivity || json.Unmarshal(first.Strict, &cmp) != nil {
			t.Fatalf("variant %d: last row = %+v, want compare_activity", variant, first)
		}
		calls := 2
		if len(cmp.NewRegionRefs) > 0 {
			wide := a.tool(accessCaseID, report.ToolCompareActivity, map[string]time.Time{
				"window_start": a.minute.Add(-time.Hour), "window_end": a.minute.Add(time.Minute)})
			res.AccessReport.Observations = append(res.AccessReport.Observations, report.Observation{
				Text: "Over the approved interval, the credential used one region outside its baseline.", Evidence: []string{wide.EvidenceID}})
			calls++
		}
		if calls != wantCalls {
			t.Errorf("variant %d: %d calls, want %d", variant, calls, wantCalls)
		}
		if c := a.check(t, nil, a.signal(), res); c.Verification != cases.Verified || c.Displayed.Assessment != report.AssessmentUnlinkedAccess {
			t.Errorf("variant %d: check = %+v, want the unlinked report verified", variant, c)
		}
	}
}

// noLinkCheck answers every link check with an error.
type noLinkCheck struct{ tamperedEvidence }

func (noLinkCheck) CheckLink(context.Context, string, client.LinkCheck) (client.LinkCheckResult, error) {
	return client.LinkCheckResult{}, errors.New("connection refused")
}

// TestAccessCheckRunsTheLinkCheck checks a linked report three ways. With
// the records unchanged, the detector's own link check finds the cited job and
// the report stays verified. After a second gateway record moves the read
// to job 1, the result is unverified, and the rule-based report cites the
// check. Without an answer from the check, the result is unverified.
func TestAccessCheckRunsTheLinkCheck(t *testing.T) {
	a := newAccessEvidence(t, accessLinked)
	res := a.investigate(nil)
	c := a.check(t, nil, a.signal(), res)
	if c.Verification != cases.Verified || c.LinkCheck == "" {
		t.Fatalf("check with the records unchanged = %+v, want verified with a link check", c)
	}

	quiet := noLinkCheck{tamperedEvidence{inner: a.ev.WithToken(accessDetectorToken), edit: func(r []client.OperatorEvidence) []client.OperatorEvidence { return r }}}
	if c := a.check(t, quiet, a.signal(), res); c.Verification != cases.Unverified || !slices.Equal(c.Problems, []string{problemLinkUnchecked}) || c.Displayed != nil {
		t.Errorf("check without a link check answer = %+v, want unverified with %s", c, problemLinkUnchecked)
	}

	a.post("/v1/gateway/records", accessGatewayToken, map[string]any{"records": []any{
		a.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", a.minute.Add(15*time.Second)),
	}})
	c = a.check(t, nil, a.signal(), res)
	if c.Verification != cases.Unverified || !slices.Equal(c.Problems, []string{problemLinkChanged}) || c.Displayed == nil {
		t.Fatalf("check after the change = %+v, want unverified with %s", c, problemLinkChanged)
	}
	d := c.Displayed
	if d.Source != report.SourceDeterministic || d.Assessment != report.AssessmentUnlinkedAccess ||
		!slices.Contains(d.MissingEvidence, report.MissingLinkChanged) || !slices.Contains(d.Link.Evidence, c.LinkCheck) {
		t.Errorf("displayed after the change = %+v, want the rule-based report that cites %s", d, c.LinkCheck)
	}
}

// TestAccessFindingWithoutLinkSources runs the case with no gateway and no
// job records. The finding stays: the signal row names the read, the case
// needs a person, and the rule-based report investigates the credential.
func TestAccessFindingWithoutLinkSources(t *testing.T) {
	a := newAccessEvidence(t, accessNoSources)
	link := a.tool(accessCaseID, report.ToolLinkRequest, a.window())
	if link.Status != "missing" || link.ErrorCode != "source_not_configured" {
		t.Errorf("link_request = %+v", link)
	}
	rows, err := a.ev.WithToken(accessDetectorToken).Evidence(ctx, accessCaseID)
	if err != nil || len(rows) == 0 || rows[0].Kind != "signal" || !strings.Contains(string(rows[0].Operator), "req-guest-2") {
		t.Fatalf("signal row = %+v, %v", rows, err)
	}

	c := a.check(t, nil, a.signal(), investigator.Result{JobID: "inst.7", Status: investigator.StatusNeedsHuman})
	if c.Displayed == nil || c.Displayed.Assessment != report.AssessmentUnlinkedAccess ||
		c.Displayed.RecommendedAction.Type != report.ActionInvestigateCredentialUse {
		t.Errorf("check = %+v, want the rule-based unlinked report", c)
	}
	if down := a.check(t, downEvidence{}, a.signal(), investigator.Result{}); down.Verification != cases.Unverified ||
		!slices.Equal(down.Problems, []string{problemEvidenceUnanswered}) || down.Displayed != nil {
		t.Errorf("check without the evidence service = %+v, want unverified with %s", down, problemEvidenceUnanswered)
	}
}

// tamperedEvidence changes the rows that the real evidence service returns.
type tamperedEvidence struct {
	inner Evidence
	edit  func([]client.OperatorEvidence) []client.OperatorEvidence
}

func (t tamperedEvidence) Wake(c context.Context) error { return t.inner.Wake(c) }

func (t tamperedEvidence) Signal(c context.Context, caseID string, s client.Signal) (string, error) {
	return t.inner.Signal(c, caseID, s)
}

func (t tamperedEvidence) CheckRequests(c context.Context, caseID string, rc client.RequestCheck) (client.RequestCheckResult, error) {
	return t.inner.CheckRequests(c, caseID, rc)
}

func (t tamperedEvidence) CheckLink(c context.Context, caseID string, lc client.LinkCheck) (client.LinkCheckResult, error) {
	return t.inner.CheckLink(c, caseID, lc)
}

func (t tamperedEvidence) RequestSet(c context.Context, caseID string, set requestset.Set) error {
	return t.inner.RequestSet(c, caseID, set)
}

func (t tamperedEvidence) SessionSource(c context.Context, service, environment string) (client.SessionSource, error) {
	return t.inner.SessionSource(c, service, environment)
}

func (t tamperedEvidence) Evidence(c context.Context, caseID string) ([]client.OperatorEvidence, error) {
	rows, err := t.inner.Evidence(c, caseID)
	if err != nil {
		return nil, err
	}
	return t.edit(rows), nil
}

// TestAccessCheckDerivesTheLinkFromTheOperatorProjection gives the detector a
// link_request row whose strict projection claims a link that its
// operator projection does not support, and a row of another case. Neither
// counts.
func TestAccessCheckDerivesTheLinkFromTheOperatorProjection(t *testing.T) {
	a := newAccessEvidence(t, accessNoGatewayRecord)
	res := a.investigate(nil)
	// The investigator saw a link where the gateway has no record.
	r := res.AccessReport
	staleLink(r)

	forged := tamperedEvidence{inner: a.ev.WithToken(accessDetectorToken), edit: func(rows []client.OperatorEvidence) []client.OperatorEvidence {
		for i, row := range rows {
			if row.Tool == report.ToolLinkRequest {
				s := strings.Replace(string(row.Strict), `"linked":0`, `"linked":1`, 1)
				s = strings.Replace(s, `"status":"link_missing","job_ref":"","upload_ref":""`, `"status":"linked","job_ref":"W1","upload_ref":"U1"`, 1)
				rows[i].Strict = json.RawMessage(s)
			}
		}
		foreign := rows[0]
		foreign.CaseID, foreign.EvidenceID = otherCaseID, "E9"
		return append(rows, foreign)
	}}
	// The forged strict projection alone would carry the report.
	plain := report.BuildAccessFacts(factsSignal(a.signal(), "E1"), evidenceItems(mustRows(t, forged)))
	if !plain.FullyLinked() {
		t.Fatal("the forged row does not claim a link, so this test proves nothing")
	}

	c := a.check(t, forged, a.signal(), res)
	if c.Verification != cases.Rejected || !slices.Contains(c.Problems, "link") {
		t.Errorf("check = %+v, want the link rejected", c)
	}
	if c.Displayed == nil || c.Displayed.Assessment != report.AssessmentUnlinkedAccess {
		t.Errorf("displayed = %+v, want an unlinked report", c.Displayed)
	}

	r.Observations[0].Evidence = []string{"E9"}
	c = a.check(t, forged, a.signal(), res)
	if !slices.Contains(c.Problems, "observations[0].evidence[0]") {
		t.Errorf("a citation of another case's row passed: %+v", c)
	}
}

func mustRows(t *testing.T, ev Evidence) []client.OperatorEvidence {
	t.Helper()
	rows, err := ev.Evidence(ctx, accessCaseID)
	if err != nil {
		t.Fatal(err)
	}
	var own []client.OperatorEvidence
	for _, r := range rows {
		if r.CaseID == accessCaseID {
			own = append(own, r)
		}
	}
	return own
}

type downEvidence struct{}

func (downEvidence) Wake(context.Context) error { return errors.New("connection refused") }

func (downEvidence) Signal(context.Context, string, client.Signal) (string, error) {
	return "", errors.New("connection refused")
}

func (downEvidence) Evidence(context.Context, string) ([]client.OperatorEvidence, error) {
	return nil, errors.New("connection refused")
}

func (downEvidence) CheckRequests(context.Context, string, client.RequestCheck) (client.RequestCheckResult, error) {
	return client.RequestCheckResult{}, errors.New("connection refused")
}

func (downEvidence) CheckLink(context.Context, string, client.LinkCheck) (client.LinkCheckResult, error) {
	return client.LinkCheckResult{}, errors.New("connection refused")
}

func (downEvidence) RequestSet(context.Context, string, requestset.Set) error {
	return errors.New("connection refused")
}

func (downEvidence) SessionSource(context.Context, string, string) (client.SessionSource, error) {
	return client.SessionSource{}, errors.New("connection refused")
}

// The detector's own scheduler check rows sit between the investigator's rows.
// accessItems must keep each item on its own row and never index past the
// end.
func TestAccessItemsSkipCheckRows(t *testing.T) {
	rows := []client.OperatorEvidence{
		{CaseID: "NW-50", EvidenceID: "E1", Kind: "signal", Status: "ok"},
		{CaseID: "NW-50", EvidenceID: "E2", Kind: evidenceKindCheck, Status: "ok"},
		{CaseID: "NW-50", EvidenceID: "E3", Kind: evidenceKindTool, Tool: report.ToolCompareActivity, Status: "ok", ErrorCode: "window_clamped"},
	}
	items, _ := accessItems("NW-50", client.Signal{}, rows)
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2 (the check row is not an item)", len(items))
	}
	if items[1].EvidenceID != "E3" || items[1].ErrorCode != "window_clamped" {
		t.Errorf("item 2 = %s with code %q, want E3 with window_clamped", items[1].EvidenceID, items[1].ErrorCode)
	}
}
