package investigator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	gatewayToken     = "gateway-token-0123456789"
	accessCaseID     = "NW-50"
	accessCredential = "cred-thumb"
)

var accessTools = []string{toolLinkRequest, toolJobActivity, toolCompareActivity, toolOwnershipHistory}

const changesToken = "changes-token-0123456789"

// changesKey signs the change records of the tests.
var changesKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))

// story picks a variant of the thumbnail worker's case.
type story int

const (
	// storyLinked: the gateway attaches job 2 to the guest read.
	storyLinked story = iota
	// storyNoGateway: the gateway lost its record of the guest read.
	storyNoGateway
	// storyReadMissing: the guest read is not in the evidence at all, but a
	// fully linked thumbnail request of job 2 is, on the same credential in
	// the same minute.
	storyReadMissing
	// storyNewRegion: as storyNoGateway, and the read came from a region
	// outside the credential's baseline.
	storyNewRegion
)

func (s story) String() string {
	return [...]string{"linked", "no gateway record", "read missing", "new region"}[s]
}

// accessStory is the thumbnail worker's case. The scheduler creates job 1
// for upload 1 and job 2 for upload 2 in the same second, and both jobs
// read their upload and write a thumbnail. In the signal minute the guest
// API returns one guest record to the worker's credential. The signal names
// that read: its private request ID and operation. tag starts every
// private value.
type accessStory struct {
	tag      string
	minute   time.Time
	receipts []map[string]any
	gateway  []map[string]any
	jobs     []receipt.JobRecord
}

func newAccessStory(tag string, minute time.Time, variant story) *accessStory {
	s := &accessStory{tag: tag, minute: minute}
	created := minute.Add(-30 * time.Second)
	for i, n := range []string{"1", "2"} {
		at := minute.Add(-20*time.Second + time.Duration(i)*time.Second)
		s.access("req-upload-"+n, "job-"+n, "GET /v1/uploads/{id}", at, "upload-rec-"+n, "fly-iad", true)
		s.access("req-thumb-"+n, "job-"+n, "PUT /v1/uploads/{id}/thumbnail", at.Add(10*time.Second), "upload-rec-"+n, "fly-iad", true)
		s.jobs = append(s.jobs, receipt.JobRecord{
			Installation: tag + "nw-demo", Environment: "demo", Service: "guest-api",
			JobRef: tag + "job-" + n, PrincipalRef: tag + "thumbnail-worker", UploadRef: tag + "upload-" + n,
			CreatedAt: created, SignedAt: created.Add(time.Second),
		})
	}
	read := minute.Add(15 * time.Second)
	switch variant {
	case storyLinked:
		s.access("req-guest-2", "job-2", "GET /v1/guests/{id}", read, "guest-0042", "fly-iad", true)
	case storyNoGateway:
		s.access("req-guest-2", "job-2", "GET /v1/guests/{id}", read, "guest-0042", "fly-iad", false)
	case storyNewRegion:
		s.access("req-guest-2", "job-2", "GET /v1/guests/{id}", read, "guest-0042", "fly-ams", false)
	case storyReadMissing:
		s.access("req-thumb-3", "job-2", "PUT /v1/uploads/{id}/thumbnail", minute.Add(20*time.Second), "upload-rec-2", "fly-iad", true)
	}
	return s
}

func (s *accessStory) access(request, job, operation string, at time.Time, record, region string, withGateway bool) {
	s.receipts = append(s.receipts, map[string]any{
		"request_ref": s.tag + request, "credential_ref": accessCredential, "integration_ref": "thumbnail-worker",
		"region_ref": region, "observed_at": at, "outcome": "success", "record_refs": []string{s.tag + record},
	})
	if withGateway {
		s.gateway = append(s.gateway, s.gatewayRecord(request, job, operation, at))
	}
}

func (s *accessStory) gatewayRecord(request, job, operation string, at time.Time) map[string]any {
	return map[string]any{
		"installation": s.tag + "nw-demo", "environment": "demo", "service": "guest-api",
		"request_ref": s.tag + request, "credential_ref": accessCredential, "principal_ref": s.tag + "thumbnail-worker",
		"job_ref": s.tag + job, "operation": strings.Replace(operation, "/v1/", "/v1/"+s.tag, 1), "observed_at": at,
	}
}

// startAccessEvidence runs an evidence service with a gateway for the
// story's installation.
func startAccessEvidence(t *testing.T, tag string) string {
	t.Helper()
	cfg := evidence.Config{
		ListenAddr:   "127.0.0.1:0",
		DatabasePath: filepath.Join(t.TempDir(), "evidence.db"),
		Credentials: []evidence.Credential{{
			CredentialRef: accessCredential, ExpectedPerMinute: 0, ExpectedRegions: []string{"fly-iad"}, DatasetScope: "guests.records",
		}},
		ReceiptSources: []evidence.ReceiptSource{{Name: "guest-api", TokenEnv: "RECEIPT_TOKEN", Token: receiptToken}},
		Scheduler: evidence.Scheduler{TokenEnv: "SCHED_TOKEN", PublicKeyEnv: "SCHED_KEY", Token: schedToken,
			PublicKey: base64.StdEncoding.EncodeToString(schedulerKey.Public().(ed25519.PublicKey))},
		Installation: tag + "nw-demo",
		Gateway:      evidence.Gateway{TokenEnv: "GATEWAY_TOKEN", Token: gatewayToken},
		Changes: evidence.Changes{TokenEnv: "CHANGES_TOKEN", PublicKeyEnv: "CHANGES_KEY", Token: changesToken,
			PublicKey: base64.StdEncoding.EncodeToString(changesKey.Public().(ed25519.PublicKey))},
		GrantCallBudget:  20,
		MaxGrantLifetime: evidence.Duration(time.Hour),
		DetectorTokenEnv: "DETECTOR_TOKEN",
		DetectorToken:    detectorToken,
		GrantKeyEnv:      "GRANT_KEY",
		GrantKey:         grantKey,
	}
	logs := &addrWriter{addr: make(chan string, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- evidence.Run(ctx, cfg, slog.New(slog.NewTextHandler(logs, nil))) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	select {
	case addr := <-logs.addr:
		return "http://" + addr
	case err := <-done:
		t.Fatalf("evidence service stopped: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("evidence service did not start")
	}
	return ""
}

// newAccessEnv starts an evidence service with the story loaded and an
// investigator in front of it.
func newAccessEnv(t *testing.T, provider model.Provider, tag string, variant story) (*env, *accessStory) {
	t.Helper()
	e := &env{
		t:      t,
		tag:    tag,
		minute: time.Now().UTC().Truncate(time.Minute).Add(-3 * time.Minute),
		logs:   &syncBuffer{},
	}
	e.evidence = startAccessEvidence(t, tag)
	e.cfg = Config{
		EvidenceBaseURL: e.evidence,
		WakeSigning:     WakeSigning{KeyID: wakeKeyID, PublicKey: base64.StdEncoding.EncodeToString(wakeKey.Public().(ed25519.PublicKey))},
		Model:           ModelConfig{ExpertModel: expertModel, GuardModel: guardModel, Prices: testPrices(expertModel, guardModel)},
		StateDir:        t.TempDir(),
	}
	e.start(provider)
	var err error
	if e.signer, err = wakesig.NewSigner(wakeKeyID, wakeKey, wakesig.AudienceInvestigator, clock.System{}); err != nil {
		t.Fatal(err)
	}

	s := newAccessStory(tag, e.minute, variant)
	e.postEvidence("/v1/receipts", receiptToken, map[string]any{"receipts": s.receipts})
	e.postEvidence("/v1/gateway/records", gatewayToken, map[string]any{"records": s.gateway})
	for _, j := range s.jobs {
		env, err := receipt.SignJobRecord(schedulerKey, j)
		if err != nil {
			t.Fatal(err)
		}
		e.postEvidence("/v1/scheduler/jobs", schedToken, env)
	}
	ev, err := client.New(client.Config{BaseURL: e.evidence})
	if err != nil {
		t.Fatal(err)
	}
	sig := e.accessSignal()
	id, err := ev.WithToken(detectorToken).Signal(context.Background(), accessCaseID, client.Signal{
		Code: sig.Code, Service: sig.Service, Environment: sig.Environment, IntegrationRef: sig.IntegrationRef,
		CredentialRef: sig.CredentialRef, WindowStart: sig.WindowStart, WindowEnd: sig.WindowEnd,
		ObservedRequests: sig.ObservedRequests, ExpectedRequests: sig.ExpectedRequests,
		RegionsObserved: sig.RegionsObserved, RegionsExpected: sig.RegionsExpected,
		RequestRef: tag + "req-guest-2", Operation: "GET /v1/" + tag + "guests/{id}",
	})
	if err != nil || id != "E1" {
		t.Fatalf("signal = %q, %v", id, err)
	}
	return e, s
}

// accessSignal is the job's signal. It carries no private request ID: only
// the evidence service knows which request the case is about.
func (e *env) accessSignal() Signal {
	return Signal{
		Code: "new_caller", EvidenceID: "E1", Service: "guest-api", Environment: "demo",
		IntegrationRef: "thumbnail-worker", CredentialRef: accessCredential,
		WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute),
		ObservedRequests: 1, ExpectedRequests: 0, RegionsObserved: 1, RegionsExpected: 1,
	}
}

// accessJob is an access.v1 job whose grant starts an hour before the
// signal, as the detector's grants do. That hour is the approved interval.
func (e *env) accessJob(jobID string) Job {
	e.t.Helper()
	token, err := grant.Mint([]byte(grantKey), grant.Claims{
		CaseID: accessCaseID, Role: "investigator", Tools: accessTools,
		WindowStart: e.minute.Add(-time.Hour), WindowEnd: e.minute.Add(time.Minute),
		ExpiresAt: time.Now().Add(10 * time.Minute), JTI: "jti-" + jobID,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return Job{JobID: jobID, CaseID: accessCaseID, Role: RoleExpert, Recipe: RecipeAccess,
		Signal: e.accessSignal(), Grant: token, DeadlineSeconds: 60}
}

// branchingModel is a scripted model that decides each step from the
// results it has read. It calls link_request first. With a link it follows
// the job; when job_activity says the link changed, or without a link, it
// compares the credential's activity in the signal window. When that
// comparison shows a new region, it widens the comparison once to the
// approved interval; otherwise it stops. Then it submits a report built
// from the results it saw. It records every request as JSON and the tool
// calls of every turn.
type branchingModel struct {
	signal Signal
	// afterLink, when set, runs once after the model reads link_request and
	// before its next call, so a test can change the records between calls.
	afterLink func()

	mu       sync.Mutex
	requests []string
	turns    [][]model.ToolCall
}

// seenResult is what the model read in one tool result, with the arguments
// of its call.
type seenResult struct {
	tool string
	args json.RawMessage
	env  envelopeView
	data json.RawMessage
}

// seenFacts decides what the results establish, with the rules that the
// investigator applies. A clamped window is not the window the tool used.
func seenFacts(signal Signal, seen []seenResult) report.AccessFacts {
	var items []report.EvidenceItem
	for _, r := range seen {
		if r.tool == toolSubmitAccessReport {
			continue
		}
		it := report.EvidenceItem{EvidenceID: r.env.EvidenceID, Tool: r.tool, Status: r.env.Status, Coverage: r.env.Coverage,
			ErrorCode: r.env.ErrorCode, Data: r.data}
		var w windowArgs
		if json.Unmarshal(r.args, &w) == nil && !slices.Contains(r.env.Gaps, "window_clamped") {
			it.WindowStart, it.WindowEnd = w.WindowStart, w.WindowEnd
		}
		items = append(items, it)
	}
	return report.BuildAccessFacts(report.Signal{EvidenceID: signal.EvidenceID, IntegrationRef: signal.IntegrationRef,
		WindowStart: signal.WindowStart, WindowEnd: signal.WindowEnd, ObservedRequests: signal.ObservedRequests,
		ExpectedRequests: signal.ExpectedRequests, RegionsObserved: signal.RegionsObserved, RegionsExpected: signal.RegionsExpected}, items)
}

// readSeen pairs each tool call of a request with its result.
func readSeen(req model.Request) []seenResult {
	calls := map[string]model.ToolCall{}
	var seen []seenResult
	for _, msg := range req.Messages {
		for _, p := range msg.Parts {
			switch v := p.(type) {
			case model.ToolCall:
				calls[v.ID] = v
			case model.ToolResult:
				var r struct {
					envelopeView
					Data json.RawMessage `json:"data"`
				}
				if c := calls[v.CallID]; json.Unmarshal(v.Content, &r) == nil {
					seen = append(seen, seenResult{tool: c.Name, args: c.Arguments, env: r.envelopeView, data: r.Data})
				}
			}
		}
	}
	return seen
}

func (m *branchingModel) Complete(_ context.Context, req model.Request) (model.Response, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return model.Response{}, err
	}
	calls := m.next(readSeen(req))

	m.mu.Lock()
	m.requests = append(m.requests, string(raw))
	m.turns = append(m.turns, calls)
	m.mu.Unlock()
	return model.Response{ToolCalls: calls, StopReason: model.StopToolUse, Model: expertModel,
		Usage: model.Usage{InputTokens: 1000, OutputTokens: 200}}, nil
}

// next decides the model's next calls from the results so far.
func (m *branchingModel) next(seen []seenResult) []model.ToolCall {
	signalWindow := windowArgs{WindowStart: m.signal.WindowStart, WindowEnd: m.signal.WindowEnd}
	approved := windowArgs{WindowStart: m.signal.WindowStart.Add(-time.Hour), WindowEnd: m.signal.WindowEnd}
	n := len(seen)
	if n == 0 {
		return []model.ToolCall{call("l1", toolLinkRequest, signalWindow)}
	}
	last := seen[n-1]
	switch last.tool {
	case toolLinkRequest:
		var link linkView
		_ = json.Unmarshal(last.data, &link)
		if m.afterLink != nil {
			m.afterLink()
			m.afterLink = nil
		}
		if jobs := linkedJobs(link); link.Linked == 1 && len(jobs) == 1 {
			return []model.ToolCall{call("j1", toolJobActivity, map[string]string{"job_ref": jobs[0]})}
		}
		return []model.ToolCall{call("a1", toolCompareActivity, signalWindow)}
	case toolJobActivity:
		if last.env.Status != envOK {
			return []model.ToolCall{call("a1", toolCompareActivity, signalWindow)}
		}
	case toolCompareActivity:
		var a activityView
		_ = json.Unmarshal(last.data, &a)
		if comparisons(seen) == 1 && len(a.NewRegionRefs) > 0 {
			return []model.ToolCall{call("a2", toolCompareActivity, approved)}
		}
	}
	return []model.ToolCall{call("s1", toolSubmitAccessReport, m.submission(seen))}
}

func comparisons(seen []seenResult) int {
	n := 0
	for _, r := range seen {
		if r.tool == toolCompareActivity {
			n++
		}
	}
	return n
}

func linkedJobs(l linkView) []string {
	var out []string
	for _, x := range l.Links {
		if x.Status == "linked" && !slices.Contains(out, x.JobRef) {
			out = append(out, x.JobRef)
		}
	}
	return out
}

// submission writes the report that the model's evidence supports.
func (m *branchingModel) submission(seen []seenResult) accessSubmission {
	var link linkView
	linkID := seen[0].env.EvidenceID
	_ = json.Unmarshal(seen[0].data, &link)
	s := accessSubmission{
		Observations:    []report.Observation{{Text: "The worker's credential made one request in the signal window.", Evidence: []string{"E1"}}},
		Unknowns:        []string{"Why the access happened."},
		MissingEvidence: []string{},
		Link:            report.LinkClaim{Requests: link.Requests, Linked: link.Linked, JobRefs: linkedJobs(link), Evidence: []string{linkID}},
		JobActivity:     []report.JobActivityClaim{},
	}
	for _, x := range link.Links {
		if x.Status == "linked" {
			s.Link.UploadRefs = append(s.Link.UploadRefs, x.UploadRef)
		} else {
			s.MissingEvidence = append(s.MissingEvidence, x.Status)
		}
	}
	if link.Requests == 0 {
		s.MissingEvidence = append(s.MissingEvidence, report.MissingResponses)
	}
	actionEvidence := []string{linkID}
	changed := false
	for _, r := range seen[1:] {
		id := r.env.EvidenceID
		actionEvidence = append(actionEvidence, id)
		switch {
		case r.tool == toolJobActivity && r.env.Status != envOK:
			changed = true
			s.Link = report.LinkClaim{Requests: link.Requests, JobRefs: []string{}, UploadRefs: []string{}, Evidence: []string{linkID, id}}
			s.MissingEvidence = append(s.MissingEvidence, report.MissingLinkChanged)
			s.Observations = append(s.Observations, report.Observation{Text: "The link of the read changed after link_request.", Evidence: []string{id}})
		case r.tool == toolJobActivity:
			var a jobActivityView
			_ = json.Unmarshal(r.data, &a)
			s.JobActivity = append(s.JobActivity, report.JobActivityClaim{JobRef: a.JobRef, Requests: a.Requests,
				Operations: a.Operations, DistinctRecords: a.DistinctRecords, Evidence: []string{id}})
			s.Observations = append(s.Observations, report.Observation{
				Text: fmt.Sprintf("Job %s made %d requests through %d operations.", a.JobRef, a.Requests, a.Operations), Evidence: []string{id}})
		case r.tool == toolCompareActivity:
			s.Observations = append(s.Observations, report.Observation{Text: "The comparison shows the credential's other uses.", Evidence: []string{id}})
		}
	}
	if link.Linked == 1 && !changed {
		s.Assessment = report.AssessmentLinkedAccess
		s.Summary = "The read belongs to a job that an upload created. The access is still unexpected, and its cause is unknown."
		s.Hypotheses = []report.Hypothesis{{Text: "The job reads guest records as part of its work.", Status: report.HypothesisOpen,
			Evidence: []string{linkID}, WouldDistinguish: "The permissions that the worker needs for thumbnails."}}
		s.RecommendedAction = report.Action{Type: report.ActionReviewJobAccess, Rationale: "The job made the read.",
			Impact: "A review changes nothing by itself.", Evidence: actionEvidence}
	} else {
		s.Assessment = report.AssessmentUnlinkedAccess
		s.Summary = "No verified link ties the read to a job. The access is unexpected, and its cause is unknown."
		s.Hypotheses = []report.Hypothesis{{Text: "Someone else used the worker's credential.", Status: report.HypothesisOpen,
			Evidence: []string{"E1"}, WouldDistinguish: "A gateway record that names the job of the request."}}
		s.RecommendedAction = report.Action{Type: report.ActionInvestigateCredentialUse, Rationale: "No job explains the read.",
			Impact: "An investigation changes nothing by itself.", Evidence: actionEvidence}
	}
	s.Focus = seenFacts(m.signal, seen).Focus()
	return s
}

// calls lists the evidence calls of every turn, as tool name and arguments.
func (m *branchingModel) calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, turn := range m.turns {
		for _, c := range turn {
			if c.Name != toolSubmitAccessReport {
				out = append(out, c.Name+string(c.Arguments))
			}
		}
	}
	return out
}

// evidenceCalls lists the tool calls that reached the evidence service, from
// the trace, as tool name and status.
func evidenceCalls(res Result) []string {
	var out []string
	for _, te := range entries(res, TraceTool) {
		if te.Name != "rejected_calls" {
			out = append(out, te.Name+":"+te.Status)
		}
	}
	return out
}

// TestAccessAgentFollowsTheLink runs the same scripted model twice. With a
// verified link it follows the job. Without the gateway record, the read
// still shows, the upload goes, and the model turns to the credential.
func TestAccessAgentFollowsTheLink(t *testing.T) {
	reports := map[story]*report.AccessReport{}
	for _, variant := range []story{storyLinked, storyNoGateway} {
		t.Run(variant.String(), func(t *testing.T) {
			m := &branchingModel{}
			e, _ := newAccessEnv(t, m, "", variant)
			m.signal = e.accessSignal()

			res, raw := e.run(e.accessJob("job-access"))

			if res.Status != StatusReported || res.AccessReport == nil || res.Report != nil {
				t.Fatalf("result = %s", raw)
			}
			r := res.AccessReport
			reports[variant] = r
			if r.Link.Requests != 1 || r.Source != report.SourceModel {
				t.Errorf("link = %+v, want the one read", r.Link)
			}
			calls := m.calls()
			if variant == storyLinked {
				if len(calls) != 2 || calls[1] != `job_activity{"job_ref":"W1"}` {
					t.Errorf("calls = %v, want job_activity for W1 after link_request", calls)
				}
				if r.Assessment != report.AssessmentLinkedAccess || !slices.Equal(r.Link.UploadRefs, []string{"U1"}) ||
					len(r.JobActivity) != 1 || r.JobActivity[0].Requests != 3 {
					t.Errorf("report = %+v", r)
				}
			} else {
				if len(calls) != 2 || !strings.HasPrefix(calls[1], toolCompareActivity) {
					t.Errorf("calls = %v, want compare_activity after link_request", calls)
				}
				if r.Assessment != report.AssessmentUnlinkedAccess || len(r.Link.UploadRefs) != 0 || len(r.Link.JobRefs) != 0 ||
					!slices.Equal(r.MissingEvidence, []string{report.LinkMissing}) {
					t.Errorf("report = %+v", r)
				}
			}
		})
	}
	if l, u := reports[storyLinked], reports[storyNoGateway]; l != nil && u != nil && l.RecommendedAction.Type == u.RecommendedAction.Type {
		t.Errorf("both reports recommend %s", l.RecommendedAction.Type)
	}
}

// TestAccessAgentLinksOnlyTheCaseRequest leaves the guest read out of the
// evidence. A fully linked thumbnail request of job 2 sits on the same
// credential in the same minute. Neither the model nor the fallback gets an
// upload, and neither looks up a job.
func TestAccessAgentLinksOnlyTheCaseRequest(t *testing.T) {
	for name, provider := range map[string]func() model.Provider{
		"model":    func() model.Provider { return &branchingModel{} },
		"no model": func() model.Provider { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := provider()
			e, _ := newAccessEnv(t, p, "", storyReadMissing)
			if m, ok := p.(*branchingModel); ok {
				m.signal = e.accessSignal()
			}
			res, raw := e.run(e.accessJob("job-missing-read"))
			r := res.AccessReport
			if r == nil || r.Assessment != report.AssessmentUnlinkedAccess || r.Link.Requests != 0 || len(r.Link.UploadRefs) != 0 ||
				!slices.Equal(r.MissingEvidence, []string{report.MissingResponses}) {
				t.Fatalf("result = %s", raw)
			}
			for _, c := range evidenceCalls(res) {
				if strings.HasPrefix(c, toolJobActivity) {
					t.Errorf("a job lookup ran: %v", evidenceCalls(res))
				}
			}
		})
	}
}

// TestAccessAgentDropsAChangedLink adds a second gateway record for the read
// after link_request succeeds. job_activity withholds the job, and the
// model turns to the credential's activity instead.
func TestAccessAgentDropsAChangedLink(t *testing.T) {
	m := &branchingModel{}
	e, s := newAccessEnv(t, m, "", storyLinked)
	m.signal = e.accessSignal()
	m.afterLink = func() {
		moved := s.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", e.minute.Add(15*time.Second))
		e.postEvidence("/v1/gateway/records", gatewayToken, map[string]any{"records": []any{moved}})
	}

	res, raw := e.run(e.accessJob("job-changed"))

	if got, want := evidenceCalls(res), []string{"link_request:ok", "job_activity:missing", "compare_activity:ok"}; !slices.Equal(got, want) {
		t.Errorf("evidence calls = %v, want %v", got, want)
	}
	if es := entries(res, TraceTool); len(es) < 2 || es[1].Detail != "link_conflicting" {
		t.Errorf("job_activity trace = %+v, want link_conflicting", es)
	}
	r := res.AccessReport
	if res.Status != StatusReported || r == nil || r.Assessment != report.AssessmentUnlinkedAccess ||
		r.Link.Linked != 0 || len(r.Link.UploadRefs) != 0 || !slices.Equal(r.Link.Evidence, []string{"E2", "E3"}) ||
		!slices.Contains(r.MissingEvidence, report.MissingLinkChanged) || len(r.JobActivity) != 0 {
		t.Fatalf("result = %s", raw)
	}
}

// TestAccessRegionExperiment is the agency experiment for a case without a
// link. The scripted model reads the first credential comparison and
// decides: with a new region it widens the comparison to the approved
// interval, and without one it stops. The fallback, its competitor, always
// stops after one comparison. widenRule is a fixed rule on the same
// regional change; it makes exactly the model's calls.
func TestAccessRegionExperiment(t *testing.T) {
	widenRule := func(e *env, firstComparison json.RawMessage) []string {
		var a activityView
		_ = json.Unmarshal(firstComparison, &a)
		w, _ := json.Marshal(windowArgs{WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute)})
		out := []string{toolLinkRequest + string(w), toolCompareActivity + string(w)}
		if len(a.NewRegionRefs) > 0 {
			wide, _ := json.Marshal(windowArgs{WindowStart: e.minute.Add(-time.Hour), WindowEnd: e.minute.Add(time.Minute)})
			out = append(out, toolCompareActivity+string(wide))
		}
		return out
	}
	for _, c := range []struct {
		variant  story
		model    []string
		fallback []string
	}{
		{storyNoGateway, []string{"link_request:ok", "compare_activity:ok"}, []string{"link_request:ok", "compare_activity:ok"}},
		{storyNewRegion, []string{"link_request:ok", "compare_activity:ok", "compare_activity:ok"}, []string{"link_request:ok", "compare_activity:ok"}},
	} {
		t.Run(c.variant.String(), func(t *testing.T) {
			m := &branchingModel{}
			e, _ := newAccessEnv(t, m, "", c.variant)
			m.signal = e.accessSignal()
			res, raw := e.run(e.accessJob("job-region"))
			if res.Status != StatusReported || res.AccessReport == nil || res.AccessReport.Assessment != report.AssessmentUnlinkedAccess {
				t.Fatalf("model result = %s", raw)
			}
			if got := evidenceCalls(res); !slices.Equal(got, c.model) {
				t.Errorf("model evidence calls = %v, want %v", got, c.model)
			}
			t.Logf("model calls: %v", m.calls())

			// The rule reads the same first comparison as the model.
			ev, _ := client.New(client.Config{BaseURL: e.evidence})
			rows, err := ev.WithToken(detectorToken).Evidence(context.Background(), accessCaseID)
			if err != nil {
				t.Fatal(err)
			}
			var first json.RawMessage
			for _, r := range rows {
				if r.Tool == toolCompareActivity && first == nil {
					first = r.Strict
				}
			}
			if rule := widenRule(e, first); !slices.Equal(rule, m.calls()) {
				t.Errorf("rule calls %v differ from model calls %v", rule, m.calls())
			}

			fb, _ := newAccessEnv(t, nil, "", c.variant)
			fres, fraw := fb.run(fb.accessJob("job-region-fallback"))
			if fres.AccessReport == nil || fres.AccessReport.Assessment != res.AccessReport.Assessment ||
				fres.AccessReport.RecommendedAction.Type != res.AccessReport.RecommendedAction.Type {
				t.Fatalf("fallback result = %s", fraw)
			}
			if got := evidenceCalls(fres); !slices.Equal(got, c.fallback) {
				t.Errorf("fallback evidence calls = %v, want %v", got, c.fallback)
			}
		})
	}
}

// TestAccessFallbackMatchesTheModel runs each case without a model. The
// rule-based report reaches the scripted model's assessment, action, link
// and missing evidence.
func TestAccessFallbackMatchesTheModel(t *testing.T) {
	for _, variant := range []story{storyLinked, storyNoGateway} {
		t.Run(variant.String(), func(t *testing.T) {
			m := &branchingModel{}
			withModel, _ := newAccessEnv(t, m, "", variant)
			m.signal = withModel.accessSignal()
			modelRes, raw := withModel.run(withModel.accessJob("job-model"))
			if modelRes.AccessReport == nil {
				t.Fatalf("model result = %s", raw)
			}

			for name, provider := range map[string]model.Provider{
				"no model":     nil,
				"model outage": fake.New(fake.Step{Err: &model.Error{Kind: model.ErrUnavailable}}),
			} {
				e, _ := newAccessEnv(t, provider, "", variant)
				res, raw := e.run(e.accessJob("job-fallback"))
				fb := res.AccessReport
				if res.Status != StatusNeedsHuman || fb == nil || fb.Source != report.SourceDeterministic {
					t.Fatalf("%s: result = %s", name, raw)
				}
				want := modelRes.AccessReport
				if fb.Assessment != want.Assessment || fb.RecommendedAction.Type != want.RecommendedAction.Type ||
					!slices.Equal(fb.MissingEvidence, want.MissingEvidence) || !slices.Equal(fb.Link.UploadRefs, want.Link.UploadRefs) ||
					fb.Link.Linked != want.Link.Linked || len(fb.JobActivity) != len(want.JobActivity) {
					t.Errorf("%s: fallback %+v\nmodel %+v", name, fb, want)
				}
				if got, want := evidenceCalls(res), evidenceCalls(modelRes); !slices.Equal(got, want) {
					t.Errorf("%s: fallback calls %v, model calls %v", name, got, want)
				}
			}
		})
	}
}

// TestAccessRecipeNeedsLinkRequestFirst sends job_activity before
// link_request. The investigator refuses it without asking the evidence
// service, and the refusal uses one of the tool calls.
func TestAccessRecipeNeedsLinkRequestFirst(t *testing.T) {
	p := fake.New()
	e, _ := newAccessEnv(t, p, "", storyLinked)
	w := windowArgs{WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute)}
	p.Push(
		toolTurn(call("c1", toolJobActivity, map[string]string{"job_ref": "W1"}), call("c2", toolCompareActivity, w)),
		toolTurn(call("c3", toolSubmitAccessReport, map[string]any{})),
		fake.Step{Err: &model.Error{Kind: model.ErrUnavailable}},
	)

	res, raw := e.run(e.accessJob("job-first"))

	reqs := p.Requests()
	if len(reqs) < 2 {
		t.Fatalf("model got %d requests: %s", len(reqs), raw)
	}
	for _, r := range lastResults(t, reqs[1]) {
		if !r.IsError || !strings.Contains(string(r.Content), "first_tool_required") {
			t.Errorf("result = %s, want first_tool_required", r.Content)
		}
	}
	if !strings.Contains(lastText(reqs[2]), "required_evidence_missing") {
		t.Errorf("submission before link_request = %s", lastText(reqs[2]))
	}
	// Before the fallback, the only tool entry is the count of refused calls.
	for _, te := range res.Trace {
		if te.Kind == TraceFallback {
			break
		}
		if te.Kind == TraceTool && te.Name != "rejected_calls" {
			t.Errorf("a refused call reached the evidence service: %+v", te)
		}
	}
	if res.AccessReport == nil || res.AccessReport.Source != report.SourceDeterministic {
		t.Errorf("result = %s", raw)
	}
}

func lastText(req model.Request) string {
	var b strings.Builder
	for _, r := range req.Messages[len(req.Messages)-1].Parts {
		if tr, ok := r.(model.ToolResult); ok {
			b.Write(tr.Content)
		}
	}
	return b.String()
}

// TestNoPrivateLinkValueReachesTheModel puts a marker in every private value
// of the story: the case's request ID and operation, principals, job and
// upload references, request and record refs, operations and the
// installation. No model request, no job response and no log line may hold
// one.
func TestNoPrivateLinkValueReachesTheModel(t *testing.T) {
	for _, variant := range []story{storyLinked, storyNoGateway} {
		t.Run(variant.String(), func(t *testing.T) {
			m := &branchingModel{}
			e, _ := newAccessEnv(t, m, leakMarker, variant)
			m.signal = e.accessSignal()

			res, raw := e.run(e.accessJob("job-leak"))
			if res.AccessReport == nil || res.Status != StatusReported {
				t.Fatalf("result = %s", raw)
			}
			m.mu.Lock()
			reqs := slices.Clone(m.requests)
			m.mu.Unlock()
			if len(reqs) != 3 {
				t.Fatalf("model got %d requests, want 3", len(reqs))
			}
			check := func(label, text string) {
				t.Helper()
				if strings.Contains(strings.ToLower(text), strings.ToLower(leakMarker)) {
					t.Errorf("%s holds a marker", label)
				}
			}
			for i, r := range reqs {
				check(fmt.Sprintf("model request %d", i+1), r)
			}
			check("job response", string(raw))
			check("investigator log", e.logs.String())

			// The markers must sit in the operator projection, or this test
			// proves nothing.
			ev, err := client.New(client.Config{BaseURL: e.evidence})
			if err != nil {
				t.Fatal(err)
			}
			rows, err := ev.WithToken(detectorToken).Evidence(context.Background(), accessCaseID)
			if err != nil {
				t.Fatal(err)
			}
			marked := map[string]bool{}
			for _, r := range rows {
				if strings.Contains(string(r.Operator), leakMarker) {
					marked[r.Kind+":"+r.Tool] = true
				}
			}
			wantMarked := []string{"signal:", "tool:" + toolLinkRequest}
			if variant == storyLinked {
				wantMarked = append(wantMarked, "tool:"+toolJobActivity)
			}
			for _, w := range wantMarked {
				if !marked[w] {
					t.Errorf("the operator projection of %s holds no marker", w)
				}
			}
		})
	}
}

// TestLinkViewsKeepOnlyRefs feeds the link views values that are not opaque
// refs. The views drop them.
func TestLinkViewsKeepOnlyRefs(t *testing.T) {
	v, ok := dataView(toolLinkRequest, json.RawMessage(`{"requests":1,"linked":1,"links":[{"request_ref":"req-guest-2",
		"observed_at":"2026-12-27T03:41:15Z","status":"linked by name","job_ref":"job-2","upload_ref":"upload-2",
		"operation_ref":"GET /v1/guests/{id}","principal":"thumbnail-worker"}]}`))
	b, _ := json.Marshal(v)
	for _, leak := range []string{"req-guest", "job-2", "upload-2", "by name", "guests", "thumbnail"} {
		if !ok || strings.Contains(string(b), leak) {
			t.Errorf("link view keeps %q: %s", leak, b)
		}
	}
	v, ok = dataView(toolJobActivity, json.RawMessage(`{"job_ref":"job-2","upload_ref":"U1","requests":3,"operations":1,
		"by_operation":[{"operation_ref":"PUT /v1/uploads","requests":3}],"principal":"thumbnail-worker"}`))
	b, _ = json.Marshal(v)
	if !ok || strings.Contains(string(b), "job-2") || strings.Contains(string(b), "uploads") || strings.Contains(string(b), "thumbnail") ||
		!strings.Contains(string(b), `"upload_ref":"U1"`) {
		t.Errorf("job activity view = %s", b)
	}
	if got, err := parseJobRefArgs(json.RawMessage(`{"job_ref":"W2"}`)); err != nil || string(got) != `{"job_ref":"W2"}` {
		t.Errorf("parseJobRefArgs = %s, %v", got, err)
	}
	for _, raw := range []string{`{"job_ref":"job-2"}`, `{}`, `{"job_ref":"W1","upload_ref":"U1"}`} {
		if _, err := parseJobRefArgs(json.RawMessage(raw)); err == nil {
			t.Errorf("parseJobRefArgs accepted %s", raw)
		}
	}
}

func TestAccessJobValidation(t *testing.T) {
	e, _ := newAccessEnv(t, nil, "", storyLinked)
	job := e.accessJob("job-guard-access")
	job.Role = RoleGuard
	body, _ := json.Marshal(job)
	if status, raw := e.post(e.signer, body); status != http.StatusUnprocessableEntity || !strings.Contains(string(raw), "recipe must be") {
		t.Errorf("guard with access.v1 = %d %s", status, raw)
	}
}
