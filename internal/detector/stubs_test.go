package detector

import (
	"cmp"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// evidenceStub is the evidence service. It answers signals with E1 and
// lists rows for the evidence route. When down is set, every route
// answers 503. A request check finds a response receipt for every
// request, and signs as many as the investigator's match_jobs row matched,
// unless signed is set. It adds a row of kind check, as the evidence
// service does.
type evidenceStub struct {
	srv *httptest.Server

	mu   sync.Mutex
	down bool
	// listDown fails only the evidence route, after a signal succeeded.
	listDown bool
	// listHook runs at the start of each request to the evidence route.
	listHook func(*http.Request)
	rows     []client.OperatorEvidence
	signals  []client.Signal
	auth     []string
	// signed replaces the signed count of a request check when it is not
	// negative. signedNow, when set, replaces it at the time of each check.
	signed    int
	signedNow func() int
	// checks holds the request refs of each request check.
	checks [][]string
	// checkHook runs at the start of each request check, with the number of
	// earlier checks.
	checkHook func(earlier int)
	// notConnected answers each request check that no job source is
	// connected, as an evidence service without a scheduler does.
	notConnected bool
	// sessionSource answers GET /v1/session-source. Without it, no session
	// source is bound.
	sessionSource *client.SessionSource
}

// storageDown is the evidence service's own 503. Its JSON body tells it from
// one of the Fly proxy, which the client would retry.
func storageDown(w http.ResponseWriter) {
	w.WriteHeader(http.StatusServiceUnavailable)
	w.Write([]byte(`{"error":"storage unavailable","code":"storage_unavailable"}`))
}

func newEvidenceStub(t *testing.T) *evidenceStub {
	e := &evidenceStub{signed: -1}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/cases/{case_id}/signals", func(w http.ResponseWriter, r *http.Request) {
		var s client.Signal
		json.NewDecoder(r.Body).Decode(&s)
		e.mu.Lock()
		defer e.mu.Unlock()
		e.auth = append(e.auth, r.Header.Get("Authorization"))
		if e.down {
			storageDown(w)
			return
		}
		e.signals = append(e.signals, s)
		w.Write([]byte(`{"evidence_id": "E1"}`))
	})
	mux.HandleFunc("GET /v1/cases/{case_id}/evidence", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		hook := e.listHook
		e.mu.Unlock()
		if hook != nil {
			hook(r)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.auth = append(e.auth, r.Header.Get("Authorization"))
		if e.down || e.listDown || r.Header.Get("Authorization") != "Bearer "+evidenceToken {
			storageDown(w)
			return
		}
		rows := slices.Clone(e.rows)
		if rows == nil {
			rows = []client.OperatorEvidence{}
		}
		slices.SortStableFunc(rows, func(a, b client.OperatorEvidence) int {
			return cmp.Compare(len(a.EvidenceID), len(b.EvidenceID))*2 + cmp.Compare(a.EvidenceID, b.EvidenceID)
		})
		json.NewEncoder(w).Encode(map[string]any{"case_id": r.PathValue("case_id"), "evidence": rows})
	})
	mux.HandleFunc("POST /v1/cases/{case_id}/request-check", func(w http.ResponseWriter, r *http.Request) {
		var rc client.RequestCheck
		json.NewDecoder(r.Body).Decode(&rc)
		e.mu.Lock()
		hook := e.checkHook
		e.mu.Unlock()
		if hook != nil {
			hook(len(e.requestChecks()))
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.checks = append(e.checks, rc.RequestRefs)
		if e.notConnected && !e.down {
			added := row(e.freeID(), "match_requests", "missing", "none", rawJSON(map[string]any{}), map[string]any{}, map[string]any{})
			added.Kind, added.ErrorCode = "check", report.CodeJobSourceNotConnected
			e.rows = append(e.rows, added)
			json.NewEncoder(w).Encode(client.RequestCheckResult{EvidenceID: added.EvidenceID, Status: "missing",
				ErrorCode: report.CodeJobSourceNotConnected, Coverage: "none"})
			return
		}
		i := slices.IndexFunc(e.rows, func(r client.OperatorEvidence) bool { return r.Tool == "match_jobs" })
		if e.down || r.Header.Get("Authorization") != "Bearer "+evidenceToken || i < 0 {
			storageDown(w)
			return
		}
		var jobs struct {
			Matched int `json:"matched_requests"`
		}
		json.Unmarshal(e.rows[i].Strict, &jobs)
		signed := min(jobs.Matched, len(rc.RequestRefs))
		if e.signed >= 0 {
			signed = e.signed
		}
		if e.signedNow != nil {
			signed = e.signedNow()
		}
		counts := client.RequestCheckCounts{Requests: len(rc.RequestRefs), WithReceipt: len(rc.RequestRefs), Signed: signed,
			Coverage: e.rows[i].Coverage}
		added := row(e.freeID(), "match_requests", "ok", counts.Coverage, rawJSON(map[string]any{}), counts, map[string]any{})
		added.Kind = "check"
		e.rows = append(e.rows, added)
		json.NewEncoder(w).Encode(client.RequestCheckResult{EvidenceID: added.EvidenceID, Status: "ok", Coverage: counts.Coverage,
			Data: counts})
	})
	mux.HandleFunc("GET /v1/session-source", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.down || r.Header.Get("Authorization") != "Bearer "+evidenceToken {
			storageDown(w)
			return
		}
		s := client.SessionSource{Service: r.URL.Query().Get("service"), Environment: r.URL.Query().Get("environment")}
		if e.sessionSource != nil {
			s = *e.sessionSource
		}
		json.NewEncoder(w).Encode(s)
	})
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *evidenceStub) setSessionSource(s *client.SessionSource) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sessionSource = s
}

// freeID returns the lowest free evidence number from 2. The demo rows
// leave E2 free for the check at detection, which the evidence service
// stores before the investigator's first call.
func (e *evidenceStub) freeID() int {
	used := map[string]bool{}
	for _, r := range e.rows {
		used[r.EvidenceID] = true
	}
	n := 2
	for used[fmt.Sprintf("E%d", n)] {
		n++
	}
	return n
}

func (e *evidenceStub) setSigned(n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.signed = n
}

// requestChecks returns the request refs of each request check.
func (e *evidenceStub) requestChecks() [][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.checks)
}

func (e *evidenceStub) setRows(rows []client.OperatorEvidence) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rows = rows
}

func (e *evidenceStub) setDown(down bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.down = down
}

func (e *evidenceStub) setListDown(down bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.listDown = down
}

func (e *evidenceStub) registered() ([]client.Signal, []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.signals), slices.Clone(e.auth)
}

// investigatorCall is one request the investigator stand-in received.
type investigatorCall struct {
	job       investigator.Job
	header    http.Header
	verifyErr error
}

// investigatorStub is the investigator Sprite. respond answers the nth call,
// counting from 1. Without respond it answers 500.
type investigatorStub struct {
	srv      *httptest.Server
	verifier *wakesig.Verifier

	mu      sync.Mutex
	calls   []investigatorCall
	respond func(call int, job investigator.Job, w http.ResponseWriter, r *http.Request)
}

func newInvestigatorStub(t *testing.T) *investigatorStub {
	s := &investigatorStub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var job investigator.Job
		json.Unmarshal(body, &job)
		s.mu.Lock()
		var verifyErr error
		if s.verifier != nil {
			verifyErr = s.verifier.Verify(r, body)
		}
		s.calls = append(s.calls, investigatorCall{job: job, header: r.Header.Clone(), verifyErr: verifyErr})
		n, respond := len(s.calls), s.respond
		s.mu.Unlock()
		if respond == nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		respond(n, job, w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *investigatorStub) setVerifier(v *wakesig.Verifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verifier = v
}

func (s *investigatorStub) setRespond(f func(int, investigator.Job, http.ResponseWriter, *http.Request)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.respond = f
}

func (s *investigatorStub) received() []investigatorCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.calls)
}

// newInvestigatorVerifier checks requests as the investigator does: for its
// own audience, with the public half of the detector's key.
func newInvestigatorVerifier(t *testing.T, cfg config.Config, clk *clock.Fake) *wakesig.Verifier {
	t.Helper()
	v, err := wakesig.NewVerifier(wakesig.AudienceInvestigator, map[string]ed25519.PublicKey{
		cfg.WakeSigning.KeyID: cfg.WakeSigning.PrivateKey.Public().(ed25519.PublicKey),
	}, clk)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// answer returns a respond function that sends result with the job's ID.
// Extra fields go into the JSON beside the result fields.
func answer(result map[string]any) func(int, investigator.Job, http.ResponseWriter, *http.Request) {
	return func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		body := map[string]any{"job_id": job.JobID}
		for k, v := range result {
			body[k] = v
		}
		json.NewEncoder(w).Encode(body)
	}
}

// The demo spike: 859 reads in the signal minute from three regions. The
// sync job accounts for 12 of them.
const (
	spikeReads   = 859
	syncReads    = 12
	crawlReads   = spikeReads - syncReads
	recordsShown = 84291
)

var (
	signalEnd   = minute.Add(time.Minute)
	grantStart  = minute.Add(-time.Hour)
	grantEnd    = signalEnd.Add(10 * time.Minute)
	collectedAt = minute.Add(2*time.Minute + 5*time.Second)
	// marker stands for model reasoning. No view may show it.
	marker = "MODEL-REASONING-MARKER"
)

func rawJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func windowRequest(start, end time.Time) json.RawMessage {
	w := map[string]any{"start": start, "end": end}
	return rawJSON(map[string]any{
		"args":      map[string]any{"window_start": start, "window_end": end},
		"effective": map[string]any{"requested": w, "window": w, "clamped": false},
	})
}

func row(id int, tool, status, coverage string, request json.RawMessage, strict, operator any) client.OperatorEvidence {
	kind := "tool"
	if tool == "" {
		kind = "signal"
	}
	return client.OperatorEvidence{
		CaseID: "NW-42", EvidenceID: fmt.Sprintf("E%d", id), Kind: kind, Tool: tool, Status: status,
		Coverage: coverage, Gaps: []client.Gap{}, CollectedAt: collectedAt.Add(time.Duration(id) * time.Second),
		GrantJTI: "jti-1", Request: request, Strict: rawJSON(strict), Operator: rawJSON(operator),
	}
}

// demoRows returns the evidence of the attack run, or of the control run in
// which a signed backfill receipt accounts for every request.
func demoRows(control bool) []client.OperatorEvidence {
	signal := map[string]any{
		"code": "integration_read_surge", "service": cred.Service, "environment": cred.Environment,
		"integration_ref": cred.IntegrationRef, "credential_ref": cred.CredentialRef,
		"window_start": minute, "window_end": signalEnd, "observed_requests": spikeReads,
		"expected_requests": 12, "regions_observed": 3, "regions_expected": 1,
	}
	grantWindow := map[string]any{"start": grantStart, "end": grantEnd}
	jobs := map[string]any{"matched_requests": syncReads, "unmatched_requests": crawlReads, "coverage": "complete", "job_refs": []string{"J1"}}
	jobsPrivate := map[string]any{
		"credential_ref": cred.CredentialRef, "dataset_scope": "analytics.events", "observed_requests": spikeReads,
		"jobs": []map[string]any{{"job_id": "sync-0341", "approved_by": "ops-lead@example.test", "requests": syncReads}},
	}
	if control {
		jobs = map[string]any{"matched_requests": spikeReads, "unmatched_requests": 0, "coverage": "complete", "job_refs": []string{"J1", "J2"}}
		jobsPrivate["jobs"] = []map[string]any{
			{"job_id": "sync-0341", "approved_by": "ops-lead@example.test", "requests": syncReads},
			{"job_id": "backfill-2026-12", "approved_by": "data-lead@example.test", "requests": crawlReads},
		}
	}
	return []client.OperatorEvidence{
		row(1, "", "ok", "complete", json.RawMessage(`{}`), signal, map[string]any{"signal": signal, "received_at": complete}),
		row(3, "get_identity_history", "ok", "complete",
			rawJSON(map[string]any{"args": map[string]any{}, "effective": map[string]any{"credential_ref": cred.CredentialRef, "window": grantWindow}}),
			map[string]any{"age_days": 183, "status": "active", "scope_changes_in_window": 0, "last_rotated_days": nil},
			map[string]any{"credential_ref": cred.CredentialRef, "owner": "data-team@example.test", "scopes": []string{"events:read"}}),
		row(4, "compare_activity", "ok", "complete", windowRequest(minute, signalEnd),
			map[string]any{"observed_requests": spikeReads, "expected_requests": 12, "regions_observed": 3, "regions_expected": 1, "new_region_refs": []string{"R1", "R2"}},
			map[string]any{"new_regions": []string{"fly-ams", "fly-sin"}, "expected_regions": []string{"fly-iad"}}),
		row(5, "get_deployment", "ok", "complete",
			rawJSON(map[string]any{"args": map[string]any{}, "effective": map[string]any{"window": grantWindow}}),
			map[string]any{"releases_in_window": 0, "last_release_age_minutes": 4320, "release_ref": "D1"},
			map[string]any{"release": "v2026.12.24-1", "deployed_by": "ci@example.test"}),
		row(6, "match_jobs", "ok", "complete", windowRequest(minute, signalEnd), jobs, jobsPrivate),
		row(7, "summarize_exposure", "ok", "complete", windowRequest(minute, signalEnd),
			map[string]any{"distinct_records": recordsShown, "rows_returned": recordsShown, "duplicate_rows": 0, "counting_method": "distinct_record_refs"},
			map[string]any{"dataset_scope": "analytics.events", "tables": []string{"events_2026_12"}}),
		row(8, "check_advisory", "ok", "complete", windowRequest(minute, signalEnd),
			map[string]any{"advisory_ref": "A1", "applies": true, "overlap_minutes": 1, "issued_before_window": true},
			map[string]any{"advisory_id": "VENDOR-2026-117", "title": "Vendor token exposure <script>alert(1)</script>"}),
	}
}

// attackReport is a model report that fits the attack evidence.
func attackReport() map[string]any {
	return map[string]any{
		"assessment": "suspected_misuse",
		"summary":    "No approved job accounts for 847 of 859 requests through analytics-sync, and scheduler coverage is complete. The evidence cannot identify the caller.",
		"observations": []map[string]any{
			{"text": "The integration made 859 requests in the signal window against a baseline of 12, from 3 regions.", "evidence": []string{"E1", "E4"}},
			{"text": "Signed job receipts account for 12 requests, and 847 requests match no approved job.", "evidence": []string{"E6"}},
			{"text": "Successful responses returned 84291 distinct records.", "evidence": []string{"E7"}},
			{"text": "A provider advisory for this integration overlaps the window.", "evidence": []string{"E8"}},
		},
		"hypotheses": []map[string]any{
			{"text": "Someone outside the approved jobs used the credential.", "status": "supported", "evidence": []string{"E6"},
				"would_distinguish": "Provider access logs that identify the client behind the unmatched requests."},
			{"text": "An approved job ran without a signed receipt.", "status": "contradicted", "evidence": []string{"E6"},
				"would_distinguish": "A signed receipt that lists the unmatched requests."},
		},
		"unknowns": []string{"Who sent the requests.", "Whether the caller kept the returned data."},
		"recommended_action": map[string]any{
			"type": "review_suspension_and_rotation", "rationale": "847 requests match no approved job while coverage is complete.",
			"impact": "Pausing the connection will delay analytics updates.", "evidence": []string{"E6", "E7"},
		},
		"attribution": map[string]any{"matched_requests": syncReads, "unmatched_requests": crawlReads, "coverage": "complete"},
		"source":      "model",
	}
}

// controlReport is a model report that fits the control evidence.
func controlReport() map[string]any {
	return map[string]any{
		"assessment": "attributed_to_approved_job",
		"summary":    "Signed job receipts account for all 859 requests through analytics-sync in the window. A provider advisory overlaps the window and needs a separate review.",
		"observations": []map[string]any{
			{"text": "Signed job receipts for the sync job and an approved backfill account for every request.", "evidence": []string{"E6"}},
			{"text": "A provider advisory for this integration overlaps the window.", "evidence": []string{"E8"}},
		},
		"hypotheses": []map[string]any{
			{"text": "The approved backfill explains the spike.", "status": "supported", "evidence": []string{"E6"},
				"would_distinguish": "Requests in the window that no signed receipt lists."},
		},
		"unknowns": []string{"Whether the provider advisory affects this credential."},
		"recommended_action": map[string]any{
			"type": "review_provider_guidance", "rationale": "Receipts account for every request, but a provider advisory overlaps the window.",
			"impact": "A guidance review does not change the integration.", "evidence": []string{"E6", "E8"},
		},
		"attribution": map[string]any{"matched_requests": spikeReads, "unmatched_requests": 0, "coverage": "complete"},
		"source":      "model",
	}
}

// demoTrace is the trace of a finished job. Its details stand in for text
// that must never reach a view.
func demoTrace() []map[string]any {
	at := collectedAt
	entry := func(sec int, kind, name, status, id, detail string) map[string]any {
		return map[string]any{"at": at.Add(time.Duration(sec) * time.Second), "kind": kind, "name": name, "status": status,
			"evidence_id": id, "detail": detail}
	}
	return []map[string]any{
		entry(0, "recipe", "integration-activity.v1", "started", "", "prompt_version=expert.v2"),
		entry(1, "model", "anthropic/claude-opus-5.5", "ok", "", marker),
		entry(2, "tool", "get_identity_history", "ok", "E3", ""),
		entry(3, "tool", "compare_activity", "ok", "E4", ""),
		entry(4, "tool", "get_deployment", "ok", "E5", ""),
		entry(5, "tool", "match_jobs", "ok", "E6", ""),
		entry(6, "tool", "summarize_exposure", "ok", "E7", ""),
		entry(7, "tool", "check_advisory", "ok", "E8", ""),
		entry(7, "tool", "steal_data", "ok", "E10", ""),
		entry(8, "validation", "submit_report", "passed", "", marker),
	}
}

// modelAnswer is a finished Expert job with an unknown field that holds the
// reasoning marker.
func modelAnswer(status string, rep map[string]any) map[string]any {
	return map[string]any{
		"status":    status,
		"report":    rep,
		"triage":    nil,
		"trace":     demoTrace(),
		"usage":     map[string]any{"model_calls": 3, "tool_calls": 6, "input_tokens": 9100, "output_tokens": 1400, "cost_usd": 0.064, "model": "anthropic/claude-opus-5.5"},
		"reasoning": marker,
	}
}

func hasMarker(s string) bool { return strings.Contains(s, marker) }
