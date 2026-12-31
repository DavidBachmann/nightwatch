package detector

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// evaluateSpike posts the demo spike and evaluates it, so NW-42 has a queued
// investigate job and its first page.
func (h *harness) evaluateSpike() {
	h.t.Helper()
	h.mustPost(readEvents("spike", spikeReads, minute, "region-1", "region-2", "region-3")...)
	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)
	if incs := h.incidents(); len(incs) != 1 {
		h.t.Fatalf("incidents = %+v, want NW-42", incs)
	}
}

// openSpike evaluates the demo spike, lets the triage deadline pass and
// sends the first page, so the job's result goes out as update 2.
func (h *harness) openSpike() {
	h.t.Helper()
	h.evaluateSpike()
	h.clock.Set(complete.Add(time.Duration(h.cfg.Notifier.TriageDeadline)))
	h.w.deliverDue(ctx)
}

// dispatch runs one dispatch tick and waits for the jobs it started.
func (h *harness) dispatch() {
	h.w.dispatchDue(ctx)
	h.w.running.Wait()
}

func (h *harness) record(id int64) cases.CaseRecord {
	h.t.Helper()
	rec, err := h.store.CaseRecord(ctx, id)
	if err != nil {
		h.t.Fatal(err)
	}
	return rec
}

func actions(rec cases.CaseRecord) []string {
	var out []string
	for _, a := range rec.Audit {
		out = append(out, a.Action)
	}
	return out
}

func displayed(t *testing.T, r *cases.JobResult) report.Report {
	t.Helper()
	var rep report.Report
	if err := json.Unmarshal(r.DisplayedReport, &rep); err != nil {
		t.Fatalf("displayed report: %v", err)
	}
	return rep
}

func TestDispatchStoresResultAndQueuesUpdate(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.clock.Advance(time.Second)
	h.dispatch()

	signals, auth := h.evidence.registered()
	wantSignal := client.Signal{
		Code: "integration_read_surge", Service: cred.Service, Environment: cred.Environment,
		IntegrationRef: cred.IntegrationRef, CredentialRef: cred.CredentialRef, WindowStart: minute, WindowEnd: signalEnd,
		ObservedRequests: spikeReads, ExpectedRequests: 12, RegionsObserved: 3, RegionsExpected: 1,
	}
	if len(signals) != 1 || signals[0] != wantSignal {
		t.Errorf("signals = %+v\nwant %+v", signals, wantSignal)
	}
	for _, a := range auth {
		if a != "Bearer "+evidenceToken {
			t.Errorf("evidence call with Authorization %q, want the detector's token", a)
		}
	}

	rec := h.record(42)
	// A checked suspected_misuse report still needs a person.
	if rec.Incident.State != cases.StateNeedsHuman || rec.Incident.Assessment != "suspected_misuse" {
		t.Errorf("incident = %s %q, want needs_human suspected_misuse", rec.Incident.State, rec.Incident.Assessment)
	}
	j := rec.Jobs[0]
	if j.Status != cases.JobDone || j.Attempts != 1 || j.Result == nil {
		t.Fatalf("job = %+v, want done after one attempt with a result", j)
	}
	r := j.Result
	if r.Status != "reported" || r.Verification != cases.Verified || r.Attempt != 1 || len(r.Problems) != 0 {
		t.Errorf("result = %+v, want a verified report from attempt 1", r)
	}
	if r.Confidence != "high" || len(r.ConfidenceReasons) != 4 {
		t.Errorf("confidence = %s %q, want high with its reasons", r.Confidence, r.ConfidenceReasons)
	}
	if rep := displayed(t, r); rep.Source != report.SourceModel || rep.Assessment != report.AssessmentSuspectedMisuse {
		t.Errorf("displayed report = %s %s, want the model's suspected_misuse", rep.Source, rep.Assessment)
	}
	if hasMarker(string(r.Report)) || hasMarker(string(r.DisplayedReport)) {
		t.Error("the stored report holds a field the result type does not define")
	}

	if len(rec.Deliveries) != 2 {
		t.Fatalf("deliveries = %+v, want the first page and update 2", rec.Deliveries)
	}
	d := rec.Deliveries[1]
	want := "Investigation finished: this key may be misused (confidence high). Open the case and decide what to do."
	if d.UpdateNo != 2 || d.Kind != cases.KindPage || d.Symptom != want || !d.ObservedAt.Equal(signalEnd) {
		t.Errorf("update 2 = %+v, want the fixed symptom %q", d, want)
	}
	wantActions := []string{"incident.opened", "job.queued", "page.queued", "page.triage", "page.triage", "delivery.attempt",
		"delivery.result", "job.claimed", "scheduler.check", "job.result", "scheduler.check", "incident.state", "page.queued"}
	if got := actions(rec); !slices.Equal(got, wantActions) {
		t.Errorf("audit = %v\nwant %v", got, wantActions)
	}

	h.w.deliverDue(ctx)
	_, msgs := h.notifier.calls()
	if len(msgs) != 2 || msgs[1].UpdateNo != 2 || msgs[1].Symptom != want {
		t.Errorf("pages = %+v, want update 2 sent", msgs)
	}
}

// The result, the incident change, the audit rows and update 2 commit
// together: when the page cannot be queued, nothing of the result stays.
func TestDispatchRecordsInOneTransaction(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))

	db, err := sql.Open("sqlite", h.dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `CREATE TRIGGER fail_update BEFORE INSERT ON deliveries
		BEGIN SELECT RAISE(ABORT, 'injected delivery failure'); END`); err != nil {
		t.Fatal(err)
	}
	h.dispatch()

	rec := h.record(42)
	if j := rec.Jobs[0]; j.Status != cases.JobPending || j.Result != nil {
		t.Errorf("job = %+v, want pending without a result", j)
	}
	if rec.Incident.State != cases.StateInvestigating || rec.Incident.Assessment != "" || len(rec.Deliveries) != 1 {
		t.Errorf("incident %s %q with %d deliveries, want it unchanged", rec.Incident.State, rec.Incident.Assessment, len(rec.Deliveries))
	}
	if got := actions(rec); slices.Contains(got, "job.result") || slices.Contains(got, "incident.state") {
		t.Errorf("audit = %v, want no result rows", got)
	}
	if !strings.Contains(h.logs.String(), "injected delivery failure") {
		t.Error("the failed commit was not logged")
	}

	if _, err := db.ExecContext(ctx, `DROP TRIGGER fail_update`); err != nil {
		t.Fatal(err)
	}
	// The lease runs out, and the next attempt commits.
	h.clock.Advance(h.w.dispatch.lease)
	h.dispatch()
	rec = h.record(42)
	if j := rec.Jobs[0]; j.Status != cases.JobDone || j.Result == nil || j.Result.Attempt != 2 {
		t.Errorf("job = %+v, want done on attempt 2", j)
	}
	if len(rec.Deliveries) != 2 {
		t.Errorf("deliveries = %d, want update 2 queued", len(rec.Deliveries))
	}
	if calls := h.investigator.received(); len(calls) != 2 || calls[0].job.JobID != calls[1].job.JobID {
		t.Errorf("investigator calls = %d, want two with the same job ID", len(calls))
	}
}

func TestDispatchSignsRequestAndGrant(t *testing.T) {
	h := newHarness(t, alwaysAccept, func(c *config.Config) { c.Investigator.Deadline = config.Duration(120 * time.Second) })
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	sent := h.clock.Now()
	h.dispatch()

	calls := h.investigator.received()
	if len(calls) != 1 {
		t.Fatalf("investigator calls = %d, want 1", len(calls))
	}
	c := calls[0]
	if c.verifyErr != nil {
		t.Errorf("the investigator's verifier rejects the request: %v", c.verifyErr)
	}
	if got := c.header.Get("Authorization"); got != "Bearer "+spritesToken {
		t.Errorf("Authorization = %q, want the Sprites token", got)
	}
	if got := c.header.Get("Accept"); got != "application/json" {
		t.Errorf("Accept = %q", got)
	}

	job := c.job
	rec := h.record(42)
	if job.JobID != fmt.Sprintf("%s.%d", h.deliveries()[0].InstallationID, rec.Jobs[0].ID) || job.CaseID != "NW-42" ||
		job.Role != investigator.RoleExpert || job.Recipe != investigator.RecipeActivity || job.DeadlineSeconds != 120 {
		t.Errorf("job = %+v", job)
	}
	wantSignal := investigator.Signal{
		Code: "integration_read_surge", EvidenceID: "E1", Service: cred.Service, Environment: cred.Environment,
		IntegrationRef: cred.IntegrationRef, CredentialRef: cred.CredentialRef, WindowStart: minute, WindowEnd: signalEnd,
		ObservedRequests: spikeReads, ExpectedRequests: 12, RegionsObserved: 3, RegionsExpected: 1,
	}
	if job.Signal != wantSignal {
		t.Errorf("job signal = %+v\nwant %+v", job.Signal, wantSignal)
	}

	claims, err := grant.Verify(grantKey, job.Grant, sent)
	if err != nil {
		t.Fatalf("grant.Verify: %v", err)
	}
	wantTools := []string{"get_identity_history", "compare_activity", "get_deployment", "match_jobs", "summarize_exposure", "check_advisory",
		"compare_response_shape"}
	if claims.CaseID != "NW-42" || claims.Role != "investigator" || !slices.Equal(claims.Tools, wantTools) {
		t.Errorf("claims = %+v", claims)
	}
	if !claims.WindowStart.Equal(minute.Add(-time.Hour)) || !claims.WindowEnd.Equal(signalEnd.Add(10*time.Minute)) {
		t.Errorf("grant window = %v to %v, want an hour before the signal to 10 minutes after", claims.WindowStart, claims.WindowEnd)
	}
	if want := sent.Add(120*time.Second + 60*time.Second).Truncate(time.Second); !claims.ExpiresAt.Equal(want) {
		t.Errorf("grant expires at %v, want deadline plus 60 seconds: %v", claims.ExpiresAt, want)
	}
	if len(claims.JTI) != 32 {
		t.Errorf("jti = %q, want 16 random bytes in hex", claims.JTI)
	}
	if _, err := grant.Verify(grantKey, job.Grant, sent.Add(181*time.Second)); err == nil {
		t.Error("the grant is still valid after the deadline plus 60 seconds")
	}
	if strings.Contains(h.logs.String(), job.Grant) {
		t.Error("the grant reached the log")
	}
}

func TestDetectorRejectsReport(t *testing.T) {
	tests := []struct {
		name  string
		edit  func(map[string]any)
		field string
	}{
		{
			name: "unknown evidence ID",
			edit: func(r map[string]any) {
				r["observations"].([]map[string]any)[0]["evidence"] = []string{"E99"}
			},
			field: "observations[0].evidence[0]",
		},
		{
			name: "contradicts match_jobs",
			edit: func(r map[string]any) {
				r["assessment"] = "attributed_to_approved_job"
				r["attribution"] = map[string]any{"matched_requests": spikeReads, "unmatched_requests": 0, "coverage": "complete"}
				r["recommended_action"].(map[string]any)["type"] = "review_provider_guidance"
			},
			field: "attribution",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, alwaysAccept)
			h.openSpike()
			h.evidence.setRows(demoRows(false))
			rep := attackReport()
			tt.edit(rep)
			h.investigator.setRespond(answer(modelAnswer("reported", rep)))
			h.dispatch()

			rec := h.record(42)
			r := rec.Jobs[0].Result
			if r == nil || r.Verification != cases.Rejected || !slices.Contains(r.Problems, tt.field) {
				t.Fatalf("result = %+v, want rejected with problem %s", r, tt.field)
			}
			shown := displayed(t, r)
			if shown.Source != report.SourceDeterministic || shown.Assessment != report.AssessmentSuspectedMisuse ||
				shown.Attribution != (report.Attribution{MatchedRequests: syncReads, UnmatchedRequests: crawlReads, Coverage: "complete"}) {
				t.Errorf("displayed = %s %s %+v, want the deterministic report from the evidence", shown.Source, shown.Assessment, shown.Attribution)
			}
			var received report.Report
			if err := json.Unmarshal(r.Report, &received); err != nil || received.Source != report.SourceModel {
				t.Errorf("received report = %+v, %v; want it kept for the record", received, err)
			}
			if rec.Incident.State != cases.StateNeedsHuman || rec.Incident.Assessment != "suspected_misuse" {
				t.Errorf("incident = %s %q, want needs_human with the deterministic assessment", rec.Incident.State, rec.Incident.Assessment)
			}
			var rejected *cases.AuditEntry
			for i, a := range rec.Audit {
				if a.Action == "report.rejected" {
					rejected = &rec.Audit[i]
				}
			}
			if rejected == nil || !strings.Contains(rejected.Result, tt.field) {
				t.Errorf("audit = %+v, want report.rejected naming %s", rec.Audit, tt.field)
			}
			want := "Investigation finished, but the AI's report failed the detector's check. From the evidence alone: this key may be misused (confidence high). Open the case and decide what to do."
			if d := rec.Deliveries[len(rec.Deliveries)-1]; d.UpdateNo != 2 || d.Symptom != want {
				t.Errorf("update 2 = %+v, want %q", d, want)
			}
		})
	}
}

func TestEvidenceDownLeavesReportUnverified(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setListDown(true)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()

	rec := h.record(42)
	r := rec.Jobs[0].Result
	if r == nil || r.Verification != cases.Unverified {
		t.Fatalf("result = %+v, want unverified", r)
	}
	if rec.Incident.State != cases.StateNeedsHuman || rec.Incident.Assessment != "" {
		t.Errorf("incident = %s %q, want needs_human without an unchecked assessment", rec.Incident.State, rec.Incident.Assessment)
	}
	if r.Confidence != "" || len(r.ConfidenceReasons) != 0 {
		t.Errorf("confidence = %s %q, want none for an unchecked answer", r.Confidence, r.ConfidenceReasons)
	}
	want := "Investigation finished, but the detector could not check the report. Open the case and decide what to do."
	if d := rec.Deliveries[1]; d.Symptom != want {
		t.Errorf("update 2 = %q, want %q", d.Symptom, want)
	}
}

// failOnce answers the first call with fail and later calls with a good
// report.
func failOnce(fail func(job investigator.Job, w http.ResponseWriter, r *http.Request)) func(int, investigator.Job, http.ResponseWriter, *http.Request) {
	good := answer(modelAnswer("reported", attackReport()))
	return func(call int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			fail(job, w, r)
			return
		}
		good(call, job, w, r)
	}
}

func TestJobAttemptFailuresAreRetried(t *testing.T) {
	result := func(edit func(map[string]any)) func(investigator.Job, http.ResponseWriter, *http.Request) {
		return func(job investigator.Job, w http.ResponseWriter, r *http.Request) {
			body := modelAnswer("reported", attackReport())
			body["job_id"] = job.JobID
			edit(body)
			json.NewEncoder(w).Encode(body)
		}
	}
	tests := []struct {
		name   string
		fail   func(investigator.Job, http.ResponseWriter, *http.Request)
		reason string
	}{
		{"network", func(_ investigator.Job, w http.ResponseWriter, _ *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close()
		}, "post to investigator"},
		{"server error", func(_ investigator.Job, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"status": "unavailable", "error_code": "state_unavailable"}`))
		}, "status 503, error code state_unavailable"},
		{"job ID conflict", func(_ investigator.Job, w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"status": "rejected", "error_code": "job_id_conflict", "message": "` + marker + `"}`))
		}, "status 409, error code job_id_conflict"},
		{"bad body", func(_ investigator.Job, w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"job_id": "` + marker))
		}, "not a JSON result"},
		{"failed status", result(func(b map[string]any) { b["status"] = "failed"; b["report"] = nil }), "answered status failed"},
		{"another job", result(func(b map[string]any) { b["job_id"] = "other" }), "names another job"},
		{"no report", result(func(b map[string]any) { b["report"] = nil }), "has no report"},
		{"unknown status", result(func(b map[string]any) { b["status"] = marker }), "unknown status"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, alwaysAccept)
			h.openSpike()
			h.evidence.setRows(demoRows(false))
			h.investigator.setRespond(failOnce(tt.fail))
			h.dispatch()

			rec := h.record(42)
			j := rec.Jobs[0]
			if j.Status != cases.JobPending || j.Attempts != 1 || !strings.Contains(j.LastError, tt.reason) {
				t.Fatalf("job = %+v, want pending after attempt 1 with %q", j, tt.reason)
			}
			if hasMarker(j.LastError) || hasMarker(h.logs.String()) {
				t.Error("response text reached the job row or the log")
			}
			if rec.Incident.State != cases.StateInvestigating || len(rec.Deliveries) != 1 {
				t.Errorf("incident %s with %d deliveries, want unchanged", rec.Incident.State, len(rec.Deliveries))
			}

			h.dispatch()
			if n := len(h.investigator.received()); n != 1 {
				t.Fatalf("investigator called %d times before the retry was due", n)
			}
			// The first retry waits 30 to 60 seconds.
			h.clock.Advance(jobRetryBase)
			h.dispatch()
			if j := h.record(42).Jobs[0]; j.Status != cases.JobDone || j.Result == nil || j.Result.Attempt != 2 {
				t.Errorf("job = %+v, want done on attempt 2", j)
			}
		})
	}
}

func TestJobTimeoutIsRetried(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h.investigator.setRespond(func(int, investigator.Job, http.ResponseWriter, *http.Request) { <-release })
	signer := h.w.investigator.(*investigatorClient).signer
	short, err := newInvestigatorClient(h.investigator.srv.URL, spritesToken, signer, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	h.w.investigator = short
	h.dispatch()

	j := h.record(42).Jobs[0]
	if j.Status != cases.JobPending || j.Attempts != 1 || !strings.Contains(j.LastError, "deadline exceeded") {
		t.Errorf("job = %+v, want a counted attempt that timed out", j)
	}
}

func TestJobUsesUpAttemptsThenNeedsHuman(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	for attempt := 1; attempt <= MaxJobAttempts; attempt++ {
		h.dispatch()
		j := h.record(42).Jobs[0]
		if j.Attempts != attempt {
			t.Fatalf("attempts = %d, want %d", j.Attempts, attempt)
		}
		h.clock.Advance(2 * jobRetryBase)
	}

	rec := h.record(42)
	if j := rec.Jobs[0]; j.Status != cases.JobFailed || j.Result != nil {
		t.Errorf("job = %+v, want failed without a result", j)
	}
	if rec.Incident.State != cases.StateNeedsHuman {
		t.Errorf("state = %s, want needs_human", rec.Incident.State)
	}
	want := "The investigation could not finish. Open the case and decide what to do."
	if len(rec.Deliveries) != 2 || rec.Deliveries[1].Symptom != want || rec.Deliveries[1].UpdateNo != 2 {
		t.Errorf("deliveries = %+v, want update 2: %q", rec.Deliveries, want)
	}
	h.dispatch()
	if n := len(h.investigator.received()); n != MaxJobAttempts {
		t.Errorf("investigator calls = %d, want %d", n, MaxJobAttempts)
	}
}

func TestStaleFenceResultIsDiscarded(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	send := answer(modelAnswer("reported", attackReport()))
	// While the investigator works, the first claim's lease runs out and a
	// second claim takes the job.
	var second cases.JobClaim
	h.investigator.setRespond(func(call int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		if call == 1 {
			h.clock.Advance(h.w.dispatch.lease)
			c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
			if err != nil || !ok {
				t.Errorf("second claim = %v, %v", ok, err)
			}
			second = c
		}
		send(call, job, w, r)
	})

	first, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	h.w.runJob(ctx, first)
	rec := h.record(42)
	if j := rec.Jobs[0]; j.Status != cases.JobPending || j.Result != nil || second.Fence <= first.Fence {
		t.Errorf("job = %+v, want the stale result discarded", j)
	}
	if !strings.Contains(h.logs.String(), "job result discarded") {
		t.Error("the discarded result was not logged")
	}

	// A claim that is stale before it sends never wakes the investigator.
	h.w.runJob(ctx, first)
	if n := len(h.investigator.received()); n != 1 {
		t.Errorf("investigator calls = %d, want none for a stale claim", n-1)
	}
	if !strings.Contains(h.logs.String(), "job not sent") {
		t.Error("the stale send was not logged")
	}

	h.w.runJob(ctx, second)
	if j := h.record(42).Jobs[0]; j.Status != cases.JobDone || j.Result == nil || j.Result.Attempt != 2 {
		t.Errorf("job = %+v, want the current claim's result", j)
	}
}

func TestShutdownReleasesJob(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	received := make(chan struct{}, 1)
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, r *http.Request) {
		received <- struct{}{}
		<-r.Context().Done()
	})

	runCtx, stop := context.WithCancel(ctx)
	h.w.dispatchDue(runCtx)
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the investigator was never called")
	}
	stop()
	h.w.running.Wait()

	rec := h.record(42)
	if j := rec.Jobs[0]; j.Status != cases.JobPending || j.Attempts != 0 {
		t.Errorf("job = %+v, want pending with the attempt not counted", j)
	}
	if rec.Incident.State != cases.StateInvestigating {
		t.Errorf("state = %s, want investigating", rec.Incident.State)
	}
	if !strings.Contains(h.logs.String(), "job interrupted by shutdown") {
		t.Error("the interrupted attempt was not logged")
	}
	// The job is due at once.
	c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), time.Minute)
	if err != nil || !ok || c.Attempt != 1 || c.Fence != 2 {
		t.Errorf("claim after release = %+v, %v, %v; want attempt 1 with fence 2", c, ok, err)
	}
}

// The investigator wakes while the first page is in flight: a job never
// waits for a page, so a notifier outage never holds up the case.
func TestJobRunsWhileFirstPageIsInFlight(t *testing.T) {
	received := make(chan struct{}, 1)
	h := newHarness(t, func(_ int, w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		received <- struct{}{}
		<-r.Context().Done()
	}, func(c *config.Config) { c.Notifier.Timeout = config.Duration(300 * time.Millisecond) })
	h.evaluateSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.clock.Set(complete.Add(time.Duration(h.cfg.Notifier.TriageDeadline)))

	done := make(chan struct{})
	go func() {
		h.w.deliverDue(ctx)
		close(done)
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the notifier was never called")
	}
	h.dispatch()
	if j := h.record(42).Jobs[0]; len(h.investigator.received()) != 1 || j.Status != cases.JobDone {
		t.Errorf("job = %+v after %d investigator calls, want done while the page was in flight", j, len(h.investigator.received()))
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deliverDue did not return after the notifier timeout")
	}
}

func TestHangingInvestigatorDoesNotBlockIntake(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	received := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h.investigator.setRespond(func(int, investigator.Job, http.ResponseWriter, *http.Request) {
		received <- struct{}{}
		<-release
	})

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		h.w.Run(runCtx)
		close(done)
	}()
	t.Cleanup(func() {
		stop()
		<-done
	})

	h.mustPost(readEvents("spike", spikeReads, minute, "region-1")...)
	h.clock.Set(complete)
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatcher never called the investigator")
	}
	// The triage deadline passes while the investigator hangs.
	h.clock.Advance(time.Duration(h.cfg.Notifier.TriageDeadline))

	// The investigator now holds a job and does not answer.
	client := &http.Client{Timeout: 2 * time.Second}
	start := time.Now()
	req, _ := http.NewRequest(http.MethodPost, h.api.URL+"/v1/events", jsonBody(t, readEvents("more", 50, minute.Add(time.Minute), "region-1")))
	req.Header.Set("Authorization", "Bearer "+auditToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("intake blocked while the investigator hung: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("status = %d, want 202", resp.StatusCode)
	}
	t.Logf("intake answered in %v while the investigator hung", time.Since(start))

	deadline := time.Now().Add(5 * time.Second)
	for {
		if keys, _ := h.notifier.calls(); len(keys) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the first page was not sent while the investigator hung")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func jsonBody(t *testing.T, events []map[string]any) io.Reader {
	t.Helper()
	b, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatal(err)
	}
	return strings.NewReader(string(b))
}

func TestTriageObserveSendsNoPage(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.mustPost(readEvents("r", 12, minute, "region-9")...)
	h.clock.Set(complete)
	h.w.evaluateWindows(ctx)

	jobs := map[string]any{"matched_requests": 12, "unmatched_requests": 0, "coverage": "complete", "job_refs": []string{"J1"}}
	h.evidence.setRows([]client.OperatorEvidence{
		row(1, "", "ok", "complete", json.RawMessage(`{}`), map[string]any{"code": "unusual_integration_activity"}, map[string]any{}),
		row(2, "match_jobs", "ok", "complete", windowRequest(minute, signalEnd), jobs, map[string]any{}),
	})
	h.investigator.setRespond(answer(map[string]any{
		"status": "reported", "report": nil,
		"triage": map[string]any{"decision": "observe", "hypothesis": "The sync job ran from a new region.", "missing": []string{}, "evidence": []string{"E2"}},
		"trace":  []any{}, "usage": map[string]any{},
	}))
	h.dispatch()

	calls := h.investigator.received()
	if len(calls) != 1 || calls[0].job.Role != investigator.RoleGuard || calls[0].job.Recipe != investigator.RecipeTriage {
		t.Fatalf("calls = %+v, want one Guard job", calls)
	}
	claims, err := grant.Verify(grantKey, calls[0].job.Grant, h.clock.Now())
	if err != nil || !slices.Equal(claims.Tools, []string{"compare_activity", "match_jobs"}) {
		t.Errorf("triage grant = %+v, %v; want the Guard's two tools", claims, err)
	}
	rec := h.record(42)
	if rec.Incident.State != cases.StateReported || rec.Jobs[0].Result.Verification != cases.Verified {
		t.Errorf("incident %s, result %+v; want reported and verified", rec.Incident.State, rec.Jobs[0].Result)
	}
	if len(rec.Deliveries) != 0 {
		t.Errorf("deliveries = %+v, want no page for a checked observe decision", rec.Deliveries)
	}
}

func TestSymptomsHoldNoModelText(t *testing.T) {
	assessments := []report.Assessment{report.AssessmentSuspectedMisuse, report.AssessmentAttributed,
		report.AssessmentInsufficientEvidence, report.AssessmentNoIssueObserved, report.Assessment(marker)}
	overlap := 2
	shape := &report.Shape{RegularCurrent: 1_000_000, NewResponses: 9_000_000, RegularInNewSpan: &overlap}
	levels := []report.Level{"", report.LevelHigh, report.LevelMedium, report.LevelLow, report.Level(marker)}
	for _, a := range assessments {
		for _, state := range []cases.State{cases.StateReported, cases.StateNeedsHuman} {
			for _, v := range []cases.Verification{cases.Verified, cases.Rejected, cases.Unverified} {
				for _, level := range levels {
					s := reportSymptom(a, level, shape, state, v)
					if hasMarker(s) || s == "" || len(s) > 300 {
						t.Errorf("reportSymptom(%s, %s, %s, %s) = %q", a, level, state, v, s)
					}
				}
				if ts := triageSymptom(report.Decision(a), state, v); hasMarker(ts) {
					t.Errorf("triageSymptom = %q", ts)
				}
			}
		}
	}
	if got := reportSymptom(report.AssessmentAttributed, report.LevelHigh, shape, cases.StateReported, cases.Verified); got !=
		"Investigation finished: an approved job explains the requests (confidence high). Review the case when you can." {
		t.Errorf("attributed symptom = %q", got)
	}
	if got := reportSymptom(report.AssessmentSuspectedMisuse, report.LevelHigh, shape, cases.StateNeedsHuman, cases.Unverified); strings.Contains(got, "confidence") {
		t.Errorf("unverified symptom = %q, want no confidence", got)
	}
}
