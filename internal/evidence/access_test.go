package evidence

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

const (
	testGatewayToken = "gateway-token-0123456789"
	accessCase       = "NW-50"
	accessCredential = "cred-thumb"
	accessService    = "guest-api"
	accessEnv        = "demo"
)

// accessSeed is the thumbnail worker's story. The scheduler creates job 1
// for upload 1 and job 2 for upload 2 in the same second. Each job reads its
// upload and writes a thumbnail in the minute before the signal. At
// 03:41:15 the guest API returns one guest record to the worker's
// credential, and the gateway attaches job 2 to that read. tag starts every
// private value, so a leak test can look for it.
type accessSeed struct {
	tag          string
	installation string
	receipts     []responseReceiptJSON
	gateway      []gatewayRecordJSON
	jobs         []receipt.JobRecord
}

func newAccessSeed(tag string) *accessSeed {
	s := &accessSeed{tag: tag, installation: tag + "nw-demo"}
	created := demoMinute.Add(-30 * time.Second)
	for _, job := range []struct {
		n  string
		at time.Duration
	}{{"1", -19 * time.Second}, {"2", -20 * time.Second}} {
		at := demoMinute.Add(job.at)
		s.access("req-upload-"+job.n, "job-"+job.n, "GET /v1/uploads/{id}", at, "upload-rec-"+job.n)
		s.access("req-thumb-"+job.n, "job-"+job.n, "PUT /v1/uploads/{id}/thumbnail", at.Add(10*time.Second), "upload-rec-"+job.n)
		s.jobs = append(s.jobs, s.jobRecord("job-"+job.n, "upload-"+job.n, created))
	}
	s.access("req-guest-2", "job-2", "GET /v1/guests/{id}", demoMinute.Add(15*time.Second), "guest-0042")
	return s
}

// access adds one request of the worker: its response receipt and its
// gateway record.
func (s *accessSeed) access(request, job, operation string, at time.Time, record string) {
	s.receipts = append(s.receipts, responseReceiptJSON{
		RequestRef: s.tag + request, CredentialRef: accessCredential, IntegrationRef: "thumbnail-worker",
		RegionRef: "fly-iad", ObservedAt: at, Outcome: outcomeSuccess, RecordRefs: []string{s.tag + record},
	})
	s.gateway = append(s.gateway, s.gatewayRecord(request, job, operation, at))
}

func (s *accessSeed) gatewayRecord(request, job, operation string, at time.Time) gatewayRecordJSON {
	g := gatewayRecordJSON{
		Installation: s.installation, Environment: accessEnv, Service: accessService,
		RequestRef: s.tag + request, CredentialRef: accessCredential, PrincipalRef: s.tag + "thumbnail-worker",
		Operation: strings.Replace(operation, "/v1/", "/v1/"+s.tag, 1), ObservedAt: at,
	}
	if job != "" {
		g.JobRef = s.tag + job
	}
	return g
}

func (s *accessSeed) jobRecord(job, upload string, created time.Time) receipt.JobRecord {
	return receipt.JobRecord{
		Installation: s.installation, Environment: accessEnv, Service: accessService,
		JobRef: s.tag + job, PrincipalRef: s.tag + "thumbnail-worker", UploadRef: s.tag + upload,
		CreatedAt: created, SignedAt: created.Add(time.Second),
	}
}

// read returns the gateway record of the guest read.
func (s *accessSeed) read() *gatewayRecordJSON { return &s.gateway[len(s.gateway)-1] }

// job returns the job record of job n, counting from 1.
func (s *accessSeed) job(n int) *receipt.JobRecord { return &s.jobs[n-1] }

// accessHarness serves the gateway for installation tag+"nw-demo", and
// monitors the worker's credential.
func accessHarness(t *testing.T, tag string, edit ...func(*Config)) *harness {
	t.Helper()
	return accessHarnessWithLog(t, io.Discard, tag, edit...)
}

// accessHarnessWithLog is accessHarness with the service's logs in logs.
func accessHarnessWithLog(t *testing.T, logs io.Writer, tag string, edit ...func(*Config)) *harness {
	t.Helper()
	h := newHarnessWithLog(t, logs, append([]func(*Config){func(c *Config) {
		c.Installation = tag + "nw-demo"
		c.Gateway = Gateway{TokenEnv: "GATEWAY_TOKEN", Token: testGatewayToken}
		c.Credentials = append(c.Credentials, Credential{
			CredentialRef: accessCredential, ExpectedPerMinute: 0, ExpectedRegions: []string{"fly-iad"}, DatasetScope: "guests.records",
		})
	}}, edit...)...)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	return h
}

// accessSignal is the case signal. It names the guest read, its private
// request ID and its operation, which link_request must link and nothing
// else.
func accessSignal(tag string) signalJSON {
	return signalJSON{
		Code: "new_caller", Service: accessService, Environment: accessEnv,
		IntegrationRef: "thumbnail-worker", CredentialRef: accessCredential,
		WindowStart: demoMinute, WindowEnd: demoMinute.Add(time.Minute),
		ObservedRequests: 1, ExpectedRequests: 0, RegionsObserved: 1, RegionsExpected: 1,
		RequestRef: tag + "req-guest-2", Operation: "GET /v1/" + tag + "guests/{id}",
	}
}

// accessGrantWindow starts an hour before the signal, as the detector's grants
// do.
func accessGrantWindow() window {
	return window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Minute)}
}

// load posts the seed and the signal, and returns a grant for the case.
func (h *harness) load(s *accessSeed) string {
	h.t.Helper()
	h.postReceipts(s.receipts)
	if len(s.gateway) > 0 {
		if status, body := h.do("POST", "/v1/gateway/records", testGatewayToken, gatewayBatchJSON{Records: s.gateway}); status != http.StatusOK {
			h.t.Fatalf("post gateway records = %d %s", status, body)
		}
	}
	for _, j := range s.jobs {
		if status, body := h.postJobRecord(j); status != http.StatusOK {
			h.t.Fatalf("post job record = %d %s", status, body)
		}
	}
	h.postSignal(accessCase, accessSignal(s.tag))
	return h.grant(accessCase, accessGrantWindow(), func(c *grant.Claims) {
		c.Tools = append(c.Tools, "link_request", "job_activity")
	})
}

func (h *harness) postJobRecord(r receipt.JobRecord) (int, []byte) {
	h.t.Helper()
	env, err := receipt.SignJobRecord(h.schedulerKey, r)
	if err != nil {
		h.t.Fatalf("sign job record: %v", err)
	}
	return h.do("POST", "/v1/scheduler/jobs", testSchedulerToken, env)
}

func (h *harness) linkRequest(token string) (toolResponse, linkRequestStrict) {
	h.t.Helper()
	res := h.tool(token, accessCase, "link_request", windowArgs(minuteWindow(demoMinute)))
	var l linkRequestStrict
	res.data(h.t, &l)
	return res, l
}

// operatorLinks returns the operator projection of an evidence row.
func (h *harness) operatorRow(evidenceID string, dst any) {
	h.t.Helper()
	status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence/"+evidenceID, testDetectorToken, nil)
	if status != http.StatusOK {
		h.t.Fatalf("operator row %s = %d %s", evidenceID, status, body)
	}
	var row operatorEvidence
	if err := json.Unmarshal(body, &row); err != nil {
		h.t.Fatal(err)
	}
	if err := json.Unmarshal(row.Operator, dst); err != nil {
		h.t.Fatalf("operator projection %s: %v", row.Operator, err)
	}
}

// TestLinkRequestFollowsTheGatewayJob links the read to job 2 and upload 2.
// Job 1 has the same principal and the same creation second, and it never
// counts.
func TestLinkRequestFollowsTheGatewayJob(t *testing.T) {
	h := accessHarness(t, "")
	token := h.load(newAccessSeed(""))

	res, l := h.linkRequest(token)
	if l.Requests != 1 || l.Linked != 1 || len(l.Links) != 1 || res.Truncated || res.Coverage != coverageComplete || len(res.Gaps) != 0 {
		t.Fatalf("link_request = %s", res.Raw)
	}
	link := l.Links[0]
	if link.Status != linkLinked || link.RequestRef != "Q1" || link.JobRef != "W1" || link.UploadRef != "U1" ||
		link.OperationRef != "O1" || !link.ObservedAt.Equal(demoMinute.Add(15*time.Second)) {
		t.Errorf("link = %+v", link)
	}

	var op linkRequestOperator
	h.operatorRow(res.EvidenceID, &op)
	if len(op.Links) != 1 || op.Links[0].Job != "job-2" || op.Links[0].Upload != "upload-2" ||
		op.Links[0].Request != "req-guest-2" || op.Links[0].GatewayRecords != 1 || op.Links[0].JobRecords != 1 {
		t.Errorf("operator links = %+v, want job 2 and upload 2", op.Links)
	}
}

// TestLinkRequestGaps removes or changes one record at a time. Each change
// gives its gap code and no link.
func TestLinkRequestGaps(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(s *accessSeed)
		want string
	}{
		{"missing gateway record", func(s *accessSeed) { s.gateway = s.gateway[:len(s.gateway)-1] }, codeLinkMissing},
		{"gateway record without a job", func(s *accessSeed) { s.read().JobRef = "" }, codeLinkMissing},
		{"missing job record", func(s *accessSeed) { s.jobs = s.jobs[:1] }, codeLinkMissing},
		{"duplicate job record", func(s *accessSeed) {
			s.jobs = append(s.jobs, s.jobRecord("job-2", "upload-9", s.job(2).CreatedAt))
		}, codeLinkConflicting},
		{"duplicate gateway record", func(s *accessSeed) {
			s.gateway = append(s.gateway, s.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", s.read().ObservedAt))
		}, codeLinkConflicting},
		{"principal mismatch", func(s *accessSeed) { s.job(2).PrincipalRef = "booking-app" }, codePrincipalMismatch},
		{"gateway names another operation", func(s *accessSeed) { s.read().Operation = "GET /v1/uploads/{id}" }, codeOperationMismatch},
		{"job created after the read", func(s *accessSeed) {
			s.job(2).CreatedAt, s.job(2).SignedAt = s.read().ObservedAt.Add(105*time.Second), s.read().ObservedAt.Add(106*time.Second)
		}, codeTimeMismatch},
		{"gateway time far from the receipt", func(s *accessSeed) { s.read().ObservedAt = s.read().ObservedAt.Add(-50 * time.Minute) }, codeTimeMismatch},
		{"gateway names another credential", func(s *accessSeed) { s.read().CredentialRef = "cred-booking" }, codePrincipalMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := accessHarness(t, "")
			s := newAccessSeed("")
			c.edit(s)
			token := h.load(s)

			res, l := h.linkRequest(token)
			if l.Requests != 1 || l.Linked != 0 || len(l.Links) != 1 || !res.hasGap(c.want) || len(res.Gaps) != 1 {
				t.Fatalf("link_request = %s, want one unlinked request with gap %s", res.Raw, c.want)
			}
			if link := l.Links[0]; link.Status != c.want || link.JobRef != "" || link.UploadRef != "" {
				t.Errorf("link = %+v, want status %s and no job or upload", link, c.want)
			}
		})
	}
}

// TestLinkRequestTimesOnlyRefuse moves the gateway time and the job's
// creation time to the edge of their limits. Inside the limits the read
// still links; one step past them it does not.
func TestLinkRequestTimesOnlyRefuse(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(s *accessSeed)
		want string
	}{
		{"gateway 60 s after the receipt", func(s *accessSeed) { s.read().ObservedAt = s.read().ObservedAt.Add(60 * time.Second) }, linkLinked},
		{"gateway 61 s before the receipt", func(s *accessSeed) { s.read().ObservedAt = s.read().ObservedAt.Add(-61 * time.Second) }, codeTimeMismatch},
		{"job created 5 s after the read", func(s *accessSeed) {
			s.job(2).CreatedAt, s.job(2).SignedAt = s.read().ObservedAt.Add(5*time.Second), s.read().ObservedAt.Add(6*time.Second)
		}, linkLinked},
		{"job created 6 s after the read", func(s *accessSeed) {
			s.job(2).CreatedAt, s.job(2).SignedAt = s.read().ObservedAt.Add(6*time.Second), s.read().ObservedAt.Add(7*time.Second)
		}, codeTimeMismatch},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := accessHarness(t, "")
			s := newAccessSeed("")
			c.edit(s)
			res, l := h.linkRequest(h.load(s))
			if len(l.Links) != 1 || l.Links[0].Status != c.want {
				t.Errorf("link_request = %s, want %s", res.Raw, c.want)
			}
		})
	}
}

// TestJobRefsStayWithTheirSignal puts two signals in one case: A names the
// guest read and B names job 2's thumbnail write, and both link to job 2.
// A second gateway record then moves the guest read to job 1. job_activity
// withholds A's job ref, and it still follows B's, because a job ref never
// leads to the job through another signal.
func TestJobRefsStayWithTheirSignal(t *testing.T) {
	h := accessHarness(t, "")
	s := newAccessSeed("")
	token := h.load(s)
	b := accessSignal("")
	b.WindowStart, b.WindowEnd = demoMinute.Add(-time.Minute), demoMinute
	b.RequestRef, b.Operation = "req-thumb-2", "PUT /v1/uploads/{id}/thumbnail"
	h.postSignal(accessCase, b)

	_, linkA := h.linkRequest(token)
	resB := h.tool(token, accessCase, "link_request", windowArgs(minuteWindow(demoMinute.Add(-time.Minute))))
	var linkB linkRequestStrict
	resB.data(t, &linkB)
	if linkA.Linked != 1 || linkB.Linked != 1 || linkA.Links[0].JobRef == linkB.Links[0].JobRef {
		t.Fatalf("links A %+v and B %s, want both linked with their own job refs", linkA, resB.Raw)
	}
	refA, refB := linkA.Links[0].JobRef, linkB.Links[0].JobRef

	moved := s.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", s.read().ObservedAt)
	if status, body := h.do("POST", "/v1/gateway/records", testGatewayToken, gatewayBatchJSON{Records: []gatewayRecordJSON{moved}}); status != http.StatusOK {
		t.Fatalf("second gateway record = %d %s", status, body)
	}
	if res, l := h.linkRequest(token); l.Linked != 0 || !res.hasGap(codeLinkConflicting) {
		t.Errorf("link_request A after the change = %s", res.Raw)
	}
	if res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": refA}); res.Status != statusMissing || res.ErrorCode != codeLinkConflicting {
		t.Errorf("job_activity through A = %s, want it withheld with link_conflicting", res.Raw)
	}
	res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": refB})
	var act jobActivityStrict
	res.data(t, &act)
	if act.Requests != 3 {
		t.Errorf("job_activity through B = %s, want job 2's three requests", res.Raw)
	}
}

// TestLinkRequestLinksOnlyTheCaseRequest leaves the guest read out of the
// evidence and adds a fully linked thumbnail request of job 2 on the same
// credential in the same minute. link_request must not link it: no job or
// upload ref exists, so job_activity has nothing to follow.
func TestLinkRequestLinksOnlyTheCaseRequest(t *testing.T) {
	h := accessHarness(t, "")
	s := newAccessSeed("")
	s.receipts, s.gateway = s.receipts[:len(s.receipts)-1], s.gateway[:len(s.gateway)-1]
	s.access("req-thumb-3", "job-2", "PUT /v1/uploads/{id}/thumbnail", demoMinute.Add(20*time.Second), "upload-rec-2")
	token := h.load(s)

	res, l := h.linkRequest(token)
	if l.Requests != 0 || l.Linked != 0 || len(l.Links) != 0 || !res.hasGap(codeRequestNotFound) {
		t.Fatalf("link_request = %s, want no request and request_not_found", res.Raw)
	}
	var op linkRequestOperator
	h.operatorRow(res.EvidenceID, &op)
	if op.CaseRequest != "req-guest-2" || op.CaseOperation != "GET /v1/guests/{id}" || len(op.Links) != 0 {
		t.Errorf("operator = %+v", op)
	}
	if res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": "W1"}); res.ErrorCode != codeJobNotLinked {
		t.Errorf("job_activity = %s, want job_not_linked", res.Raw)
	}
}

func TestLinkRequestNeedsACaseRequest(t *testing.T) {
	h := accessHarness(t, "")
	s := newAccessSeed("")
	h.postReceipts(s.receipts)
	sg := accessSignal("")
	sg.RequestRef, sg.Operation = "", ""
	h.postSignal(accessCase, sg)
	token := h.grant(accessCase, accessGrantWindow(), func(c *grant.Claims) { c.Tools = append(c.Tools, "link_request") })
	if res := h.tool(token, accessCase, "link_request", windowArgs(minuteWindow(demoMinute))); res.Status != statusMissing || res.ErrorCode != codeCaseRequestUnknown {
		t.Errorf("link_request without a case request = %s", res.Raw)
	}
	// Another window names no signal at all.
	if res := h.tool(token, accessCase, "link_request", windowArgs(minuteWindow(demoMinute.Add(-time.Minute)))); res.ErrorCode != codeCaseRequestUnknown {
		t.Errorf("link_request for another window = %s", res.Raw)
	}
}

// TestSignalKeepsTheCaseRequestPrivate checks that the request and operation
// of a signal reach only the operator projection.
func TestSignalKeepsTheCaseRequestPrivate(t *testing.T) {
	h := accessHarness(t, marker)
	id := h.postSignal(accessCase, accessSignal(marker))
	status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence/"+id, testDetectorToken, nil)
	var row operatorEvidence
	if status != http.StatusOK || json.Unmarshal(body, &row) != nil {
		t.Fatalf("signal row = %d %s", status, body)
	}
	assertNoMarkers(t, "signal strict", row.Strict)
	if !strings.Contains(string(row.Operator), marker+"req-guest-2") || !strings.Contains(string(row.Operator), "/v1/"+marker+"guests/{id}") {
		t.Errorf("signal operator projection = %s", row.Operator)
	}

	half := accessSignal("")
	half.Operation = ""
	if status, body := h.do("POST", "/v1/cases/NW-52/signals", testDetectorToken, half); status != http.StatusUnprocessableEntity {
		t.Errorf("request without an operation = %d %s", status, body)
	}
	other := accessSignal(marker)
	other.RequestRef = marker + "req-guest-3"
	if status, body := h.do("POST", "/v1/cases/"+accessCase+"/signals", testDetectorToken, other); status != http.StatusConflict {
		t.Errorf("another request for the same window = %d %s, want 409", status, body)
	}
	if again := h.postSignal(accessCase, accessSignal(marker)); again != id {
		t.Errorf("repeated signal = %s, want %s", again, id)
	}
}

// TestSignalKeepsTheBreakOperationPrivate checks that a baseline signal,
// which names the operation of its break and no request, keeps the
// operation in the operator projection, and that link_request finds no
// request to link for it.
func TestSignalKeepsTheBreakOperationPrivate(t *testing.T) {
	h := accessHarness(t, marker)
	sg := accessSignal(marker)
	sg.RequestRef = ""
	sg.WindowEnd = sg.WindowStart.Add(5 * time.Minute)
	id := h.postSignal(accessCase, sg)
	status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence/"+id, testDetectorToken, nil)
	var row operatorEvidence
	if status != http.StatusOK || json.Unmarshal(body, &row) != nil {
		t.Fatalf("signal row = %d %s", status, body)
	}
	assertNoMarkers(t, "signal strict", row.Strict)
	var op signalOperator
	if err := json.Unmarshal(row.Operator, &op); err != nil || op.Operation != sg.Operation || op.Subject != nil {
		t.Errorf("signal operator projection = %s, %v; want the operation and no subject", row.Operator, err)
	}
	w := window{Start: sg.WindowStart, End: sg.WindowEnd}
	token := h.grant(accessCase, window{Start: w.Start.Add(-time.Hour), End: w.End},
		func(c *grant.Claims) { c.Tools = append(c.Tools, "link_request") })
	if res := h.tool(token, accessCase, "link_request", windowArgs(w)); res.ErrorCode != codeCaseRequestUnknown {
		t.Errorf("link_request on a baseline signal = %s", res.Raw)
	}
}

// TestRecordsFromAnotherScopeNeverLink moves one record to another
// installation, environment or service. The record still stores, and the
// read stays unlinked.
func TestRecordsFromAnotherScopeNeverLink(t *testing.T) {
	type scoped struct{ installation, environment, service *string }
	moves := map[string]func(scoped){
		"installation": func(s scoped) { *s.installation = "nw-other" },
		"environment":  func(s scoped) { *s.environment = "staging" },
		"service":      func(s scoped) { *s.service = "booking-api" },
	}
	for name, move := range moves {
		t.Run("gateway record from another "+name, func(t *testing.T) {
			h := accessHarness(t, "")
			s := newAccessSeed("")
			g := s.read()
			move(scoped{&g.Installation, &g.Environment, &g.Service})
			res, l := h.linkRequest(h.load(s))
			if l.Linked != 0 || !res.hasGap(codeLinkMissing) {
				t.Errorf("link_request = %s, want link_missing", res.Raw)
			}
		})
		t.Run("job record from another "+name, func(t *testing.T) {
			h := accessHarness(t, "")
			s := newAccessSeed("")
			j := s.job(2)
			move(scoped{&j.Installation, &j.Environment, &j.Service})
			res, l := h.linkRequest(h.load(s))
			if l.Linked != 0 || !res.hasGap(codeLinkMissing) {
				t.Errorf("link_request = %s, want link_missing", res.Raw)
			}
		})
	}
}

// TestJobRecordIngestRefusesUnsignedAndBadlySignedRecords posts job records
// that the scheduler key did not sign. None is stored, and the read stays
// unlinked.
func TestJobRecordIngestRefusesUnsignedAndBadlySignedRecords(t *testing.T) {
	h := accessHarness(t, "")
	s := newAccessSeed("")
	rec := *s.job(2)
	s.jobs = s.jobs[:1]

	signed, err := receipt.SignJobRecord(h.schedulerKey, rec)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := receipt.SignJobRecord(otherKey(), rec)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := signed
	unsigned.Signatures = nil
	tampered := signed
	other := rec
	other.UploadRef = "upload-9"
	otherEnv, _ := receipt.SignJobRecord(h.schedulerKey, other)
	tampered.Payload = otherEnv.Payload
	receiptEnv, err := receipt.SignEnvelope(h.schedulerKey, syncReceipt(demoMinute, []string{"req-guest-2"}))
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name string
		body any
		code string
	}{
		{"plain record", rec, codeBadSignature},
		{"no signatures", unsigned, codeBadSignature},
		{"another key", foreign, codeBadSignature},
		{"payload swapped", tampered, codeBadSignature},
		{"job receipt envelope", receiptEnv, codeInvalidRecord},
	} {
		status, body := h.do("POST", "/v1/scheduler/jobs", testSchedulerToken, c.body)
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"code":"`+c.code+`"`) {
			t.Errorf("%s = %d %s, want 422 %s", c.name, status, body, c.code)
		}
	}
	if status, _ := h.do("POST", "/v1/scheduler/jobs", testGatewayToken, signed); status != http.StatusForbidden {
		t.Errorf("job record with the gateway token = %d, want 403", status)
	}
	var stored int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM job_records`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatalf("%d job records stored after refusals", stored)
	}

	token := h.load(s)
	if res, l := h.linkRequest(token); l.Linked != 0 || !res.hasGap(codeLinkMissing) {
		t.Errorf("link_request after refusals = %s, want link_missing", res.Raw)
	}

	if status, body := h.do("POST", "/v1/scheduler/jobs", testSchedulerToken, signed); status != http.StatusOK || !strings.Contains(string(body), "accepted") {
		t.Fatalf("signed record = %d %s", status, body)
	}
	if status, body := h.do("POST", "/v1/scheduler/jobs", testSchedulerToken, signed); status != http.StatusOK || !strings.Contains(string(body), "duplicate") {
		t.Errorf("repeated record = %d %s, want duplicate", status, body)
	}
	if _, l := h.linkRequest(token); l.Linked != 1 {
		t.Errorf("link_request after the signed record = %+v, want a link", l)
	}
}

func TestGatewayRecordsNeedTheGatewayToken(t *testing.T) {
	h := accessHarness(t, "")
	batch := gatewayBatchJSON{Records: newAccessSeed("").gateway}
	if status, _ := h.do("POST", "/v1/gateway/records", testSchedulerToken, batch); status != http.StatusForbidden {
		t.Errorf("scheduler token = %d, want 403", status)
	}
	bad := batch
	bad.Records = []gatewayRecordJSON{batch.Records[0]}
	bad.Records[0].RequestRef = ""
	if status, body := h.do("POST", "/v1/gateway/records", testGatewayToken, bad); status != http.StatusUnprocessableEntity ||
		!strings.Contains(string(body), codeInvalidRecord) {
		t.Errorf("record without request_ref = %d %s", status, body)
	}
	if status, body := h.do("POST", "/v1/gateway/records", testGatewayToken, batch); status != http.StatusOK ||
		!strings.Contains(string(body), `"accepted":5`) {
		t.Errorf("batch = %d %s", status, body)
	}
	if status, body := h.do("POST", "/v1/gateway/records", testGatewayToken, batch); status != http.StatusOK ||
		!strings.Contains(string(body), `"duplicates":5`) {
		t.Errorf("repeated batch = %d %s", status, body)
	}

	without := newHarness(t)
	if status, _ := without.do("POST", "/v1/gateway/records", testGatewayToken, batch); status != http.StatusUnauthorized {
		t.Errorf("gateway token on a service without a gateway = %d, want 401", status)
	}
}

func TestLinkToolsWithoutAGateway(t *testing.T) {
	h := accessHarness(t, "", func(c *Config) { c.Gateway = Gateway{} })
	h.postSignal(accessCase, accessSignal(""))
	token := h.grant(accessCase, accessGrantWindow(), func(c *grant.Claims) {
		c.Tools = append(c.Tools, "link_request", "job_activity")
	})
	for tool, args := range map[string]any{
		"link_request": windowArgs(minuteWindow(demoMinute)),
		"job_activity": map[string]any{"job_ref": "W1"},
	} {
		if res := h.tool(token, accessCase, tool, args); res.Status != statusMissing || res.ErrorCode != codeSourceNotConfigured {
			t.Errorf("%s without a gateway = %s", tool, res.Raw)
		}
	}
}

func TestJobActivityCountsTheLinkedJob(t *testing.T) {
	h := accessHarness(t, "")
	token := h.load(newAccessSeed(""))
	h.linkRequest(token)

	res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": "W1"})
	var a jobActivityStrict
	res.data(t, &a)
	if a.JobRef != "W1" || a.UploadRef != "U1" || a.Requests != 3 || a.Operations != 3 || a.DistinctRecords == nil ||
		*a.DistinctRecords != 2 || len(a.ByOperation) != 3 || res.Coverage != coverageComplete || len(res.Gaps) != 0 {
		t.Fatalf("job_activity = %s", res.Raw)
	}
	if !a.FirstAt.Equal(demoMinute.Add(-20*time.Second)) || !a.LastAt.Equal(demoMinute.Add(15*time.Second)) {
		t.Errorf("span = %v to %v", a.FirstAt, a.LastAt)
	}
	// The guest read keeps the operation ref that link_request gave it.
	if last := a.ByOperation[2]; last.OperationRef != "O1" || last.Requests != 1 || last.DistinctRecords == nil || *last.DistinctRecords != 1 {
		t.Errorf("guest read operation = %+v", last)
	}

	var op jobActivityOperator
	h.operatorRow(res.EvidenceID, &op)
	if op.Job != "job-2" || op.Upload != "upload-2" || op.Principal != "thumbnail-worker" || op.Requests != 3 {
		t.Errorf("operator = %+v", op)
	}
}

func TestJobActivityRefusesJobsThatLinkRequestDidNotLink(t *testing.T) {
	h := accessHarness(t, "")
	token := h.load(newAccessSeed(""))

	// Before link_request, no job ref exists in the case.
	if res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": "W1"}); res.Status != statusInvalid || res.ErrorCode != codeJobNotLinked {
		t.Errorf("job_activity before a link = %s", res.Raw)
	}
	h.linkRequest(token)
	for _, args := range []map[string]any{{"job_ref": "W2"}} {
		if res := h.tool(token, accessCase, "job_activity", args); res.ErrorCode != codeJobNotLinked {
			t.Errorf("job_activity %v = %s", args, res.Raw)
		}
	}
	for _, args := range []map[string]any{{"job_ref": "J1"}, {"job_ref": "job-2"}, {}, {"job_ref": "W1", "upload_ref": "U1"}} {
		if res := h.tool(token, accessCase, "job_activity", args); res.ErrorCode != codeInvalidArgs {
			t.Errorf("job_activity %v = %s", args, res.Raw)
		}
	}

	// A job ref from another case names nothing here.
	h.postSignal("NW-51", accessSignal(""))
	other := h.grant("NW-51", accessGrantWindow(), func(c *grant.Claims) {
		c.Tools = append(c.Tools, "link_request", "job_activity")
	})
	if res := h.tool(other, "NW-51", "job_activity", map[string]any{"job_ref": "W1"}); res.ErrorCode != codeJobNotLinked {
		t.Errorf("job_activity in another case = %s", res.Raw)
	}
}

func TestJobActivityGaps(t *testing.T) {
	t.Run("records not listed", func(t *testing.T) {
		h := accessHarness(t, "")
		s := newAccessSeed("")
		s.receipts[0].RecordRefs = nil // job 1
		s.receipts[2].RecordRefs = nil // job 2 reads its upload
		token := h.load(s)
		h.linkRequest(token)
		res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": "W1"})
		var a jobActivityStrict
		res.data(t, &a)
		if a.DistinctRecords != nil || a.ByOperation[0].DistinctRecords != nil || a.ByOperation[2].DistinctRecords == nil ||
			!res.hasGap(codeRecordRefsMissing) || res.Coverage != coveragePartial {
			t.Errorf("job_activity = %s", res.Raw)
		}
	})
	t.Run("another principal uses the job", func(t *testing.T) {
		h := accessHarness(t, "")
		s := newAccessSeed("")
		extra := s.gatewayRecord("req-extra", "job-2", "DELETE /v1/guests/{id}", demoMinute.Add(20*time.Second))
		extra.PrincipalRef = "booking-app"
		s.gateway = append(s.gateway, extra)
		token := h.load(s)
		h.linkRequest(token)
		res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": "W1"})
		var a jobActivityStrict
		res.data(t, &a)
		if a.Requests != 3 || !res.hasGap(codePrincipalMismatch) {
			t.Errorf("job_activity = %s, want 3 requests and principal_mismatch", res.Raw)
		}
	})
	t.Run("job record conflicts after the link", func(t *testing.T) {
		h := accessHarness(t, "")
		s := newAccessSeed("")
		token := h.load(s)
		h.linkRequest(token)
		if status, body := h.postJobRecord(s.jobRecord("job-2", "upload-9", s.job(2).CreatedAt)); status != http.StatusOK {
			t.Fatalf("second job record = %d %s", status, body)
		}
		res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": "W1"})
		if res.Status != statusMissing || res.ErrorCode != codeLinkConflicting {
			t.Errorf("job_activity = %s, want missing link_conflicting", res.Raw)
		}
	})
}

// TestJobActivityRechecksTheLink adds a second gateway record after
// link_request succeeds. It assigns the guest read to job 1, so job_activity
// withholds the activity of job 2 with a gap code.
func TestJobActivityRechecksTheLink(t *testing.T) {
	h := accessHarness(t, "")
	s := newAccessSeed("")
	token := h.load(s)
	if _, l := h.linkRequest(token); l.Linked != 1 {
		t.Fatalf("link_request = %+v, want a link", l)
	}
	moved := s.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", s.read().ObservedAt)
	if status, body := h.do("POST", "/v1/gateway/records", testGatewayToken, gatewayBatchJSON{Records: []gatewayRecordJSON{moved}}); status != http.StatusOK {
		t.Fatalf("second gateway record = %d %s", status, body)
	}
	res := h.tool(token, accessCase, "job_activity", map[string]any{"job_ref": "W1"})
	if res.Status != statusMissing || res.ErrorCode != codeLinkConflicting || !res.hasGap(codeLinkConflicting) || string(res.Data) != "{}" {
		t.Errorf("job_activity after the change = %s, want it withheld with link_conflicting", res.Raw)
	}
	if res, l := h.linkRequest(token); l.Linked != 0 || !res.hasGap(codeLinkConflicting) {
		t.Errorf("link_request after the change = %s", res.Raw)
	}
}

// TestLinkToolsDoNotLeak puts a marker in every private value: principals,
// job and upload references, request and record refs, operations and the
// installation. No strict projection may hold one.
func TestLinkToolsDoNotLeak(t *testing.T) {
	for name, edit := range map[string]func(s *accessSeed){
		"linked": func(*accessSeed) {},
		"conflicting gateway records": func(s *accessSeed) {
			s.gateway = append(s.gateway, s.gatewayRecord("req-guest-2", "job-1", "GET /v1/guests/{id}", s.read().ObservedAt))
		},
		"another operation": func(s *accessSeed) { s.read().Operation = "DELETE /v1/" + marker + "guests/{id}" },
	} {
		t.Run(name, func(t *testing.T) {
			h := accessHarness(t, marker)
			s := newAccessSeed(marker)
			edit(s)
			token := h.load(s)

			res, _ := h.linkRequest(token)
			assertNoMarkers(t, "link_request", res.Raw)
			for _, args := range []map[string]any{{"job_ref": "W1"}, {"job_ref": "W9"}} {
				res := h.tool(token, accessCase, "job_activity", args)
				assertNoMarkers(t, "job_activity", res.Raw)
			}

			status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence", testDetectorToken, nil)
			if status != http.StatusOK {
				t.Fatalf("operator list = %d", status)
			}
			want := []string{marker + "req-guest-2", "/v1/" + marker + "guests/{id}", marker + "nw-demo"}
			if name != "conflicting gateway records" {
				want = append(want, marker+"thumbnail-worker", marker+"job-2")
			}
			for _, want := range want {
				if !strings.Contains(string(body), want) {
					t.Errorf("operator projection lacks %q", want)
				}
			}
			var rows struct {
				Evidence []operatorEvidence `json:"evidence"`
			}
			if err := json.Unmarshal(body, &rows); err != nil {
				t.Fatal(err)
			}
			for _, r := range rows.Evidence {
				assertNoMarkers(t, r.EvidenceID+" strict", r.Strict)
			}
		})
	}
}
