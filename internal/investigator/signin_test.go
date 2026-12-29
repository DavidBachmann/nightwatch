package investigator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

const (
	signInCaseID  = "NW-60"
	signInOp      = "POST /auth/login"
	accountOp     = "GET /v1/account"
	exportOp      = "GET /v1/customers/export"
	exportRecords = 847
	// The sessions that started in the signal minute: 13 of three familiar
	// accounts with 100 earlier sessions each, and three of accounts with
	// one or two.
	familiarSessions = 13
	startedSessions  = familiarSessions + 3
	// exportSession exported the records through an operation that no
	// earlier session of its account used.
	exportSession = 16
)

func signInRef(n int) string { return fmt.Sprintf("sess-%016x", n) }

// signInAccount is the account of session n of the signal minute.
func signInAccount(n int) string {
	if n <= familiarSessions {
		return fmt.Sprintf("acct-%04d", n%3+1)
	}
	return fmt.Sprintf("acct-%04d", n)
}

type sessionStart struct {
	SessionRef string    `json:"session_ref"`
	AccountRef string    `json:"account_ref"`
	RequestRef string    `json:"request_ref"`
	RegionRef  string    `json:"region_ref"`
	StartedAt  time.Time `json:"started_at"`
}

type sessionRequest struct {
	SessionRef string    `json:"session_ref"`
	RequestRef string    `json:"request_ref"`
	Operation  string    `json:"operation"`
	Status     int       `json:"status"`
	Outcome    string    `json:"outcome"`
	ObservedAt time.Time `json:"observed_at"`
	RowCount   int       `json:"row_count"`
	RecordRefs []string  `json:"record_refs"`
}

// seedSignIn loads the sign-in story into the evidence service and
// registers the case's signal as E1. The familiar accounts have 100
// earlier sessions each, accounts 14 and 16 one, and account 15 two. Every
// earlier session read its account. In the minute, every session reads its
// account; session 16 then exports 847 records twice, the second time 70
// seconds after the minute ends. The app has delivered every record.
func (e *env) seedSignIn() {
	e.t.Helper()
	e.seedSessions(startedSessions)
}

// seedSessions is seedSignIn with the first started sessions of the
// minute only.
func (e *env) seedSessions(started int) {
	e.t.Helper()
	var starts []sessionStart
	var requests []sessionRequest
	n := 1000
	read := func(ref string, at time.Time) {
		n++
		requests = append(requests, sessionRequest{SessionRef: ref, RequestRef: fmt.Sprintf("q-%d", n), Operation: accountOp,
			Status: http.StatusOK, Outcome: "success", ObservedAt: at, RecordRefs: []string{}})
	}
	earlier := func(account string, count int) {
		for range count {
			n++
			ref := signInRef(n)
			at := e.minute.Add(-48*time.Hour + time.Duration(n)*time.Minute)
			starts = append(starts, sessionStart{SessionRef: ref, AccountRef: account, RequestRef: fmt.Sprintf("s-%d", n),
				RegionRef: "fly-iad", StartedAt: at})
			read(ref, at.Add(time.Second))
		}
	}
	for a := 1; a <= 3; a++ {
		earlier(fmt.Sprintf("acct-%04d", a), 100)
	}
	earlier(signInAccount(14), 1)
	earlier(signInAccount(15), 2)
	earlier(signInAccount(16), 1)
	for i := 1; i <= started; i++ {
		at := e.minute.Add(time.Duration(i) * 3 * time.Second)
		starts = append(starts, sessionStart{SessionRef: signInRef(i), AccountRef: signInAccount(i), RequestRef: fmt.Sprintf("s-%d", i),
			RegionRef: "fly-iad", StartedAt: at})
		read(signInRef(i), at.Add(time.Second))
	}
	records := make([]string, exportRecords)
	for i := range records {
		records[i] = fmt.Sprintf("rec-%05d", i)
	}
	exporter := exportSession
	if started < exportSession {
		exporter = started
	}
	for k, at := range []time.Time{e.minute.Add(55 * time.Second), e.minute.Add(130 * time.Second)} {
		requests = append(requests, sessionRequest{SessionRef: signInRef(exporter), RequestRef: fmt.Sprintf("export-%d", k),
			Operation: exportOp, Status: http.StatusOK, Outcome: "success", ObservedAt: at, RowCount: exportRecords, RecordRefs: records})
	}
	e.postEvidence("/v1/sessions", receiptToken, map[string]any{"sessions": starts, "requests": requests,
		"delivered_from": e.minute.Add(-49 * time.Hour), "delivered_through": time.Now()})
	e.registerSignIn()
}

// registerSignIn registers the sign-in case's signal as E1.
func (e *env) registerSignIn() {
	e.t.Helper()
	ev, err := client.New(client.Config{BaseURL: e.evidence})
	if err != nil {
		e.t.Fatal(err)
	}
	id, err := ev.WithToken(watchmanToken).Signal(context.Background(), signInCaseID, client.Signal{
		Code: signInSignal, Service: "analytics", Environment: "demo", WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute),
		ObservedRequests: 2844, ExpectedRequests: 1, RegionsObserved: 1, RegionsExpected: 1, Operation: signInOp,
	})
	if err != nil || id != "E1" {
		e.t.Fatalf("signal = %q, %v", id, err)
	}
}

// signInJob is a sign-in job with a grant like Watchman's: the session
// tools, and a window from an hour before the signal to the grant's expiry.
func (e *env) signInJob(jobID string) Job {
	e.t.Helper()
	expires := time.Now().Add(10 * time.Minute)
	token, err := grant.Mint([]byte(grantKey), grant.Claims{
		CaseID: signInCaseID, Role: "investigator", Tools: []string{toolSessionsStarted, toolSessionActivity},
		WindowStart: e.minute.Add(-time.Hour), WindowEnd: expires, ExpiresAt: expires, JTI: "jti-" + jobID,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return Job{
		JobID: jobID, CaseID: signInCaseID, Role: RoleExpert, Recipe: RecipeSignIn,
		Signal: Signal{Code: signInSignal, EvidenceID: "E1", Service: "analytics", Environment: "demo",
			WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute), ObservedRequests: 2844, ExpectedRequests: 1,
			RegionsObserved: 1, RegionsExpected: 1},
		Grant: token, DeadlineSeconds: 60,
	}
}

// reactive is a scripted model whose steps may read the request, as a
// model reads the tool results before it writes its report. It validates
// each request as the fake model does.
type reactive struct {
	mu       sync.Mutex
	steps    []func(model.Request) fake.Step
	requests []model.Request
}

func (p *reactive) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, req)
	if err := req.Validate(); err != nil {
		return model.Response{}, err
	}
	if len(p.steps) == 0 {
		return model.Response{}, fake.ErrExhausted
	}
	s := p.steps[0](req)
	p.steps = p.steps[1:]
	return s.Response, s.Err
}

func (p *reactive) seen() []model.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.requests)
}

func fixed(s fake.Step) func(model.Request) fake.Step {
	return func(model.Request) fake.Step { return s }
}

func follow(id string, n int) model.ToolCall {
	return call(id, toolSessionActivity, map[string]any{"session_ref": signInRef(n)})
}

// resultsIn turns every evidence result that the model has seen into
// report items.
func resultsIn(req model.Request) []report.EvidenceItem {
	tools := map[string]string{}
	var items []report.EvidenceItem
	for _, m := range req.Messages {
		for _, part := range m.Parts {
			switch p := part.(type) {
			case model.ToolCall:
				tools[p.ID] = p.Name
			case model.ToolResult:
				var v struct {
					Status     string          `json:"status"`
					EvidenceID string          `json:"evidence_id"`
					Coverage   string          `json:"coverage"`
					Truncated  bool            `json:"truncated"`
					Data       json.RawMessage `json:"data"`
				}
				if json.Unmarshal(p.Content, &v) != nil || v.EvidenceID == "" {
					continue
				}
				items = append(items, report.EvidenceItem{EvidenceID: v.EvidenceID, Tool: tools[p.CallID], Status: v.Status,
					Coverage: v.Coverage, Truncated: v.Truncated, Data: v.Data})
			}
		}
	}
	return items
}

// submitFrom writes the model's report from the results that it has seen,
// with edit applied.
func submitFrom(id string, edit func(*signInSubmission)) func(model.Request) fake.Step {
	return func(req model.Request) fake.Step {
		f := report.BuildFacts(report.Signal{EvidenceID: "E1"}, resultsIn(req))
		d := report.DeterministicSignIn(f)
		s := signInSubmission{Assessment: d.Assessment, Summary: d.Summary, SessionsStarted: d.SessionsStarted,
			FollowedSessions: d.FollowedSessions, ReviewSession: d.ReviewSession,
			Unknowns: []string{"Who started the sessions.", "What the sessions that were not followed did."}, RecommendedAction: d.RecommendedAction}
		if edit != nil {
			edit(&s)
		}
		return toolTurn(call(id, toolSubmitSignInReport, s))
	}
}

// followed returns the sessions of the ledger's session_activity rows,
// with the origin of each.
func followed(t *testing.T, rows []client.OperatorEvidence) map[string]client.Origin {
	t.Helper()
	out := map[string]client.Origin{}
	for _, r := range rows {
		if r.Tool != toolSessionActivity {
			continue
		}
		var req struct {
			Args sessionRefArgs `json:"args"`
		}
		if err := json.Unmarshal(r.Request, &req); err != nil || r.Origin == nil {
			t.Fatalf("session row %s: %s %+v", r.EvidenceID, r.Request, r.Origin)
		}
		out[req.Args.SessionRef] = *r.Origin
	}
	return out
}

// The model lists the 16 sessions, follows the three of accounts with few
// earlier sessions in one turn, and reports the export session. The report
// passes, each session call carries the model's choice in its origin, and
// the export after the window counts.
func TestSignInModelFollowsUnusualSessions(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(follow("c2", 14), follow("c3", 15), follow("c4", exportSession))),
		submitFrom("c5", nil),
	}
	res, _ := e.run(e.signInJob("job-signin"))
	if res.Status != StatusReported || res.SignInReport == nil || res.SignInReport.Source != report.SourceModel {
		t.Fatalf("result = %+v", res)
	}
	r := res.SignInReport
	if r.Assessment != report.AssessmentPossibleTakeover || r.ReviewSession != signInRef(exportSession) ||
		r.SessionsStarted.Sessions != startedSessions || len(r.FollowedSessions) != 3 {
		t.Fatalf("report = %+v", r)
	}
	for _, s := range r.FollowedSessions {
		if s.SessionRef != signInRef(exportSession) {
			continue
		}
		export := s.Operations[1]
		if s.Requests != 3 || s.EarlierSessions != 1 || export.Requests != 2 || export.Rows != 2*exportRecords ||
			export.DistinctRecords == nil || *export.DistinctRecords != exportRecords || !export.NewForAccount || s.Operations[0].NewForAccount {
			t.Errorf("export session = %+v", s)
		}
	}

	rows := e.ledger(signInCaseID)
	for _, row := range rows {
		if row.Tool == toolSessionsStarted && (row.Origin == nil || *row.Origin != modelCall(1, needRequired, PromptSignIn)) {
			t.Errorf("sessions_started origin = %+v", row.Origin)
		}
	}
	got := followed(t, rows)
	if len(got) != 3 {
		t.Fatalf("followed = %v, want sessions 14 to 16", got)
	}
	for _, n := range []int{14, 15, exportSession} {
		if o := got[signInRef(n)]; o != modelCall(2, needOptional, PromptSignIn) {
			t.Errorf("session %d origin = %+v, want the model's optional choice", n, o)
		}
	}
	if !slices.Equal(OptionalTools(PromptSignIn), []string{toolSessionActivity}) {
		t.Errorf("optional tools = %v", OptionalTools(PromptSignIn))
	}

	// The model saw refs, never an operation, a record ref or a region,
	// and no credential field.
	seen := p.seen()
	for _, req := range seen {
		raw, _ := json.Marshal(req.Messages)
		for _, private := range []string{exportOp, accountOp, signInOp, "rec-0", "fly-iad", "credential_ref", "integration_ref"} {
			if strings.Contains(string(raw), private) {
				t.Errorf("the model saw %q", private)
			}
		}
	}
	first, _ := json.Marshal(seen[0].Messages[0])
	if !strings.Contains(string(first), `\"failed_sign_ins\":2844`) {
		t.Errorf("first message = %s", first)
	}
	if !slices.ContainsFunc(seen[0].Tools, func(t model.Tool) bool { return t.Name == toolSubmitSignInReport }) || len(seen[0].Tools) != 3 {
		t.Errorf("tools = %+v", seen[0].Tools)
	}
}

// A fifth session call gets tool_limit and never reaches the evidence
// service. The report with the four followed sessions passes.
func TestSignInRefusesAFifthSessionCall(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(follow("c2", 14), follow("c3", 15), follow("c4", exportSession), follow("c5", 1))),
		fixed(toolTurn(follow("c6", 2))),
		submitFrom("c7", nil),
	}
	res, _ := e.run(e.signInJob("job-limit"))
	if res.Status != StatusReported || res.SignInReport == nil || len(res.SignInReport.FollowedSessions) != report.MaxFollowedSessions {
		t.Fatalf("result = %+v", res)
	}
	got := followed(t, e.ledger(signInCaseID))
	if _, ok := got[signInRef(2)]; ok || len(got) != report.MaxFollowedSessions {
		t.Errorf("followed = %v, want four sessions without session 2", got)
	}
	// The fourth model call carries the answer to the third turn.
	fourth := p.seen()[3]
	last := fourth.Messages[len(fourth.Messages)-1]
	refusal, _ := json.Marshal(last.Parts)
	if !strings.Contains(string(refusal), `"error":"tool_limit"`) {
		t.Errorf("fifth call answer = %s", refusal)
	}
	if !slices.ContainsFunc(res.Trace, func(t TraceEntry) bool {
		return t.Name == "rejected_calls" && strings.Contains(t.Detail, "tool_limit=1")
	}) {
		t.Errorf("trace lacks the refused call: %+v", res.Trace)
	}
}

// A session call before sessions_started has answered is refused, so the
// model sees the list before it chooses.
func TestSignInListsSessionsFirst(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(follow("c1", exportSession), call("c2", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(follow("c3", exportSession))),
		submitFrom("c4", nil),
	}
	res, _ := e.run(e.signInJob("job-first"))
	if res.Status != StatusReported {
		t.Fatalf("result = %+v", res)
	}
	got := followed(t, e.ledger(signInCaseID))
	if o, ok := got[signInRef(exportSession)]; !ok || len(got) != 1 || o.Turn != 2 {
		t.Errorf("followed = %v, want session 16 from turn 2 only", got)
	}
}

// A report that miscounts the sessions fails the investigator's check
// twice, and the job ends with the rule-based report.
func TestSignInMiscountedReportFallsBack(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	miscount := func(s *signInSubmission) { s.SessionsStarted.Sessions = startedSessions - 1 }
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(follow("c2", exportSession))),
		submitFrom("c3", miscount),
		submitFrom("c4", miscount),
	}
	res, _ := e.run(e.signInJob("job-miscount"))
	if res.Status != StatusNeedsHuman || res.SignInReport == nil || res.SignInReport.Source != report.SourceDeterministic ||
		res.SignInReport.SessionsStarted.Sessions != startedSessions {
		t.Fatalf("result = %+v", res)
	}
	rejected := 0
	for _, tr := range res.Trace {
		if tr.Kind == TraceValidation && tr.Status == "rejected" && strings.Contains(tr.Detail, "sessions_started.sessions") {
			rejected++
		}
	}
	if rejected != 2 {
		t.Errorf("rejected submissions = %d, want 2: %+v", rejected, res.Trace)
	}
}

// Without a model, the fallback lists the sessions and follows the four
// whose accounts have the fewest earlier sessions: 14 and 16 with one, 15
// with two, then the first familiar session with 100.
func TestSignInFallbackFollowsFewestEarlier(t *testing.T) {
	e := newEnv(t, setup{})
	e.seedSignIn()
	res, _ := e.run(e.signInJob("job-fallback"))
	if res.Status != StatusNeedsHuman || res.SignInReport == nil || res.SignInReport.Source != report.SourceDeterministic {
		t.Fatalf("result = %+v", res)
	}
	r := res.SignInReport
	if r.Assessment != report.AssessmentPossibleTakeover || r.ReviewSession != signInRef(exportSession) {
		t.Errorf("report = %+v", r)
	}
	got := followed(t, e.ledger(signInCaseID))
	for _, n := range []int{14, 15, exportSession, 1} {
		if o, ok := got[signInRef(n)]; !ok || o != fallbackCall(PromptSignIn) {
			t.Errorf("session %d: %+v, %v; want a call of the fixed rule", n, o, ok)
		}
	}
	if len(got) != report.MaxFollowedSessions {
		t.Errorf("followed = %v", got)
	}
}

// When the model fails after one session call, the fallback keeps that
// result and follows three more sessions, so the job makes four session
// calls in all.
func TestSignInFallbackUsesTheSessionCallsLeft(t *testing.T) {
	p := fake.New(
		toolTurn(call("c1", toolSessionsStarted, map[string]any{})),
		toolTurn(follow("c2", 15)),
		fake.Step{Err: errUnavailable()},
	)
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	res, _ := e.run(e.signInJob("job-partial"))
	if res.Status != StatusNeedsHuman || res.SignInReport == nil {
		t.Fatalf("result = %+v", res)
	}
	got := followed(t, e.ledger(signInCaseID))
	if len(got) != report.MaxFollowedSessions || got[signInRef(15)] != modelCall(2, needOptional, PromptSignIn) {
		t.Errorf("followed = %v, want session 15 by the model and three by the fixed rule", got)
	}
	for _, n := range []int{14, exportSession, 1} {
		if got[signInRef(n)] != fallbackCall(PromptSignIn) {
			t.Errorf("session %d = %+v, want a call of the fixed rule", n, got[signInRef(n)])
		}
	}
}

// A sign-in job names no credential and no integration, and only a sign-in
// job may leave them out.
func TestSignInJobValidation(t *testing.T) {
	e := newEnv(t, setup{})
	ok := e.signInJob("job-valid")
	if err := ok.validate(); err != nil {
		t.Fatalf("sign-in job: %v", err)
	}
	for name, edit := range map[string]func(*Job){
		"a credential":             func(j *Job) { j.Signal.CredentialRef = credentialRef },
		"an integration":           func(j *Job) { j.Signal.IntegrationRef = integration },
		"another signal":           func(j *Job) { j.Signal.Code = "integration_read_surge" },
		"the guard":                func(j *Job) { j.Role = RoleGuard },
		"activity, no credential":  func(j *Job) { j.Recipe = RecipeActivity },
		"a negative sign-in count": func(j *Job) { n := -1; j.Signal.SuccessfulSignIns = &n },
		"a sign-in count for activity": func(j *Job) {
			n := 3
			j.Recipe, j.Signal.SuccessfulSignIns = RecipeActivity, &n
			j.Signal.Code, j.Signal.CredentialRef, j.Signal.IntegrationRef = "integration_read_surge", credentialRef, integration
		},
	} {
		j := e.signInJob("job-" + strings.ReplaceAll(name, " ", "-"))
		edit(&j)
		if err := j.validate(); err == nil {
			t.Errorf("%s: job passed", name)
		}
	}
	n := 3
	ok.Signal.SuccessfulSignIns = &n
	if err := ok.validate(); err != nil {
		t.Errorf("a sign-in job with a sign-in count: %v", err)
	}
}

// Two sessions start, the model follows the first, and the second exports
// records unseen. A report that calls the window quiet fails the check,
// and the report that passes says that it examined 1 of 2 sessions.
func TestSignInScopesTheReportToTheSessionsFollowed(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSessions(2)
	job := e.signInJob("job-scope")
	succeeded := 2
	job.Signal.SuccessfulSignIns = &succeeded
	signal := report.Signal{EvidenceID: "E1", SuccessfulSignIns: &succeeded}
	submit := func(id string, quiet bool) func(model.Request) fake.Step {
		return func(req model.Request) fake.Step {
			d := report.DeterministicSignIn(report.BuildFacts(signal, resultsIn(req)))
			s := signInSubmission{Assessment: d.Assessment, Summary: d.Summary, SessionsStarted: d.SessionsStarted,
				FollowedSessions: d.FollowedSessions, ReviewSession: d.ReviewSession, Unknowns: d.Unknowns,
				RecommendedAction: d.RecommendedAction}
			if quiet {
				s.Assessment, s.Summary = report.AssessmentNoUnusualSessions, "No followed session used an operation new for its account."
			}
			return toolTurn(call(id, toolSubmitSignInReport, s))
		}
	}
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(follow("c2", 1))),
		submit("c3", true),
		submit("c4", false),
	}
	res, _ := e.run(job)
	if res.Status != StatusReported || res.SignInReport == nil {
		t.Fatalf("result = %+v", res)
	}
	r := res.SignInReport
	if r.Assessment != report.AssessmentSessionsUnknown || !strings.Contains(r.Summary, "1 of 2 sessions examined") ||
		r.SessionsStarted.Sessions != 2 || len(r.FollowedSessions) != 1 {
		t.Errorf("report = %+v", r)
	}
	rejected := slices.IndexFunc(res.Trace, func(tr TraceEntry) bool {
		return tr.Kind == TraceValidation && tr.Status == "rejected" && strings.Contains(tr.Detail, "assessment") &&
			strings.Contains(tr.Detail, "summary")
	})
	if rejected < 0 {
		t.Errorf("trace lacks the rejected quiet report: %+v", res.Trace)
	}
	first, _ := json.Marshal(p.seen()[0].Messages[0])
	if !strings.Contains(string(first), `\"successful_sign_ins\":2`) {
		t.Errorf("first message = %s", first)
	}
}

// A sign-in surge during which the app delivered no session record: the
// fallback report says that the sign-ins succeeded and no session record
// arrived, and it cannot call the window quiet.
func TestSignInWithoutSessionRecords(t *testing.T) {
	e := newEnv(t, setup{})
	e.registerSignIn()
	job := e.signInJob("job-silent")
	succeeded := 3
	job.Signal.SuccessfulSignIns = &succeeded
	res, _ := e.run(job)
	if res.Status != StatusNeedsHuman || res.SignInReport == nil {
		t.Fatalf("result = %+v", res)
	}
	r := res.SignInReport
	want := "3 sign-ins succeeded, but no corresponding session records arrived. Nightwatch cannot determine what those users accessed."
	if r.Assessment != report.AssessmentSessionsUnknown ||
		!strings.HasPrefix(r.Summary, "3 sign-ins succeeded, but no corresponding session records arrived.") ||
		len(r.Unknowns) == 0 || r.Unknowns[0] != want {
		t.Errorf("report = %+v", r)
	}
	rows := e.ledger(signInCaseID)
	i := slices.IndexFunc(rows, func(r client.OperatorEvidence) bool { return r.Tool == toolSessionsStarted })
	if i < 0 || rows[i].Coverage != "none" || !slices.ContainsFunc(rows[i].Gaps, func(g client.Gap) bool { return g.Code == "session_source_silent" }) {
		t.Errorf("sessions_started rows = %+v", rows)
	}
}
