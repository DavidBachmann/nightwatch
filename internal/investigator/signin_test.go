package investigator

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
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

// signInAccount is the account of session n of the signal minute. Sessions
// after the first 16 belong to the familiar accounts too.
func signInAccount(n int) string {
	if n <= familiarSessions || n > startedSessions {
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
	e.seedStory(started, min(exportSession, started))
}

// seedStory is seedSignIn with started sessions in the minute, of which
// session exporter exports.
func (e *env) seedStory(started, exporter int) {
	e.t.Helper()
	e.seedStoryFrom(started, exporter, e.minute.Add(-49*time.Hour))
}

// seedStoryFrom is seedStory with a delivery run that starts at from. A run
// that starts after the accounts' earlier sessions leaves their history
// incomplete.
func (e *env) seedStoryFrom(started, exporter int, from time.Time) {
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
		// Sessions after the first 16 start a second apart, so all start
		// inside the minute.
		at := e.minute.Add(time.Duration(min(i, startedSessions)*3+max(i-startedSessions, 0)) * time.Second)
		starts = append(starts, sessionStart{SessionRef: signInRef(i), AccountRef: signInAccount(i), RequestRef: fmt.Sprintf("s-%d", i),
			RegionRef: "fly-iad", StartedAt: at})
		read(signInRef(i), at.Add(time.Second))
	}
	records := make([]string, exportRecords)
	for i := range records {
		records[i] = fmt.Sprintf("rec-%05d", i)
	}
	for k, at := range []time.Time{e.minute.Add(55 * time.Second), e.minute.Add(130 * time.Second)} {
		requests = append(requests, sessionRequest{SessionRef: signInRef(exporter), RequestRef: fmt.Sprintf("export-%d", k),
			Operation: exportOp, Status: http.StatusOK, Outcome: "success", ObservedAt: at, RowCount: exportRecords, RecordRefs: records})
	}
	e.postEvidence("/v1/sessions", receiptToken, map[string]any{"sessions": starts, "requests": requests,
		"delivered_from": from, "delivered_through": time.Now()})
	e.registerSignIn()
}

// registerSignIn registers the sign-in case's signal as E1.
func (e *env) registerSignIn() {
	e.t.Helper()
	ev, err := client.New(client.Config{BaseURL: e.evidence})
	if err != nil {
		e.t.Fatal(err)
	}
	id, err := ev.WithToken(detectorToken).Signal(context.Background(), signInCaseID, client.Signal{
		Code: signInSignal, Service: "analytics", Environment: "demo", WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute),
		ObservedRequests: 2844, ExpectedRequests: 1, RegionsObserved: 1, RegionsExpected: 1, Operation: signInOp,
	})
	if err != nil || id != "E1" {
		e.t.Fatalf("signal = %q, %v", id, err)
	}
}

// signInJob is a sign-in job with a grant like the detector's: the session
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

// submitFrom writes the model's judgment from the results that it has
// seen, with edit applied.
func submitFrom(id string, edit func(*report.SignInJudgment)) func(model.Request) fake.Step {
	return func(req model.Request) fake.Step {
		s := report.RuleSignInJudgment(report.BuildFacts(report.Signal{EvidenceID: "E1"}, resultsIn(req)))
		s.Unknowns = []string{"Who started the sessions.", "What the sessions that were not followed did."}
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
	// The model saw the signals of the list and the flag of each
	// operation, which the allowlist passes.
	last, _ := json.Marshal(seen[len(seen)-1].Messages)
	for _, want := range []string{`"new_operation_sessions":1`, `"new_operation_so_far":"yes"`, `"requests_so_far":3`,
		`"filter":"all"`, `"new_for_account":"yes"`, `"earlier_sessions_using":1`} {
		if !strings.Contains(string(last), want) {
			t.Errorf("the model did not see %s", want)
		}
	}
	// The report keeps the model's judgment beside the counts that code
	// took from the evidence.
	if j := r.Judgment; j == nil || j.ReviewSession != signInRef(exportSession) || len(j.Followed) != 3 ||
		r.RecommendedAction.Type != report.ActionReviewSessionInvalidation || len(r.RecommendedAction.Evidence) != 1 {
		t.Errorf("judgment %+v, action %+v", r.Judgment, r.RecommendedAction)
	}
}

// Every field of the slim terminal tool has a description, and the tool
// asks for no count: the investigator adds every count itself.
func TestSignInTerminalSchema(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal([]byte(submitSignInReportSchema), &schema); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, s map[string]any)
	walk = func(path string, s map[string]any) {
		props, _ := s["properties"].(map[string]any)
		for name, p := range props {
			field := p.(map[string]any)
			if d, _ := field["description"].(string); d == "" {
				t.Errorf("%s%s has no description", path, name)
			}
			walk(path+name+".", field)
			if items, ok := field["items"].(map[string]any); ok {
				walk(path+name+"[].", items)
			}
		}
	}
	walk("", schema)
	props := schema["properties"].(map[string]any)
	got := slices.Sorted(maps.Keys(props))
	if want := []string{"assessment", "followed", "review_session", "summary", "unknowns"}; !slices.Equal(got, want) {
		t.Errorf("fields = %v, want %v", got, want)
	}
	for _, copied := range []string{"sessions_started", "followed_sessions", "recommended_action", "requests", "rows", "new_for_account"} {
		if strings.Contains(submitSignInReportSchema, `"`+copied+`"`) {
			t.Errorf("the schema asks for %s", copied)
		}
	}
	if !slices.ContainsFunc(signInRecipe().modelTools(), func(tl model.Tool) bool {
		return tl.Name == toolSessionsStarted && strings.Contains(string(tl.Schema), `"new_or_unknown"`)
	}) {
		t.Error("sessions_started offers no filter")
	}
}

// An invalid argument gets invalid_args with a message that names the
// field and its rule for the tool that got it, and never quotes the
// argument.
func TestSignInInvalidArgsNamesTheField(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{"filter": "rare_first"}))),
		fixed(toolTurn(call("c2", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(call("c3", toolSessionActivity, map[string]any{"session_ref": "session sixteen"}), follow("c4", exportSession))),
		submitFrom("c5", nil),
	}
	res, _ := e.run(e.signInJob("job-args"))
	if res.Status != StatusReported {
		t.Fatalf("result = %+v", res)
	}
	seen := p.seen()
	for i, want := range map[int]string{
		1: "The arguments of sessions_started do not match its schema: filter must be all, new_operation or new_or_unknown",
		3: "The arguments of session_activity do not match its schema: session_ref must be a session_ref from a sessions_started list",
	} {
		answer := seen[i].Messages[len(seen[i].Messages)-1]
		raw, _ := json.Marshal(answer.Parts)
		if !strings.Contains(string(raw), `"error":"invalid_args"`) || !strings.Contains(string(raw), want) {
			t.Errorf("answer %d = %s, want %q", i, raw, want)
		}
		for _, quoted := range []string{"rare_first", "session sixteen"} {
			if strings.Contains(string(raw), quoted) {
				t.Errorf("answer %d quotes %q", i, quoted)
			}
		}
	}
	for _, tt := range []struct {
		tool, raw, want string
	}{
		{toolCompareActivity, `{"window_start":"2026-12-29T03:01:00Z","window_end":"2026-12-29T03:00:00Z"}`, "window_end must be after window_start."},
		{toolCompareActivity, `{"window_start":"yesterday"}`, "window_start and window_end must both be RFC 3339 times"},
		{toolGetDeployment, `{}`, "at must be an RFC 3339 time"},
		{toolJobActivity, `{"job_ref":"J1"}`, "job_ref must be the job_ref of a linked request"},
		{toolIdentityHistory, `{"credential_ref":"cred-1"}`, "this tool takes no arguments"},
	} {
		tl, _ := lookupEvidenceTool(tt.tool)
		_, err := tl.parseArgs(json.RawMessage(tt.raw))
		if got := invalidArgsMessage(tt.tool, err); !strings.Contains(got, tt.want) || !strings.HasPrefix(got, "The arguments of "+tt.tool) {
			t.Errorf("%s %s: %q, want %q", tt.tool, tt.raw, got, tt.want)
		}
	}
}

// The exporter starts 22nd, after the 20 sessions that the list shows. The
// list counts one session with a new operation and shows none, so the
// fallback lists those sessions with the filter, follows the exporter
// first and then the accounts with the fewest earlier sessions, and names
// the exporter for review.
func TestSignInFallbackListsNewOperations(t *testing.T) {
	e := newEnv(t, setup{})
	e.seedStory(24, 22)
	res, _ := e.run(e.signInJob("job-filter"))
	if res.Status != StatusNeedsHuman || res.SignInReport == nil || res.SignInReport.Source != report.SourceDeterministic {
		t.Fatalf("result = %+v", res)
	}
	r := res.SignInReport
	if r.Assessment != report.AssessmentPossibleTakeover || r.ReviewSession != signInRef(22) || r.SessionsStarted.Sessions != 24 ||
		r.Judgment == nil || len(r.Judgment.Followed) != report.MaxFollowedSessions {
		t.Errorf("report = %+v", r)
	}
	rows := e.ledger(signInCaseID)
	var lists []string
	for _, row := range rows {
		if row.Tool != toolSessionsStarted {
			continue
		}
		var req struct {
			Args json.RawMessage `json:"args"`
		}
		_ = json.Unmarshal(row.Request, &req)
		lists = append(lists, string(req.Args))
		if row.Origin == nil || *row.Origin != fallbackCall(PromptSignIn) {
			t.Errorf("list origin = %+v", row.Origin)
		}
	}
	if !slices.Equal(lists, []string{`{}`, `{"filter":"new_operation"}`}) {
		t.Errorf("lists = %v", lists)
	}
	got := followed(t, rows)
	for _, n := range []int{22, 14, 16, 15} {
		if _, ok := got[signInRef(n)]; !ok {
			t.Errorf("session %d was not followed: %v", n, got)
		}
	}
	if len(got) != report.MaxFollowedSessions {
		t.Errorf("followed = %v", got)
	}
}

// The model lists the sessions, sees that the list shows no session with
// a new operation while the window counts one, lists them with the filter
// and follows the exporter. Both lists carry the model's required call.
func TestSignInModelFiltersTheList(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedStory(24, 22)
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(call("c2", toolSessionsStarted, map[string]any{"filter": "new_operation"}))),
		fixed(toolTurn(follow("c3", 22))),
		submitFrom("c4", nil),
	}
	res, _ := e.run(e.signInJob("job-model-filter"))
	if res.Status != StatusReported || res.SignInReport == nil || res.SignInReport.ReviewSession != signInRef(22) {
		t.Fatalf("result = %+v", res)
	}
	for _, row := range e.ledger(signInCaseID) {
		if row.Tool == toolSessionsStarted && (row.Origin == nil || row.Origin.Need != needRequired || row.Origin.Initiator != initiatorModel) {
			t.Errorf("list origin = %+v", row.Origin)
		}
	}
	third := p.seen()[2].Messages
	raw, _ := json.Marshal(third[len(third)-1].Parts)
	if !strings.Contains(string(raw), `"filter":"new_operation"`) || !strings.Contains(string(raw), signInRef(22)) {
		t.Errorf("filtered list = %s", raw)
	}
}

// The rule follows sessions with a new operation first, then unknown, then
// no; within each, the fewest earlier sessions and then the order of
// start. A session in two lists counts once, with its latest snapshot.
func TestRuleOrder(t *testing.T) {
	at := func(s int) time.Time { return time.Date(2026, 12, 29, 3, 0, s, 0, time.UTC) }
	all := report.SessionsStarted{EvidenceID: "E2", Filter: report.FilterAll, Entries: []report.StartedSession{
		{SessionRef: "a", StartedAt: at(1), EarlierSessions: 1, NewOperationSoFar: report.AnswerNo},
		{SessionRef: "b", StartedAt: at(2), EarlierSessions: 100, NewOperationSoFar: report.AnswerYes},
		{SessionRef: "c", StartedAt: at(3), EarlierSessions: 50, NewOperationSoFar: report.AnswerUnknown},
		{SessionRef: "d", StartedAt: at(4), EarlierSessions: 1, NewOperationSoFar: report.AnswerNo},
		{SessionRef: "e", StartedAt: at(5), EarlierSessions: 2, NewOperationSoFar: report.AnswerUnknown},
	}}
	filtered := report.SessionsStarted{EvidenceID: "E3", Filter: report.FilterNewOperation, Entries: []report.StartedSession{
		{SessionRef: "e", StartedAt: at(5), EarlierSessions: 2, NewOperationSoFar: report.AnswerYes},
		{SessionRef: "f", StartedAt: at(6), EarlierSessions: 7, NewOperationSoFar: report.AnswerYes},
	}}
	var got []string
	for _, s := range ruleOrder([]report.SessionsStarted{all, filtered}) {
		got = append(got, s.SessionRef)
	}
	if want := []string{"e", "f", "b", "c", "a", "d"}; !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v", got, want)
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

// A judgment that names a session to review without a new operation that
// returned records fails the investigator's check twice, and the job ends
// with the rule-based report. The first refusal names the field.
func TestSignInWrongReviewSessionFallsBack(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedSignIn()
	wrong := func(s *report.SignInJudgment) { s.ReviewSession = signInRef(14) }
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(follow("c2", 14), follow("c3", exportSession))),
		submitFrom("c4", wrong),
		submitFrom("c5", wrong),
	}
	res, _ := e.run(e.signInJob("job-wrong-review"))
	if res.Status != StatusNeedsHuman || res.SignInReport == nil || res.SignInReport.Source != report.SourceDeterministic ||
		res.SignInReport.ReviewSession != signInRef(exportSession) || res.SignInReport.SessionsStarted.Sessions != startedSessions {
		t.Fatalf("result = %+v", res)
	}
	rejected := 0
	for _, tr := range res.Trace {
		if tr.Kind == TraceValidation && tr.Status == "rejected" && strings.Contains(tr.Detail, "review_session") {
			rejected++
		}
	}
	if rejected != 2 {
		t.Errorf("rejected submissions = %d, want 2: %+v", rejected, res.Trace)
	}
	answer := p.seen()[3].Messages
	refusal, _ := json.Marshal(answer[len(answer)-1].Parts)
	if !strings.Contains(string(refusal), `"field":"review_session"`) {
		t.Errorf("refusal = %s", refusal)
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
			s := report.RuleSignInJudgment(report.BuildFacts(signal, resultsIn(req)))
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

// The delivery run starts two hours before the minute, after every earlier
// session, so no account's history is complete. The exporter's export is
// then unknown for its account, not new. The model lists the sessions with
// the filter new_or_unknown, follows the exporter, and its judgment names
// no session to review, because an unknown answer is not a new operation.
func TestSignInModelListsUnknownSessions(t *testing.T) {
	p := &reactive{}
	e := newEnv(t, setup{provider: p})
	e.seedStoryFrom(startedSessions, exportSession, e.minute.Add(-2*time.Hour))
	p.steps = []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolSessionsStarted, map[string]any{}))),
		fixed(toolTurn(call("c2", toolSessionsStarted, map[string]any{"filter": "new_or_unknown"}))),
		fixed(toolTurn(follow("c3", exportSession))),
		submitFrom("c4", nil),
	}
	res, _ := e.run(e.signInJob("job-unknown"))
	if res.Status != StatusReported || res.SignInReport == nil {
		t.Fatalf("result = %+v", res)
	}
	r := res.SignInReport
	if r.Assessment != report.AssessmentSessionsUnknown || r.ReviewSession != "" || len(r.FollowedSessions) != 1 ||
		r.FollowedSessions[0].Operations[1].NewForAccount {
		t.Errorf("report = %+v", r)
	}
	if obs := r.Judgment.Followed[0].Observation; obs != "Made 3 requests; whether O2 is new for its account is unknown." {
		t.Errorf("observation = %q", obs)
	}
	seen := p.seen()
	first, _ := json.Marshal(seen[1].Messages[len(seen[1].Messages)-1].Parts)
	second, _ := json.Marshal(seen[2].Messages[len(seen[2].Messages)-1].Parts)
	for _, want := range []string{`"new_operation_sessions":0`, `"new_operation_unknown_sessions":1`, `"new_operation_unknown"`} {
		if !strings.Contains(string(first), want) {
			t.Errorf("first list lacks %s: %s", want, first)
		}
	}
	if !strings.Contains(string(second), `"filter":"new_or_unknown"`) || !strings.Contains(string(second), `"listed":1`) ||
		!strings.Contains(string(second), signInRef(exportSession)) || !strings.Contains(string(second), `"new_operation_so_far":"unknown"`) {
		t.Errorf("filtered list = %s", second)
	}
}
