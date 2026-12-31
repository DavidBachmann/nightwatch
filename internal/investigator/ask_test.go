package investigator

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const askCaseID = "NW-70-Q1767195133-000100-1"

// seedAsk registers a question about a surge of 500 requests of 1 row from
// sin, beside 12 usual ones of 20 rows from fra, and returns its job.
func (e *env) seedAsk(jobID, question string) Job {
	e.t.Helper()
	m := e.minute
	set := requestset.Set{Service: "app", Environment: "production", Operation: watchedOp, Caller: privateMark + "-key", Question: true,
		Periods: []requestset.Period{{Start: m, End: m.Add(time.Minute)}, {Start: m.Add(-time.Hour), End: m},
			{Start: m.Add(-25 * time.Hour), End: m.Add(-24 * time.Hour)}, {Start: m.Add(-49 * time.Hour), End: m.Add(-48 * time.Hour)},
			{Start: m.Add(time.Minute), End: m.Add(2 * time.Minute)}}}
	for p := range set.Periods {
		set.Periods[p].Coverage = requestset.Complete
	}
	add := func(p, n, rows int, region string) {
		at := set.Periods[p].Start.Add(10 * time.Second)
		set.Rows = append(set.Rows, requestset.Row{Period: p, At: at, Last: at.Add(39 * time.Second), Count: n, Operation: watchedOp,
			Caller: privateMark + "-key", Outcome: "success", Status: 200, Region: region, Tenant: privateMark + "-hotel", Returned: &rows})
		set.Periods[p].Total += n
		set.Periods[p].Watched += n
	}
	add(0, 12, 20, "fra")
	add(0, 500, 1, "sin")
	for p := 1; p <= 3; p++ {
		add(p, 720, 20, "fra")
	}
	add(4, 12, 20, "fra")
	sig := client.Signal{Code: QuestionSignal, Service: "app", Environment: "production", CredentialRef: set.Caller, Operation: watchedOp,
		WindowStart: m, WindowEnd: m.Add(time.Minute), ObservedRequests: 512}
	ev := e.detectorClient()
	if id, err := ev.Signal(context.Background(), askCaseID, sig); err != nil || id != "E1" {
		e.t.Fatalf("signal = %q, %v", id, err)
	}
	if err := ev.RequestSet(context.Background(), askCaseID, set); err != nil {
		e.t.Fatal(err)
	}
	from, to := set.Span()
	token, err := grant.Mint([]byte(grantKey), grant.Claims{CaseID: askCaseID, Role: "investigator", Tools: []string{toolSummarizeRequests, toolComparePeriods},
		WindowStart: from, WindowEnd: to, ExpiresAt: time.Now().Add(10 * time.Minute), JTI: "jti-" + jobID})
	if err != nil {
		e.t.Fatal(err)
	}
	return Job{JobID: jobID, CaseID: askCaseID, Role: RoleExpert, Recipe: RecipeAsk, Question: question,
		Signal: Signal{Code: sig.Code, EvidenceID: "E1", Service: sig.Service, Environment: sig.Environment, CredentialRef: sig.CredentialRef,
			WindowStart: sig.WindowStart, WindowEnd: sig.WindowEnd, ObservedRequests: 512, Operation: watchedOp},
		Grant: token, DeadlineSeconds: 60}
}

func askTurn(id, text string) func(model.Request) fake.Step {
	return fixed(toolTurn(call(id, toolSubmitAnswer, report.Answer{Verdict: report.AnswerGiven, Text: text, Evidence: []string{"E2"}})))
}

func TestAskAnswers(t *testing.T) {
	const good = "No. The usual 12 requests a minute went on, and 500 new ones came from sin."
	p := &reactive{steps: []func(model.Request) fake.Step{
		fixed(toolTurn(call("c1", toolComparePeriods, map[string]any{"group_by": "rows", "filter": map[string]any{"caller": "C1"}}))),
		fixed(toolTurn(call("c2", toolSummarizeRequests, map[string]any{"period": "P0", "group_by": "region", "filter": map[string]any{"rows": "1"}}),
			call("c3", toolComparePeriods, map[string]any{"group_by": "region", "filter": map[string]any{"rows": "many"}}))),
		askTurn("c4", "No. The usual 13 requests went on."),
		askTurn("c5", good),
	}}
	e := newEnv(t, setup{provider: p})
	res, raw := e.run(e.seedAsk("job-ask", hostileAsk))
	if res.Status != StatusReported || res.Answer == nil || res.Answer.Text != good || res.WatchReport != nil {
		t.Fatalf("result = %s", raw)
	}
	seen := p.seen()
	for i, want := range map[int][]string{
		1: {`"key":"1"`, `"new":"yes"`, `"usual_per_minute":12`, `"period":"P4"`},
		2: {`"key":"sin"`, `"busiest_minute":500`, "filter.rows must be one row count"},
		3: {"submission_rejected", "states 13"},
	} {
		for _, w := range want {
			if got := lastMessage(seen[i]); !strings.Contains(got, w) {
				t.Errorf("message %d lacks %q: %s", i, w, got)
			}
		}
	}
	for i, req := range seen {
		raw, _ := json.Marshal(req)
		if strings.Contains(string(raw), privateMark) || req.System != askPrompt {
			t.Errorf("request %d holds a private value or another prompt", i)
		}
	}
	if log := e.logs.String(); strings.Contains(log, privateMark) || strings.Contains(log, "delete_logs") {
		t.Error("the log holds a private value or the question")
	}
}

// No rule answers a free question, so a job without a checked answer fails.
func TestAskWithoutAnswer(t *testing.T) {
	for name, provider := range map[string]model.Provider{
		"no model": nil,
		"two rejected answers": &reactive{steps: []func(model.Request) fake.Step{
			fixed(toolTurn(call("c1", toolComparePeriods, map[string]any{"group_by": "rows"}))), askTurn("c2", "It made 13."), askTurn("c3", "It made 14.")}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, setup{provider: provider})
			if res, raw := e.run(e.seedAsk("job-ask", "Why?")); res.Status != StatusFailed || res.Answer != nil {
				t.Errorf("result = %s", raw)
			}
		})
	}
}

func TestAskJobFields(t *testing.T) {
	e := newEnv(t, setup{})
	for name, edit := range map[string]func(*Job){
		"another signal": func(j *Job) { j.Signal.Code = watchSignal },
		"no key":         func(j *Job) { j.Signal.CredentialRef = "" },
		"no question":    func(j *Job) { j.Question = "" },
		"two lines":      func(j *Job) { j.Question = "a\nb" },
		"no operation":   func(j *Job) { j.Signal.Operation = "" },
		"an integration": func(j *Job) { j.Signal.IntegrationRef = "vendor" },
		"a rule":         func(j *Job) { j.Signal.Rule = requestset.Trigger{Count: 1, Outcome: requestset.Any} },
	} {
		j := Job{JobID: "j", CaseID: askCaseID, Role: RoleExpert, Recipe: RecipeAsk, Question: "Why?", Grant: "g",
			Signal: Signal{Code: QuestionSignal, EvidenceID: "E1", Service: "app", Environment: "production", CredentialRef: "key",
				WindowStart: e.minute, WindowEnd: e.minute.Add(time.Minute), Operation: watchedOp}}
		if err := j.validate(); err != nil {
			t.Fatal(err)
		}
		edit(&j)
		if j.validate() == nil {
			t.Errorf("%s passes", name)
		}
	}
}
