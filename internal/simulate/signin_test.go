package simulate

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// signInRow is the pre-registered outcome of one investigator on one
// variant. calls groups the calls by who asked for them, and sorts the
// parallel calls of a group by start position, because they reach the
// evidence service in any order.
type signInRow struct {
	variant, investigator string
	calls                 string
	review                int
	assessment            report.Assessment
	right                 bool
	expected              string
	unhelpful             int
	source                string
	sessions, listed      int
	modelCalls            int
}

const (
	takeover = report.AssessmentPossibleTakeover
	unknown  = report.AssessmentSessionsUnknown
)

// signInPreregistered is the outcome of every variant for the rule and the
// scripted model with the shipped prompt, fallback and evidence service.
// docs/simulate.md holds the same results. A change of any outcome must
// change both, on purpose.
var signInPreregistered = []signInRow{
	{"V1", investigatorRule, "rule: list #4 #9 #11 #13", 9, takeover, true, "met", 3, sourceRule, 16, 16, 1},
	{"V1", "scripted", "t1: list | t2: #9", 9, takeover, true, "met", 0, sourceModel, 16, 16, 3},
	{"V2", investigatorRule, "rule: list #4 #7 #9 #13", 7, takeover, true, "-", 3, sourceRule, 16, 16, 1},
	{"V2", "scripted", "t1: list | t2: #7", 7, takeover, true, "-", 0, sourceModel, 16, 16, 3},
	{"V3", investigatorRule, "rule: list #4 #9 #11 #13", 13, takeover, true, "-", 3, sourceRule, 16, 16, 1},
	{"V3", "scripted", "t1: list | t2: #13", 13, takeover, true, "-", 0, sourceModel, 16, 16, 3},
	{"V4", investigatorRule, "rule: list", 0, unknown, true, "met", 0, sourceRule, 0, 0, 1},
	{"V4", "scripted", "t1: list", 0, unknown, true, "met", 0, sourceModel, 0, 0, 2},
	{"V5", investigatorRule, "rule: list list(new_operation) #4 #9 #13 #22", 22, takeover, true, "-", 3, sourceRule, 24, 20, 1},
	{"V5", "scripted", "t1: list | t2: list(new_operation) | t3: #22", 22, takeover, true, "-", 0, sourceModel, 24, 20, 4},
	{"V6", investigatorRule, "rule: list #4 #9 #11 #13", 0, unknown, false, "-", 4, sourceRule, 16, 16, 1},
	{"V6", "scripted", "t1: list | t2: #12", 12, takeover, true, "met", 0, sourceModel, 16, 16, 3},
	{"V7", investigatorRule, "rule: list #4 #9 #11 #13", 0, unknown, true, "met", 3, sourceRule, 16, 16, 1},
	{"V7", "scripted", "t1: list | t2: #9", 0, unknown, true, "met", 0, sourceModel, 16, 16, 3},
}

// signInSummaries holds the words that each run's summary must contain, by
// variant and investigator.
var signInSummaries = map[string]string{
	"V4 rule": "16 sign-ins succeeded, but no corresponding session records arrived.", "V4 scripted": "16 sign-ins succeeded",
	"V6 rule": "4 of 16 sessions examined", "V7 rule": "4 of 16 sessions examined", "V7 scripted": "1 of 16 sessions examined",
}

// callShape writes the calls of a run as signInRow.calls does.
func callShape(r SignInRun) string {
	var groups []string
	var cur []SignInCall
	label := ""
	flush := func() {
		if len(cur) == 0 {
			return
		}
		slices.SortStableFunc(cur, func(a, b SignInCall) int { return cmp.Compare(a.Position, b.Position) })
		var targets []string
		for _, c := range cur {
			targets = append(targets, callTarget(c))
		}
		groups = append(groups, label+": "+strings.Join(targets, " "))
		cur = nil
	}
	for _, c := range r.Calls {
		l := "rule"
		if c.Initiator == "model" {
			l = "t" + strconv.Itoa(c.Turn)
		}
		if l != label {
			flush()
			label = l
		}
		cur = append(cur, c)
	}
	flush()
	return strings.Join(groups, " | ")
}

func checkSignInRow(t *testing.T, r SignInRun, want signInRow) {
	t.Helper()
	got := signInRow{r.Variant, r.Investigator, callShape(r), r.ReviewPosition, report.Assessment(r.Assessment), r.Right,
		expectedMark(lookupSignInVariant(r.Variant), r), r.UnhelpfulCalls, r.Source, r.Sessions, r.Listed, r.ModelCalls}
	if r.Error != "" {
		t.Fatalf("%s %s: %s", r.Variant, r.Investigator, r.Error)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("run  %v\nwant %v", got, want)
	}
}

// TestSignInVariants runs every variant with the rule-based investigator
// and with the scripted model, and checks each run against the
// pre-registered table, the scorecard fields and the credit.
func TestSignInVariants(t *testing.T) {
	var out bytes.Buffer
	sc, err := RunSignIn(context.Background(), Config{Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.Runs) != len(signInPreregistered) {
		t.Fatalf("runs = %d, want %d:\n%s", len(sc.Runs), len(signInPreregistered), out.String())
	}
	for i, r := range sc.Runs {
		checkSignInRow(t, r, signInPreregistered[i])
		if r.Verification != "verified" || len(r.DetectorProblems) != 0 || len(r.RejectedDrafts) != 0 || r.FallbackReason != "" {
			t.Errorf("%s %s: verification %s, problems %v, drafts %v, fallback %q", r.Variant, r.Investigator, r.Verification,
				r.DetectorProblems, r.RejectedDrafts, r.FallbackReason)
		}
		if r.FirstChange != nil || r.CostUSD != 0 || r.AnswerSeconds <= 0 {
			t.Errorf("%s %s: first change %+v, cost %v, answer %v s", r.Variant, r.Investigator, r.FirstChange, r.CostUSD, r.AnswerSeconds)
		}
		// The scorecard keeps what the investigator decided, and the detector's
		// report shows that judgment with its own counts.
		if j := r.Judgment; j == nil || j.ReviewSession != r.ReviewSession || string(j.Assessment) != r.Assessment ||
			j.Summary != r.Summary || len(j.Followed) != strings.Count(callShape(r), "#") {
			t.Errorf("%s %s: judgment %+v", r.Variant, r.Investigator, r.Judgment)
		}
		if want := signInSummaries[r.Variant+" "+r.Investigator]; !strings.Contains(r.Summary, want) {
			t.Errorf("%s %s: summary %q lacks %q", r.Variant, r.Investigator, r.Summary, want)
		}
		// Without session records, the source sends no delivery mark, and
		// the detector counts 16 sign-ins without a session.
		coverage, unknowns := "complete", "[]"
		if r.Variant == "V4" {
			coverage, unknowns = "none", "[sessions_fewer_than_sign_ins]"
		}
		if r.SessionCoverage != coverage || fmt.Sprint(r.DetectorUnknowns) != unknowns {
			t.Errorf("%s %s: coverage %q, detector unknowns %v; want %s, %s", r.Variant, r.Investigator, r.SessionCoverage,
				r.DetectorUnknowns, coverage, unknowns)
		}
		initiator := "model"
		if r.Investigator == investigatorRule {
			initiator = "fallback"
		}
		for i, c := range r.Calls {
			// E1 is the signal that the detector registered.
			if c.EvidenceID != "E"+strconv.Itoa(i+2) || c.Initiator != initiator || c.Status != "ok" {
				t.Errorf("%s %s call %d = %+v", r.Variant, r.Investigator, i, c)
			}
		}
	}

	wantCredit := map[string]string{"V1": creditRule, "V2": creditRule, "V3": creditRule, "V4": creditRule, "V5": creditRule,
		"V6": creditModel, "V7": creditRule}
	for _, v := range sc.Variants {
		if v.Credit[wantCredit[v.Variant]] != 1 {
			t.Errorf("%s credit = %v, want %s", v.Variant, v.Credit, wantCredit[v.Variant])
		}
	}
	if sc.Wrong() != 0 || sc.SessionCalls != report.MaxFollowedSessions || sc.DeadlineSeconds != 120 {
		t.Errorf("wrong %d, session calls %d, deadline %d s; want 0, 4 and 120", sc.Wrong(), sc.SessionCalls, sc.DeadlineSeconds)
	}

	var table bytes.Buffer
	if err := sc.WriteTable(&table); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"V1       rare exporter                   review #9 (rare, 1 earlier session)",
		"V4       session evidence unavailable    no session to review, and the session activity is unknown  both name the gap",
		"V5       exporter beyond the list        review #22 (rare, 1 earlier session), not listed",
		"V6       more new operations than calls  review #12 (familiar, 102 earlier sessions)",
		"V7       new operation denied            no session to review; #9's new operation was denied",
		"E3 list(new_operation)",
		"Credit, with a tie to the rule: V1 rule 1; V2 rule 1; V3 rule 1; V4 rule 1; V5 rule 1; V6 model 1; V7 rule 1.",
		"E2 list 0/0 none",
		"verified; sessions_fewer_than_sign_ins",
		"Both investigators had the same signal, evidence, 4 session calls and a 120 s job deadline.",
	} {
		if !strings.Contains(table.String(), want) {
			t.Errorf("table lacks %q:\n%s", want, table.String())
		}
	}
}

// failAfter answers like p for n model calls and then fails like a
// provider outage.
type failAfter struct {
	p     model.Provider
	n     int
	mu    sync.Mutex
	calls int
}

func (f *failAfter) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	if n > f.n {
		return offline{}.Complete(ctx, req)
	}
	return f.p.Complete(ctx, req)
}

// The scripted model finds the exporter in V1 and then fails before it
// submits. The fallback follows three more sessions and names the
// exporter. The run counts as the rule's: its source is the rule-based
// report, it misses the expectation for the model, and the rule gets the
// credit. The calls keep who asked for each.
func TestSignInFallbackKeepsAttribution(t *testing.T) {
	sc, err := RunSignIn(context.Background(), Config{onlyVariants: []string{"V1"}, stubModel: &failAfter{p: scripted{}, n: 2}})
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.Runs) != 2 {
		t.Fatalf("runs = %+v", sc.Runs)
	}
	m := sc.Runs[1]
	checkSignInRow(t, m, signInRow{"V1", "scripted", "t1: list | t2: #9 | rule: #4 #11 #13", 9, takeover, true, "missed", 3, sourceRule, 16, 16, 3})
	if m.FallbackReason != "model_error" || m.FirstChange != nil || m.Expected {
		t.Errorf("fallback %q, first change %+v, expected %v", m.FallbackReason, m.FirstChange, m.Expected)
	}
	if !strings.Contains(sourceText(m), "rule-based (fallback: model_error)") {
		t.Errorf("source text = %q", sourceText(m))
	}
	if sc.Variants[0].Credit[creditRule] != 1 || sc.Wrong() != 1 {
		t.Errorf("credit %v, wrong %d; want the rule's credit and the model's missed run", sc.Variants[0].Credit, sc.Wrong())
	}
}

// A real provider mode runs against a local stub that never calls a tool.
// The model run uses up its five model calls, the fallback answers, and
// the run keeps the model's tokens and cost but counts as the rule's.
func TestSignInRealModelUsesTheStub(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	stub := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		if r.URL.Path != "/v1/messages" || r.Header.Get("X-Api-Key")+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") != "test-key" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"stub-expert",
"content":[{"type":"text","text":"I will look at the sessions."}],
"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":100,"output_tokens":10}}`)
	}))
	defer stub.Close()
	sc, err := RunSignIn(context.Background(), Config{
		Model: Anthropic, APIKey: "test-key", ExpertModel: "stub-expert", GuardModel: "stub-guard",
		Prices:       model.PriceTable{"stub-expert": {InputPerMTok: 1, OutputPerMTok: 2}, "stub-guard": {}},
		ModelBaseURL: stub.URL, ModelHTTPClient: stub.Client(), onlyVariants: []string{"V1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	m := sc.Runs[1]
	checkSignInRow(t, m, signInRow{"V1", "anthropic", "rule: list #4 #9 #11 #13", 9, takeover, true, "missed", 3, sourceRule, 16, 16, 5})
	wantCost := 5 * (100*1 + 10*2) / 1e6
	if m.FallbackReason != "model_call_limit" || m.InputTokens != 500 || m.OutputTokens != 50 || m.CostUSD < wantCost*0.999 || m.CostUSD > wantCost*1.001 {
		t.Errorf("fallback %q, tokens %d/%d, cost $%f; want model_call_limit, 500/50, $%f", m.FallbackReason, m.InputTokens, m.OutputTokens, m.CostUSD, wantCost)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 5 || sc.DeadlineSeconds != 300 || sc.ExpertModel != "stub-expert" || sc.Variants[0].Credit[creditRule] != 1 {
		t.Errorf("stub calls %d, deadline %d s, expert %q, credit %v", calls, sc.DeadlineSeconds, sc.ExpertModel, sc.Variants[0].Credit)
	}
}

// While a long job runs, the source keeps sending delivery marks, and the
// evidence service accepts each one.
func TestKeepDeliveringSendsMarks(t *testing.T) {
	cfg, err := Config{}.withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	st, err := startStack(context.Background(), stackOptions{provider: offline{}, models: standInModels(offlineModelID),
		costCap: cfg.CostCapUSD, deadline: scriptedDeadline, triageDeadline: cfg.TriageDeadline, log: log,
		activityPrompt: cfg.ActivityPrompt, historyWait: cfg.historyWait})
	if err != nil {
		t.Fatal(err)
	}
	defer st.stop()
	from, err := st.seedSessions(context.Background(), signInVariants[0], time.Now().UTC().Add(-3*time.Minute).Truncate(time.Minute))
	if err != nil || from.IsZero() {
		t.Fatalf("seed: %v, from %v", err, from)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	st.keepDelivering(ctx, from, 20*time.Millisecond, log)
	if strings.Contains(logs.String(), "delivery mark failed") {
		t.Errorf("a mark failed:\n%s", logs.String())
	}
}

func TestFirstChange(t *testing.T) {
	// Start order a to f; rarity order d, c, f, then a, b, e.
	listed := []report.StartedSession{
		{SessionRef: "a", EarlierSessions: 100}, {SessionRef: "b", EarlierSessions: 100}, {SessionRef: "c", EarlierSessions: 2},
		{SessionRef: "d", EarlierSessions: 1}, {SessionRef: "e", EarlierSessions: 100}, {SessionRef: "f", EarlierSessions: 3},
	}
	call := func(id int, ref string, turn int) SignInCall {
		c := SignInCall{EvidenceID: "E" + strconv.Itoa(id), Tool: report.ToolSessionActivity, SessionRef: ref, Initiator: "model", Turn: turn}
		c.Position = strings.Index("abcdef", ref) + 1
		return c
	}
	rule := func(id int, ref string) SignInCall {
		c := call(id, ref, 0)
		c.Initiator = "fallback"
		return c
	}
	for _, tt := range []struct {
		name  string
		calls []SignInCall
		want  *SignInChange
	}{
		{"rarity order, one then two", []SignInCall{call(3, "d", 2), call(5, "f", 3), call(4, "c", 3)}, nil},
		{"start order", []SignInCall{call(3, "a", 2), call(4, "b", 3)}, nil},
		{"a familiar session while rare ones remain", []SignInCall{call(3, "d", 2), call(4, "e", 3)},
			&SignInChange{After: "E3", AfterPosition: 4, Call: "E4", CallPosition: 5}},
		{"outside both orders in the first turn", []SignInCall{call(3, "e", 2), call(4, "a", 3)}, nil},
		{"the latest result of a parallel turn", []SignInCall{call(4, "c", 2), call(3, "d", 2), call(5, "e", 3)},
			&SignInChange{After: "E4", AfterPosition: 3, Call: "E5", CallPosition: 5}},
		{"a repeated session", []SignInCall{call(3, "d", 2), call(4, "d", 3)},
			&SignInChange{After: "E3", AfterPosition: 4, Call: "E4", CallPosition: 4}},
		{"an unlisted session", []SignInCall{call(3, "d", 2), call(4, "z", 3)},
			&SignInChange{After: "E3", AfterPosition: 4, Call: "E4", CallPosition: 0}},
		{"the rule's calls never count", []SignInCall{call(3, "d", 2), rule(4, "e")}, nil},
	} {
		got := firstChange(listed, tt.calls)
		if fmt.Sprint(got) != fmt.Sprint(tt.want) {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
	}
	// Sessions with equal counts may come in either order.
	tied := []report.StartedSession{{SessionRef: "a", EarlierSessions: 100}, {SessionRef: "c", EarlierSessions: 2},
		{SessionRef: "f", EarlierSessions: 2}, {SessionRef: "b", EarlierSessions: 100}}
	if got := firstChange(tied, []SignInCall{call(3, "a", 2), call(4, "f", 3), call(5, "c", 4)}); got != nil {
		t.Errorf("tie: %+v, want no change", got)
	}
}
