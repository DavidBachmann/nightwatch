package notifier

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

const (
	botUser   = "U0BOT00001"
	person    = "U0PERSON01"
	secondTS  = "1766806930.000100"
	answerKey = "inst/NW-42/answer/1"
)

func withQuestions(c *Config, _ *deps) { c.Questions = true }

// slackThreadStub plays Slack with one thread, cut into pages.
type slackThreadStub struct {
	pages   [][]map[string]any
	queries []string
	// reply, when set, answers conversations.replies instead.
	reply func(http.ResponseWriter)
}

func (s *slackThreadStub) install(h *harness) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/api/auth.test"):
			s.queries = append(s.queries, "auth.test")
			fmt.Fprintf(w, `{"ok": true, "user_id": %q}`, botUser)
		case strings.HasSuffix(r.URL.Path, "/api/conversations.replies"):
			q := r.URL.Query()
			s.queries = append(s.queries, fmt.Sprintf("%s %s after %q cursor %q", q.Get("channel"), q.Get("ts"), q.Get("oldest"), q.Get("cursor")))
			if s.reply != nil {
				s.reply(w)
				return
			}
			n := 0
			fmt.Sscanf(q.Get("cursor"), "page%d", &n)
			next := ""
			if n+1 < len(s.pages) {
				next = fmt.Sprintf("page%d", n+1)
			}
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "messages": s.pages[n], "response_metadata": map[string]any{"next_cursor": next}})
		default:
			h.gateway.ServeHTTP(w, r)
		}
	}))
	h.t.Cleanup(gw.Close)
	h.resolver.set("slack_bot", connected(gw.URL+"/v1/gateway/slack_bot/conn_s/api"))
}

func said(n int, text string) map[string]any {
	return map[string]any{"type": "message", "user": person, "text": text, "ts": fmt.Sprintf("17668070%02d.000100", n)}
}

func with(m map[string]any, key string, value any) map[string]any {
	m[key] = value
	return m
}

func (h *harness) ask(after string) (int, notify.QuestionsPage) {
	h.t.Helper()
	status, resp := h.askFor("inst", after)
	b, _ := json.Marshal(resp)
	var page notify.QuestionsPage
	if err := json.Unmarshal(b, &page); err != nil {
		h.t.Fatal(err)
	}
	return status, page
}

func (h *harness) askFor(installation, after string) (int, map[string]any) {
	h.t.Helper()
	h.clock.Advance(time.Second)
	body, _ := json.Marshal(notify.QuestionsRequest{CaseID: "NW-42", Installation: installation, After: after})
	return h.request(routeQuestions, body, "", h.signer)
}

func (h *harness) answer(key, text string) (int, map[string]any) {
	h.t.Helper()
	h.clock.Advance(time.Second)
	body, _ := json.Marshal(notify.AnswerRequest{CaseID: "NW-42", Installation: "inst", QuestionID: secondTS, Text: text})
	return h.request(routeAnswers, body, key, h.signer)
}

// askHarness has Slack as the primary route and one alert in a thread.
func askHarness(t *testing.T, stub *slackThreadStub) *harness {
	h := newHarness(t, slackOK, withQuestions)
	stub.install(h)
	if status, resp := h.deliver(pageBody(t, nil), alertKey); status != http.StatusOK {
		t.Fatalf("alert = %d %v", status, resp)
	}
	return h
}

func TestQuestions(t *testing.T) {
	const at = "<@" + botUser + "> "
	stub := &slackThreadStub{pages: [][]map[string]any{{
		{"type": "message", "bot_id": "B1", "user": botUser, "text": at + "the alert", "ts": slackTS},
		said(1, at+"one"),
		said(2, "no mention"),
		with(said(3, at+"a bot"), "bot_id", "B2"),
		with(said(4, at+"edited"), "edited", map[string]string{"user": person, "ts": secondTS}),
		with(said(5, at+"joined"), "subtype", "channel_join"),
		with(said(6, at+"broadcast"), "subtype", "thread_broadcast"),
		with(said(7, at+"itself"), "user", botUser),
		said(8, at),
	}, {
		said(10, at+strings.Repeat("é", 301)),
		said(9, "is <@"+botUser+"|sprites> there, "+strings.Repeat("é", 10)),
		said(11, at+strings.Repeat("é", 300)),
	}}}
	h := askHarness(t, stub)
	status, page := h.ask("")
	want := []notify.Question{
		{ID: "1766807001.000100", Text: "one"},
		{ID: "1766807006.000100", Text: "broadcast"},
		{ID: "1766807009.000100", Text: "is there, éééééééééé"},
		{ID: "1766807010.000100", TooLong: true},
		{ID: "1766807011.000100", Text: strings.Repeat("é", 300)},
	}
	if status != http.StatusOK || !page.Thread || !slices.Equal(page.Questions, want) {
		t.Errorf("answer = %d %+v, want %+v", status, page, want)
	}
	// A restart keeps the thread, and the bot's name is asked for once.
	h.restart()
	h.ask("1766807001.000100")
	if _, page = h.ask("1766807010.000100"); !slices.Equal(page.Questions, want[4:]) {
		t.Errorf("after the too long question = %+v", page)
	}
	first := channelID + " " + slackTS + ` after "" cursor `
	if q := stub.queries; len(q) != 8 || q[0] != "auth.test" || q[1] != first+`""` || q[2] != first+`"page1"` || q[3] != "auth.test" ||
		!strings.Contains(q[4], `after "1766807001.000100"`) || strings.Contains(strings.Join(q[4:], " "), "auth.test") {
		t.Errorf("queries = %q", q)
	}
	if logs := h.logs.String(); strings.Contains(logs, "éé") || strings.Contains(logs, person) {
		t.Error("the log holds chat text")
	}
}

func TestQuestionsAreAtMostTen(t *testing.T) {
	stub := &slackThreadStub{pages: [][]map[string]any{{}}}
	for i := range 12 {
		stub.pages[0] = append(stub.pages[0], said(12-i, "<@"+botUser+"> q"))
	}
	_, page := askHarness(t, stub).ask("")
	if len(page.Questions) != 10 || page.Questions[0].ID != "1766807001.000100" {
		t.Errorf("questions = %+v", page.Questions)
	}
}

func TestPlainQuestion(t *testing.T) {
	const at = "<@" + botUser + ">"
	for text, want := range map[string]string{
		"has " + at + " this key read before?":                         "has this key read before?",
		at + " ask <@U0OTHER001> or <@U0OTHER001|ann> <!channel>":      "ask someone or someone someone",
		at + " <!subteam^S01|@ops> in <#C0123456789|ops>, <#C012345>":  "someone in #ops, #channel",
		at + " see <https://a.example/x?a=1&amp;b=2> <https://e|this>": "see https://a.example/x?a=1&b=2 this",
		at + " mail <mailto:a@b.example|a@b.example>":                  "mail a@b.example",
		at + " *is* *this* _new_, ~or~ `old`? *_both_*":                "is this new, or old? both",
		at + " int_7f3a_b and GET /v1/* or 2*3*4, ~500":                "int_7f3a_b and GET /v1/* or 2*3*4, ~500",
		"&gt; quoted\n" + at + "\nline\ttwo":                           "quoted line two",
		at + " a &lt;b&gt; &amp;lt; c":                                 "a <b> &lt; c",
		at + " a\u202eb\u0000c\u200b\u2028d":                           "abc d",
		at + " &lt;@" + botUser + "&gt;":                               "<@" + botUser + ">",
		at:                                                             "",
	} {
		if got, mentioned := plainQuestion(text, botUser); got != want || !mentioned {
			t.Errorf("%q = %q, %t, want %q", text, got, mentioned, want)
		}
	}
	if _, mentioned := plainQuestion("&lt;@"+botUser+"&gt; hi", botUser); mentioned {
		t.Error("a typed mention counts")
	}
}

func TestQuestionsWithoutAThread(t *testing.T) {
	stub := &slackThreadStub{reply: func(w http.ResponseWriter) { io.WriteString(w, `{"ok": false, "error": "thread_not_found"}`) }}
	h := askHarness(t, stub)
	for range 2 {
		if status, page := h.ask(""); status != http.StatusOK || page.Thread || len(page.Questions) != 0 {
			t.Errorf("deleted thread = %d %+v", status, page)
		}
	}
	calls := len(stub.queries)
	status, resp := h.askFor("other", "")
	if q, ok := resp["questions"].([]any); status != http.StatusOK || resp["thread"] != false || !ok || len(q) != 0 || len(stub.queries) != calls {
		t.Errorf("another installation = %d %v", status, resp)
	}
	h.clock.Advance(idempotencyTTL)
	if _, page := h.ask(""); page.Thread || len(stub.queries) != calls {
		t.Error("the thread outlives its receipt")
	}
	if status, resp := h.answer(answerKey, "No."); status != http.StatusConflict || resp["error_code"] != "no_thread" {
		t.Errorf("answer = %d %v", status, resp)
	}
}

func TestQuestionsAfterARateLimit(t *testing.T) {
	stub := &slackThreadStub{pages: [][]map[string]any{{said(1, "<@"+botUser+"> q")}}}
	h := askHarness(t, stub)
	stub.reply = func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "20")
		w.WriteHeader(http.StatusTooManyRequests)
	}
	want := map[string]any{"status": "failed", "provider": "slack", "error_code": "ratelimited", "retryable": true}
	status, resp := h.askFor("inst", "")
	wantResponse(t, resp, want)
	stub.reply = nil
	calls := len(stub.queries)
	if status2, resp := h.askFor("inst", ""); status != http.StatusBadGateway || status2 != status || resp["error_code"] != "ratelimited" || len(stub.queries) != calls {
		t.Errorf("during the wait = %d %v, %d calls", status2, resp, len(stub.queries)-calls)
	}
	h.clock.Advance(20 * time.Second)
	if status, page := h.ask(""); status != http.StatusOK || len(page.Questions) != 1 {
		t.Errorf("after the wait = %d %+v", status, page)
	}
}

func TestQuestionsFail(t *testing.T) {
	const secret = "xoxb secret text"
	for body, code := range map[string]string{
		`{"ok": false, "error": "missing_scope"}`:  "missing_scope",
		`{"ok": false, "error": "` + secret + `"}`: "slack_error",
		secret: "bad_provider_response",
		`{"ok": true, "messages": "` + secret + `"}`: "bad_provider_response",
	} {
		h := askHarness(t, &slackThreadStub{reply: func(w http.ResponseWriter) { io.WriteString(w, body) }})
		status, resp := h.askFor("inst", "")
		if status != http.StatusBadGateway || resp["error_code"] != code || strings.Contains(h.logs.String(), secret) {
			t.Errorf("%s = %d %v", body, status, resp)
		}
	}
	h := askHarness(t, &slackThreadStub{})
	h.resolver.set("slack_bot", connector.Lookup{Match: connector.MatchNone})
	h.restart()
	if status, resp := h.askFor("inst", ""); status != http.StatusServiceUnavailable || resp["error_code"] != "connector_not_connected" {
		t.Errorf("without a connector = %d %v", status, resp)
	}
}

func TestAnswer(t *testing.T) {
	h := askHarness(t, &slackThreadStub{})
	const text = "*No* <!channel> & <@U1>\n@here https://a.example"
	for range 2 {
		if status, resp := h.answer(answerKey, text); status != http.StatusOK || resp["status"] != "accepted" {
			t.Errorf("answer = %d %v", status, resp)
		}
	}
	h.restart()
	h.answer(answerKey, text)
	posts := h.slackCopies()
	if len(posts) != 2 {
		t.Fatalf("posts = %+v, want the alert and one answer", posts)
	}
	m := posts[1]
	if m.Text != "*No* &lt;!channel&gt; &amp; &lt;@U1&gt;\n@here https://a.example" || m.ThreadTS != slackTS || m.Channel != channelID ||
		m.Markdown == nil || *m.Markdown || m.LinkNames || m.UnfurlLinks || m.UnfurlMedia || m.ReplyBroadcast {
		t.Errorf("answer = %+v", m)
	}
	if strings.Contains(h.logs.String(), "a.example") {
		t.Error("the log holds the answer")
	}
	for text, want := range map[string]int{"": 422, strings.Repeat("é", 600): 200, strings.Repeat("é", 601): 422, "a\u202eb": 422} {
		if status, resp := h.answer("k"+fmt.Sprint(len(text)), text); status != want {
			t.Errorf("%d bytes = %d %v, want %d", len(text), status, resp, want)
		}
	}
	if status, _ := h.answer("", "No."); status != http.StatusBadRequest {
		t.Errorf("without a key = %d", status)
	}
}

func TestQuestionRequestsAreChecked(t *testing.T) {
	h := askHarness(t, &slackThreadStub{})
	for body, code := range map[string]string{
		`{"case_id": "NW-x", "installation": "inst"}`:                "invalid_case_id",
		`{"case_id": "NW-42", "installation": "a/b"}`:                "invalid_installation",
		`{"case_id": "NW-42", "installation": "inst", "after": "1"}`: "invalid_after",
		`[]`: "invalid_json",
	} {
		h.clock.Advance(time.Second)
		if _, resp := h.request(routeQuestions, []byte(body), "", h.signer); resp["error_code"] != code {
			t.Errorf("%s = %v, want %s", body, resp, code)
		}
	}
	for _, route := range []string{routeQuestions, routeAnswers} {
		if status, _ := h.request(route, []byte(`{}`), "k", nil); status != http.StatusUnauthorized {
			t.Errorf("unsigned %s = %d", route, status)
		}
	}
}

// With questions on, a later page to Slack answers the first one. A copy
// keeps its thread too.
func TestQuestionsKeepTheThread(t *testing.T) {
	stub := &slackThreadStub{pages: [][]map[string]any{{}}}
	h := askHarness(t, stub)
	h.deliver(pageBody(t, update), updateKey)
	if p := h.slackCopies(); len(p) != 2 || p[0].ThreadTS != "" || p[1].ThreadTS != slackTS || !p[1].ReplyBroadcast {
		t.Errorf("pages = %+v", p)
	}

	h = newHarness(t, func(_ int, c gatewayCall, w http.ResponseWriter) {
		if isSlack(c) {
			slackOK(0, c, w)
			return
		}
		bothOK(1, c, w)
	}, copyToSlack, withQuestions)
	stub.install(h)
	h.deliver(pageBody(t, nil), alertKey)
	h.slackCopies()
	if status, page := h.ask(""); status != http.StatusOK || !page.Thread {
		t.Errorf("thread of a copy = %d %+v", status, page)
	}
}

func TestQuestionsOff(t *testing.T) {
	h := newHarness(t, slackOK)
	h.deliver(pageBody(t, nil), alertKey)
	h.deliver(pageBody(t, update), updateKey)
	if p := h.slackCopies(); len(p) != 2 || p[1].ThreadTS != "" {
		t.Errorf("pages = %+v", p)
	}
	for _, route := range []string{routeQuestions, routeAnswers} {
		resp, err := testClient.Post(h.api.URL+route, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s = %d", route, resp.StatusCode)
		}
	}
	if s := h.cfg.String(); strings.Contains(s, "questions") {
		t.Errorf("config = %s", s)
	}
}

func TestQuestionsConfig(t *testing.T) {
	for _, tc := range []struct {
		primary, copyTo string
		ok              bool
	}{{ProviderSlack, "", true}, {ProviderResend, ProviderSlack, true}, {ProviderSlack, ProviderResend, true}, {ProviderResend, "", false}} {
		cfg := testConfig()
		cfg.Questions, cfg.Primary, cfg.CopyTo = true, tc.primary, tc.copyTo
		err := cfg.withDefaults().validate()
		if tc.ok != (err == nil) || !tc.ok && !strings.Contains(err.Error(), "questions needs Slack") {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	cfg := testConfig()
	cfg.Questions, cfg.Slack, cfg.Primary = true, nil, ProviderResend
	if err := cfg.withDefaults().validate(); err == nil {
		t.Error("a config without Slack has questions")
	}
	if p := (Slack{PostMessagePath: "/api/chat.postMessage"}).ReadPath("auth.test"); p != "/api/auth.test" {
		t.Errorf("path = %s", p)
	}
}

// An alert that Slack refuses in the thread goes to the channel.
func TestAlertLeavesALockedThread(t *testing.T) {
	var threads []string
	h := newHarness(t, func(_ int, c gatewayCall, w http.ResponseWriter) {
		var m slackMessage
		json.Unmarshal(c.body, &m)
		threads = append(threads, m.ThreadTS)
		if m.ThreadTS != "" {
			io.WriteString(w, `{"ok": false, "error": "restricted_action_thread_locked"}`)
			return
		}
		slackOK(0, c, w)
	}, withQuestions)
	for i, key := range []string{alertKey, "inst/NW-42/2/primary"} {
		if status, resp := h.deliver(pageBody(t, nil), key); status != http.StatusOK {
			t.Fatalf("alert %d = %d %v", i+1, status, resp)
		}
	}
	if !slices.Equal(threads, []string{"", slackTS, ""}) {
		t.Errorf("threads = %q", threads)
	}
}
