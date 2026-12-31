package simulate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// These tests ask about a surge in the case's Slack thread. Every role is
// real. Only Slack, Resend and the model are stand-ins.

const (
	askBot     = "U0BOT00001"
	askPerson  = "U0PERSON01"
	askChannel = "C0123456789"
	askText    = "has this key read from sin before?"
	askUsual   = "harbor-inn"
	askNew     = "old-mill"
	// askTick is the time between two looks of the detector at the threads.
	askTick = 10 * time.Second

	askLooking = "Looking at the logs."
	askFailed  = "I could not answer this question from the logs. Open the case to look at the requests."

	// askKeyEnv holds an OpenRouter key and turns on the run with a real model.
	askKeyEnv = "NIGHTWATCH_TEST_ASK_KEY"

	askMapping = `{
  "version": 1,
  "source": "local-hotel-api",
  "completed": {"field": "msg", "equals": "request.completed"},
  "fields": {"time": "time", "request_id": "request_id", "method": "method", "route_template": "route", "status": "status",
    "credential_ref": "caller", "tenant_ref": "hotel", "caller_region": "from", "rows": "rows"},
  "time_unit": "rfc3339",
  "trusted_fields": ["caller", "hotel"],
  "allowed_routes": ["/v1/guests"],
  "request_ids_unique": true
}`
)

type slackMessage struct {
	TS        string `json:"ts"`
	ThreadTS  string `json:"thread_ts,omitempty"`
	User      string `json:"user"`
	BotID     string `json:"bot_id,omitempty"`
	Text      string `json:"text"`
	Broadcast bool   `json:"-"`
}

// slackApp plays Slack with one channel.
type slackApp struct {
	mu       sync.Mutex
	messages []slackMessage
	reads    int
}

func (s *slackApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	answer := map[string]any{"ok": true}
	q := r.URL.Query()
	switch r.Method + " " + r.URL.Path {
	case "POST /chat.postMessage":
		var m struct {
			Channel        string `json:"channel"`
			Text           string `json:"text"`
			ThreadTS       string `json:"thread_ts"`
			ReplyBroadcast bool   `json:"reply_broadcast"`
		}
		if json.NewDecoder(r.Body).Decode(&m) != nil || m.Channel != askChannel {
			answer = map[string]any{"ok": false, "error": "channel_not_found"}
			break
		}
		answer["ts"] = s.add(slackMessage{ThreadTS: m.ThreadTS, User: askBot, BotID: "B0BOT00001", Text: m.Text, Broadcast: m.ReplyBroadcast})
	case "GET /auth.test":
		s.reads++
		answer["user_id"] = askBot
	case "GET /conversations.replies":
		s.reads++
		thread := []slackMessage{}
		for _, m := range s.messages {
			// Slack sends the first message of the thread on every page.
			if m.TS == q.Get("ts") || m.ThreadTS == q.Get("ts") && m.TS > q.Get("oldest") {
				thread = append(thread, m)
			}
		}
		if q.Get("channel") != askChannel || len(thread) == 0 {
			answer = map[string]any{"ok": false, "error": "thread_not_found"}
			break
		}
		answer["messages"] = thread
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	json.NewEncoder(w).Encode(answer)
}

func (s *slackApp) add(m slackMessage) string {
	m.TS = fmt.Sprintf("%d.%06d", time.Now().Unix(), len(s.messages)+1)
	s.messages = append(s.messages, m)
	return m.TS
}

func (s *slackApp) all() []slackMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.messages)
}

func (s *slackApp) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

// say adds a message to the thread of the alert.
func (s *slackApp) say(m slackMessage) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.ThreadTS = s.messages[0].TS
	return s.add(m)
}

// after returns the messages that the notifier posted after ts.
func (s *slackApp) after(ts string) []slackMessage {
	return slices.DeleteFunc(s.all(), func(m slackMessage) bool { return m.TS <= ts || m.BotID != "B0BOT00001" })
}

// askModel answers questions and leaves every other job to the scripted
// model. write makes the text of an answer from what the logs hold about
// the new requests. attempt counts the investigations from 1.
type askModel struct {
	scripted
	write func(attempt int, surge requestset.Group) string
	// real, when set, answers the questions instead.
	real model.Provider
	// block, when set, runs before the first answer.
	block func(context.Context)

	mu       sync.Mutex
	attempts int
}

func (m *askModel) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	if !slices.ContainsFunc(req.Tools, func(t model.Tool) bool { return t.Name == "submit_answer" }) {
		return m.scripted.Complete(ctx, req)
	}
	if m.real != nil {
		return m.real.Complete(ctx, req)
	}
	c, err := readConversation(req.Messages)
	if err != nil {
		return model.Response{}, err
	}
	m.mu.Lock()
	if len(c.calls) == 0 {
		m.attempts++
	}
	attempt := m.attempts
	m.mu.Unlock()
	if len(c.calls) == 0 {
		key := requestset.Filter{Operation: c.signal.Operation, Caller: report.WatchedCallerRef}
		from := key
		from.Region = "sin"
		return c.toolUse(call{report.ToolComparePeriods, requestset.CompareArgs{GroupBy: requestset.ByRegion, Filter: key}},
			call{report.ToolSummarizeRequests, requestset.SummarizeArgs{Period: "P0", GroupBy: requestset.ByTenant, Filter: from}})
	}
	if m.block != nil && attempt == 1 {
		m.block(ctx)
	}
	var evidence []string
	var surge requestset.Summary
	for _, a := range c.calls[:2] {
		var r toolResult
		if err := json.Unmarshal(a.content, &r); err != nil {
			return model.Response{}, err
		}
		evidence = append(evidence, r.EvidenceID)
		if a.tool == report.ToolSummarizeRequests {
			if err := json.Unmarshal(r.Data, &surge); err != nil || len(surge.Groups) != 1 {
				return model.Response{}, fmt.Errorf("the requests from sin = %s, want one tenant", r.Data)
			}
		}
	}
	return c.toolUse(call{"submit_answer", report.Answer{Verdict: report.AnswerGiven, Text: m.write(attempt, surge.Groups[0]), Evidence: evidence}})
}

func goodAnswer(_ int, surge requestset.Group) string {
	return fmt.Sprintf("No. The %d requests from sin for %s are new.", surge.Requests, surge.Key)
}

type askOptions struct {
	model *askModel
	// models is the model config of a real model.
	models investigator.ModelConfig
	// slackFirst makes Slack the primary route. Otherwise it gets copies.
	slackFirst bool
	// baseline lets the feed's own baseline find the surge. Otherwise the
	// app reports each read, and the fixed baseline finds it.
	baseline bool
	off      bool
}

// askInstall is an installation with one case, whose investigation is over.
type askInstall struct {
	*liveInstall
	askOptions
	slack *slackApp
	seen  *recorder
	logs  *syncBuffer
	log   *slog.Logger
	// The surge is between start and end.
	start, end time.Time
	view       detector.CaseView
}

// startAsk starts a stack, and then a second notifier with Slack and the
// detector again with questions. The stack knows neither.
func startAsk(t *testing.T, o askOptions) *askInstall {
	t.Helper()
	if testing.Short() {
		t.Skip("waits for the detector to look at the threads")
	}
	ctx := t.Context()
	a := &askInstall{askOptions: o, slack: &slackApp{}, seen: &recorder{p: o.model}, logs: &syncBuffer{},
		liveInstall: &liveInstall{t: t, phone: &phone{}, nats: natstest.NewServer(t, liveOrg, livePassword)}}
	a.log = slog.New(slog.NewTextHandler(a.logs, nil))
	if o.models.ExpertModel == "" {
		o.models = standInModels(scriptedModelID)
	}
	st, err := startStack(ctx, stackOptions{provider: a.seen, models: o.models, costCap: 1, deadline: 2 * time.Minute,
		triageDeadline: 20 * time.Second, noScheduler: true, modelRetry: o.model.real != nil, log: a.log, channel: a.slack})
	if err != nil {
		t.Fatal(err)
	}
	a.stack = st
	t.Cleanup(func() {
		if err := st.stop(); err != nil {
			t.Error(err)
		}
	})
	gatewaySrv := httptest.NewServer(st.gateway)
	t.Cleanup(gatewaySrv.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String()
	cfg := notifier.Config{ListenAddr: ln.Addr().String(), CaseLinkBase: st.operatorURL + "/cases", Primary: notifier.ProviderResend,
		CopyTo: notifier.ProviderSlack, Questions: !o.off, ProviderTimeout: notifier.Duration(10 * time.Second),
		StateDir: filepath.Join(st.dir, "notifier-slack"),
		WakeSigning: notifier.WakeSigning{KeyID: wakeKeyID,
			PublicKey: base64.StdEncoding.EncodeToString(st.secrets.wakeKey.Public().(ed25519.PublicKey))},
		Resend: &notifier.Resend{Connector: "resend", EmailsPath: "/emails", From: "nightwatch@example.com", To: []string{"on-call@example.com"}},
		Slack:  &notifier.Slack{Connector: "slack_bot", ChannelID: askChannel, PostMessagePath: "/chat.postMessage"}}
	if o.slackFirst {
		cfg.Primary, cfg.CopyTo = notifier.ProviderSlack, ""
	}
	st.start("notifier with Slack", func() error {
		return notifier.RunLocal(ctx, cfg, a.log, notifier.Local{Listener: ln, GatewayBaseURL: gatewaySrv.URL})
	})
	if err := st.waitHealthy(ctx, url+"/healthz"); err != nil {
		t.Fatal(err)
	}
	mapping := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mapping, []byte(askMapping), 0o600); err != nil {
		t.Fatal(err)
	}
	st.detectorCfg.Notifier.URL, st.detectorCfg.Notifier.Questions = url, !o.off
	st.detectorCfg.Feeds = []config.Feed{{Name: "hotel", FlyApp: liveApp, Environment: environment, OrgSlug: liveOrg, TokenEnv: envFeed,
		MappingPath: mapping, ServerURL: a.nats.URL()}}

	now := time.Now().UTC()
	a.start = now.Add(-3 * time.Minute).Truncate(time.Minute)
	a.end = a.start.Add(time.Minute)
	if o.baseline {
		// The newest window that is over and past the allowance for late lines.
		window := time.Duration(config.DefaultBaselineWindow)
		a.start = now.Add(-window - time.Duration(config.DefaultBaselineAllowance)).Truncate(window)
		a.end = a.start.Add(window)
	}
	a.restart(a.fill)
	if !o.baseline {
		if err := st.send(ctx, newVendorTraffic(a.start), false); err != nil {
			t.Fatal(err)
		}
	}
	a.within(liveWait, "the case has its report and both pages are out", func() bool {
		a.view = a.caseView()
		return a.view.Report != nil && len(a.view.Deliveries) == 2 && len(a.slack.all()) == 2 &&
			!slices.ContainsFunc(a.view.Deliveries, func(d detector.DeliveryView) bool { return d.Status != "accepted" })
	})
	return a
}

// restart stops the detector, lets change work on its database and starts it
// again.
func (a *askInstall) restart(change func(*cases.Store)) {
	a.t.Helper()
	a.stopDetector()
	if e := <-a.exits; e.name != "detector" || e.err != nil {
		a.t.Fatalf("the %s stopped: %v", e.name, e.err)
	}
	a.running--
	cfg, err := loadDetectorConfig(a.dir, a.detectorCfg, map[string]string{
		envAccessAudit: a.secrets.accessAudit, envSprites: a.secrets.sprites, envEvidenceDetector: a.secrets.evidenceDetector,
		envGrantKey: a.secrets.grantKey, envOperator: a.secrets.operator, envFeed: livePassword,
		envWakeKey: base64.StdEncoding.EncodeToString(a.secrets.wakeKey.Seed()),
	})
	if err != nil {
		a.t.Fatal(err)
	}
	a.detectorCfg = cfg
	if change != nil {
		store, err := cases.Open(a.t.Context(), cfg.DatabasePath, cases.Options{CaseIDStart: caseIDStart})
		if err != nil {
			a.t.Fatal(err)
		}
		change(store)
		if err := store.Close(); err != nil {
			a.t.Fatal(err)
		}
	}
	var lns []net.Listener
	for _, url := range []string{a.intakeURL, a.operatorURL} {
		ln, err := net.Listen("tcp", strings.TrimPrefix(url, "http://"))
		if err != nil {
			a.t.Fatal(err)
		}
		lns = append(lns, ln)
	}
	a.startDetector(a.t.Context(), a.log, lns[0], lns[1])
	a.waitConnected()
}

// fill stores what a feed of ten days has logged: 2 requests of 20 rows a
// minute from fra, and in the surge 500 requests of 1 row from sin.
func (a *askInstall) fill(s *cases.Store) {
	a.t.Helper()
	ctx, now, f := a.t.Context(), time.Now().UTC(), a.detectorCfg.Feeds[0]
	check := func(err error) {
		a.t.Helper()
		if err != nil {
			a.t.Fatal(err)
		}
	}
	binding, err := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	check(err)
	st, err := s.StartFeed(ctx, f.Name, f.FlyApp, f.Environment, binding, now.AddDate(0, 0, -10))
	check(err)
	st.Connected, st.LastCheckAt = true, now
	check(s.SaveFeedStatus(ctx, st))
	if a.baseline {
		// A new feed looks at no window of the past, so this one has looked
		// at every window before the surge.
		_, err := s.StartBaseline(ctx, f.Name, a.start, now)
		check(err)
	}
	var obs []observe.Observation
	add := func(at time.Time, rows int, region, tenant string) {
		obs = append(obs, observe.Observation{Source: liveApp, Service: liveApp, Environment: environment, Time: at,
			RequestID: fmt.Sprintf("req-%05d", len(obs)), Operation: liveRoute, Status: http.StatusOK, Outcome: observe.OutcomeSuccess,
			Region: region, CredentialRef: credentialRef, TenantRef: tenant, Rows: &rows})
	}
	add(a.start.AddDate(0, 0, -9), 20, "fra", askUsual)
	for day := range 8 {
		for at := a.start.Add(-time.Hour); at.Before(a.end); at = at.Add(30 * time.Second) {
			add(at.AddDate(0, 0, -day), 20, "fra", askUsual)
		}
	}
	for i := range vendorBurst {
		add(a.start.Add(vendorBurstFirst+time.Duration(i)*vendorBurstInterval), 1, "sin", askNew)
	}
	_, err = s.RecordObservations(ctx, f.Name, obs, now)
	check(err)
}

func (a *askInstall) within(limit time.Duration, what string, done func() bool) {
	a.t.Helper()
	for end := time.Now().Add(limit); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			a.t.Fatalf("timed out: %s\nSlack: %+v\ncase: %+v\nlog:\n%s", what, a.slack.all(), a.caseView(), a.logs)
		}
	}
}

func (a *askInstall) ask() string {
	return a.slack.say(slackMessage{User: askPerson, Text: "<@" + askBot + "> " + askText})
}

// checkReplies checks that the bot's messages since the question asked are
// want, all in the thread alone, and that nothing else happened.
func (a *askInstall) checkReplies(asked string, want ...string) {
	a.t.Helper()
	alert := a.slack.all()[0]
	if alert.ThreadTS != "" || !strings.Contains(alert.Text, a.view.CaseID) {
		a.t.Errorf("first message = %+v, want the alert in the channel", alert)
	}
	var got []string
	for _, m := range a.slack.after(asked) {
		got = append(got, m.Text)
		if m.ThreadTS != alert.TS || m.Broadcast {
			a.t.Errorf("message %+v also goes to the channel", m)
		}
	}
	if !slices.Equal(got, want) {
		a.t.Errorf("replies = %q, want %q", got, want)
	}
	mails := 2
	if a.slackFirst {
		mails = 0
	}
	if n := len(a.gateway.emails()); n != mails {
		a.t.Errorf("%d emails, want %d", n, mails)
	}
	after := a.caseView()
	if len(after.Questions) != 1 || after.Questions[0].Question != askText || after.Questions[0].Answer != want[len(want)-1] {
		a.t.Errorf("the case shows the questions %+v", after.Questions)
	}
	after.Questions = nil
	was, _ := json.Marshal(a.view)
	is, _ := json.Marshal(after)
	if !bytes.Equal(was, is) {
		a.t.Errorf("the question changed the case:\n%s\n%s", was, is)
	}
	for _, private := range []string{askText, "from sin", askPerson} {
		if strings.Contains(a.logs.String(), private) {
			a.t.Errorf("a log line holds %q", private)
		}
	}
}

const askAnswer = "No. The 500 requests from sin for " + askNew + " are new."

func TestAskInSlack(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		o      askOptions
		signal detect.Signal
	}{
		{"copy to Slack", askOptions{}, detect.ReadSurge},
		{"Slack first", askOptions{slackFirst: true}, detect.ReadSurge},
		{"baseline surge", askOptions{baseline: true}, detect.BaselineVolumeSurge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.o.model = &askModel{write: goodAnswer}
			a := startAsk(t, tc.o)
			if a.view.Signal != string(tc.signal) {
				t.Fatalf("signal = %s, want %s", a.view.Signal, tc.signal)
			}
			asked := a.ask()
			a.within(liveWait, "the answer is in the thread", func() bool { return len(a.slack.after(asked)) >= 2 })
			// The next look at the thread finds nothing new.
			reads := a.slack.readCount()
			a.within(liveWait, "the detector looks again", func() bool { return a.slack.readCount() > reads })
			time.Sleep(200 * time.Millisecond)
			a.checkReplies(asked, askLooking, askAnswer)

			questions := 0
			for _, req := range a.seen.requests() {
				raw, _ := json.Marshal(req)
				if !strings.Contains(string(raw), askText) {
					continue
				}
				questions++
				for _, private := range []string{credentialRef, askUsual, askNew, askPerson} {
					if strings.Contains(string(raw), private) {
						t.Errorf("the model of the question got %q", private)
					}
				}
			}
			if questions != 2 {
				t.Errorf("%d model calls hold the question, want 2", questions)
			}
		})
	}
}

// Neither a bot nor a person who talks to others asks a question. The
// first answer states a number that no result holds, so the investigator
// refuses it. The second one gets too long with the real names, which only
// the detector knows.
func TestAskInSlackRefused(t *testing.T) {
	t.Parallel()
	a := startAsk(t, askOptions{model: &askModel{write: func(attempt int, surge requestset.Group) string {
		if attempt == 1 {
			surge.Requests++
			return goodAnswer(attempt, surge)
		}
		return strings.Repeat(surge.Key+", ", 70) + surge.Key + "."
	}}})
	a.slack.say(slackMessage{User: "U0OTHER001", BotID: "B0OTHER001", Text: "<@" + askBot + "> which key is this?"})
	a.slack.say(slackMessage{User: askPerson, Text: "who can look at this?"})
	asked := a.ask()
	a.within(liveWait, "the first answer is refused", func() bool { return strings.Contains(a.logs.String(), "a question got no answer") })
	// The second try is 20 seconds away. The test makes it due now.
	a.restart(func(s *cases.Store) {
		q, found, err := s.DueQuestion(t.Context(), time.Now().Add(time.Hour))
		if err == nil && found {
			err = s.DeferQuestion(t.Context(), q, time.Now())
		}
		if err != nil || !found || q.Attempts != 1 {
			t.Fatalf("question = %+v, %t, %v; want one attempt", q, found, err)
		}
	})
	a.within(liveWait, "the thread has the fixed sentence", func() bool { return len(a.slack.after(asked)) >= 2 })
	a.checkReplies(asked, askLooking, askFailed)
	if !strings.Contains(a.logs.String(), "the answer is too long with the real names in it") {
		t.Error("the detector did not refuse the second answer")
	}
}

// The detector stops while the model works on the question.
func TestAskInSlackDetectorRestart(t *testing.T) {
	t.Parallel()
	reached, open := make(chan struct{}), make(chan struct{})
	a := startAsk(t, askOptions{model: &askModel{write: goodAnswer, block: func(ctx context.Context) {
		close(reached)
		select {
		case <-open:
		case <-ctx.Done():
		}
	}}})
	asked := a.ask()
	select {
	case <-reached:
	case <-time.After(liveWait):
		t.Fatal("the question never reached the model")
	}
	a.restart(nil)
	close(open)
	a.within(liveWait, "the answer is in the thread", func() bool { return len(a.slack.after(asked)) >= 2 })
	time.Sleep(200 * time.Millisecond)
	a.checkReplies(asked, askLooking, askAnswer)
}

func TestAskInSlackOff(t *testing.T) {
	t.Parallel()
	a := startAsk(t, askOptions{off: true, model: &askModel{write: goodAnswer}})
	asked := a.ask()
	time.Sleep(askTick + time.Second)
	if n := a.slack.readCount(); n != 0 || len(a.slack.after(asked)) != 0 || len(a.caseView().Questions) != 0 {
		t.Errorf("%d reads of Slack and the messages %+v, want none", n, a.slack.after(asked))
	}
}

// TestAskInSlackRealModel asks the model of the example config. It costs
// money, so it runs only with a key.
func TestAskInSlackRealModel(t *testing.T) {
	key := os.Getenv(askKeyEnv)
	if key == "" {
		t.Skip(askKeyEnv + " is not set")
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "investigator.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var example struct {
		Model investigator.ModelConfig `json:"model"`
	}
	if err := json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	remote, err := realProvider(Config{Model: OpenRouter, APIKey: key})
	if err != nil {
		t.Fatal(err)
	}
	a := startAsk(t, askOptions{model: &askModel{real: remote}, models: example.Model})
	asked, began := a.ask(), time.Now()
	a.within(5*time.Minute, "the answer is in the thread", func() bool { return len(a.slack.after(asked)) >= 2 })
	replies := a.slack.after(asked)
	t.Logf("%s answered after %.1f seconds: %s", example.Model.ExpertModel, time.Since(began).Seconds(), replies[1].Text)
	a.checkReplies(asked, askLooking, replies[1].Text)
	if replies[1].Text == askFailed {
		t.Error("the model gave no answer that passes the check")
	}
}
