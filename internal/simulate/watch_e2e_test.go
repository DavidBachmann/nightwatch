package simulate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
	"github.com/DavidBachmann/nightwatch/internal/setup"
)

// These tests send a Fly log line to the live feed of a whole installation on
// loopback and read what arrives at the service of an HTTP channel. The
// tests act only through the log stream, the operator API and the channel. The
// restart test also reads the investigator's journal, to know when its run
// ended.

const (
	liveApp      = "hotel-api"
	liveOrg      = "fictionalco"
	livePassword = "live-feed-password"
	liveRoute    = "GET /v1/guests"
	liveCaller   = "key_thumbnails"
	liveQuestion = "Why did the thumbnail worker read guest data?"
	liveName     = "Guest list"
	// liveWait only bounds a failure.
	liveWait = 45 * time.Second

	liveMapping = `{
  "version": 1,
  "source": "local-hotel-api",
  "completed": {"field": "msg", "equals": "request.completed"},
  "fields": {"time": "time", "request_id": "request_id", "method": "method", "route_template": "route", "status": "status", "credential_ref": "caller"},
  "time_unit": "rfc3339",
  "trusted_fields": ["caller"],
  "allowed_routes": ["/v1/guests"],
  "request_ids_unique": true
}`
)

// phone plays the service behind the channel of docs/connectors.md.
type phone struct {
	mu       sync.Mutex
	status   int
	attempts []sentMessage
}

type sentMessage struct {
	Key, Chat, Text string
	Status          int
}

func (p *phone) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || r.Method != http.MethodPost || r.URL.Path != "/sendMessage" {
		http.Error(w, "unexpected request", http.StatusNotFound)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.attempts = append(p.attempts, sentMessage{r.Header.Get("Idempotency-Key"), body.ChatID, body.Text, p.status})
	w.WriteHeader(p.status)
	fmt.Fprintf(w, `{"ok": %t, "result": {"message_id": %d}}`, p.status == http.StatusOK, len(p.attempts))
}

func (p *phone) answer(status int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status = status
}

// sent returns the attempts that the service answered with status, or every
// attempt for 0.
func (p *phone) sent(status int) []sentMessage {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(p.attempts), func(m sentMessage) bool { return status != 0 && m.Status != status })
}

// gatedModel answers no call before open is closed.
type gatedModel struct {
	model.Provider
	reached, open chan struct{}
	once          sync.Once
}

func (g *gatedModel) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	g.once.Do(func() { close(g.reached) })
	select {
	case <-g.open:
		return g.Provider.Complete(ctx, req)
	case <-ctx.Done():
		return model.Response{}, ctx.Err()
	}
}

// requests returns what reached the model so far.
func (r *recorder) requests() []model.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

// liveInstall is an installation with one paired feed, a channel and an
// enabled watch.
type liveInstall struct {
	*stack
	t     *testing.T
	nats  *natstest.Server
	phone *phone
	model *recorder
	// match is a completion time 10 seconds before the end of a minute that
	// closed more than the lateness ago. So the investigation of a match is
	// due at once, and it can end before a page that needs a retry.
	match time.Time
	lines int
}

func startLive(t *testing.T, change func(*stackOptions)) *liveInstall {
	t.Helper()
	l := &liveInstall{t: t, nats: natstest.NewServer(t, liveOrg, livePassword), phone: &phone{status: http.StatusOK},
		model: &recorder{p: scripted{}}, match: time.Now().UTC().Truncate(time.Minute).Add(-70 * time.Second)}
	mapping := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(mapping, []byte(liveMapping), 0o600); err != nil {
		t.Fatal(err)
	}
	o := stackOptions{
		provider: l.model, models: standInModels(scriptedModelID), costCap: 1, deadline: 30 * time.Second, triageDeadline: 2 * time.Minute,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		feeds: []config.Feed{{Name: "hotel", FlyApp: liveApp, Environment: environment, OrgSlug: liveOrg, TokenEnv: envFeed,
			MappingPath: mapping, ServerURL: l.nats.URL()}},
		feedToken: livePassword,
		channels: map[string]notifier.Channel{"phone": {Type: "http", Connector: "telegram-bot", Path: "/sendMessage",
			Body:    json.RawMessage(`{"chat_id": "123456", "text": "{text}\nCase: {link}"}`),
			Receipt: "/result/message_id", OK: "/ok", IdempotencyHeader: "Idempotency-Key"}},
		channel: l.phone,
	}
	if change != nil {
		change(&o)
	}
	st, err := startStack(t.Context(), o)
	if err != nil {
		t.Fatal(err)
	}
	l.stack = st
	t.Cleanup(func() {
		if err := st.stop(); err != nil {
			t.Error(err)
		}
	})
	l.waitConnected()
	return l
}

func (l *liveInstall) eventually(what string, done func() bool) {
	l.t.Helper()
	for end := time.Now().Add(liveWait); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			l.t.Fatalf("timed out: %s\nchannel: %+v\ncase: %+v", what, l.phone.sent(0), l.caseView())
		}
	}
}

func (l *liveInstall) feed() detector.FeedCoverage {
	l.t.Helper()
	c, err := l.operator.Coverage(context.Background())
	if err != nil || len(c.Feeds) != 1 {
		l.t.Fatalf("coverage = %+v, %v", c, err)
	}
	return c.Feeds[0]
}

func (l *liveInstall) waitConnected() {
	l.t.Helper()
	l.eventually("the feed connects", func() bool { return l.feed().Connected })
}

// send publishes one completed request as Fly's log stream does, and waits
// until the watches have read it.
func (l *liveInstall) send(caller string, status int, at time.Time) {
	l.t.Helper()
	before, err := l.operator.Watches(context.Background())
	if err != nil {
		l.t.Fatal(err)
	}
	l.lines++
	line := fmt.Sprintf(`{"time":%q,"msg":"request.completed","method":"GET","route":"/v1/guests","status":%d,"request_id":"req-%04d","caller":%q}`,
		at.Format(time.RFC3339Nano), status, l.lines, caller)
	b, err := json.Marshal(map[string]any{
		"event": map[string]any{"provider": "app"}, "log": map[string]any{"level": "info"},
		"fly":     map[string]any{"app": map[string]any{"name": liveApp, "instance": "148e2c9b"}, "region": "fra"},
		"message": line,
	})
	if err != nil {
		l.t.Fatal(err)
	}
	if n := l.nats.Publish("logs."+liveApp+".fra.148e2c9b", b); n != 1 {
		l.t.Fatalf("%d subscribers got the line, want the detector", n)
	}
	l.eventually("the watches read the line", func() bool {
		now, err := l.operator.Watches(context.Background())
		return err == nil && now.LatestObservation > before.LatestObservation && now.EvaluatedThrough == now.LatestObservation
	})
}

// enable adds the watch, sends its test page and enables it, as the three
// CLI commands do.
func (l *liveInstall) enable(req detector.AddWatchRequest) {
	l.t.Helper()
	req.Actor, req.Source, req.Service, req.Environment, req.Operation = "jon", liveApp, liveApp, environment, liveRoute
	req.MappingVersion, req.Name, req.Question, req.Notify = 1, liveName, liveQuestion, "phone"
	ctx := context.Background()
	v, err := l.operator.AddWatch(ctx, req)
	if err != nil || v.Status != detector.WatchStatusObserveOnly {
		l.t.Fatalf("add = %+v, %v", v, err)
	}
	if _, err := l.operator.SetWatchMode(ctx, v.WatchID, detector.WatchStatusEnabled, false, "jon"); err == nil {
		l.t.Fatal("the watch was enabled without a test page")
	}
	tp, err := l.operator.WatchTestPage(ctx, v.WatchID, v.Notify, "jon")
	if err != nil {
		l.t.Fatal(err)
	}
	pages := &setup.TestPageClient{HTTP: l.client, Base: l.operatorURL, Token: l.secrets.operator,
		Sleep: func(ctx context.Context, _ time.Duration) error { return setup.SleepContext(ctx, 20*time.Millisecond) }}
	got, err := pages.Wait(ctx, tp.DeliveryID, liveWait)
	if err != nil || got.Route != "phone" || got.ProviderRef != "1" {
		l.t.Fatalf("test page = %+v, %v", got, err)
	}
	if _, err := l.operator.SetWatchMode(ctx, v.WatchID, detector.WatchStatusEnabled, false, "jon"); err != nil {
		l.t.Fatal(err)
	}
}

// caseView is the only case, or an empty view before it opens.
func (l *liveInstall) caseView() detector.CaseView {
	l.t.Helper()
	ctx := context.Background()
	list, err := l.operator.Incidents(ctx)
	if err != nil || len(list) > 1 {
		l.t.Fatalf("cases = %+v, %v; want at most one", list, err)
	}
	if len(list) == 0 {
		return detector.CaseView{}
	}
	v, _, err := l.operator.Incident(ctx, list[0].CaseID)
	if err != nil {
		l.t.Fatal(err)
	}
	return v
}

// finished waits until the investigation is over and both messages of the
// case have the given status.
func (l *liveInstall) finished(status string) detector.CaseView {
	l.t.Helper()
	var v detector.CaseView
	l.eventually("the answer is in and both messages are "+status, func() bool {
		v = l.caseView()
		return v.Report != nil && len(v.Deliveries) == 2 &&
			!slices.ContainsFunc(v.Deliveries, func(d detector.DeliveryView) bool { return d.Status != status })
	})
	return v
}

// message is a message of the watch in the channel. The case page of a
// simulation opens only on this computer, so the message has no link.
func (l *liveInstall) message(symptom string, update int, observed time.Time) string {
	name := "NW-42"
	if update > 1 {
		name += fmt.Sprintf(" update %d", update)
	}
	return fmt.Sprintf("Critical: Guest list\n%s\n%s - %s", symptom, name, observed.Format("2006-01-02 15:04 UTC"))
}

// liveFollowUp is the fixed text after an investigation of one match. The
// feed is new, so the logs hold no history that could answer the question.
const liveFollowUp = "Investigation: the logs cannot answer the question. Open the case and decide what to do.\nThe first minute had 1 match."

// checkAnswer checks that the case shows the question and an answer of the
// model that the detector computed again over copied requests.
func (l *liveInstall) checkAnswer(v detector.CaseView, copied int) {
	l.t.Helper()
	if v.Watch == nil || v.Watch.Question != liveQuestion || v.Verification != "verified" || v.Report.Source != report.SourceModel {
		l.t.Fatalf("case = %+v, watch %+v, report %+v; want a checked answer of the model", v, v.Watch, v.Report)
	}
	wr := v.WatchReport
	if wr == nil || len(wr.Queries) != 3 || wr.Check != (detector.WatchCheck{Answers: 3, Copied: copied, Counted: copied}) {
		l.t.Errorf("watch report = %+v, want 3 checked queries over %d requests", wr, copied)
	}
	for _, m := range l.phone.sent(http.StatusOK) {
		for _, private := range []string{liveCaller, liveQuestion, v.Report.Summary} {
			if strings.Contains(m.Text, private) {
				l.t.Errorf("the channel got %q in %q", private, m.Text)
			}
		}
	}
}

func TestLiveWatchPagesAndAnswers(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	l.enable(detector.AddWatchRequest{CredentialRef: liveCaller})
	l.send("web", http.StatusOK, l.match.Add(-time.Second))
	l.send(liveCaller, http.StatusForbidden, l.match.Add(-time.Second))
	if v := l.caseView(); v.CaseID != "" {
		t.Fatalf("a request that the rule does not count opened %s", v.CaseID)
	}
	l.send(liveCaller, http.StatusOK, l.match)
	v := l.finished("accepted")
	l.checkAnswer(v, 3)

	symptom := fmt.Sprintf("1 match for GET /v1/guests on hotel-api (demo), at %s UTC on %s.\nAn investigation has started. One update follows.",
		l.match.Format("15:04:05"), l.match.Format("2006-01-02"))
	got := l.phone.sent(http.StatusOK)
	want := []string{
		"Nightwatch test page. No incident.\n" +
			"The detector, the notifier and the provider delivered this message. Nothing needs your attention.",
		l.message(symptom, 1, l.match),
		l.message(liveFollowUp, 2, l.match.Add(10*time.Second)),
	}
	if len(got) != len(want) {
		t.Fatalf("the channel got %d messages, want a test page, a page and a follow-up: %+v", len(got), got)
	}
	for i, m := range got {
		if m.Text != want[i] || m.Chat != "123456" || m.Key == "" {
			t.Errorf("message %d = %+v\nwant text %q", i, m, want[i])
		}
	}

	asked := false
	for _, req := range l.model.requests() {
		raw, _ := json.Marshal(req)
		if strings.Contains(string(raw), liveCaller) {
			t.Fatal("the caller reached the model")
		}
		asked = asked || strings.Contains(string(raw), liveQuestion)
	}
	if !asked {
		t.Error("the question never reached the model")
	}
}

func TestLiveWatchCountsDeniedRequests(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	five := 5
	l.enable(detector.AddWatchRequest{RouteOnly: true, Outcome: "denied", Count: &five, Within: requestset.Minutes(10)})
	first := l.match.Add(-8 * time.Minute)
	for i := range 4 {
		l.send(liveCaller, http.StatusForbidden, first.Add(time.Duration(i)*2*time.Minute))
	}
	if v := l.caseView(); v.CaseID != "" || len(l.phone.sent(http.StatusOK)) != 1 {
		t.Fatalf("4 denied requests gave case %q and messages %+v", v.CaseID, l.phone.sent(http.StatusOK))
	}
	l.send(liveCaller, http.StatusForbidden, l.match)
	v := l.finished("accepted")
	l.checkAnswer(v, 5)
	if v.Watch.Matches != 5 {
		t.Errorf("the case holds %d matches, want 5", v.Watch.Matches)
	}
	got := l.phone.sent(http.StatusOK)
	if len(got) != 3 || !strings.Contains(got[1].Text, "5 denied requests for GET /v1/guests on hotel-api (demo), from ") ||
		!strings.Contains(got[2].Text, "Investigation: the logs cannot answer the question. Open the case and decide what to do.\nThe watch reached its count of 5 denied requests within 10 minutes.") {
		t.Errorf("messages = %+v", got)
	}
}

func TestLiveWatchChannelRecovers(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	l.enable(detector.AddWatchRequest{CredentialRef: liveCaller})
	l.phone.answer(http.StatusServiceUnavailable)
	l.send(liveCaller, http.StatusOK, l.match)
	// Both messages wait when the channel recovers. Retry times are random, so a
	// wrong order would show only in some runs. The outbox tests prove the order.
	l.eventually("the channel refuses the page and the answer is in", func() bool {
		return len(l.phone.sent(http.StatusServiceUnavailable)) > 0 && len(l.caseView().Deliveries) == 2
	})
	l.phone.answer(http.StatusOK)
	v := l.finished("accepted")
	l.checkAnswer(v, 1)
	if d := v.Deliveries[0]; d.Attempts < 2 || d.ProviderRef == "" || d.Provider != "http" {
		t.Errorf("page = %+v, want the receipt of a later attempt", d)
	}
	got, refused := l.phone.sent(http.StatusOK), l.phone.sent(http.StatusServiceUnavailable)[0]
	if len(got) != 3 || !strings.Contains(got[2].Text, "update 2") {
		t.Fatalf("messages = %+v, want the test page, the page and the follow-up", got)
	}
	if got[1].Key != refused.Key || got[1].Text != refused.Text {
		t.Errorf("the retry = %+v, want the key and the text of %+v", got[1], refused)
	}
}

func TestLiveWatchChannelRefuses(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	l.enable(detector.AddWatchRequest{CredentialRef: liveCaller})
	l.phone.answer(http.StatusBadRequest)
	l.send(liveCaller, http.StatusOK, l.match)
	v := l.finished("failed")
	l.checkAnswer(v, 1)
	for _, d := range v.Deliveries {
		if !strings.Contains(d.LastError, "http_400") {
			t.Errorf("delivery = %+v, want the reason", d)
		}
	}
	c, err := l.operator.Coverage(context.Background())
	if err != nil || c.LastPage == nil || c.LastPage.Status != "failed" {
		t.Errorf("coverage = %+v, %v; want the failed page", c.LastPage, err)
	}
	if got := l.phone.sent(http.StatusOK); len(got) != 1 {
		t.Errorf("the channel took %+v, want only the test page", got)
	}
}

func TestLiveWatchInvestigatorDown(t *testing.T) {
	t.Parallel()
	l := startLive(t, func(o *stackOptions) { o.investigatorDown = true })
	l.enable(detector.AddWatchRequest{CredentialRef: liveCaller})
	l.send(liveCaller, http.StatusOK, l.match)
	var v detector.CaseView
	l.eventually("the page is out and the failed attempt shows", func() bool {
		v = l.caseView()
		return len(v.Deliveries) == 1 && v.Deliveries[0].Status == "accepted" && len(v.Jobs) == 1 && v.Jobs[0].LastError != ""
	})
	if j := v.Jobs[0]; j.Attempts != 1 || j.Status != "pending" || !strings.Contains(j.LastError, "503") {
		t.Errorf("job = %+v, want one failed attempt with its reason and a retry", j)
	}
	if got := l.phone.sent(http.StatusOK); len(got) != 2 || !strings.Contains(got[1].Text, "\n1 match for ") {
		t.Errorf("messages = %+v, want the test page and the page", got)
	}
}

// The detector stops while the investigation runs, and the investigation ends
// before the detector is back. Two more matches of the same minute arrive
// after the first attempt froze its copy.
func TestLiveWatchDetectorRestart(t *testing.T) {
	t.Parallel()
	gate := &gatedModel{reached: make(chan struct{}), open: make(chan struct{})}
	l := startLive(t, func(o *stackOptions) { gate.Provider, o.provider = o.provider, gate })
	l.enable(detector.AddWatchRequest{CredentialRef: liveCaller})
	l.send(liveCaller, http.StatusOK, l.match)
	select {
	case <-gate.reached:
	case <-time.After(liveWait):
		t.Fatal("the investigator never asked the model")
	}
	l.eventually("the page is out", func() bool { return len(l.phone.sent(http.StatusOK)) == 2 })
	l.send(liveCaller, http.StatusOK, l.match.Add(time.Second))
	l.send(liveCaller, http.StatusOK, l.match.Add(2*time.Second))

	l.stopDetector()
	if e := <-l.exits; e.name != "detector" || e.err != nil {
		t.Fatalf("the %s stopped: %v", e.name, e.err)
	}
	l.running--
	close(gate.open)
	for end := time.Now().Add(liveWait); ; time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(filepath.Join(l.dir, "investigator", "jobs.jsonl")); err == nil && len(b) > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the investigator stored no result")
		}
	}
	calls := len(l.model.requests())
	var lns []net.Listener
	for _, url := range []string{l.intakeURL, l.operatorURL} {
		ln, err := net.Listen("tcp", strings.TrimPrefix(url, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		lns = append(lns, ln)
	}
	l.startDetector(t.Context(), slog.New(slog.NewTextHandler(io.Discard, nil)), lns[0], lns[1])

	v := l.finished("accepted")
	l.checkAnswer(v, 1)
	if v.Watch.Matches != 3 || len(v.Jobs) != 1 || len(l.model.requests()) != calls {
		t.Errorf("matches %d, jobs %+v, %d model calls after the restart; want 3 matches and the stored answer",
			v.Watch.Matches, v.Jobs, len(l.model.requests())-calls)
	}
	got := l.phone.sent(http.StatusOK)
	if len(got) != 3 || !strings.Contains(got[1].Text, "\n1 match for ") || !strings.Contains(got[2].Text, liveFollowUp) {
		t.Errorf("messages = %+v, want the test page, one page and one follow-up", got)
	}
}
