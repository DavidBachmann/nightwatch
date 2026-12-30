package detector

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// The recipients in the notifier config of these tests. Only the notifier
// may know them: no store, log or API answer of the detector may hold one.
const (
	firstPager    = "first-pager@recipients.example"
	secondPager   = "second-pager@recipients.example"
	slackChannel  = "C0RECIPIENT7"
	secondChannel = "C0RECIPIENT8"
)

var recipientValues = []string{firstPager, secondPager, "recipients.example", slackChannel, secondChannel}

// providerCall is one message that the provider stand-in accepted.
type providerCall struct {
	path    string
	to      []string
	channel string
	subject string
	text    string
	key     string
	// attachment is true for a case file email.
	attachment bool
}

// providerStub stands in for the gateway and Slack and Resend behind it.
// Like Resend, it keeps each Idempotency-Key with its body: the same key
// with another body gets 409. The first failPages page emails reach it and
// then answer 500, as a lost answer would; calls holds only accepted ones.
type providerStub struct {
	srv       *httptest.Server
	mu        sync.Mutex
	calls     []providerCall
	keys      map[string]string
	failPages int
}

func newProviderStub(t *testing.T) *providerStub {
	p := &providerStub{keys: map[string]string{}}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body struct {
			To          []string          `json:"to"`
			Channel     string            `json:"channel"`
			Subject     string            `json:"subject"`
			Text        string            `json:"text"`
			Attachments []json.RawMessage `json:"attachments"`
		}
		json.Unmarshal(raw, &body)
		key := r.Header.Get("Idempotency-Key")
		p.mu.Lock()
		defer p.mu.Unlock()
		if !strings.HasSuffix(r.URL.Path, "/emails") {
			p.calls = append(p.calls, providerCall{path: r.URL.Path, channel: body.Channel, text: body.Text})
			fmt.Fprintf(w, `{"ok": true, "ts": "1766806920.%06d"}`, len(p.calls))
			return
		}
		if seen, ok := p.keys[key]; ok && seen != string(raw) {
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"name": "invalid_idempotent_request", "message": "same key, other payload"}`)
			return
		}
		p.keys[key] = string(raw)
		if p.failPages > 0 && strings.HasPrefix(body.Subject, "NW-") {
			p.failPages--
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		p.calls = append(p.calls, providerCall{path: r.URL.Path, to: body.To, subject: body.Subject, text: body.Text, key: key,
			attachment: len(body.Attachments) > 0})
		fmt.Fprintf(w, `{"id": "re_%d"}`, len(p.calls))
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *providerStub) failNextPages(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.failPages = n
}

// isNotice reports whether c is a notice email.
func (c providerCall) isNotice() bool { return strings.HasPrefix(c.subject, "Nightwatch notice") }

func (p *providerStub) recorded() []providerCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

// liveNotifier runs the real notifier behind a proxy whose URL stays the
// same across restarts, as the Sprite URL does. A restart with a changed
// config is how an operator changes the recipients.
type liveNotifier struct {
	t        *testing.T
	clock    notifier.Clock
	provider *providerStub
	proxy    *httptest.Server
	stateDir string
	logs     *syncBuffer

	mu       sync.Mutex
	target   http.Handler
	requests []string
	stop     func()
}

func newLiveNotifier(t *testing.T) *liveNotifier {
	n := &liveNotifier{t: t, provider: newProviderStub(t), stateDir: t.TempDir(), logs: &syncBuffer{}}
	n.proxy = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		target := n.target
		n.requests = append(n.requests, r.URL.Path)
		n.mu.Unlock()
		if target == nil {
			http.Error(w, "the notifier is not running", http.StatusServiceUnavailable)
			return
		}
		target.ServeHTTP(w, r)
	}))
	t.Cleanup(func() {
		n.proxy.Close()
		n.mu.Lock()
		stop := n.stop
		n.mu.Unlock()
		if stop != nil {
			stop()
		}
	})
	return n
}

// config returns the notifier config: Resend to firstPager is primary, and
// Slack posts to slackChannel. change edits it.
func (n *liveNotifier) config(h *harness, change func(*notifier.Config)) notifier.Config {
	cfg := notifier.Config{
		CaseLinkBase: h.cfg.Notifier.CaseLinkBase,
		Primary:      notifier.ProviderResend,
		StateDir:     n.stateDir,
		WakeSigning: notifier.WakeSigning{KeyID: h.cfg.WakeSigning.KeyID,
			PublicKey: base64.StdEncoding.EncodeToString(h.cfg.WakeSigning.PrivateKey.Public().(ed25519.PublicKey))},
		Resend: &notifier.Resend{From: "Nightwatch <alerts@nightwatch.example>", To: []string{firstPager}},
		Slack:  &notifier.Slack{ChannelID: slackChannel},
	}
	if change != nil {
		change(&cfg)
	}
	return cfg
}

// start stops a running notifier and starts one with cfg over the same
// state directory.
func (n *liveNotifier) start(cfg notifier.Config) {
	n.t.Helper()
	n.mu.Lock()
	stop := n.stop
	n.target, n.stop = nil, nil
	n.mu.Unlock()
	if stop != nil {
		stop()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		n.t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	log := slog.New(slog.NewTextHandler(io.MultiWriter(n.t.Output(), n.logs), nil))
	go func() {
		done <- notifier.RunLocal(runCtx, cfg, log, notifier.Local{Listener: ln, GatewayBaseURL: n.provider.srv.URL, Clock: n.clock})
	}()
	base := "http://" + ln.Addr().String()
	for i := 0; ; i++ {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if i == 500 {
			cancel()
			n.t.Fatalf("the notifier did not start: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	u, err := url.Parse(base)
	if err != nil {
		n.t.Fatal(err)
	}
	n.mu.Lock()
	n.target = httputil.NewSingleHostReverseProxy(u)
	n.stop = func() {
		cancel()
		if err := <-done; err != nil {
			n.t.Errorf("notifier: %v", err)
		}
	}
	n.mu.Unlock()
}

// pagesSent counts the requests that the detector sent to POST /v1/deliver.
func (n *liveNotifier) pagesSent() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(slices.DeleteFunc(slices.Clone(n.requests), func(p string) bool { return p != "/v1/deliver" }))
}

// newLiveHarness returns a detector harness whose notifier is the real one,
// started with the default config.
func newLiveHarness(t *testing.T) (*harness, *liveNotifier) {
	t.Helper()
	live := newLiveNotifier(t)
	h := newHarness(t, alwaysAccept, func(c *config.Config) { c.Notifier.URL = live.proxy.URL })
	live.clock = h.clock
	live.start(live.config(h, nil))
	return h, live
}

// get sends an operator GET and returns the body.
func (h *harness) get(path string) string {
	h.t.Helper()
	auth := "bearer " + operatorToken
	if strings.HasPrefix(path, "/cases") {
		auth = "basic " + operatorToken
	}
	status, _, body := h.operatorCall(http.MethodGet, path, auth, "")
	if status != http.StatusOK {
		h.t.Fatalf("GET %s = %d %s", path, status, body)
	}
	return body
}

// testAndEnable sends the watch's test page through the outbox and enables
// the watch. It returns the operator answers.
func (h *harness) testAndEnable() []string {
	h.t.Helper()
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted)}
	h.w.deliverDue(ctx)
	return append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusOK))
}

// requireNoRecipients fails when a test recipient appears in the detector's
// database files, in either log, in the notifier's state files or in an
// operator answer. It never prints the text it searched.
func requireNoRecipients(t *testing.T, h *harness, live *liveNotifier, answers []string) {
	t.Helper()
	texts := map[string]string{"the detector log": h.logs.String(), "the notifier log": live.logs.String()}
	for i, a := range answers {
		texts[fmt.Sprintf("operator answer %d", i+1)] = a
	}
	dbFiles, _ := filepath.Glob(h.dbPath + "*")
	stateFiles, _ := filepath.Glob(filepath.Join(live.stateDir, "*"))
	if len(dbFiles) == 0 || len(stateFiles) == 0 {
		t.Fatalf("found %d database files and %d notifier state files, want some of each", len(dbFiles), len(stateFiles))
	}
	for _, f := range append(dbFiles, stateFiles...) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		texts[filepath.Base(f)] = string(b)
	}
	for name, text := range texts {
		for i, v := range recipientValues {
			if strings.Contains(text, v) {
				t.Errorf("%s holds test recipient value %d", name, i+1)
			}
		}
	}
}

func watchList(t *testing.T, body string) WatchList {
	t.Helper()
	var list WatchList
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Watches) != 1 {
		t.Fatalf("watch list = %d watches, %v", len(list.Watches), err)
	}
	return list
}

// An operator changes only the Resend recipients after the test page and
// before enabling. Enabling refuses and says why.
func TestEnableRefusesChangedRecipients(t *testing.T) {
	h, live := newLiveHarness(t)
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted))
	h.w.deliverDue(ctx)
	if calls := live.provider.recorded(); len(calls) != 1 || !slices.Equal(calls[0].to, []string{firstPager}) {
		t.Fatalf("provider got %d messages, want the test page to the first recipients", len(calls))
	}

	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	body := h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode", `{"actor": "jon", "mode": "enabled"}`, http.StatusConflict)
	answers = append(answers, body)
	if !strings.Contains(body, "the recipients of route resend changed after test page 1") || !strings.Contains(body, "send a new test page") {
		t.Errorf("refusal = %s", body)
	}
	list := h.get("/v1/watches")
	answers = append(answers, list)
	if v := watchList(t, list).Watches[0]; v.Status != WatchStatusObserveOnly || v.ApprovedRoute != "" || v.DeliveryWarning != nil {
		t.Errorf("watch after the refusal = %+v", v)
	}
	if n := len(live.provider.recorded()); n != 1 {
		t.Errorf("provider got %d messages, want only the test page", n)
	}
	requireNoRecipients(t, h, live, answers)
}

// ofKind returns the deliveries of one kind, in queue order.
func ofKind(ds []cases.Delivery, kind cases.DeliveryKind) []cases.Delivery {
	return slices.DeleteFunc(slices.Clone(ds), func(d cases.Delivery) bool { return d.Kind != kind })
}

// restartDetector replaces the detector with a new process: its own store
// connection, the detector and operator API over the same database.
func (h *harness) restartDetector() {
	h.t.Helper()
	store, err := cases.Open(ctx, h.dbPath, cases.Options{CaseIDStart: 42, Destination: "primary",
		CaseLinkBase: h.cfg.Notifier.CaseLinkBase, TriageDeadline: time.Duration(h.cfg.Notifier.TriageDeadline)})
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { store.Close() })
	h.store = store
	h.w = New(h.cfg, Deps{Store: store, Notifier: h.w.notifier, Investigator: h.w.investigator, Evidence: h.w.evidence,
		Clock: h.clock, Log: slog.New(slog.NewTextHandler(io.MultiWriter(h.t.Output(), h.logs), nil))})
	h.operator = httptest.NewServer(h.w.OperatorHandler())
	h.t.Cleanup(h.operator.Close)
}

// reapprove sends a new test page for W-1 and enables it again. release
// also sends the held pages and case files on. It returns the operator
// answers and the receipt.
func (h *harness) reapprove(actor string, release bool) ([]string, WatchReceipt) {
	h.t.Helper()
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "`+actor+`"}`, http.StatusAccepted)}
	h.w.deliverDue(ctx)
	body := h.mustOperator(http.MethodPost, "/v1/watches/W-1/mode",
		fmt.Sprintf(`{"actor": %q, "mode": "enabled", "release": %t}`, actor, release), http.StatusOK)
	var r WatchReceipt
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		h.t.Fatal(err)
	}
	return append(answers, body), r
}

// An operator changes only the recipients after enabling, while a page
// waits. The notifier refuses it and sends nothing. The detector keeps the case
// and the page, shows the warning, sends one notice to the primary route,
// and sends nothing more, also after a restart. A new test page and
// enabling send the page once, to the new recipients.
func TestChangedRecipientsHoldThePage(t *testing.T) {
	h, live := newLiveHarness(t)
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.testAndEnable()...)
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	if pages := ofKind(h.deliveries(), cases.KindPage); len(pages) != 1 || pages[0].Status != cases.DeliveryPending {
		t.Fatalf("pages = %+v, want one pending page", pages)
	}

	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	h.w.deliverDue(ctx)
	calls := live.provider.recorded()
	if len(calls) != 2 || !calls[1].isNotice() || !slices.Equal(calls[1].to, []string{secondPager}) {
		t.Fatalf("provider got %d messages, want the test page and one notice on the primary route", len(calls))
	}
	if !strings.Contains(h.logs.String(), "page held") || !strings.Contains(h.logs.String(), "error_code=recipients_changed") {
		t.Errorf("the detector log does not say that the page waits")
	}
	sent := live.pagesSent()

	check := func(when string) {
		t.Helper()
		h.clock.Advance(time.Hour)
		h.w.deliverDue(ctx)
		h.w.checkApprovals(ctx)
		h.w.deliverDue(ctx)
		if n, pages := len(live.provider.recorded()), live.pagesSent(); n != 2 || pages != sent {
			t.Errorf("%s: provider messages %d, page requests %d; want 2 and %d", when, n, pages, sent)
		}
		pages := ofKind(h.deliveries(), cases.KindPage)
		if len(pages) != 1 || pages[0].Status != cases.DeliveryPending || !strings.Contains(pages[0].LastError, "recipients_changed") {
			t.Errorf("%s: pages = %+v, want the page pending with the refusal", when, pages)
		}
		if incs := h.incidents(); len(incs) != 1 || incs[0].State != cases.StateDetected {
			t.Errorf("%s: cases = %+v", when, incs)
		}

		list := h.get("/v1/watches")
		v := watchList(t, list).Watches[0]
		if dw := v.DeliveryWarning; v.Status != WatchStatusEnabled || dw == nil || dw.Code != cases.WarningRecipientsChanged ||
			dw.HeldPages != 1 || !strings.Contains(dw.Text, "nightwatch watch test W-1") {
			t.Errorf("%s: watch = %+v", when, v)
		}
		caseBody := h.get("/v1/incidents/NW-42")
		var cv CaseView
		if err := json.Unmarshal([]byte(caseBody), &cv); err != nil {
			t.Fatal(err)
		}
		if dw := cv.DeliveryWarning; dw == nil || dw.Code != cases.WarningRecipientsChanged || dw.HeldPages != 1 {
			t.Errorf("%s: case view warning = %+v", when, dw)
		}
		page := h.get("/cases/NW-42")
		if !strings.Contains(page, "The recipients of route resend changed after the accepted test page") {
			t.Errorf("%s: the case page shows no delivery warning", when)
		}
		coverage := h.get("/v1/coverage")
		var cov CoverageResponse
		if err := json.Unmarshal([]byte(coverage), &cov); err != nil {
			t.Fatal(err)
		}
		if len(cov.DeliveryWarnings) != 1 || cov.DeliveryWarnings[0].WatchID != "W-1" || cov.DeliveryWarnings[0].Code != cases.WarningRecipientsChanged {
			t.Errorf("%s: coverage warnings = %+v", when, cov.DeliveryWarnings)
		}
		answers = append(answers, list, caseBody, page, coverage)
	}
	check("after the refusal")
	h.restartDetector()
	check("after a restart")

	// Enabling for future pages keeps the held page private. The receipt
	// counts the time without paging and the recovery actions.
	more, r := h.reapprove("sara", false)
	answers = append(answers, more...)
	if !r.Changed || r.Released != 0 || r.TestPage == nil || r.Watch.DeliveryWarning == nil ||
		r.Watch.DeliveryWarning.Code != cases.WarningHeldBacklog || r.Watch.DeliveryWarning.HeldPages != 1 {
		t.Errorf("enable again = %+v", r)
	}
	if rc := r.Recovery; rc == nil || rc.TestPages != 1 || rc.BacklogChoice != cases.BacklogKeptPrivate || rc.RecoveryActions != 3 ||
		rc.UnpagedSeconds != int64(2*time.Hour/time.Second) {
		t.Errorf("recovery = %+v, want 2 hours without paging and 3 actions", rc)
	}
	h.w.deliverDue(ctx)
	if n := len(live.provider.recorded()); n != 3 {
		t.Fatalf("provider got %d messages, want no page before the release", n)
	}
	h.mustOperator(http.MethodPost, "/v1/watches/W-1/release", `{"actor": "sara"}`, http.StatusUnprocessableEntity)
	release := h.mustOperator(http.MethodPost, "/v1/watches/W-1/release", `{"actor": "sara", "pages": true}`, http.StatusOK)
	answers = append(answers, release)
	if err := json.Unmarshal([]byte(release), &r); err != nil || r.Released != 1 || r.Watch.DeliveryWarning != nil {
		t.Errorf("release = %+v, %v", r, err)
	}
	h.w.deliverDue(ctx)
	h.clock.Advance(time.Hour)
	h.w.deliverDue(ctx)

	calls = live.provider.recorded()
	if len(calls) != 4 {
		t.Fatalf("provider got %d messages, want the first test page, the notice, the second test page and the page once", len(calls))
	}
	for i, c := range calls[1:] {
		if !slices.Equal(c.to, []string{secondPager}) {
			t.Errorf("message %d did not go to the new recipients only", i+2)
		}
	}
	if !strings.HasPrefix(calls[3].subject, "NW-42 ") {
		t.Errorf("the last message is not the page of NW-42")
	}
	ds := h.deliveries()
	tests, pages := ofKind(ds, cases.KindTest), ofKind(ds, cases.KindPage)
	if len(tests) != 2 || len(pages) != 1 || pages[0].Status != cases.DeliveryAccepted || pages[0].Route != "resend" ||
		pages[0].RecipientVersion == "" || pages[0].RecipientVersion != tests[1].RecipientVersion ||
		tests[0].RecipientVersion == tests[1].RecipientVersion || len(ofKind(ds, cases.KindNotice)) != 1 {
		t.Errorf("deliveries = %+v, want the page accepted under the second test page's version and one notice", ds)
	}
	list := h.get("/v1/watches")
	if v := watchList(t, list).Watches[0]; v.DeliveryWarning != nil {
		t.Errorf("warning after the page went out = %+v", v.DeliveryWarning)
	}
	answers = append(answers, list, h.get("/v1/incidents/NW-42"), h.get("/v1/coverage"))
	requireNoRecipients(t, h, live, answers)
}

// The approval check finds the changed recipients before any match. The
// watch list and the coverage view show it, and one notice goes out, also
// after more checks. A match then waits for a new test page.
func TestApprovalCheckWarnsBeforeAnyCase(t *testing.T) {
	h, live := newLiveHarness(t)
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.testAndEnable()...)
	h.w.checkApprovals(ctx)
	if v := watchList(t, h.get("/v1/watches")).Watches[0]; v.DeliveryWarning != nil {
		t.Fatalf("warning before the change = %+v", v.DeliveryWarning)
	}

	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	for range 3 {
		h.w.checkApprovals(ctx)
		h.w.deliverDue(ctx)
		h.clock.Advance(approvalCheckInterval)
	}
	list := h.get("/v1/watches")
	v := watchList(t, list).Watches[0]
	if dw := v.DeliveryWarning; dw == nil || dw.Code != cases.WarningRecipientsChanged || dw.HeldPages != 0 {
		t.Errorf("watch after the check = %+v", v)
	}
	coverage := h.get("/v1/coverage")
	var cov CoverageResponse
	if err := json.Unmarshal([]byte(coverage), &cov); err != nil {
		t.Fatal(err)
	}
	if len(cov.DeliveryWarnings) != 1 || cov.DeliveryWarnings[0].Code != cases.WarningRecipientsChanged {
		t.Errorf("coverage warnings = %+v", cov.DeliveryWarnings)
	}
	calls := live.provider.recorded()
	if len(calls) != 2 || !calls[1].isNotice() || !strings.Contains(calls[1].subject, "1 watch needs a new test page") {
		t.Fatalf("provider got %d messages, want the test page and one notice", len(calls))
	}

	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	if n := len(live.provider.recorded()); n != 2 {
		t.Errorf("provider got %d messages after the match, want no page and no second notice", n)
	}
	if pages := ofKind(h.deliveries(), cases.KindPage); len(pages) != 1 || pages[0].Status != cases.DeliveryPending || pages[0].Attempts != 0 {
		t.Errorf("pages = %+v, want the page held before any attempt", pages)
	}
	answers = append(answers, list, coverage, h.get("/v1/incidents/NW-42"))
	requireNoRecipients(t, h, live, answers)
}

// The first attempt of a page reaches Resend, but its answer is lost. Then
// the recipients change, the notifier refuses the retry, and the operator
// approves the new recipients. Resend keeps the first key with the old
// recipients, so the released page needs its own key: it reaches the new
// recipients once.
func TestReleasedPageReachesNewRecipientsOnce(t *testing.T) {
	h, live := newLiveHarness(t)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	h.testAndEnable()
	live.provider.failNextPages(1)
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	if pages := ofKind(h.deliveries(), cases.KindPage); len(pages) != 1 || pages[0].Status != cases.DeliveryPending || pages[0].Attempts != 1 {
		t.Fatalf("pages = %+v, want the page pending after an uncertain attempt", pages)
	}

	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	h.clock.Advance(time.Hour)
	h.w.deliverDue(ctx)
	_, r := h.reapprove("sara", true)
	if r.Released != 1 {
		t.Errorf("enable again released %d, want the held page", r.Released)
	}
	h.w.deliverDue(ctx)

	pages := ofKind(h.deliveries(), cases.KindPage)
	if len(pages) != 1 || pages[0].Status != cases.DeliveryAccepted {
		t.Fatalf("pages = %+v, want the page accepted", pages)
	}
	var sentPages []providerCall
	for _, c := range live.provider.recorded() {
		if strings.HasPrefix(c.subject, "NW-42 ") {
			sentPages = append(sentPages, c)
		}
	}
	if len(sentPages) != 1 || !slices.Equal(sentPages[0].to, []string{secondPager}) ||
		!strings.HasSuffix(sentPages[0].key, "/"+pages[0].RecipientVersion) {
		t.Errorf("accepted page emails = %d, want one to the new recipients under the new version's key", len(sentPages))
	}
}

// The case file of a resolved watch case waits while the approval is
// refused, and goes to the new recipients after a new test page and
// enabling.
func TestHeldCaseFileGoesToNewRecipients(t *testing.T) {
	live := newLiveNotifier(t)
	h := newHarness(t, alwaysAccept, func(c *config.Config) {
		c.Notifier.URL, c.Notifier.Export = live.proxy.URL, config.ExportEmail
	})
	live.clock = h.clock
	live.start(live.config(h, nil))
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.testAndEnable()...)
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)

	live.start(live.config(h, func(c *notifier.Config) { c.Resend.To = []string{secondPager} }))
	h.w.checkApprovals(ctx)
	h.resolveForExport()
	h.w.deliverDue(ctx)
	calls := live.provider.recorded()
	if len(calls) != 3 || !calls[2].isNotice() {
		t.Fatalf("provider got %d messages, want the test page, the page and the notice", len(calls))
	}
	list := h.get("/v1/watches")
	if dw := watchList(t, list).Watches[0].DeliveryWarning; dw == nil || dw.HeldCaseFiles != 1 || !strings.Contains(dw.Text, "1 case file waits") {
		t.Errorf("warning = %+v, want the held case file", dw)
	}

	more, r := h.reapprove("sara", true)
	if r.Released != 1 {
		t.Errorf("enable again released %d, want the case file", r.Released)
	}
	h.w.deliverDue(ctx)
	calls = live.provider.recorded()
	if len(calls) != 5 || !calls[4].attachment || !slices.Equal(calls[4].to, []string{secondPager}) {
		t.Fatalf("provider got %d messages, want the case file last, to the new recipients", len(calls))
	}
	exports := ofKind(h.deliveries(), cases.KindExport)
	if len(exports) != 1 || exports[0].Status != cases.DeliveryAccepted || !strings.HasSuffix(calls[4].key, "/"+exports[0].RecipientVersion) {
		t.Errorf("exports = %+v, want the case file accepted under the new approval", exports)
	}
	answers = append(answers, more...)
	answers = append(answers, list, h.get("/v1/incidents/NW-42"))
	requireNoRecipients(t, h, live, answers)
}

// An operator moves the primary route to Slack and leaves the Resend
// section as it was. The watch's page still goes by email, the route that
// its test page reached.
func TestPrimaryChangeKeepsApprovedRoute(t *testing.T) {
	h, live := newLiveHarness(t)
	answers := []string{h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)}
	answers = append(answers, h.testAndEnable()...)

	live.start(live.config(h, func(c *notifier.Config) { c.Primary = notifier.ProviderSlack }))
	h.recordObservations(runObservations("export", 1, exportOp, vendorKey, exportAt))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)

	calls := live.provider.recorded()
	if len(calls) != 2 {
		t.Fatalf("provider got %d messages, want the test page and the page", len(calls))
	}
	if !strings.HasSuffix(calls[1].path, "/emails") || !slices.Equal(calls[1].to, []string{firstPager}) || calls[1].channel != "" {
		t.Errorf("the page did not go by email to the tested recipients")
	}
	ds := h.deliveries()
	if len(ds) != 2 || ds[1].Status != cases.DeliveryAccepted || ds[1].Route != "resend" || ds[1].RecipientVersion != ds[0].RecipientVersion {
		t.Errorf("deliveries = %+v, want the page accepted on route resend", ds)
	}

	// A test page now goes to the new primary route, Slack.
	answers = append(answers, h.mustOperator(http.MethodPost, "/v1/watches/W-1/test-page", `{"actor": "jon"}`, http.StatusAccepted))
	h.w.deliverDue(ctx)
	if calls := live.provider.recorded(); len(calls) != 3 || calls[2].channel != slackChannel {
		t.Errorf("the new test page did not go to Slack")
	}
	answers = append(answers, h.get("/v1/watches"), h.get("/v1/incidents/NW-42"))
	requireNoRecipients(t, h, live, answers)
}
