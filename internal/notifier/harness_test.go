package notifier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

var (
	start      = time.Date(2026, 12, 27, 3, 42, 30, 0, time.UTC)
	watchmanSK = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
)

const (
	channelID = "C0123456789"
	folderID  = "987654321"
	slackTS   = "1766806920.000100"
)

// gatewayCall is one request that reached the gateway stand-in.
type gatewayCall struct {
	path   string
	header http.Header
	body   []byte
}

// gatewayStub stands in for the connector gateway and the providers behind
// it. respond answers the nth call, counting from 1.
type gatewayStub struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []gatewayCall
	respond func(n int, c gatewayCall, w http.ResponseWriter)
}

func (g *gatewayStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	// The gateway adds the credential. Nothing from the notifier may
	// carry one.
	for _, h := range []string{"Authorization", "X-Api-Key", "Proxy-Authorization"} {
		if v := r.Header.Values(h); len(v) > 0 {
			g.t.Errorf("gateway request to %s carries %s", r.URL.Path, h)
		}
	}
	c := gatewayCall{path: r.URL.Path, header: r.Header.Clone(), body: body}
	g.mu.Lock()
	g.calls = append(g.calls, c)
	n := len(g.calls)
	g.mu.Unlock()
	g.respond(n, c, w)
}

func (g *gatewayStub) recorded() []gatewayCall {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.calls)
}

func slackOK(_ int, _ gatewayCall, w http.ResponseWriter) {
	io.WriteString(w, `{"ok": true, "channel": "`+channelID+`", "ts": "`+slackTS+`"}`)
}

// fakeResolver answers connector lookups from a map. A missing query has no
// match.
type fakeResolver struct {
	mu      sync.Mutex
	lookups map[string]connector.Lookup
	calls   int
}

func (f *fakeResolver) Find(_ context.Context, query string) (connector.Lookup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if l, ok := f.lookups[query]; ok {
		return l, nil
	}
	return connector.Lookup{Query: query, Match: connector.MatchNone, NextStep: "Set up a connector."}, nil
}

func (f *fakeResolver) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeResolver) set(query string, l connector.Lookup) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups[query] = l
}

func connected(base string) connector.Lookup {
	return connector.Lookup{Match: connector.MatchConnected, Connector: connector.Connector{GatewayBaseURL: base}}
}

// syncBuffer collects log output from several goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func testConfig() Config {
	return Config{
		CaseLinkBase: "https://nightwatch.example/cases",
		Primary:      ProviderSlack,
		WakeSigning: WakeSigning{
			KeyID:     "watchman-1",
			PublicKey: base64.StdEncoding.EncodeToString(watchmanSK.Public().(ed25519.PublicKey)),
		},
		Slack:  &Slack{ChannelID: channelID},
		Resend: &Resend{From: "Nightwatch <alerts@nightwatch.example>", To: []string{"oncall@nightwatch.example", "lead@nightwatch.example"}},
		Box:    &Box{FolderID: folderID},
	}
}

type harness struct {
	t        *testing.T
	clock    *clock.Fake
	gateway  *gatewayStub
	resolver *fakeResolver
	cfg      Config
	deps     deps
	svc      *service
	api      *httptest.Server
	signer   *wakesig.Signer
	logs     *syncBuffer
}

// testClient bounds every test request, so a stuck handler fails the test
// instead of hanging it.
var testClient = &http.Client{Timeout: 10 * time.Second}

type option func(*Config, *deps)

func newHarness(t *testing.T, respond func(int, gatewayCall, http.ResponseWriter), opts ...option) *harness {
	t.Helper()
	gw := &gatewayStub{t: t, respond: respond}
	gwSrv := httptest.NewServer(gw)
	t.Cleanup(gwSrv.Close)

	clk := clock.NewFake(start)
	resolver := &fakeResolver{lookups: map[string]connector.Lookup{
		"slack_bot": connected(gwSrv.URL + "/v1/gateway/slack/conn_s"),
		"resend":    connected(gwSrv.URL + "/v1/gateway/resend/conn_r/"),
		"box":       connected(gwSrv.URL + "/v1/gateway/box/conn_b"),
	}}
	logs := &syncBuffer{}
	cfg := testConfig()
	cfg.StateDir = t.TempDir()
	d := deps{
		resolver:     resolver,
		client:       gatewayClient(),
		clock:        clk,
		checkGateway: func(string) error { return nil },
		log:          slog.New(slog.NewTextHandler(io.MultiWriter(t.Output(), logs), nil)),
	}
	for _, o := range opts {
		o(&cfg, &d)
	}
	signer, err := wakesig.NewSigner("watchman-1", watchmanSK, wakesig.AudienceNotifier, clk)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, clock: clk, gateway: gw, resolver: resolver, cfg: cfg, deps: d, signer: signer, logs: logs}
	h.start()
	return h
}

// start runs a new service instance over the harness's config and state
// directory.
func (h *harness) start() {
	h.t.Helper()
	svc, err := newService(h.cfg, h.deps)
	if err != nil {
		h.t.Fatal(err)
	}
	h.svc = svc
	h.api = httptest.NewServer(svc.handler())
	h.t.Cleanup(func() {
		h.api.Close()
		svc.close()
	})
}

// restart stops the service as a Sprite does when it sleeps, and starts a
// new instance over the same state directory.
func (h *harness) restart() {
	h.t.Helper()
	h.api.Close()
	h.svc.close()
	h.start()
}

// request sends body to route. A nil signer sends it unsigned.
func (h *harness) request(route string, body []byte, key string, signer *wakesig.Signer) (int, map[string]any) {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.api.URL+route, bytes.NewReader(body))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if signer != nil {
		if err := signer.Sign(req, body); err != nil {
			h.t.Fatal(err)
		}
	}
	return h.do(req)
}

func (h *harness) do(req *http.Request) (int, map[string]any) {
	h.t.Helper()
	resp, err := testClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		h.t.Fatalf("decode %s response: %v", req.URL.Path, err)
	}
	return resp.StatusCode, out
}

// deliver sends a signed page. Each call moves the clock one second, so
// every request has a fresh signature.
func (h *harness) deliver(body []byte, key string) (int, map[string]any) {
	h.t.Helper()
	h.clock.Advance(time.Second)
	return h.request(routeDeliver, body, key, h.signer)
}

func pageBody(t *testing.T, change func(m map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"delivery_id": 7,
		"case_id":     "NW-42",
		"update_no":   1,
		"severity":    "critical",
		"symptom":     "An integration exceeded its normal read volume. Investigation is running.",
		"observed_at": "2026-12-27T03:42:00Z",
		"case_link":   "https://nightwatch.example/cases/NW-42",
	}
	if change != nil {
		change(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wantResponse(t *testing.T, got map[string]any, want map[string]any) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("response = %v, want %v", got, want)
		return
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("response[%q] = %v, want %v (response %v)", k, got[k], v, got)
		}
	}
}

func contains(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
