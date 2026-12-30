package doctor

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// fakeResolver answers connector lookups from a map. A query it does not
// know matches nothing.
type fakeResolver struct {
	lookups map[string]connector.Lookup
	err     error
}

func (f fakeResolver) Find(_ context.Context, query string) (connector.Lookup, error) {
	if f.err != nil {
		return connector.Lookup{}, f.err
	}
	if l, ok := f.lookups[query]; ok {
		return l, nil
	}
	return connector.Lookup{Query: query, Match: connector.MatchNone}, nil
}

func lookup(query string, m connector.Match, gateway string) connector.Lookup {
	return connector.Lookup{Query: query, Match: m, Connector: connector.Connector{Provider: query, GatewayBaseURL: gateway}}
}

// fakeHTTP serves each request with the handler for its host. It records
// every request, and it never touches the network.
type fakeHTTP struct {
	mu    sync.Mutex
	hosts map[string]http.HandlerFunc
	// errs maps a host to the error that a request to it gets.
	errs map[string]error
	seen []*http.Request
}

func (f *fakeHTTP) Do(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.seen = append(f.seen, req)
	h, ok := f.hosts[req.URL.Host]
	err := f.errs[req.URL.Host]
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("no such host")}
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec.Result(), nil
}

func (f *fakeHTTP) requests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*http.Request(nil), f.seen...)
}

// fakeDialer opens a connection only to the addresses in open.
type fakeDialer struct {
	open map[string]bool
}

func (d fakeDialer) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	if !d.open[addr] {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
	}
	client, server := net.Pipe()
	server.Close()
	return client, nil
}

// fakeDNS answers every lookup with addrs, or with err. The zero value
// answers that the name has no address, as under an egress policy.
type fakeDNS struct {
	addrs []string
	err   error
}

func (f fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	switch {
	case f.err != nil:
		return nil, f.err
	case f.addrs != nil:
		return f.addrs, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

var testNow = time.Date(2026, 12, 27, 3, 42, 0, 0, time.UTC)

func testDeps(res connector.Resolver, h *fakeHTTP, d fakeDialer, vars map[string]string) Deps {
	return Deps{
		Connectors: res,
		HTTP:       h,
		Dialer:     d,
		DNS:        fakeDNS{},
		Getenv:     env(vars),
		Clock:      clock.NewFake(testNow),
	}
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

// fakeSprite answers like a Nightwatch service behind its Sprite URL: the
// proxy checks the bearer token, GET /healthz answers ok after wake, and the
// signed route verifies the wake signature for audience.
type fakeSprite struct {
	token    string
	audience string
	path     string
	key      ed25519.PublicKey
	// clock moves forward by wake on each GET /healthz.
	clock *clock.Fake
	wake  time.Duration
	// noSignatureCheck makes the signed route skip verification.
	noSignatureCheck bool
	// rejectCode is the error code after a good signature.
	rejectCode string
}

func (s fakeSprite) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	if s.clock == nil {
		s.clock = clock.NewFake(testNow)
	}
	if s.rejectCode == "" {
		s.rejectCode = "invalid_idempotency_key"
	}
	verifier, err := wakesig.NewVerifier(s.audience, map[string]ed25519.PublicKey{"detector-1": s.key}, s.clock)
	if err != nil {
		t.Fatal(err)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+s.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/healthz":
			s.clock.Advance(s.wake)
			writeJSON(w, http.StatusOK, `{"status":"ok"}`)
		case r.Method == http.MethodPost && r.URL.Path == s.path:
			body, _ := io.ReadAll(r.Body)
			if !s.noSignatureCheck {
				if err := verifier.Verify(r, body); err != nil {
					writeJSON(w, http.StatusUnauthorized, `{"status":"rejected","error_code":"unauthenticated"}`)
					return
				}
			}
			writeJSON(w, http.StatusBadRequest, `{"status":"rejected","error_code":"`+s.rejectCode+`"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func newWakeKey(t *testing.T) (pub ed25519.PublicKey, seed string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, base64.StdEncoding.EncodeToString(priv.Seed())
}

// exampleConfig reads deploy/<name>.example.json, applies patch to it and
// writes the result to a temporary file. A nil patch value deletes the key.
func exampleConfig(t *testing.T, name string, patch map[string]any) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "deploy", name+".example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	for path, v := range patch {
		setPath(cfg, strings.Split(path, "."), v)
	}
	return writeConfig(t, cfg)
}

func setPath(m map[string]any, keys []string, v any) {
	if len(keys) == 1 {
		if v == nil {
			delete(m, keys[0])
		} else {
			m[keys[0]] = v
		}
		return
	}
	next, ok := m[keys[0]].(map[string]any)
	if !ok {
		next = map[string]any{}
		m[keys[0]] = next
	}
	setPath(next, keys[1:], v)
}

func writeConfig(t *testing.T, cfg any) string {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// byName indexes a report's checks and fails the test on a repeated name.
func byName(t *testing.T, r Report) map[string]Check {
	t.Helper()
	m := map[string]Check{}
	for _, c := range r.Checks {
		if _, dup := m[c.Name]; dup {
			t.Fatalf("check %q appears twice in %+v", c.Name, r.Checks)
		}
		if c.Status != Pass && c.NextStep == "" {
			t.Errorf("check %q is %s without a next step", c.Name, c.Status)
		}
		if c.Status == Pass && c.NextStep != "" {
			t.Errorf("check %q passed but has next step %q", c.Name, c.NextStep)
		}
		m[c.Name] = c
	}
	return m
}

// wantStatus checks the status of each named check. An empty status means
// the check must be absent.
func wantStatus(t *testing.T, r Report, want map[string]Status) {
	t.Helper()
	got := byName(t, r)
	for name, status := range want {
		c, ok := got[name]
		switch {
		case status == "" && ok:
			t.Errorf("check %q ran (%s: %s), want it skipped", name, c.Status, c.Detail)
		case status != "" && !ok:
			t.Errorf("check %q is missing; checks: %+v", name, r.Checks)
		case ok && c.Status != status:
			t.Errorf("check %q is %s (%s), want %s", name, c.Status, c.Detail, status)
		}
	}
}
