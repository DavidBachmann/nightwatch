package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
)

// A Sprite restarts the service on every wake. The receipt and nonce files
// on its disk carry the idempotency and replay records across.
func TestRestartKeepsReceiptsAndNonces(t *testing.T) {
	h := newHarness(t, slackOK)
	body := pageBody(t, nil)
	h.clock.Advance(time.Second)
	req, _ := http.NewRequest(http.MethodPost, h.api.URL+routeDeliver, bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "inst/NW-42/1/primary")
	h.signer.Sign(req, body)
	captured := req.Clone(context.Background())
	status, first := h.do(req)
	if status != http.StatusOK {
		t.Fatalf("first status = %d %v", status, first)
	}

	h.restart()
	status, repeat := h.deliver(body, "inst/NW-42/1/primary")
	if status != http.StatusOK {
		t.Fatalf("repeat after restart = %d %v", status, repeat)
	}
	wantResponse(t, repeat, first)
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway got %d posts across the restart, want 1", n)
	}

	replay, _ := http.NewRequest(http.MethodPost, h.api.URL+routeDeliver, bytes.NewReader(body))
	replay.Header = captured.Header
	if status, resp := h.do(replay); status != http.StatusUnauthorized {
		t.Errorf("replayed request after restart = %d %v, want 401", status, resp)
	}
}

func TestReceiptFileDropsExpiredAndBadLines(t *testing.T) {
	clk := clock.NewFake(start)
	path := filepath.Join(t.TempDir(), receiptFile)
	line := func(key string, at time.Time) string {
		b, _ := json.Marshal(receiptLine{Key: key, StoredAt: at, Response: acceptedResponse{Status: "accepted", Provider: "slack", ProviderRef: "1.2"}})
		return string(b) + "\n"
	}
	content := line("old", start.Add(-idempotencyTTL)) +
		line("fresh", start.Add(-time.Hour)) +
		"{not json}\n" +
		`{"key":"bad","stored_at":"2026-12-27T00:00:00Z","response":{"status":"queued","provider":"slack","provider_ref":"1"}}` + "\n" +
		`{"key":"cut","stored_at":"2026-12-27T0` // a crash cut this line
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := openIdempotencyStore(path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if _, found, _ := s.begin("fresh"); !found {
		t.Error("the fresh receipt is missing")
	}
	for _, key := range []string{"old", "bad", "cut"} {
		if _, found, _ := s.begin(key); found {
			t.Errorf("receipt %q survived the load", key)
		}
	}
	data, _ := os.ReadFile(path)
	if lines := strings.Count(string(data), "\n"); lines != 1 || !strings.Contains(string(data), `"fresh"`) {
		t.Errorf("file after load = %q, want only the fresh line", data)
	}
}

func TestReceiptFileCompacts(t *testing.T) {
	clk := clock.NewFake(start)
	path := filepath.Join(t.TempDir(), receiptFile)
	s, err := openIdempotencyStore(path, clk)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	s.compactAt = 16
	// The same key accepted again and again leaves one live entry.
	for range s.compactAt {
		s.begin("k")
		if err := s.finish("k", accepted("1.2")); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	if lines := strings.Count(string(data), "\n"); lines != 1 {
		t.Errorf("file has %d lines, want it compacted", lines)
	}
}

func TestNonceFileFailureAnswers503(t *testing.T) {
	h := newHarness(t, slackOK)
	h.svc.nonces.Close()
	status, resp := h.deliver(pageBody(t, nil), "k")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d %v, want 503", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "unavailable", "error_code": "state_unavailable"})
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway got %d requests, want none", n)
	}
}

func TestStateDirMustBeUsable(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	os.WriteFile(file, nil, 0o600)
	cfg := testConfig()
	cfg.StateDir = filepath.Join(file, "state")
	_, err := newService(cfg, deps{resolver: &fakeResolver{}, client: gatewayClient(), clock: clock.NewFake(start), checkGateway: func(string) error { return nil }})
	if err == nil || !strings.Contains(err.Error(), "state_dir") {
		t.Fatalf("newService() = %v, want a state_dir error", err)
	}
}

func TestProviderTimeout(t *testing.T) {
	release := make(chan struct{})
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { <-release },
		func(c *Config, _ *deps) { c.ProviderTimeout = Duration(200 * time.Millisecond) })
	// Registered after the stand-in, so it runs first and frees its handler.
	t.Cleanup(func() { close(release) })

	began := time.Now()
	status, resp := h.deliver(pageBody(t, nil), "k")
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d %v, want 502", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "failed", "provider": "slack", "error_code": "provider_timeout", "retryable": true})
	if elapsed := time.Since(began); elapsed > 5*time.Second {
		t.Errorf("the page took %v with a 200ms provider timeout", elapsed)
	}
}

func TestGatewayClientSkipsProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example:3128")
	tr, ok := gatewayClient().Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport = %#v, want an *http.Transport without a proxy", gatewayClient().Transport)
	}
	if gatewayClient().CheckRedirect == nil {
		t.Error("the gateway client follows redirects")
	}
}

func TestRefusedCallMarksConnectorStale(t *testing.T) {
	for _, status := range []int{401, 403, 404} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
				w.WriteHeader(status)
			})
			if got, _ := h.deliver(pageBody(t, nil), "k"); got != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", got)
			}
			if n := h.resolver.count(); n != 1 {
				t.Fatalf("lookups = %d, want 1", n)
			}
			// The connector lost its access policy since the first lookup.
			h.resolver.set("slack_bot", connector.Lookup{
				Match:     connector.MatchRestricted,
				NextStep:  "Add the label to the Sprite.",
				Connector: connector.Connector{AccessReason: "label nightwatch-notifier is missing"},
			})
			if got, _ := h.deliver(pageBody(t, nil), "k"); got != http.StatusServiceUnavailable {
				t.Fatalf("status after the refusal = %d, want 503", got)
			}
			if n := h.resolver.count(); n != 2 {
				t.Errorf("lookups = %d, want a second lookup after the refusal", n)
			}
			if !contains(h.logs.String(), "gateway refused the call", "Add the label to the Sprite.") {
				t.Errorf("log lacks the refusal or the next step:\n%s", h.logs.String())
			}
		})
	}

	// Other failures keep the lookup.
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) })
	h.deliver(pageBody(t, nil), "k1")
	h.deliver(pageBody(t, nil), "k2")
	if n := h.resolver.count(); n != 1 {
		t.Errorf("lookups after two 500s = %d, want 1", n)
	}
}

// The headers are checked before the body is read, so an unsigned request
// gets 401 however large its body is.
func TestUnsignedLargeBodyGets401(t *testing.T) {
	h := newHarness(t, slackOK)
	big := bytes.Repeat([]byte("x"), 4*maxDeliverBody)
	if status, resp := h.request(routeDeliver, big, "k", nil); status != http.StatusUnauthorized {
		t.Errorf("status = %d %v, want 401", status, resp)
	}
}

func TestConfigPrintsAsJSON(t *testing.T) {
	cfg := testConfig().withDefaults()
	for name, out := range map[string]string{
		"%#v config":  fmt.Sprintf("%#v", cfg),
		"%#v slack":   fmt.Sprintf("%#v", *cfg.Slack),
		"%#v signing": fmt.Sprintf("%#v", cfg.WakeSigning),
	} {
		if !json.Valid([]byte(out)) {
			t.Errorf("%s = %s, want JSON", name, out)
		}
	}
	if fmt.Sprintf("%#v", cfg) != cfg.String() {
		t.Error("GoString() and String() differ")
	}
}
