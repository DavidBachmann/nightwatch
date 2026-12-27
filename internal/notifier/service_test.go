package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
)

func TestHealthReportsConnectors(t *testing.T) {
	h := newHarness(t, slackOK, func(_ *Config, d *deps) {
		d.resolver.(*fakeResolver).set("box", connector.Lookup{Match: connector.MatchAvailable, NextStep: "Connect Box."})
	})
	get := func() map[string]any {
		resp, err := testClient.Get(h.api.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d", resp.StatusCode)
		}
		var out map[string]any
		json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	before := get()
	if c := before["connectors"].(map[string]any); c["slack"] != "pending" || len(c) != 3 {
		t.Errorf("before lookups: %v", before)
	}
	h.svc.resolveAll(context.Background())
	after := get()
	want := map[string]any{"slack": "connected", "resend": "connected", "box": "not_connected"}
	got := after["connectors"].(map[string]any)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("connectors[%s] = %v, want %v", k, got[k], v)
		}
	}
	if after["status"] != "ok" || after["primary"] != "slack" {
		t.Errorf("health = %v", after)
	}
	if b, _ := json.Marshal(after); strings.Contains(string(b), "conn_") || strings.Contains(string(b), "Connect Box") {
		t.Errorf("health shows connector details: %s", b)
	}
	if h.resolver.count() != 3 {
		t.Errorf("resolver calls = %d, want 3 (health must not look up)", h.resolver.count())
	}
}

func TestRunListensFirstAndShutsDown(t *testing.T) {
	logs := &syncBuffer{}
	cfg := testConfig()
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.StateDir = t.TempDir()
	lookupStarted := make(chan struct{}, 3)
	release := make(chan struct{})
	resolver := blockingResolver{started: lookupStarted, release: release}

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	served := make(chan error, 1)
	go func() {
		served <- run(ctx, cfg, deps{
			resolver:     resolver,
			client:       gatewayClient(),
			clock:        clock.System{},
			checkGateway: connector.ValidateGatewayURL,
			log:          slog.New(slog.NewJSONHandler(io.MultiWriter(t.Output(), logs), nil)),
		})
	}()

	// The health check answers while every connector lookup still runs.
	select {
	case <-lookupStarted:
	case err := <-served:
		t.Fatalf("run() returned early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no connector lookup started")
	}
	addr := waitForAddr(t, logs)
	resp, err := testClient.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d", resp.StatusCode)
	}
	close(release)

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logs.String(), "connector connected") {
		if time.Now().After(deadline) {
			t.Fatalf("no connector log:\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(logs.String(), "http://sprite.internal/v1/gateway/slack/conn_s/api/chat.postMessage") {
		t.Errorf("log lacks the resolved Slack URL:\n%s", logs.String())
	}

	stop()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("run() = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not return after shutdown")
	}
	if !strings.Contains(logs.String(), "notifier stopped") {
		t.Error("run did not log its shutdown")
	}
}

func TestRunRejectsInvalidConfig(t *testing.T) {
	err := Run(context.Background(), Config{}, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "invalid config") {
		t.Fatalf("Run() = %v, want a config error", err)
	}
}

// blockingResolver holds every lookup until release closes, then reports a
// gateway connector for the query.
type blockingResolver struct {
	started chan<- struct{}
	release <-chan struct{}
}

func (b blockingResolver) Find(ctx context.Context, query string) (connector.Lookup, error) {
	b.started <- struct{}{}
	select {
	case <-b.release:
	case <-ctx.Done():
		return connector.Lookup{}, ctx.Err()
	}
	provider := map[string]string{"slack_bot": "slack", "resend": "resend", "box": "box"}[query]
	return connected(fmt.Sprintf("http://sprite.internal/v1/gateway/%s/conn_%c", provider, provider[0])), nil
}

func waitForAddr(t *testing.T, logs *syncBuffer) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, line := range strings.Split(logs.String(), "\n") {
			var entry struct{ Msg, Addr string }
			if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "notifier started" {
				return entry.Addr
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("run did not log its address:\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
