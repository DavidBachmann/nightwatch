package demo

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// A sync config without scheduler_key_env and evidence loads for the sync
// job, which then posts no receipt. The signer still needs both, and a
// config that keeps evidence without a key is an error.
func TestSyncConfigWithoutJobReceipts(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := `"target_url": "https://nightwatch-demo.fly.dev", "token_env": "NIGHTWATCH_DEMO_INTEGRATION_TOKEN",
		"credential_ref": "cred-17", "dataset_scope": "analytics.records"`
	plain := write("plain.json", "{"+base+"}")
	cfg, err := loadSyncConfig(plain, getenv(exampleEnv()), true)
	if err != nil {
		t.Fatalf("sync config without job receipts: %v", err)
	}
	if cfg.SchedulerKey != nil || cfg.Evidence != (Endpoint{}) {
		t.Errorf("config = %+v, want no key and no evidence service", cfg)
	}
	if _, err := loadSyncConfig(plain, getenv(exampleEnv()), false); err == nil {
		t.Error("the signer loaded a config without a key")
	}
	half := write("half.json", `{`+base+`, "evidence": {"url": "http://e.internal:8080", "token_env": "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN"}}`)
	if _, err := loadSyncConfig(half, getenv(exampleEnv()), true); err == nil || !strings.Contains(err.Error(), "scheduler_key_env is not") {
		t.Errorf("config with evidence and no key = %v, want an error", err)
	}
}

// Without a scheduler key, the sync job sends its requests and never signs
// or posts a receipt, also when it stops.
func TestSyncWithoutJobReceipts(t *testing.T) {
	var requests atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write([]byte(`{"records":[]}`))
	}))
	t.Cleanup(api.Close)

	// Without a key, a receipt could not be signed, so run would fail if
	// the job tried to send one.
	cfg := SyncConfig{TargetURL: api.URL, Token: integrationToken, CredentialRef: "cred-17", DatasetScope: "analytics.records"}
	m0 := time.Date(2026, 12, 27, 3, 40, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &fakeWaiter{Fake: clock.NewFake(m0.Add(-25 * time.Second)), stopAt: m0.Add(time.Minute + 7500*time.Millisecond), cancel: cancel}
	j := newSyncJob(cfg, w, slog.New(slog.NewTextHandler(t.Output(), nil)))
	if err := j.run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := requests.Load(); n != 13 {
		t.Errorf("the job sent %d requests, want 13", n)
	}
}
