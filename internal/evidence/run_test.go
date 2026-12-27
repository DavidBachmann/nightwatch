package evidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"log/slog"
	"net/http"
	"regexp"
	"sync"
	"testing"
	"time"
)

func otherKey() ed25519.PrivateKey {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	return priv
}

// addrWriter passes the listen address from Run's log line to a channel.
type addrWriter struct {
	once sync.Once
	addr chan string
}

var listenAddrPattern = regexp.MustCompile(`addr=(\S+)`)

func (w *addrWriter) Write(p []byte) (int, error) {
	if m := listenAddrPattern.FindSubmatch(p); m != nil && bytes.Contains(p, []byte("listening")) {
		w.once.Do(func() { w.addr <- string(m[1]) })
	}
	return len(p), nil
}

func TestRunServesAndShutsDown(t *testing.T) {
	cfg := testConfig(t, otherKey().Public().(ed25519.PublicKey))
	cfg.ListenAddr = "127.0.0.1:0"
	logs := &addrWriter{addr: make(chan string, 1)}
	logger := slog.New(slog.NewTextHandler(logs, nil))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, logger) }()

	var addr string
	select {
	case addr = <-logs.addr:
	case err := <-done:
		t.Fatalf("Run returned early: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not start listening")
	}
	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d, want 200", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Run = %v, want nil after shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context ended")
	}
}
