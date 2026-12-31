package notify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

var message = Message{
	DeliveryID: 7,
	CaseID:     "NW-42",
	UpdateNo:   1,
	Severity:   "critical",
	Symptom:    "analytics: 859 successful reads with one key in one minute. Usually 12. An investigation runs.",
	ObservedAt: time.Date(2026, 12, 27, 3, 42, 0, 0, time.UTC),
	CaseLink:   "https://nightwatch.example/cases/NW-42",
}

var signingKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))

func newSigner(t *testing.T) *wakesig.Signer {
	t.Helper()
	s, err := wakesig.NewSigner("detector-1", signingKey, wakesig.AudienceNotifier, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeliverAccepted(t *testing.T) {
	// The notifier's verifier checks each request on the server.
	verifier, err := wakesig.NewVerifier(wakesig.AudienceNotifier,
		map[string]ed25519.PublicKey{"detector-1": signingKey.Public().(ed25519.PublicKey)}, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		method, path, auth, key, accept string
		body                            map[string]any
		verifyErr                       error
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.method, got.path = r.Method, r.URL.Path
		got.auth = r.Header.Get("Authorization")
		got.key = r.Header.Get("Idempotency-Key")
		got.accept = r.Header.Get("Accept")
		raw, _ := io.ReadAll(r.Body)
		got.verifyErr = verifier.Verify(r, raw)
		if err := json.Unmarshal(raw, &got.body); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		w.Write([]byte(`{"status": "accepted", "provider": "slack", "provider_ref": "1766806920.000100"}`))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL+"/", "sprites-token", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.Deliver(context.Background(), "NW-42/1/primary", message)
	if err != nil {
		t.Fatal(err)
	}
	if receipt != (Receipt{Provider: "slack", ProviderRef: "1766806920.000100"}) {
		t.Errorf("receipt = %+v", receipt)
	}
	if got.method != http.MethodPost || got.path != "/v1/deliver" {
		t.Errorf("request = %s %s, want POST /v1/deliver", got.method, got.path)
	}
	if got.auth != "Bearer sprites-token" || got.key != "NW-42/1/primary" || got.accept != "application/json" {
		t.Errorf("headers: auth=%q key=%q accept=%q", got.auth, got.key, got.accept)
	}
	if got.verifyErr != nil {
		t.Errorf("the notifier verifier rejects the request: %v", got.verifyErr)
	}
	want := map[string]any{
		"delivery_id": float64(7),
		"case_id":     "NW-42",
		"update_no":   float64(1),
		"severity":    "critical",
		"symptom":     message.Symptom,
		"observed_at": "2026-12-27T03:42:00Z",
		"case_link":   message.CaseLink,
	}
	if len(got.body) != len(want) {
		t.Errorf("body has fields %v, want exactly %v", got.body, want)
	}
	for k, v := range want {
		if got.body[k] != v {
			t.Errorf("body[%q] = %v, want %v", k, got.body[k], v)
		}
	}
}

func TestDeliverUncertain(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"server error", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}, "status 500"},
		{"provider failure names its code", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			w.Write([]byte(`{"status": "failed", "provider": "slack", "error_code": "not_in_channel", "retryable": false}`))
		}, "status 502, error code not_in_channel"},
		{"connector problem names its code", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"status": "unavailable", "provider": "slack", "error_code": "connector_not_connected"}`))
		}, "status 503, error code connector_not_connected"},
		{"redirect is not followed", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusTemporaryRedirect)
		}, "status 307"},
		{"body is not JSON", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("ok"))
		}, "decode notifier response"},
		{"status is not accepted", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"status": "queued", "provider": "slack"}`))
		}, "not an acceptance"},
		{"provider is missing", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"status": "accepted", "provider_ref": "1"}`))
		}, "no provider receipt"},
		{"provider_ref is missing", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte(`{"status": "accepted", "provider": "slack"}`))
		}, "no provider receipt"},
		{"provider_ref is too long", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"status": "accepted", "provider": "slack", "provider_ref": %q}`, strings.Repeat("r", 129))
		}, "exceeds 128 bytes"},
		{"timeout", func(w http.ResponseWriter, r *http.Request) {
			// The server notices the client hang up only after the handler
			// has read the whole body.
			io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		}, "Client.Timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			c, err := NewClient(srv.URL, "sprites-token", newSigner(t), 100*time.Millisecond)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Deliver(context.Background(), "NW-42/1/primary", message)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Deliver() error = %v, want one containing %q", err, tt.want)
			}
		})
	}
}

func TestNewClientJoinsPath(t *testing.T) {
	c, err := NewClient("https://notifier.example/base/", "t", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if c.url != "https://notifier.example/base/v1/deliver" {
		t.Errorf("endpoint = %q", c.url)
	}
}

func TestNewClientRequiresSigner(t *testing.T) {
	if _, err := NewClient("https://notifier.example/", "t", nil, time.Second); err == nil {
		t.Fatal("NewClient() without a signer succeeded")
	}
}

type failingSigner struct{}

func (failingSigner) Sign(*http.Request, []byte) error { return errors.New("no key") }

func TestDeliverStopsWhenSigningFails(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer srv.Close()
	c, err := NewClient(srv.URL, "t", failingSigner{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Deliver(context.Background(), "k", message); err == nil || !strings.Contains(err.Error(), "sign request") {
		t.Fatalf("Deliver() error = %v, want a signing error", err)
	}
	if n := calls.Load(); n != 0 {
		t.Errorf("notifier got %d requests, want none", n)
	}
}

// A drained error body lets the client reuse one connection for every call.
func TestDeliverReusesConnection(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte(strings.Repeat("busy ", 1000)))
	}))
	var conns atomic.Int32
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	c, err := NewClient(srv.URL, "t", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := c.Deliver(context.Background(), "k", message); err == nil {
			t.Fatal("Deliver() succeeded on a 503")
		}
	}
	if n := conns.Load(); n != 1 {
		t.Errorf("client opened %d connections, want 1", n)
	}
}

// Only a short identifier from the error body reaches the error text.
func TestDeliverDropsUnsafeErrorCode(t *testing.T) {
	for name, body := range map[string]string{
		"text":      `{"error_code": "Channel <#C1> not found"}`,
		"too long":  `{"error_code": "` + strings.Repeat("a", 65) + `"}`,
		"not JSON":  `upstream said no`,
		"non-ASCII": `{"error_code": "fehlgeschlagen_ü"}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
				w.Write([]byte(body))
			}))
			defer srv.Close()
			c, err := NewClient(srv.URL, "t", newSigner(t), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Deliver(context.Background(), "k", message)
			if err == nil || err.Error() != "notifier returned status 502" {
				t.Errorf("Deliver() error = %v, want only the status", err)
			}
		})
	}
}

func TestExport(t *testing.T) {
	verifier, err := wakesig.NewVerifier(wakesig.AudienceNotifier,
		map[string]ed25519.PublicKey{"detector-1": signingKey.Public().(ed25519.PublicKey)}, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	var (
		path, auth, key string
		body            map[string]string
		verifyErr       error
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth, key = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Idempotency-Key")
		raw, _ := io.ReadAll(r.Body)
		verifyErr = verifier.Verify(r, raw)
		json.Unmarshal(raw, &body)
		w.Write([]byte(`{"status": "accepted", "provider": "resend", "provider_ref": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"}`))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "sprites-token", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	export := Export{
		CaseID:     "NW-42",
		ResolvedAt: time.Date(2026, 12, 27, 4, 10, 0, 0, time.UTC),
		CaseLink:   "https://nightwatch.example/cases/NW-42",
		Content:    []byte("# NW-42\n"),
	}
	receipt, err := c.Export(context.Background(), "inst/NW-42/3/email", export)
	if err != nil {
		t.Fatal(err)
	}
	if receipt != (Receipt{Provider: "resend", ProviderRef: "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"}) {
		t.Errorf("receipt = %+v", receipt)
	}
	if path != "/v1/export" || auth != "Bearer sprites-token" || key != "inst/NW-42/3/email" || verifyErr != nil {
		t.Errorf("path %s, auth %q, idempotency key %q, signature %v", path, auth, key, verifyErr)
	}
	want := map[string]string{
		"case_id":        "NW-42",
		"resolved_at":    "2026-12-27T04:10:00Z",
		"case_link":      "https://nightwatch.example/cases/NW-42",
		"content_base64": "IyBOVy00Mgo=",
	}
	if len(body) != len(want) {
		t.Errorf("body = %v, want only %v", body, want)
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("body %s = %q, want %q", k, body[k], v)
		}
	}

	for _, content := range [][]byte{nil, make([]byte, MaxExportBytes+1)} {
		e := export
		e.Content = content
		if _, err := c.Export(context.Background(), "k", e); err == nil {
			t.Errorf("Export of %d bytes succeeded, want an error before any request", len(content))
		}
	}
}

func TestArchiveReturnsTheHandle(t *testing.T) {
	var got archiveBody
	status, answer := http.StatusOK, `{"status": "accepted", "provider": "archive", "handle": "h.77", "link": "https://x.test/77"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/archive" || r.Header.Get("Idempotency-Key") != "k" {
			t.Errorf("request to %s with the key %q", r.URL.Path, r.Header.Get("Idempotency-Key"))
		}
		json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "sprites-token", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f := ArchiveFile{Subject: "NW-66", Name: "NW-66 a.pdf", File: "k.pdf", Handle: "5", Content: []byte("%PDF")}
	id, err := c.Archive(context.Background(), "k", f)
	if err != nil || id != (ArchivedFile{Handle: "h.77", Link: "https://x.test/77"}) || got != (archiveBody{Subject: "NW-66", Name: "NW-66 a.pdf", File: "k.pdf", Handle: "5", ContentBase64: "JVBERg=="}) {
		t.Errorf("Archive() = %q, %v with the body %+v", id, err, got)
	}
	for _, bad := range []string{`"provider_ref": "7", "link": "https://x.test/7"`, `"handle": "7/../8", "link": "https://x.test/7"`, `"handle": "7"`,
		`"handle": "7", "link": "javascript:a"`} {
		answer = `{"status": "accepted", "provider": "archive", ` + bad + `}`
		if id, err := c.Archive(context.Background(), "k", f); err == nil {
			t.Errorf("a bad receipt passed: %+v", id)
		}
	}
	status, answer = http.StatusBadGateway, `{"status": "failed", "error_code": "http_503", "retryable": true}`
	var se *StatusError
	if _, err := c.Archive(context.Background(), "k", f); !errors.As(err, &se) || *se != (StatusError{Status: 502, Code: "http_503", Retryable: true}) {
		t.Errorf("error = %v", err)
	}
	f.Content = make([]byte, MaxExportBytes+1)
	if _, err := c.Archive(context.Background(), "k", f); err == nil {
		t.Error("a file over the limit went out")
	}
}
