package notify

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const version = "0123456789abcdef0123456789abcdef"

// A page of a watch names its approval, and the receipt names the route
// and the recipient version that the notifier used.
func TestDeliverNamesApproval(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&body)
		fmt.Fprintf(w, `{"status": "accepted", "provider": "resend", "provider_ref": "re_1", "route": "resend", "recipient_version": %q}`, version)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "sprites-token", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	m := message
	m.Route, m.RecipientVersion = "resend", version
	receipt, err := c.Deliver(context.Background(), "NW-42/1/primary", m)
	if err != nil {
		t.Fatal(err)
	}
	if receipt != (Receipt{Provider: "resend", ProviderRef: "re_1", Route: "resend", RecipientVersion: version}) {
		t.Errorf("receipt = %+v", receipt)
	}
	if body["route"] != "resend" || body["recipient_version"] != version {
		t.Errorf("body = %v, want the approval", body)
	}
}

func TestDeliverStaleApproval(t *testing.T) {
	for _, tc := range []struct {
		name, answer string
		status       int
		stale        bool
	}{
		{"recipients changed", `{"status": "rejected", "provider": "resend", "error_code": "recipients_changed"}`, http.StatusConflict, true},
		{"route gone", `{"status": "rejected", "provider": "slack", "error_code": "route_not_configured"}`, http.StatusConflict, true},
		{"in progress stays uncertain", `{"status": "rejected", "provider": "resend", "error_code": "in_progress"}`, http.StatusConflict, false},
		{"other status stays uncertain", `{"status": "rejected", "error_code": "recipients_changed"}`, http.StatusUnprocessableEntity, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.answer)
			}))
			defer srv.Close()
			c, err := NewClient(srv.URL, "sprites-token", newSigner(t), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Deliver(context.Background(), "NW-42/1/primary", message)
			var stale *StaleApprovalError
			if got := errors.As(err, &stale); got != tc.stale {
				t.Errorf("Deliver() error = %v, stale approval %t, want %t", err, got, tc.stale)
			}
		})
	}
}

func TestDeliverRejectsMalformedVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"status": "accepted", "provider": "resend", "provider_ref": "re_1", "route": "resend", "recipient_version": "<b>"}`)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "sprites-token", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Deliver(context.Background(), "NW-42/1/primary", message); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("Deliver() error = %v, want a malformed receipt", err)
	}
}

func TestCheckApproval(t *testing.T) {
	verifier, err := wakesig.NewVerifier(wakesig.AudienceNotifier,
		map[string]ed25519.PublicKey{"watchman-1": signingKey.Public().(ed25519.PublicKey)}, clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		status int
		body   string
	}
	var (
		path      string
		body      map[string]string
		verifyErr error
		next      atomic.Value
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		path, verifyErr = r.URL.Path, verifier.Verify(r, raw)
		json.Unmarshal(raw, &body)
		a := next.Load().(answer)
		w.WriteHeader(a.status)
		io.WriteString(w, a.body)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "sprites-token", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a := Approval{Route: "resend", RecipientVersion: version}

	next.Store(answer{http.StatusOK, `{"status": "current", "route": "resend", "recipient_version": "` + version + `"}`})
	if err := c.CheckApproval(context.Background(), a); err != nil {
		t.Errorf("current approval: %v", err)
	}
	if path != "/v1/recipients/check" || verifyErr != nil || body["route"] != "resend" || body["recipient_version"] != version {
		t.Errorf("path %s, signature %v, body %v", path, verifyErr, body)
	}

	next.Store(answer{http.StatusOK, `{"status": "current", "route": "slack", "recipient_version": "` + version + `"}`})
	if err := c.CheckApproval(context.Background(), a); err == nil {
		t.Error("an answer for another route confirmed the approval")
	}

	next.Store(answer{http.StatusConflict, `{"status": "rejected", "provider": "resend", "error_code": "recipients_changed"}`})
	var stale *StaleApprovalError
	if err := c.CheckApproval(context.Background(), a); !errors.As(err, &stale) || stale.Code != CodeRecipientsChanged || stale.Route != "resend" {
		t.Errorf("changed recipients: %v", err)
	}

	next.Store(answer{http.StatusServiceUnavailable, `{"status": "unavailable", "error_code": "state_unavailable"}`})
	if err := c.CheckApproval(context.Background(), a); err == nil || errors.As(err, &stale) {
		t.Errorf("unavailable notifier: %v, want an error that is no stale approval", err)
	}
}
