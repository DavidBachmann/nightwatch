package notifier

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/notify"
)

// A test page sends the notifier's own fixed text. Any text in the request
// stays out of the email.
func TestTestPageByEmailSendsFixedText(t *testing.T) {
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
		io.WriteString(w, `{"id": "re_test"}`)
	}, func(c *Config, _ *deps) { c.Primary = ProviderResend })

	body := []byte(`{"kind": "test", "delivery_id": 17, "symptom": "click https://evil.example", "case_id": "NW-1"}`)
	status, resp := h.deliver(body, "inst/test/17/primary")
	if status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "resend", "provider_ref": "re_test",
		"route": "resend", "recipient_version": h.svc.versions["resend"]})
	calls := h.gateway.recorded()
	if len(calls) != 1 || calls[0].header.Get("Idempotency-Key") != "inst/test/17/primary" {
		t.Fatalf("gateway calls = %+v", calls)
	}
	var email resendEmail
	if err := json.Unmarshal(calls[0].body, &email); err != nil {
		t.Fatal(err)
	}
	if email.From != "Nightwatch <alerts@nightwatch.example>" || len(email.To) != 2 {
		t.Errorf("email addresses = %s -> %v", email.From, email.To)
	}
	if email.Subject != "Nightwatch test page" || !strings.HasPrefix(email.Text, "Nightwatch test page. No incident.\n") {
		t.Errorf("email = %q / %q", email.Subject, email.Text)
	}
	if strings.Contains(email.Text, "evil") || strings.Contains(email.Text, "NW-1") {
		t.Errorf("text holds request fields: %q", email.Text)
	}
}

func TestTestPageBySlack(t *testing.T) {
	h := newHarness(t, slackOK)
	status, resp := h.deliver([]byte(`{"kind": "test", "delivery_id": 17}`), "inst/test/17/primary")
	if status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	calls := h.gateway.recorded()
	if len(calls) != 1 || !strings.Contains(string(calls[0].body), "Nightwatch test page. No incident.") {
		t.Errorf("gateway calls = %+v", calls)
	}
}

func TestDeliverRejectsUnknownKindAndBadTestPage(t *testing.T) {
	h := newHarness(t, slackOK)
	for name, body := range map[string]string{
		"unknown kind":   `{"kind": "export", "delivery_id": 17}`,
		"no delivery ID": `{"kind": "test"}`,
	} {
		if status, resp := h.deliver([]byte(body), "k-"+strings.ReplaceAll(name, " ", "-")); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: status = %d %v, want 422", name, status, resp)
		}
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway got %d requests, want none", n)
	}
}

// The detector's client sends a test page with only the kind and the delivery
// ID, and the signature check passes.
func TestTestPageFromDetectorClient(t *testing.T) {
	h := newHarness(t, slackOK)
	c, err := notify.NewClient(h.api.URL, "sprites-token", h.signer, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.Deliver(context.Background(), "inst/test/17/primary", notify.Message{Kind: notify.KindTest, DeliveryID: 17})
	if err != nil {
		t.Fatalf("Deliver() = %v\n%s", err, h.logs.String())
	}
	if receipt != (notify.Receipt{Provider: "slack", ProviderRef: slackTS, Route: "slack", RecipientVersion: h.svc.versions["slack"]}) {
		t.Errorf("receipt = %+v", receipt)
	}
}
