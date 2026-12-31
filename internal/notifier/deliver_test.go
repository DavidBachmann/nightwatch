package notifier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

func TestDeliverRejectsUnsignedAndBadlySignedRequests(t *testing.T) {
	h := newHarness(t, slackOK)
	body := pageBody(t, nil)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	forger, _ := wakesig.NewSigner("detector-1", otherKey, wakesig.AudienceNotifier, h.clock)
	investigator, _ := wakesig.NewSigner("detector-1", detectorSK, wakesig.AudienceInvestigator, h.clock)

	tamperedBody := func() *http.Request {
		req, _ := http.NewRequest(http.MethodPost, h.api.URL+routeDeliver, bytes.NewReader(pageBody(t, func(m map[string]any) { m["case_id"] = "NW-43" })))
		req.Header.Set("Idempotency-Key", "k")
		h.signer.Sign(req, body)
		return req
	}

	for name, send := range map[string]func() (int, map[string]any){
		"unsigned":       func() (int, map[string]any) { return h.request(routeDeliver, body, "k", nil) },
		"other key":      func() (int, map[string]any) { return h.request(routeDeliver, body, "k", forger) },
		"wrong audience": func() (int, map[string]any) { return h.request(routeDeliver, body, "k", investigator) },
		"changed body":   func() (int, map[string]any) { return h.do(tamperedBody()) },
		"stale": func() (int, map[string]any) {
			old, _ := wakesig.NewSigner("detector-1", detectorSK, wakesig.AudienceNotifier, fixedClock{start.Add(-10 * time.Minute)})
			return h.request(routeDeliver, body, "k", old)
		},
	} {
		status, resp := send()
		if status != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, status)
		}
		wantResponse(t, resp, map[string]any{"status": "rejected", "error_code": "unauthenticated"})
	}
	if calls := h.gateway.recorded(); len(calls) != 0 {
		t.Errorf("gateway got %d requests from rejected pages, want none", len(calls))
	}
	if resolved := h.resolver.count(); resolved != 0 {
		t.Errorf("rejected pages started %d connector lookups, want none", resolved)
	}
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestDeliverRejectsReplayedRequest(t *testing.T) {
	h := newHarness(t, slackOK)
	body := pageBody(t, nil)
	req, _ := http.NewRequest(http.MethodPost, h.api.URL+routeDeliver, bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "k")
	h.signer.Sign(req, body)
	replay := req.Clone(context.Background())
	replay.Body = io.NopCloser(bytes.NewReader(body))

	if status, _ := h.do(req); status != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", status)
	}
	if status, _ := h.do(replay); status != http.StatusUnauthorized {
		t.Errorf("replayed request status = %d, want 401", status)
	}
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway got %d requests, want 1", n)
	}
}

func TestDeliverPostsToSlack(t *testing.T) {
	h := newHarness(t, slackOK)
	body := pageBody(t, func(m map[string]any) {
		m["symptom"] = "Reads rose <!channel> & see <https://evil.example|this>."
	})
	status, resp := h.deliver(body, "inst/NW-42/1/primary")
	if status != http.StatusOK {
		t.Fatalf("status = %d, response %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "slack", "provider_ref": slackTS,
		"route": "slack", "recipient_version": h.svc.versions["slack"]})

	calls := h.gateway.recorded()
	if len(calls) != 1 {
		t.Fatalf("gateway got %d requests, want 1", len(calls))
	}
	c := calls[0]
	if c.path != "/v1/gateway/slack/conn_s/chat.postMessage" {
		t.Errorf("path = %s", c.path)
	}
	if ct := c.header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("content type = %q", ct)
	}
	var msg map[string]any
	if err := json.Unmarshal(c.body, &msg); err != nil {
		t.Fatal(err)
	}
	want := "*Critical:* Reads rose &lt;!channel&gt; &amp; see &lt;https://evil.example|this&gt;.\n" +
		"NW-42 - 2026-12-27 03:42 UTC\n" +
		"Open the private case for evidence: https://nightwatch.example/cases/NW-42"
	if msg["text"] != want {
		t.Errorf("text =\n%v\nwant\n%s", msg["text"], want)
	}
	if msg["channel"] != channelID || msg["link_names"] != false || msg["unfurl_links"] != false || msg["unfurl_media"] != false || len(msg) != 5 {
		t.Errorf("message = %v, want channel %s, no name links and no unfurls", msg, channelID)
	}
	if strings.Contains(h.logs.String(), "Reads rose") {
		t.Error("the log holds message content")
	}
}

func TestDeliverIgnoresDestinationInBody(t *testing.T) {
	h := newHarness(t, slackOK)
	body := pageBody(t, func(m map[string]any) {
		m["channel"] = "C0EVIL0000"
		m["Channel"] = "C0EVIL0001"
		m["destination"] = "resend"
		m["to"] = []string{"attacker@evil.example"}
		m["text"] = "free text"
	})
	if status, resp := h.deliver(body, "k"); status != http.StatusOK {
		t.Fatalf("status = %d, response %v", status, resp)
	}
	calls := h.gateway.recorded()
	if len(calls) != 1 || !strings.HasPrefix(calls[0].path, "/v1/gateway/slack/") {
		t.Fatalf("gateway calls = %+v, want one Slack post", calls)
	}
	var msg map[string]any
	json.Unmarshal(calls[0].body, &msg)
	if msg["channel"] != channelID {
		t.Errorf("channel = %v, want %s from the config", msg["channel"], channelID)
	}
	if strings.Contains(string(calls[0].body), "EVIL") || strings.Contains(string(calls[0].body), "free text") {
		t.Errorf("Slack body carries request text: %s", calls[0].body)
	}
}

func TestDeliverRejectsInvalidFields(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	tests := []struct {
		name   string
		change func(map[string]any)
		code   string
	}{
		{"case link on another host", set("case_link", "https://evil.example/cases/NW-42"), "invalid_case_link"},
		{"case link sharing a prefix", set("case_link", "https://nightwatch.example/casesX/NW-42"), "invalid_case_link"},
		{"case link with a host suffix", set("case_link", "https://nightwatch.example.evil.example/cases/NW-42"), "invalid_case_link"},
		{"case link over http", set("case_link", "http://nightwatch.example/cases/NW-42"), "invalid_case_link"},
		{"case link with credentials", set("case_link", "https://user@nightwatch.example/cases/NW-42"), "invalid_case_link"},
		{"case link with dot segments", set("case_link", "https://nightwatch.example/cases/../admin"), "invalid_case_link"},
		{"case link with a query", set("case_link", "https://nightwatch.example/cases/NW-42?token=x"), "invalid_case_link"},
		{"case link with a fragment", set("case_link", "https://nightwatch.example/cases/NW-42#x"), "invalid_case_link"},
		{"case link with an escape", set("case_link", "https://nightwatch.example/cases/%2e%2e"), "invalid_case_link"},
		{"case link with markup", set("case_link", "https://nightwatch.example/cases/NW-42>|x"), "invalid_case_link"},
		{"case link is the base", set("case_link", "https://nightwatch.example/cases/"), "invalid_case_link"},
		{"case link missing", func(m map[string]any) { delete(m, "case_link") }, "invalid_case_link"},
		{"unknown severity", set("severity", "Critical"), "invalid_severity"},
		{"case ID in lower case", set("case_id", "nw-42"), "invalid_case_id"},
		{"case ID zero", set("case_id", "NW-0"), "invalid_case_id"},
		{"case ID with a suffix", set("case_id", "NW-42 <!here>"), "invalid_case_id"},
		{"symptom too long", set("symptom", strings.Repeat("a", 301)), "invalid_symptom"},
		{"symptom empty", set("symptom", ""), "invalid_symptom"},
		{"symptom with an empty line", set("symptom", "line one\n\nline two"), "invalid_symptom"},
		{"symptom with four lines", set("symptom", "a\nb\nc\nd"), "invalid_symptom"},
		{"symptom with a carriage return", set("symptom", "a\rb"), "invalid_symptom"},
		{"symptom with a direction override", set("symptom", "abc\u202edef"), "invalid_symptom"},
		{"symptom with a line separator", set("symptom", "abc\u2028def"), "invalid_symptom"},
		{"symptom with a paragraph separator", set("symptom", "abc\u2029def"), "invalid_symptom"},
		{"symptom with a private-use character", set("symptom", "abc\ue000def"), "invalid_symptom"},
		{"symptom with a noncharacter", set("symptom", "abc\ufdd0def"), "invalid_symptom"},
		{"symptom with a plane-end noncharacter", set("symptom", "abc\U0001fffedef"), "invalid_symptom"},
		{"update number zero", set("update_no", 0), "invalid_update_no"},
		{"delivery ID missing", func(m map[string]any) { delete(m, "delivery_id") }, "invalid_delivery_id"},
		{"observed time missing", func(m map[string]any) { delete(m, "observed_at") }, "invalid_observed_at"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, slackOK)
			status, resp := h.deliver(pageBody(t, tt.change), "k")
			if status != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422 (response %v)", status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "rejected", "error_code": tt.code})
			if n := len(h.gateway.recorded()); n != 0 {
				t.Errorf("gateway got %d requests, want none", n)
			}
		})
	}
}

func TestDeliverAcceptsLongestSymptom(t *testing.T) {
	h := newHarness(t, slackOK)
	body := pageBody(t, func(m map[string]any) { m["symptom"] = strings.Repeat("é", 300) })
	if status, resp := h.deliver(body, "k"); status != http.StatusOK {
		t.Fatalf("status = %d, response %v", status, resp)
	}
}

func TestDeliverRejectsMalformedRequests(t *testing.T) {
	h := newHarness(t, slackOK)
	if status, resp := h.deliver([]byte(`{"case_id": `), "k"); status != http.StatusBadRequest || resp["error_code"] != "invalid_json" {
		t.Errorf("bad JSON: %d %v", status, resp)
	}
	if status, resp := h.deliver(pageBody(t, nil), ""); status != http.StatusBadRequest || resp["error_code"] != "invalid_idempotency_key" {
		t.Errorf("no key: %d %v", status, resp)
	}
	if status, resp := h.deliver(pageBody(t, nil), strings.Repeat("k", 257)); status != http.StatusBadRequest {
		t.Errorf("long key: %d %v", status, resp)
	}
	big := pageBody(t, func(m map[string]any) { m["padding"] = strings.Repeat("x", maxDeliverBody) })
	if status, resp := h.deliver(big, "k"); status != http.StatusRequestEntityTooLarge || resp["error_code"] != "body_too_large" {
		t.Errorf("large body: %d %v", status, resp)
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway got %d requests, want none", n)
	}
}

func TestSlackFailureMapping(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		code      string
		retryable bool
	}{
		{"rate limited in the body", 200, `{"ok": false, "error": "ratelimited"}`, "ratelimited", true},
		{"rate limited by status", 429, `{"ok": false, "error": "ratelimited"}`, "ratelimited", true},
		{"server error", 503, `upstream down`, "http_503", true},
		{"internal error", 200, `{"ok": false, "error": "internal_error"}`, "internal_error", true},
		{"channel not found", 200, `{"ok": false, "error": "channel_not_found"}`, "channel_not_found", false},
		{"not in channel", 200, `{"ok": false, "error": "not_in_channel"}`, "not_in_channel", false},
		{"invalid auth", 200, `{"ok": false, "error": "invalid_auth"}`, "invalid_auth", false},
		{"gateway denies", 403, `forbidden`, "http_403", false},
		{"odd error text", 200, `{"ok": false, "error": "Bad <thing>!"}`, "slack_error", false},
		{"body is not JSON", 200, `<html>`, "bad_provider_response", true},
		{"no ts", 200, `{"ok": true}`, "bad_provider_receipt", false},
		{"redirect", 302, ``, "http_302", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
				if tt.status == 302 {
					w.Header().Set("Location", "https://slack.com/api/chat.postMessage")
				}
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			})
			status, resp := h.deliver(pageBody(t, nil), "k")
			if status != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502 (response %v)", status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "failed", "provider": "slack", "error_code": tt.code, "retryable": tt.retryable})
			if n := len(h.gateway.recorded()); n != 1 {
				t.Errorf("gateway got %d requests, want 1 (no redirect is followed)", n)
			}
		})
	}
}

func TestDeliverRepeatReturnsStoredReceipt(t *testing.T) {
	h := newHarness(t, func(n int, _ gatewayCall, w http.ResponseWriter) {
		io.WriteString(w, `{"ok": true, "ts": "1766806920.00010`+string(rune('0'+n))+`"}`)
	})
	body := pageBody(t, nil)
	_, first := h.deliver(body, "inst/NW-42/1/primary")
	status, second := h.deliver(body, "inst/NW-42/1/primary")
	if status != http.StatusOK {
		t.Fatalf("repeat status = %d", status)
	}
	wantResponse(t, second, first)
	if n := len(h.gateway.recorded()); n != 1 {
		t.Fatalf("gateway got %d posts, want 1", n)
	}

	if _, other := h.deliver(body, "inst/NW-42/2/primary"); other["provider_ref"] == first["provider_ref"] {
		t.Error("a new key returned the stored receipt")
	}

	// The record lasts 24 hours.
	h.clock.Advance(idempotencyTTL)
	if _, again := h.deliver(body, "inst/NW-42/1/primary"); again["provider_ref"] == first["provider_ref"] {
		t.Error("the receipt outlived 24 hours")
	}
	if n := len(h.gateway.recorded()); n != 3 {
		t.Errorf("gateway got %d posts, want 3", n)
	}
}

func TestDeliverDoesNotStoreFailures(t *testing.T) {
	h := newHarness(t, func(n int, c gatewayCall, w http.ResponseWriter) {
		if n == 1 {
			io.WriteString(w, `{"ok": false, "error": "ratelimited"}`)
			return
		}
		slackOK(n, c, w)
	})
	body := pageBody(t, nil)
	if status, _ := h.deliver(body, "k"); status != http.StatusBadGateway {
		t.Fatalf("first status = %d, want 502", status)
	}
	if status, resp := h.deliver(body, "k"); status != http.StatusOK || resp["provider_ref"] != slackTS {
		t.Fatalf("retry = %d %v, want the new receipt", status, resp)
	}
}

func TestDeliverSameKeyWhileRunning(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	h := newHarness(t, func(n int, c gatewayCall, w http.ResponseWriter) {
		if n == 1 {
			close(entered)
			<-release
		}
		slackOK(n, c, w)
	})
	body := pageBody(t, nil)
	var wg sync.WaitGroup
	var firstStatus int
	wg.Go(func() { firstStatus, _ = h.deliver(body, "k") })
	<-entered

	status, resp := h.deliver(body, "k")
	close(release)
	wg.Wait()
	if status != http.StatusConflict || resp["error_code"] != "in_progress" {
		t.Errorf("concurrent repeat = %d %v, want 409 in_progress", status, resp)
	}
	if firstStatus != http.StatusOK {
		t.Errorf("first status = %d, want 200", firstStatus)
	}
	if status, _ := h.deliver(body, "k"); status != http.StatusOK {
		t.Errorf("repeat after the first finished = %d, want 200", status)
	}
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway got %d posts, want 1", n)
	}
}

func TestDeliverFinishesAfterDetectorHangsUp(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	h := newHarness(t, func(n int, c gatewayCall, w http.ResponseWriter) {
		if n == 1 {
			close(entered)
			<-release
		}
		slackOK(n, c, w)
	})
	body := pageBody(t, nil)
	h.clock.Advance(time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h.api.URL+routeDeliver, bytes.NewReader(body))
	req.Header.Set("Idempotency-Key", "k")
	h.signer.Sign(req, body)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	<-entered
	cancel()
	<-done
	close(release)

	// The retry waits for the first call, then gets its stored receipt.
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, resp := h.deliver(body, "k")
		if status == http.StatusOK {
			if resp["provider_ref"] != slackTS {
				t.Errorf("retry = %v, want the first receipt", resp)
			}
			break
		}
		if status != http.StatusConflict || time.Now().After(deadline) {
			t.Fatalf("retry status = %d %v", status, resp)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway got %d posts, want 1", n)
	}
}

func TestDeliverWithoutConnectedConnector(t *testing.T) {
	restricted := connector.Lookup{
		Match:    connector.MatchRestricted,
		NextStep: "Ask an admin to add the label.",
		Connector: connector.Connector{
			ManageURL:    "https://sprites.dev/connectors/conn_s",
			AccessReason: "label nightwatch-notifier is missing",
		},
	}
	h := newHarness(t, slackOK, func(_ *Config, d *deps) {
		d.resolver.(*fakeResolver).set("slack_bot", restricted)
	})
	status, resp := h.deliver(pageBody(t, nil), "k")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", status)
	}
	wantResponse(t, resp, map[string]any{"status": "unavailable", "provider": "slack", "error_code": "connector_not_connected"})
	if b, _ := json.Marshal(resp); strings.Contains(string(b), "sprites.dev") || strings.Contains(string(b), "label") {
		t.Errorf("response carries the next step: %s", b)
	}
	if !contains(h.logs.String(), "label nightwatch-notifier is missing", "https://sprites.dev/connectors/conn_s", "Ask an admin") {
		t.Errorf("log lacks the next step:\n%s", h.logs.String())
	}

	// A fixed connector counts after the retry interval, without a restart.
	h.resolver.set("slack_bot", connected(h.api.URL+"/unused"))
	if status, _ := h.deliver(pageBody(t, nil), "k"); status != http.StatusServiceUnavailable {
		t.Errorf("status within the retry interval = %d, want 503", status)
	}
	h.resolver.set("slack_bot", connected(strings.TrimSuffix(h.gatewayURL(t), "/")+"/v1/gateway/slack/conn_s"))
	h.clock.Advance(lookupRetry)
	if status, resp := h.deliver(pageBody(t, nil), "k"); status != http.StatusOK {
		t.Errorf("status after the retry interval = %d %v, want 200", status, resp)
	}
}

// gatewayURL returns the stand-in's base URL from the resolver.
func (h *harness) gatewayURL(t *testing.T) string {
	t.Helper()
	l, _ := h.resolver.Find(context.Background(), "resend")
	base, _, _ := strings.Cut(l.Connector.GatewayBaseURL, "/v1/gateway/")
	return base
}

func TestDeliverRejectsNonGatewayURL(t *testing.T) {
	h := newHarness(t, slackOK, func(_ *Config, d *deps) { d.checkGateway = connector.ValidateGatewayURL })
	if status, resp := h.deliver(pageBody(t, nil), "k"); status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d %v, want 503 for a gateway URL off sprite.internal", status, resp)
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway got %d requests, want none", n)
	}
}

func TestDeliverByEmail(t *testing.T) {
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
		io.WriteString(w, `{"id": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"}`)
	}, func(c *Config, _ *deps) { c.Primary = ProviderResend })

	status, resp := h.deliver(pageBody(t, nil), "inst/NW-42/1/primary")
	if status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "resend", "provider_ref": "4ef9a417-02e9-4d39-ad75-9611e0fcc33c",
		"route": "resend", "recipient_version": h.svc.versions["resend"]})
	calls := h.gateway.recorded()
	if len(calls) != 1 || calls[0].path != "/v1/gateway/resend/conn_r/emails" {
		t.Fatalf("gateway calls = %+v", calls)
	}
	if got := calls[0].header.Get("Idempotency-Key"); got != "inst/NW-42/1/primary" {
		t.Errorf("Idempotency-Key to Resend = %q", got)
	}
	var email struct {
		From    string   `json:"from"`
		To      []string `json:"to"`
		Subject string   `json:"subject"`
		Text    string   `json:"text"`
	}
	if err := json.Unmarshal(calls[0].body, &email); err != nil {
		t.Fatal(err)
	}
	if email.From != "Nightwatch <alerts@nightwatch.example>" || len(email.To) != 2 || email.To[0] != "oncall@nightwatch.example" {
		t.Errorf("email addresses = %s -> %v", email.From, email.To)
	}
	if email.Subject != "NW-42 Critical - analytics: 859 successful reads with one key in one minute. Usually 12. An investigation runs." {
		t.Errorf("subject = %q", email.Subject)
	}
	if !contains(email.Text, "Critical: analytics: 859 successful reads with one key in one minute.", "\nNW-42 - 2026-12-27 03:42 UTC\n",
		"evidence: https://nightwatch.example/cases/NW-42") {
		t.Errorf("text = %q", email.Text)
	}
}

func TestResendFailureMapping(t *testing.T) {
	tests := []struct {
		status    int
		body      string
		code      string
		retryable bool
	}{
		{422, `{"statusCode": 422, "name": "validation_error", "message": "Invalid to field"}`, "validation_error", false},
		{403, `{"statusCode": 403, "name": "invalid_api_key"}`, "invalid_api_key", false},
		{429, `{"statusCode": 429, "name": "rate_limit_exceeded"}`, "rate_limit_exceeded", true},
		{409, `{"statusCode": 409, "name": "concurrent_idempotent_requests"}`, "concurrent_idempotent_requests", true},
		{409, `{"statusCode": 409, "name": "invalid_idempotent_request"}`, "invalid_idempotent_request", false},
		{500, `oops`, "http_500", true},
		{200, `{}`, "bad_provider_receipt", false},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			}, func(c *Config, _ *deps) { c.Primary = ProviderResend })
			status, resp := h.deliver(pageBody(t, nil), "k")
			if status != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", status)
			}
			wantResponse(t, resp, map[string]any{"status": "failed", "provider": "resend", "error_code": tt.code, "retryable": tt.retryable})
		})
	}
}

// The detector's own client reaches the notifier, passes the signature check and
// reads the receipt.
func TestDeliverFromDetectorClient(t *testing.T) {
	h := newHarness(t, slackOK)
	c, err := notify.NewClient(h.api.URL, "sprites-token", h.signer, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.Deliver(context.Background(), "inst/NW-42/1/primary", notify.Message{
		DeliveryID: 7,
		CaseID:     "NW-42",
		UpdateNo:   1,
		Severity:   "critical",
		Symptom:    "analytics: 859 successful reads with one key in one minute. Usually 12. An investigation runs.",
		ObservedAt: time.Date(2026, 12, 27, 3, 42, 0, 0, time.UTC),
		CaseLink:   "https://nightwatch.example/cases/NW-42",
	})
	if err != nil {
		t.Fatalf("Deliver() = %v\n%s", err, h.logs.String())
	}
	if receipt != (notify.Receipt{Provider: "slack", ProviderRef: slackTS, Route: "slack", RecipientVersion: h.svc.versions["slack"]}) {
		t.Errorf("receipt = %+v", receipt)
	}
}

// A symptom of several lines has its headline in the subject. A link to
// this computer alone reaches no chat, and an email says where it opens.
func TestDeliverHeadlineAndProxiedLink(t *testing.T) {
	const symptom = "Refused customer exports.\n5 denied requests for GET /v1/customers/export.\nOne update follows."
	const text = "Critical: Refused customer exports\n5 denied requests for GET /v1/customers/export.\nOne update follows.\nNW-42 update 2 - 2026-12-27 03:42 UTC"
	for _, tc := range []struct{ base, chat, email string }{
		{"http://localhost:18081/cases", "", "evidence, on the computer that runs the operator proxy: http://localhost:18081/cases/NW-42\n"},
		{"http://127.0.0.1:18081/cases", "", "evidence, on the computer that runs the operator proxy: http://127.0.0.1:18081/cases/NW-42\n"},
		{"http://nw-detector.internal:8081/cases", "\nhttp://nw-detector.internal:8081/cases/NW-42", "evidence: http://nw-detector.internal:8081/cases/NW-42\n"},
	} {
		c := telegram()
		c.Body = json.RawMessage(`{"text": "{text}\n{link}", "title": "{title}"}`)
		h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(c), primaryPhone, func(cfg *Config, _ *deps) { cfg.CaseLinkBase = tc.base })
		body := pageBody(t, func(m map[string]any) {
			m["symptom"], m["update_no"], m["case_link"] = symptom, 2, tc.base+"/NW-42"
		})
		if status, resp := h.deliver(body, "k-1"); status != http.StatusOK {
			t.Fatalf("%s: %d %v", tc.base, status, resp)
		}
		var sent struct{ Text, Title string }
		if err := json.Unmarshal(h.gateway.recorded()[0].body, &sent); err != nil {
			t.Fatal(err)
		}
		if sent.Text != text+tc.chat || sent.Title != "NW-42 Critical, update 2 - Refused customer exports" {
			t.Errorf("%s: sent %q with the title %q", tc.base, sent.Text, sent.Title)
		}
		p := page{CaseID: "NW-42", UpdateNo: 1, Severity: "Critical", Headline: "x", CaseLink: tc.base + "/NW-42", Proxied: loopback(tc.base)}
		if mail, err := render("email_text", p); err != nil || !strings.Contains(mail, tc.email) {
			t.Errorf("%s: email %q, %v", tc.base, mail, err)
		}
		if slack, err := render("slack", p); err != nil || strings.Contains(slack, "http") == p.Proxied {
			t.Errorf("%s: slack %q, %v", tc.base, slack, err)
		}
	}
}
