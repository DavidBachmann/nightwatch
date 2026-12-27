package notifier

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/notify"
)

const (
	exportKey = "inst/NW-42/3/email"
	emailID   = "4ef9a417-02e9-4d39-ad75-9611e0fcc33c"
	// The fixed subject and text of the NW-42 case file email.
	caseFileSubject = "NW-42 · resolved · case file"
	caseFileText    = "NW-42 · resolved · 2026-12-27 04:10 UTC\n" +
		"The case is closed. The case file is attached as NW-42.md.\n\n" +
		"Open the private case: https://nightwatch.example/cases/NW-42\n" +
		"The link needs operator sign-in. It carries no credential."
)

var caseFileMD = []byte("# NW-42 Suspected integration credential misuse\n\nResolved by dana: Rotated the credential.\n")

func resendOK(_ int, _ gatewayCall, w http.ResponseWriter) {
	io.WriteString(w, `{"id": "`+emailID+`"}`)
}

func exportBody(t *testing.T, change func(m map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"case_id":        "NW-42",
		"resolved_at":    "2026-12-27T04:10:00Z",
		"case_link":      "https://nightwatch.example/cases/NW-42",
		"content_base64": base64.StdEncoding.EncodeToString(caseFileMD),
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

// export sends a signed export. Each call moves the clock one second, so
// every request has a fresh signature.
func (h *harness) export(body []byte, key string) (int, map[string]any) {
	h.t.Helper()
	h.clock.Advance(time.Second)
	return h.request(routeExport, body, key, h.signer)
}

// sentEmail is the Resend request body that the notifier sent.
type sentEmail struct {
	From        string   `json:"from"`
	To          []string `json:"to"`
	Subject     string   `json:"subject"`
	Text        string   `json:"text"`
	Attachments []struct {
		Filename string `json:"filename"`
		Content  string `json:"content"`
	} `json:"attachments"`
}

// readEmail decodes the Resend request of c and fails the test when it
// holds any field beyond the fixed set.
func readEmail(t *testing.T, c gatewayCall) sentEmail {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(c.body, &fields); err != nil {
		t.Fatal(err)
	}
	var names []string
	for k := range fields {
		names = append(names, k)
	}
	slices.Sort(names)
	if strings.Join(names, " ") != "attachments from subject text to" {
		t.Errorf("email fields = %v, want only from, to, subject, text and attachments", names)
	}
	var attachments []map[string]json.RawMessage
	json.Unmarshal(fields["attachments"], &attachments)
	for _, a := range attachments {
		if len(a) != 2 || a["filename"] == nil || a["content"] == nil {
			t.Errorf("attachment fields = %v, want only filename and content", a)
		}
	}
	var e sentEmail
	if err := json.Unmarshal(c.body, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// checkCaseFileEmail checks the addresses, the fixed subject and text, and
// the one attachment.
func checkCaseFileEmail(t *testing.T, e sentEmail, content []byte) {
	t.Helper()
	if e.From != "Nightwatch <alerts@nightwatch.example>" ||
		!slices.Equal(e.To, []string{"oncall@nightwatch.example", "lead@nightwatch.example"}) {
		t.Errorf("email addresses = %s -> %v, want the configured ones", e.From, e.To)
	}
	if e.Subject != caseFileSubject {
		t.Errorf("subject = %q, want %q", e.Subject, caseFileSubject)
	}
	if e.Text != caseFileText {
		t.Errorf("text =\n%s\nwant\n%s", e.Text, caseFileText)
	}
	if len(e.Attachments) != 1 || e.Attachments[0].Filename != "NW-42.md" {
		t.Fatalf("attachments = %+v, want NW-42.md alone", e.Attachments)
	}
	got, err := base64.StdEncoding.Strict().DecodeString(e.Attachments[0].Content)
	if err != nil || !bytes.Equal(got, content) {
		t.Errorf("attachment content = %.80q (%v), want the case file", got, err)
	}
}

func TestExportEmailsCaseFile(t *testing.T) {
	h := newHarness(t, resendOK)
	status, resp := h.export(exportBody(t, nil), exportKey)
	if status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "resend", "provider_ref": emailID,
		"route": "resend", "recipient_version": h.svc.versions["resend"]})

	calls := h.gateway.recorded()
	if len(calls) != 1 || calls[0].path != "/v1/gateway/resend/conn_r/emails" {
		t.Fatalf("gateway calls = %+v, want one email through the Resend connector", calls)
	}
	if got := calls[0].header.Get("Idempotency-Key"); got != exportKey {
		t.Errorf("Idempotency-Key to Resend = %q, want %q", got, exportKey)
	}
	if ct := calls[0].header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type = %q", ct)
	}
	checkCaseFileEmail(t, readEmail(t, calls[0]), caseFileMD)
	if strings.Contains(h.logs.String(), "Rotated the credential") {
		t.Error("the log holds case file content")
	}

	// A repeat gets the first receipt, also after a restart, and sends
	// nothing new.
	for _, restart := range []bool{false, true} {
		if restart {
			h.restart()
		}
		status, again := h.export(exportBody(t, nil), exportKey)
		if status != http.StatusOK {
			t.Fatalf("repeat status = %d %v", status, again)
		}
		wantResponse(t, again, resp)
	}
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway got %d emails, want 1", n)
	}
}

func TestExportByEmailWhenPagesGoByEmail(t *testing.T) {
	h := newHarness(t, func(n int, _ gatewayCall, w http.ResponseWriter) {
		io.WriteString(w, `{"id": "e-`+string(rune('0'+n))+`"}`)
	}, func(c *Config, _ *deps) { c.Primary = ProviderResend })
	if status, resp := h.deliver(pageBody(t, nil), "inst/NW-42/1/primary"); status != http.StatusOK {
		t.Fatalf("page = %d %v", status, resp)
	}
	status, resp := h.export(exportBody(t, nil), exportKey)
	if status != http.StatusOK {
		t.Fatalf("export = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "resend", "provider_ref": "e-2",
		"route": "resend", "recipient_version": h.svc.versions["resend"]})
	calls := h.gateway.recorded()
	if len(calls) != 2 {
		t.Fatalf("gateway got %d requests, want a page and an export", len(calls))
	}
	checkCaseFileEmail(t, readEmail(t, calls[1]), caseFileMD)
}

func TestExportIgnoresAddressAndTextFields(t *testing.T) {
	h := newHarness(t, resendOK)
	// The case file itself holds text that looks like headers. It may reach
	// only the attachment.
	content := []byte("To: attacker@evil.example\r\nSubject: evil\r\n\r\n# NW-42\n")
	body := exportBody(t, func(m map[string]any) {
		m["content_base64"] = base64.StdEncoding.EncodeToString(content)
		for _, k := range []string{"from", "to", "cc", "bcc", "reply_to", "replyTo", "recipients", "destination"} {
			m[k] = []string{"attacker@evil.example"}
		}
		m["From"] = "attacker@evil.example"
		m["subject"] = "evil subject"
		m["text"] = "evil text"
		m["html"] = "<p>evil html</p>"
		m["body"] = "evil body"
		m["headers"] = map[string]string{"Bcc": "attacker@evil.example"}
		m["attachments"] = []map[string]string{{"filename": "evil.exe", "content": "ZXZpbA=="}}
		m["file_name"] = "evil.exe"
		m["content_type"] = "application/x-msdownload"
		m["symptom"] = "evil symptom"
	})
	status, resp := h.export(body, exportKey)
	if status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	calls := h.gateway.recorded()
	if len(calls) != 1 {
		t.Fatalf("gateway got %d requests, want 1", len(calls))
	}
	checkCaseFileEmail(t, readEmail(t, calls[0]), content)
	if s := string(calls[0].body); strings.Contains(s, "evil") || strings.Contains(s, "attacker") {
		t.Errorf("email carries request text outside the attachment: %s", s)
	}
}

func TestExportWithoutResendSection(t *testing.T) {
	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { t.Error("gateway called") },
		func(c *Config, _ *deps) { c.Resend = nil })
	status, resp := h.export(exportBody(t, nil), exportKey)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "unavailable", "provider": "resend", "error_code": "resend_not_configured"})
	if n := h.resolver.count(); n != 0 {
		t.Errorf("resolver calls = %d, want none", n)
	}
	if !strings.Contains(h.logs.String(), "export needs the resend section") {
		t.Errorf("log lacks the next step:\n%s", h.logs.String())
	}
	// The signature check still comes first.
	if status, _ := h.request(routeExport, exportBody(t, nil), exportKey, nil); status != http.StatusUnauthorized {
		t.Errorf("unsigned export status = %d, want 401", status)
	}
}

func TestExportRejectsBadRequests(t *testing.T) {
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	tests := []struct {
		name   string
		change func(map[string]any)
		status int
		code   string
	}{
		{"content 1 byte over 1 MiB", set("content_base64", base64.StdEncoding.EncodeToString(make([]byte, 1<<20+1))), 413, "content_too_large"},
		{"content far over 1 MiB", set("content_base64", base64.StdEncoding.EncodeToString(make([]byte, 1<<20+4))), 413, "content_too_large"},
		{"content not base64", set("content_base64", "not base64!"), 422, "invalid_content"},
		{"content empty", set("content_base64", ""), 422, "invalid_content"},
		{"case ID", set("case_id", "NW-x"), 422, "invalid_case_id"},
		{"case ID with a suffix", set("case_id", "NW-42 evil"), 422, "invalid_case_id"},
		{"resolved time missing", func(m map[string]any) { delete(m, "resolved_at") }, 422, "invalid_resolved_at"},
		{"resolved time not a time", set("resolved_at", "yesterday"), 400, "invalid_json"},
		{"case link on another host", set("case_link", "https://evil.example/cases/NW-42"), 422, "invalid_case_link"},
		{"case link with a query", set("case_link", "https://nightwatch.example/cases/NW-42?token=x"), 422, "invalid_case_link"},
		{"case link missing", func(m map[string]any) { delete(m, "case_link") }, 422, "invalid_case_link"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { t.Error("gateway called") })
			status, resp := h.export(exportBody(t, tt.change), exportKey)
			if status != tt.status {
				t.Fatalf("status = %d, want %d (%v)", status, tt.status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "rejected", "error_code": tt.code})
		})
	}

	h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) { t.Error("gateway called") })
	if status, _ := h.request(routeExport, exportBody(t, nil), exportKey, nil); status != http.StatusUnauthorized {
		t.Errorf("unsigned export status = %d, want 401", status)
	}
	if status, resp := h.export(exportBody(t, nil), ""); status != http.StatusBadRequest || resp["error_code"] != "invalid_idempotency_key" {
		t.Errorf("no key: %d %v", status, resp)
	}
	if status, resp := h.export([]byte(`{"case_id": `), exportKey); status != http.StatusBadRequest || resp["error_code"] != "invalid_json" {
		t.Errorf("bad JSON: %d %v", status, resp)
	}
	big := exportBody(t, func(m map[string]any) { m["padding"] = strings.Repeat("x", maxExportBody) })
	if status, resp := h.export(big, exportKey); status != http.StatusRequestEntityTooLarge || resp["error_code"] != "body_too_large" {
		t.Errorf("large body: %d %v", status, resp)
	}
}

func TestExportAcceptsExactlyOneMiB(t *testing.T) {
	h := newHarness(t, resendOK)
	content := bytes.Repeat([]byte("a"), 1<<20)
	body := exportBody(t, func(m map[string]any) { m["content_base64"] = base64.StdEncoding.EncodeToString(content) })
	if status, resp := h.export(body, exportKey); status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	calls := h.gateway.recorded()
	if len(calls) != 1 {
		t.Fatalf("gateway got %d requests, want 1", len(calls))
	}
	checkCaseFileEmail(t, readEmail(t, calls[0]), content)
}

func TestExportFailureMapping(t *testing.T) {
	for _, tt := range []struct {
		status    int
		body      string
		code      string
		retryable bool
	}{
		{429, `{"statusCode": 429, "name": "rate_limit_exceeded"}`, "rate_limit_exceeded", true},
		{422, `{"statusCode": 422, "name": "validation_error", "message": "Invalid attachment"}`, "validation_error", false},
		{409, `{"statusCode": 409, "name": "invalid_idempotent_request"}`, "invalid_idempotent_request", false},
		{502, ``, "http_502", true},
		{200, `{}`, "bad_provider_receipt", false},
	} {
		t.Run(tt.code, func(t *testing.T) {
			h := newHarness(t, func(n int, c gatewayCall, w http.ResponseWriter) {
				if n > 1 {
					resendOK(n, c, w)
					return
				}
				w.WriteHeader(tt.status)
				io.WriteString(w, tt.body)
			})
			status, resp := h.export(exportBody(t, nil), exportKey)
			if status != http.StatusBadGateway {
				t.Fatalf("status = %d %v", status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "failed", "provider": "resend", "error_code": tt.code, "retryable": tt.retryable})

			// A failure is not stored, so a retry sends the email.
			if status, resp := h.export(exportBody(t, nil), exportKey); status != http.StatusOK || resp["provider_ref"] != emailID {
				t.Errorf("retry = %d %v, want the new receipt", status, resp)
			}
		})
	}
}

// Watchman's own client reaches the notifier, passes the signature check and
// reads the receipt.
func TestExportFromWatchmanClient(t *testing.T) {
	h := newHarness(t, resendOK)
	c, err := notify.NewClient(h.api.URL, "sprites-token", h.signer, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := c.Export(context.Background(), exportKey, notify.Export{
		CaseID:     "NW-42",
		ResolvedAt: time.Date(2026, 12, 27, 4, 10, 0, 0, time.UTC),
		CaseLink:   "https://nightwatch.example/cases/NW-42",
		Content:    caseFileMD,
	})
	if err != nil {
		t.Fatalf("Export() = %v\n%s", err, h.logs.String())
	}
	if receipt != (notify.Receipt{Provider: "resend", ProviderRef: emailID, Route: "resend", RecipientVersion: h.svc.versions["resend"]}) {
		t.Errorf("receipt = %+v", receipt)
	}
	calls := h.gateway.recorded()
	if len(calls) != 1 || calls[0].header.Get("Idempotency-Key") != exportKey {
		t.Fatalf("gateway calls = %+v", calls)
	}
	checkCaseFileEmail(t, readEmail(t, calls[0]), caseFileMD)
}

// The stand-in checks every request in every test. This test makes sure
// each provider path runs at least once.
func TestNoCredentialHeaderReachesGateway(t *testing.T) {
	respond := func(n int, c gatewayCall, w http.ResponseWriter) {
		if strings.Contains(c.path, "/slack/") {
			slackOK(n, c, w)
			return
		}
		resendOK(n, c, w)
	}
	for _, primary := range []string{ProviderSlack, ProviderResend} {
		h := newHarness(t, respond, func(c *Config, _ *deps) { c.Primary = primary })
		if status, resp := h.deliver(pageBody(t, nil), "k"); status != http.StatusOK {
			t.Fatalf("%s delivery = %d %v", primary, status, resp)
		}
		if status, resp := h.export(exportBody(t, nil), exportKey); status != http.StatusOK {
			t.Fatalf("export = %d %v", status, resp)
		}
		if n := len(h.gateway.recorded()); n != 2 {
			t.Errorf("gateway got %d requests, want 2", n)
		}
	}
}
