package notifier

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// approvedPage is a page that names a route and a recipient version.
func approvedPage(t *testing.T, route, version string) []byte {
	return pageBody(t, func(m map[string]any) {
		m["route"], m["recipient_version"] = route, version
	})
}

func TestRecipientVersionCoversOnlyRecipients(t *testing.T) {
	key := bytes.Repeat([]byte{7}, recipientKeySize)
	base := testConfig().withSectionDefaults()
	want := recipientVersions(base, key)
	for _, route := range []string{ProviderSlack, ProviderResend} {
		if !validRecipientVersion(want[route]) {
			t.Fatalf("%s version %q is not 32 lower-case hex digits", route, want[route])
		}
	}
	if want[ProviderSlack] == want[ProviderResend] {
		t.Errorf("both routes have version %s", want[ProviderSlack])
	}

	same := map[string]func(*Config){
		"recipient order": func(c *Config) { c.Resend.To = []string{"lead@nightwatch.example", "oncall@nightwatch.example"} },
		"display name and case": func(c *Config) {
			c.Resend.To = []string{"On call <ONCALL@nightwatch.example>", "lead@nightwatch.example"}
		},
		"sender":         func(c *Config) { c.Resend.From = "Other <other@nightwatch.example>" },
		"primary":        func(c *Config) { c.Primary = ProviderResend },
		"provider paths": func(c *Config) { c.Resend.EmailsPath, c.Slack.PostMessagePath = "/v2/emails", "/api/v2/post" },
	}
	for name, change := range same {
		cfg := copyConfig(base)
		change(&cfg)
		if got := recipientVersions(cfg, key); got[ProviderSlack] != want[ProviderSlack] || got[ProviderResend] != want[ProviderResend] {
			t.Errorf("%s: versions = %v, want %v", name, got, want)
		}
	}

	changed := map[string]struct {
		route  string
		change func(*Config)
	}{
		"one more recipient": {ProviderResend, func(c *Config) { c.Resend.To = append(c.Resend.To, "new@nightwatch.example") }},
		"other recipient":    {ProviderResend, func(c *Config) { c.Resend.To[1] = "other@nightwatch.example" }},
		"resend connector":   {ProviderResend, func(c *Config) { c.Resend.Connector = "resend_eu" }},
		"slack channel":      {ProviderSlack, func(c *Config) { c.Slack.ChannelID = "C9876543210" }},
		"slack connector":    {ProviderSlack, func(c *Config) { c.Slack.Connector = "slack_other" }},
	}
	for name, tc := range changed {
		cfg := copyConfig(base)
		tc.change(&cfg)
		got := recipientVersions(cfg, key)
		other := ProviderSlack
		if tc.route == ProviderSlack {
			other = ProviderResend
		}
		if got[tc.route] == want[tc.route] || got[other] != want[other] {
			t.Errorf("%s: versions = %v, want a new %s version and the same %s version as %v", name, got, tc.route, other, want)
		}
	}

	if got := recipientVersions(base, bytes.Repeat([]byte{8}, recipientKeySize)); got[ProviderResend] == want[ProviderResend] {
		t.Errorf("another key gives the same version %s", got[ProviderResend])
	}
}

func copyConfig(c Config) Config {
	s, r := *c.Slack, *c.Resend
	r.To = append([]string(nil), r.To...)
	c.Slack, c.Resend = &s, &r
	return c
}

// The key file is created once, private, and kept across restarts.
func TestRecipientKeySurvivesRestart(t *testing.T) {
	h := newHarness(t, slackOK)
	before := h.svc.versions
	path := filepath.Join(h.cfg.StateDir, recipientKeyFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() != recipientKeySize {
		t.Errorf("key file mode %v, size %d; want 0600 and %d bytes", info.Mode().Perm(), info.Size(), recipientKeySize)
	}
	h.restart()
	if after := h.svc.versions; after[ProviderSlack] != before[ProviderSlack] || after[ProviderResend] != before[ProviderResend] {
		t.Errorf("versions after a restart = %v, want %v", after, before)
	}
	if strings.Contains(h.logs.String(), before[ProviderResend]) {
		t.Errorf("the log holds a recipient version")
	}
}

func TestBadRecipientKeyStopsStart(t *testing.T) {
	cfg := testConfig()
	cfg.StateDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg.StateDir, recipientKeyFile), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := newService(cfg, deps{clock: fixedClock{start}, log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err == nil || !strings.Contains(err.Error(), "holds 5 bytes") {
		t.Errorf("newService() with a short key = %v", err)
	}
}

// A page that names an approved route goes through that route, also when
// another route is primary.
func TestApprovedPageUsesApprovedRoute(t *testing.T) {
	h := newHarness(t, resendOK)
	if h.cfg.Primary != ProviderSlack {
		t.Fatalf("primary = %s, want slack", h.cfg.Primary)
	}
	status, resp := h.deliver(approvedPage(t, ProviderResend, h.svc.versions[ProviderResend]), "inst/NW-42/1/primary")
	if status != http.StatusOK {
		t.Fatalf("status = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "resend", "provider_ref": emailID,
		"route": "resend", "recipient_version": h.svc.versions[ProviderResend]})
	if calls := h.gateway.recorded(); len(calls) != 1 || !strings.HasSuffix(calls[0].path, "/emails") {
		t.Errorf("gateway calls = %+v, want one email", calls)
	}
}

// A page whose approval no longer matches is refused before any provider
// call, and its key stays free for a later attempt.
func TestPageWithChangedRecipientsIsRefused(t *testing.T) {
	h := newHarness(t, resendOK)
	old := h.svc.versions[ProviderResend]
	h.cfg.Resend.To = []string{"someone-else@nightwatch.example"}
	h.restart()

	key := "inst/NW-42/1/primary"
	status, resp := h.deliver(approvedPage(t, ProviderResend, old), key)
	if status != http.StatusConflict {
		t.Fatalf("status = %d %v, want 409", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "rejected", "provider": "resend", "error_code": "recipients_changed"})
	if calls := h.gateway.recorded(); len(calls) != 0 {
		t.Fatalf("gateway calls = %+v, want none", calls)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, "error_code=recipients_changed") || strings.Contains(logs, "someone-else") || strings.Contains(logs, old) {
		t.Errorf("logs do not hold only the code:\n%s", logs)
	}

	status, resp = h.deliver(approvedPage(t, ProviderResend, h.svc.versions[ProviderResend]), key)
	if status != http.StatusOK || len(h.gateway.recorded()) != 1 {
		t.Errorf("the same key with the current version = %d %v, gateway calls %d", status, resp, len(h.gateway.recorded()))
	}
}

func TestPageApprovalProblems(t *testing.T) {
	h := newHarness(t, resendOK, func(c *Config, _ *deps) { c.Primary, c.Slack = ProviderResend, nil })
	version := h.svc.versions[ProviderResend]
	for name, tc := range map[string]struct {
		route, version string
		status         int
		code           string
	}{
		"route not configured": {ProviderSlack, version, http.StatusConflict, "route_not_configured"},
		"unknown route":        {"pager", version, http.StatusUnprocessableEntity, "invalid_route"},
		"route only":           {ProviderResend, "", http.StatusUnprocessableEntity, "invalid_recipient_version"},
		"version only":         {"", version, http.StatusUnprocessableEntity, "invalid_route"},
		"upper-case version":   {ProviderResend, strings.ToUpper(version), http.StatusUnprocessableEntity, "invalid_recipient_version"},
		"short version":        {ProviderResend, version[:16], http.StatusUnprocessableEntity, "invalid_recipient_version"},
	} {
		status, resp := h.deliver(approvedPage(t, tc.route, tc.version), "k-"+strings.ReplaceAll(name, " ", "-"))
		if status != tc.status || resp["error_code"] != tc.code {
			t.Errorf("%s: %d %v, want %d %s", name, status, resp, tc.status, tc.code)
		}
	}
	if calls := h.gateway.recorded(); len(calls) != 0 {
		t.Errorf("gateway calls = %d, want none", len(calls))
	}
}

// A repeated key gets its stored receipt, also after the recipients
// changed: the message went to the recipients that were approved then.
func TestStoredReceiptWinsOverApprovalCheck(t *testing.T) {
	h := newHarness(t, resendOK)
	version := h.svc.versions[ProviderResend]
	key := "inst/NW-42/1/primary"
	if status, resp := h.deliver(approvedPage(t, ProviderResend, version), key); status != http.StatusOK {
		t.Fatalf("first page = %d %v", status, resp)
	}
	h.cfg.Resend.To = []string{"someone-else@nightwatch.example"}
	h.restart()
	status, resp := h.deliver(approvedPage(t, ProviderResend, version), key)
	if status != http.StatusOK || resp["recipient_version"] != version || len(h.gateway.recorded()) != 1 {
		t.Errorf("repeat = %d %v, gateway calls %d; want the stored receipt and no new call", status, resp, len(h.gateway.recorded()))
	}
}

func TestRecipientsCheck(t *testing.T) {
	h := newHarness(t, slackOK)
	version := h.svc.versions[ProviderResend]
	check := func(body string) (int, map[string]any) {
		h.t.Helper()
		h.clock.Advance(time.Second)
		return h.request(routeRecipientsCheck, []byte(body), "", h.signer)
	}
	status, resp := check(`{"route": "resend", "recipient_version": "` + version + `"}`)
	if status != http.StatusOK {
		t.Fatalf("current approval = %d %v", status, resp)
	}
	wantResponse(t, resp, map[string]any{"status": "current", "route": "resend", "recipient_version": version})

	if status, resp := h.request(routeRecipientsCheck, []byte(`{"route": "resend", "recipient_version": "`+version+`"}`), "", nil); status != http.StatusUnauthorized {
		t.Errorf("unsigned check = %d %v", status, resp)
	}
	if status, resp := check(`{}`); status != http.StatusUnprocessableEntity || resp["error_code"] != "invalid_route" {
		t.Errorf("empty check = %d %v", status, resp)
	}

	h.cfg.Resend.To = []string{"someone-else@nightwatch.example"}
	h.cfg.Primary, h.cfg.Slack = ProviderResend, nil
	h.restart()
	if status, resp := check(`{"route": "resend", "recipient_version": "` + version + `"}`); status != http.StatusConflict ||
		resp["error_code"] != "recipients_changed" {
		t.Errorf("changed recipients = %d %v", status, resp)
	}
	if status, resp := check(`{"route": "slack", "recipient_version": "` + version + `"}`); status != http.StatusConflict ||
		resp["error_code"] != "route_not_configured" {
		t.Errorf("removed route = %d %v", status, resp)
	}
	if calls := h.gateway.recorded(); len(calls) != 0 {
		t.Errorf("checks made %d gateway calls, want none", len(calls))
	}
}

// A receipt line from before recipient versions still loads, and a line
// with a malformed version does not.
func TestReceiptFileKeepsReceiptsWithoutVersion(t *testing.T) {
	old := acceptedResponse{Status: "accepted", Provider: ProviderResend, ProviderRef: "re_1"}
	bad := acceptedResponse{Status: "accepted", Provider: ProviderResend, ProviderRef: "re_1", Route: ProviderResend, RecipientVersion: "xyz"}
	if !old.valid() || bad.valid() {
		t.Errorf("valid() = %t for a receipt without version, %t for a malformed version", old.valid(), bad.valid())
	}
}
