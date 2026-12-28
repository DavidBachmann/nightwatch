package notifier

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// watchNoticeBody is a watch notice with request text in fields that the
// notifier must ignore.
func watchNoticeBody(t *testing.T, route, version string, change func(m, watch map[string]any)) []byte {
	t.Helper()
	watch := map[string]any{"watch_id": "W-1", "operation": "GET /v1/records", "state": "degraded", "missing": 10, "window": 20,
		"at": "2026-12-28T03:45:12.250Z", "credential_ref": "int_7f3a", "request_id": "req-881"}
	m := map[string]any{"kind": "notice", "delivery_id": 21, "watch": watch, "route": route, "recipient_version": version,
		"symptom": "click https://evil.example", "case_id": "NW-42"}
	if change != nil {
		change(m, watch)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A watch notice goes through the route of the watch's approval, even
// when another route is primary, with fixed text and no other request
// text.
func TestWatchNoticeSendsFixedText(t *testing.T) {
	h := newHarness(t, resendOK)
	if h.cfg.Primary != ProviderSlack {
		t.Fatalf("primary = %s, want slack", h.cfg.Primary)
	}
	version := h.svc.versions[ProviderResend]
	for i, change := range []func(m, watch map[string]any){
		nil,
		func(m, watch map[string]any) { watch["missing"], watch["window"] = 10, 10 },
		func(m, watch map[string]any) { watch["missing"] = 1 },
		func(m, watch map[string]any) { watch["state"], watch["missing"] = "recovered", 2 },
		func(m, watch map[string]any) { watch["state"], watch["missing"] = "recovered", 0 },
	} {
		key := "inst/notice/" + string(rune('a'+i)) + "/primary"
		status, resp := h.deliver(watchNoticeBody(t, ProviderResend, version, change), key)
		if status != http.StatusOK || resp["route"] != "resend" || resp["recipient_version"] != version {
			t.Fatalf("watch notice %d = %d %v", i+1, status, resp)
		}
	}

	calls := h.gateway.recorded()
	if len(calls) != 5 {
		t.Fatalf("gateway calls = %d, want 5", len(calls))
	}
	if got := calls[0].header.Get("Idempotency-Key"); got != "inst/notice/a/primary/"+version {
		t.Errorf("Idempotency-Key = %q, want the key with the version", got)
	}
	const degraded = " The feed is connected, but this watch cannot tell whether the watched credential made those requests. " +
		"Check the application's authentication logging."
	const recovered = " The feed is connected, and this watch can again tell whether the watched credential made a request."
	for i, want := range []struct{ subject, text string }{
		{"Monitoring degraded · W-1", "Monitoring degraded · W-1\n\n10 of the last 20 successful requests to GET /v1/records " +
			"lack caller identity." + degraded},
		{"Monitoring degraded · W-1", "Monitoring degraded · W-1\n\nThe last 10 successful requests to GET /v1/records " +
			"lack caller identity." + degraded},
		{"Monitoring degraded · W-1", "Monitoring degraded · W-1\n\n1 of the last 20 successful requests to GET /v1/records " +
			"lacks caller identity." + degraded},
		{"Monitoring recovered · W-1", "Monitoring recovered · W-1\n\nSuccessful requests to GET /v1/records carry caller " +
			"identity again: at 2026-12-28 03:45 UTC, 2 of the last 20 lacked it." + recovered},
		{"Monitoring recovered · W-1", "Monitoring recovered · W-1\n\nSuccessful requests to GET /v1/records carry caller " +
			"identity again: at 2026-12-28 03:45 UTC, none of the last 20 lacked it." + recovered},
	} {
		var fields map[string]json.RawMessage
		var e resendEmail
		if err := json.Unmarshal(calls[i].body, &fields); err != nil || len(fields) != 4 || json.Unmarshal(calls[i].body, &e) != nil {
			t.Fatalf("email %d fields = %v, want only from, to, subject and text", i+1, fields)
		}
		if e.Subject != want.subject || e.Text != want.text {
			t.Errorf("email %d = %q / %q", i+1, e.Subject, e.Text)
		}
		if !slices.Equal(e.To, h.cfg.Resend.To) {
			t.Errorf("email %d went to %v, want the configured recipients", i+1, e.To)
		}
		for _, v := range []string{"evil", "NW-42", "int_7f3a", "req-881"} {
			if strings.Contains(string(calls[i].body), v) {
				t.Errorf("email %d holds request text %q", i+1, v)
			}
		}
	}
	if strings.Contains(h.logs.String(), "GET /v1/records") {
		t.Error("the notifier log holds the operation")
	}
}

// On Slack, the title is bold and the operation is code, so Slack never
// reads a character of the route template as formatting.
func TestWatchNoticeBySlack(t *testing.T) {
	h := newHarness(t, slackOK)
	status, resp := h.deliver(watchNoticeBody(t, ProviderSlack, h.svc.versions[ProviderSlack], nil), "inst/notice/21/primary")
	if status != http.StatusOK || resp["route"] != "slack" {
		t.Fatalf("watch notice = %d %v", status, resp)
	}
	calls := h.gateway.recorded()
	var msg slackMessage
	if len(calls) != 1 || json.Unmarshal(calls[0].body, &msg) != nil {
		t.Fatalf("gateway calls = %d", len(calls))
	}
	if !strings.HasPrefix(msg.Text, "*Monitoring degraded · W-1*\n\n10 of the last 20 successful requests to `GET /v1/records` lack") {
		t.Errorf("slack text = %q", msg.Text)
	}
}

// A watch notice needs the watch's current approval: without one, or after
// the recipients or the route changed, the notifier sends nothing.
func TestWatchNoticeNeedsCurrentApproval(t *testing.T) {
	h := newHarness(t, resendOK)
	version := h.svc.versions[ProviderResend]
	if status, resp := h.deliver(watchNoticeBody(t, "", "", nil), "k-none"); status != http.StatusUnprocessableEntity ||
		resp["error_code"] != "invalid_route" {
		t.Errorf("no approval = %d %v", status, resp)
	}
	if status, resp := h.deliver(watchNoticeBody(t, ProviderResend, "not-a-version", nil), "k-format"); status != http.StatusUnprocessableEntity ||
		resp["error_code"] != "invalid_recipient_version" {
		t.Errorf("malformed version = %d %v", status, resp)
	}
	h.cfg.Resend.To = []string{"someone-else@nightwatch.example"}
	h.restart()
	if status, resp := h.deliver(watchNoticeBody(t, ProviderResend, version, nil), "k-changed"); status != http.StatusConflict ||
		resp["error_code"] != "recipients_changed" {
		t.Errorf("changed recipients = %d %v", status, resp)
	}
	h.cfg.Resend = nil
	h.restart()
	if status, resp := h.deliver(watchNoticeBody(t, ProviderResend, version, nil), "k-gone"); status != http.StatusConflict ||
		resp["error_code"] != "route_not_configured" {
		t.Errorf("removed route = %d %v", status, resp)
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway calls = %d, want none", n)
	}
}

func TestWatchNoticeRejectsBadFields(t *testing.T) {
	h := newHarness(t, resendOK)
	version := h.svc.versions[ProviderResend]
	for name, tc := range map[string]struct {
		change func(m, watch map[string]any)
		code   string
	}{
		"no delivery ID":       {func(m, _ map[string]any) { delete(m, "delivery_id") }, "invalid_delivery_id"},
		"watch IDs as well":    {func(m, _ map[string]any) { m["watch_ids"] = []string{"W-1"} }, "invalid_watch_ids"},
		"case ID as watch":     {func(_, w map[string]any) { w["watch_id"] = "NW-42" }, "invalid_watch_id"},
		"text in the watch ID": {func(_, w map[string]any) { w["watch_id"] = "W-1 <!channel>" }, "invalid_watch_id"},
		"raw path":             {func(_, w map[string]any) { w["operation"] = "GET /v1/records/48213" }, "invalid_operation"},
		"email in the path":    {func(_, w map[string]any) { w["operation"] = "GET /v1/users/jon@example.com" }, "invalid_operation"},
		"query string":         {func(_, w map[string]any) { w["operation"] = "GET /v1/records?tenant=acme" }, "invalid_operation"},
		"no operation":         {func(_, w map[string]any) { delete(w, "operation") }, "invalid_operation"},
		"no window":            {func(_, w map[string]any) { delete(w, "window") }, "invalid_counts"},
		"more than the window": {func(_, w map[string]any) { w["missing"] = 21 }, "invalid_counts"},
		"negative count":       {func(_, w map[string]any) { w["missing"] = -3 }, "invalid_counts"},
		"degraded with none":   {func(_, w map[string]any) { w["missing"] = 0 }, "invalid_counts"},
		"recovered with all":   {func(_, w map[string]any) { w["state"], w["missing"] = "recovered", 20 }, "invalid_counts"},
		"no time":              {func(_, w map[string]any) { delete(w, "at") }, "invalid_at"},
		"unknown state":        {func(_, w map[string]any) { w["state"] = "ok" }, "invalid_state"},
		"unknown route":        {func(m, _ map[string]any) { m["route"] = "pager" }, "invalid_route"},
	} {
		status, resp := h.deliver(watchNoticeBody(t, ProviderResend, version, tc.change), "k-"+strings.ReplaceAll(name, " ", "-"))
		if status != http.StatusUnprocessableEntity || resp["error_code"] != tc.code {
			t.Errorf("%s: %d %v, want 422 %s", name, status, resp, tc.code)
		}
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway calls = %d, want none", n)
	}
}
