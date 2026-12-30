package notifier

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// resendWithKeys stands in for Resend's idempotency record: a key returns
// its first email for the same body, 409 for another body. The first
// failFirst calls are processed but answer 500, as a lost answer would.
type resendWithKeys struct {
	mu        sync.Mutex
	bodies    map[string]string
	failFirst int
}

func (s *resendWithKeys) respond(n int, c gatewayCall, w http.ResponseWriter) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := c.header.Get("Idempotency-Key")
	if seen, ok := s.bodies[key]; ok && seen != string(c.body) {
		w.WriteHeader(http.StatusConflict)
		io.WriteString(w, `{"name": "invalid_idempotent_request", "message": "same key, other payload"}`)
		return
	}
	s.bodies[key] = string(c.body)
	if n <= s.failFirst {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	io.WriteString(w, `{"id": "re_`+key[len(key)-4:]+`"}`)
}

// The first attempt of a page reached Resend, but its answer was lost.
// Then the recipients changed, and the page came back with a new approval.
// Resend must see a new key, or it refuses the new recipients.
func TestReleasedPageGetsNewResendKey(t *testing.T) {
	stub := &resendWithKeys{bodies: map[string]string{}, failFirst: 1}
	h := newHarness(t, stub.respond)
	key := "inst/NW-42/1/primary"
	old := h.svc.versions[ProviderResend]
	if status, resp := h.deliver(approvedPage(t, ProviderResend, old), key); status != http.StatusBadGateway {
		t.Fatalf("first attempt = %d %v, want 502", status, resp)
	}
	h.cfg.Resend.To = []string{"someone-else@nightwatch.example"}
	h.restart()
	status, resp := h.deliver(approvedPage(t, ProviderResend, h.svc.versions[ProviderResend]), key)
	if status != http.StatusOK {
		t.Fatalf("page under the new approval = %d %v, want 200", status, resp)
	}
	calls := h.gateway.recorded()
	if len(calls) != 2 {
		t.Fatalf("gateway calls = %d, want 2", len(calls))
	}
	for i, want := range []string{key + "/" + old, key + "/" + h.svc.versions[ProviderResend]} {
		if got := calls[i].header.Get("Idempotency-Key"); got != want {
			t.Errorf("call %d Idempotency-Key = %q, want %q", i+1, got, want)
		}
	}
	var email resendEmail
	if err := json.Unmarshal(calls[1].body, &email); err != nil || len(email.To) != 1 || email.To[0] != "someone-else@nightwatch.example" {
		t.Errorf("the released page did not go to the new recipients only")
	}

	// A page without approval keeps the detector's key, as before.
	h.cfg.Primary = ProviderResend
	h.restart()
	if status, _ := h.deliver(pageBody(t, nil), "inst/NW-43/1/primary"); status != http.StatusOK {
		t.Fatalf("page without approval = %d", status)
	}
	if calls := h.gateway.recorded(); calls[2].header.Get("Idempotency-Key") != "inst/NW-43/1/primary" {
		t.Errorf("a page without approval sent key %q", calls[2].header.Get("Idempotency-Key"))
	}
}

func TestApprovedPageKeyLimit(t *testing.T) {
	h := newHarness(t, resendOK)
	long := strings.Repeat("k", maxIdempotencyKey-32)
	status, resp := h.deliver(approvedPage(t, ProviderResend, h.svc.versions[ProviderResend]), long)
	if status != http.StatusBadRequest || resp["error_code"] != "invalid_idempotency_key" {
		t.Errorf("an approved page with a %d-byte key = %d %v", len(long), status, resp)
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway calls = %d, want none", n)
	}
}

// A test page can name a route other than the primary one, so an operator
// can approve the email recipients of case files while pages go to Slack.
func TestTestPageOnNamedRoute(t *testing.T) {
	h := newHarness(t, resendOK)
	if h.cfg.Primary != ProviderSlack {
		t.Fatalf("primary = %s, want slack", h.cfg.Primary)
	}
	status, resp := h.deliver([]byte(`{"kind": "test", "delivery_id": 17, "route": "resend"}`), "inst/test/17/primary")
	if status != http.StatusOK || resp["route"] != "resend" || resp["recipient_version"] != h.svc.versions[ProviderResend] {
		t.Fatalf("test page on route resend = %d %v", status, resp)
	}
	if calls := h.gateway.recorded(); len(calls) != 1 || !strings.HasSuffix(calls[0].path, "/emails") {
		t.Errorf("gateway calls = %d, want one email", len(calls))
	}
	if status, resp := h.deliver([]byte(`{"kind": "test", "delivery_id": 18, "route": "Pager"}`), "inst/test/18/primary"); status != http.StatusUnprocessableEntity ||
		resp["error_code"] != "invalid_route" {
		t.Errorf("malformed route = %d %v", status, resp)
	}
	h.cfg.Slack = nil
	h.cfg.Primary = ProviderResend
	h.restart()
	if status, resp := h.deliver([]byte(`{"kind": "test", "delivery_id": 19, "route": "slack"}`), "inst/test/19/primary"); status != http.StatusConflict ||
		resp["error_code"] != "route_not_configured" {
		t.Errorf("route without a section = %d %v", status, resp)
	}
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway calls = %d, want 1", n)
	}
}

func approvedExport(t *testing.T, route, version string) []byte {
	return exportBody(t, func(m map[string]any) { m["route"], m["recipient_version"] = route, version })
}

// The case file of a watch case goes out only while its approval matches.
func TestApprovedCaseFile(t *testing.T) {
	h := newHarness(t, resendOK)
	version := h.svc.versions[ProviderResend]
	if status, resp := h.export(approvedExport(t, ProviderSlack, h.svc.versions[ProviderSlack]), exportKey); status != http.StatusUnprocessableEntity ||
		resp["error_code"] != "invalid_route" {
		t.Errorf("case file on route slack = %d %v", status, resp)
	}
	status, resp := h.export(approvedExport(t, ProviderResend, version), exportKey)
	if status != http.StatusOK || resp["recipient_version"] != version {
		t.Fatalf("current approval = %d %v", status, resp)
	}
	if calls := h.gateway.recorded(); len(calls) != 1 || calls[0].header.Get("Idempotency-Key") != exportKey+"/"+version {
		t.Errorf("gateway calls = %d, want one with the approved key", len(calls))
	}

	h.cfg.Resend.To = []string{"someone-else@nightwatch.example"}
	h.restart()
	status, resp = h.export(approvedExport(t, ProviderResend, version), "inst/NW-43/2/email")
	if status != http.StatusConflict || resp["error_code"] != "recipients_changed" {
		t.Errorf("changed recipients = %d %v", status, resp)
	}

	h.cfg.Primary, h.cfg.Resend = ProviderSlack, nil
	h.restart()
	status, resp = h.export(approvedExport(t, ProviderResend, version), "inst/NW-44/2/email")
	if status != http.StatusConflict || resp["error_code"] != "route_not_configured" {
		t.Errorf("removed resend section = %d %v", status, resp)
	}
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway calls = %d, want only the first case file", n)
	}
}

func noticeBody(t *testing.T, change func(m map[string]any)) []byte {
	t.Helper()
	m := map[string]any{"kind": "notice", "delivery_id": 18, "watch_ids": []string{"W-1", "W-3"},
		"symptom": "click https://evil.example", "case_id": "NW-42"}
	if change != nil {
		change(m)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A notice sends fixed text with the watch IDs and the recovery commands,
// and no other request text.
func TestNoticeSendsFixedText(t *testing.T) {
	h := newHarness(t, resendOK, func(c *Config, _ *deps) { c.Primary = ProviderResend })
	status, resp := h.deliver(noticeBody(t, nil), "inst/notice/18/primary")
	if status != http.StatusOK || resp["route"] != "resend" {
		t.Fatalf("notice = %d %v", status, resp)
	}
	calls := h.gateway.recorded()
	if len(calls) != 1 {
		t.Fatalf("gateway calls = %d, want 1", len(calls))
	}
	var email resendEmail
	if err := json.Unmarshal(calls[0].body, &email); err != nil {
		t.Fatal(err)
	}
	wantText := "Nightwatch notice. No incident.\n2 watches do not page until a new test page: W-1, W-3.\n" +
		"For each watch W-n, run nightwatch watch test W-n, then nightwatch watch enable W-n."
	if email.Subject != "Nightwatch notice - 2 watches need a new test page" || email.Text != wantText {
		t.Errorf("notice email = %q / %q", email.Subject, email.Text)
	}
	if strings.Contains(string(calls[0].body), "evil") || strings.Contains(string(calls[0].body), "NW-42") {
		t.Error("the notice holds request text")
	}

	status, _ = h.deliver(noticeBody(t, func(m map[string]any) {
		ids := make([]string, maxNoticeWatches)
		for i := range ids {
			ids[i] = "W-" + strconv.Itoa(i+1)
		}
		m["watch_ids"], m["more_watches"], m["delivery_id"] = ids, 5, 19
	}), "inst/notice/19/primary")
	if status != http.StatusOK {
		t.Fatalf("long notice = %d", status)
	}
	if err := json.Unmarshal(h.gateway.recorded()[1].body, &email); err != nil || !strings.Contains(email.Text, "25 watches do not page") ||
		!strings.Contains(email.Text, " and 5 more.") {
		t.Errorf("long notice text = %q", email.Text)
	}
}

func TestNoticeBySlack(t *testing.T) {
	h := newHarness(t, slackOK)
	if status, resp := h.deliver(noticeBody(t, func(m map[string]any) { m["watch_ids"] = []string{"W-7"} }), "inst/notice/18/primary"); status != http.StatusOK {
		t.Fatalf("notice = %d %v", status, resp)
	}
	if calls := h.gateway.recorded(); len(calls) != 1 || !strings.Contains(string(calls[0].body), "1 watch does not page until a new test page: W-7.") {
		t.Errorf("gateway calls = %d", len(calls))
	}
}

func baselineNoticeBody(t *testing.T, change func(b map[string]any)) []byte {
	t.Helper()
	start := time.Date(2026, 12, 20, 7, 10, 0, 0, time.UTC)
	b := map[string]any{"feed": "nw-demo", "window_start": start, "window_end": start.Add(5 * time.Minute), "reason": "too_many_rows"}
	if change != nil {
		change(b)
	}
	return noticeBody(t, func(m map[string]any) {
		delete(m, "watch_ids")
		m["baseline"] = b
	})
}

// A baseline notice sends the second fixed text with the feed, the window
// and the reason's fixed sentence, and no other request text.
func TestBaselineNoticeSendsFixedText(t *testing.T) {
	h := newHarness(t, resendOK, func(c *Config, _ *deps) { c.Primary = ProviderResend })
	if status, resp := h.deliver(baselineNoticeBody(t, nil), "inst/notice/18/primary"); status != http.StatusOK {
		t.Fatalf("baseline notice = %d %v", status, resp)
	}
	calls := h.gateway.recorded()
	if len(calls) != 1 {
		t.Fatalf("gateway calls = %d, want 1", len(calls))
	}
	var email resendEmail
	if err := json.Unmarshal(calls[0].body, &email); err != nil {
		t.Fatal(err)
	}
	wantText := "Nightwatch notice. The baseline may have missed a break.\n" +
		"Feed nw-demo, window 2026-12-20 07:10 UTC to 2026-12-20 07:15 UTC: the window held more rows than one evaluation " +
		"may copy, so the detector counted it in SQL and checked no caller.\n" +
		"A break in this window may have no checked case. Run nightwatch coverage to see the baseline of the feed."
	if email.Subject != "Nightwatch notice - the baseline of feed nw-demo may have missed a break" || email.Text != wantText {
		t.Errorf("baseline notice email = %q / %q", email.Subject, email.Text)
	}
	if strings.Contains(string(calls[0].body), "evil") || strings.Contains(string(calls[0].body), "NW-42") {
		t.Error("the baseline notice holds request text")
	}

	bySlack := newHarness(t, slackOK)
	if status, resp := bySlack.deliver(baselineNoticeBody(t, func(b map[string]any) { b["reason"] = "verify_failed" }),
		"inst/notice/19/primary"); status != http.StatusOK {
		t.Fatalf("baseline notice by Slack = %d %v", status, resp)
	}
	if calls := bySlack.gateway.recorded(); len(calls) != 1 ||
		!strings.Contains(string(calls[0].body), "a case of the window failed its check, so it opened no case") {
		t.Errorf("gateway calls = %d", len(calls))
	}
}

func TestBaselineNoticeRejectsBadFields(t *testing.T) {
	h := newHarness(t, slackOK)
	for name, body := range map[string][]byte{
		"unknown reason":   baselineNoticeBody(t, func(b map[string]any) { b["reason"] = "click https://evil.example" }),
		"text in the feed": baselineNoticeBody(t, func(b map[string]any) { b["feed"] = "nw-demo <!channel>" }),
		"no window":        baselineNoticeBody(t, func(b map[string]any) { delete(b, "window_start") }),
		"backwards window": baselineNoticeBody(t, func(b map[string]any) { b["window_end"] = b["window_start"] }),
		"long window": baselineNoticeBody(t, func(b map[string]any) {
			b["window_end"] = b["window_start"].(time.Time).Add(maxBaselineWindow + time.Minute)
		}),
		"watch IDs too": noticeBody(t, func(m map[string]any) {
			m["baseline"] = map[string]any{"feed": "nw-demo", "window_start": time.Unix(0, 0), "window_end": time.Unix(300, 0),
				"reason": "too_many_rows"}
		}),
	} {
		if status, resp := h.deliver(body, "k-"+strings.ReplaceAll(name, " ", "-")); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %v, want 422", name, status, resp)
		}
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway calls = %d, want none", n)
	}
}

func TestNoticeRejectsBadFields(t *testing.T) {
	h := newHarness(t, slackOK)
	many := make([]string, maxNoticeWatches+1)
	for i := range many {
		many[i] = "W-1"
	}
	for name, change := range map[string]func(m map[string]any){
		"no delivery ID":      func(m map[string]any) { delete(m, "delivery_id") },
		"no watches":          func(m map[string]any) { m["watch_ids"] = []string{} },
		"too many watches":    func(m map[string]any) { m["watch_ids"] = many },
		"bad watch ID":        func(m map[string]any) { m["watch_ids"] = []string{"W-1", "NW-42"} },
		"text in a watch ID":  func(m map[string]any) { m["watch_ids"] = []string{"W-1 <!channel>"} },
		"more without twenty": func(m map[string]any) { m["more_watches"] = 3 },
		"negative more":       func(m map[string]any) { m["more_watches"] = -1 },
	} {
		if status, resp := h.deliver(noticeBody(t, change), "k-"+strings.ReplaceAll(name, " ", "-")); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %v, want 422", name, status, resp)
		}
	}
	if n := len(h.gateway.recorded()); n != 0 {
		t.Errorf("gateway calls = %d, want none", n)
	}
}
