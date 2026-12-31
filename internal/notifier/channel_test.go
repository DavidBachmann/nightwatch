package notifier

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

func telegram() Channel {
	return Channel{Type: "http", Connector: "telegram-bot", Path: "/sendMessage",
		Body:    json.RawMessage(`{"chat_id": "123456", "text": "{title}\n{text}\n{link}"}`),
		Receipt: "/result/message_id", OK: "/ok"}
}

// withChannel adds one channel under the name phone. Its connector answers
// at /v1/gateway/custom_api/conn_c.
func withChannel(c Channel) option {
	return func(cfg *Config, d *deps) {
		cfg.Channels = map[string]Channel{"phone": c}
		r := d.resolver.(*fakeResolver)
		base := strings.TrimSuffix(r.lookups["resend"].Connector.GatewayBaseURL, "/resend/conn_r/")
		r.lookups[c.Connector] = connected(base + "/custom_api/conn_c")
	}
}

func primaryPhone(cfg *Config, _ *deps) { cfg.Primary = "phone" }

// answer returns a gateway that gives every call the same answer.
func answer(status int, body string) func(int, gatewayCall, http.ResponseWriter) {
	return func(_ int, _ gatewayCall, w http.ResponseWriter) {
		w.WriteHeader(status)
		io.WriteString(w, body)
	}
}

const telegramOK = `{"ok": true, "result": {"message_id": 123}}`

func testPage(id int, route string) []byte {
	return fmt.Appendf(nil, `{"kind": "test", "delivery_id": %d, "route": %q}`, id, route)
}

// The exact JSON form of these two inputs decides stored approvals. Another
// version here makes every enabled watch need a new test page.
func TestRecipientVersionsOfSlackAndResendStay(t *testing.T) {
	cfg := testConfig().withSectionDefaults()
	key := bytes.Repeat([]byte{7}, recipientKeySize)
	want := map[string]string{ProviderSlack: "fe789aeed51f99b21b649f9161eb2d35", ProviderResend: "ede3d64b51bc9e0950fa07464f8d2472"}
	if got := recipientVersions(cfg, key); !maps.Equal(got, want) {
		t.Errorf("versions = %v, want %v", got, want)
	}
	cfg.Channels = map[string]Channel{"phone": telegram()}
	got := recipientVersions(cfg, key)
	delete(got, "phone")
	if !maps.Equal(got, want) {
		t.Errorf("versions beside a channel = %v, want %v", got, want)
	}
}

func TestChannelRequestBody(t *testing.T) {
	const pageText = "Critical: analytics: 859 successful reads with one key in one minute. Usually 12. An investigation runs.\\nNW-42 - 2026-12-27 03:42 UTC"
	const title = "NW-42 Critical - analytics: 859 successful reads with one key in one minute. Usually 12. An investigation runs."
	const link = "https://nightwatch.example/cases/NW-42"
	discord := Channel{Type: "http", Connector: "discord-bot", Path: "/channels/42/messages",
		Body:    json.RawMessage(`{"content": "**{title}**\n{text}\nCase: {link}", "tts": false, "nonce": 12345678901234567890, "{title}": 1.50}`),
		Receipt: "/id"}
	for _, tc := range []struct {
		name            string
		channel         Channel
		answer          string
		path, page, ref string
		test            string
	}{
		{"telegram", telegram(), telegramOK, "/sendMessage",
			`{"chat_id":"123456","text":"` + title + `\n` + pageText + `\n` + link + `"}`, "123",
			`{"chat_id":"123456","text":"Nightwatch test page\nNightwatch test page. No incident.\nThe detector, the notifier and the provider delivered this message. Nothing needs your attention."}`},
		{"discord", discord, `{"id": "1190000000000000001"}`, "/channels/42/messages",
			`{"content":"**` + title + `**\n` + pageText + `\nCase: ` + link + `","nonce":12345678901234567890,"tts":false,"{title}":1.50}`, "1190000000000000001",
			`{"content":"**Nightwatch test page**\nNightwatch test page. No incident.\nThe detector, the notifier and the provider delivered this message. Nothing needs your attention.","nonce":12345678901234567890,"tts":false,"{title}":1.50}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, answer(http.StatusOK, tc.answer), withChannel(tc.channel), primaryPhone)
			status, resp := h.deliver(pageBody(t, nil), "inst/NW-42/1/primary")
			if status != http.StatusOK {
				t.Fatalf("page = %d %v", status, resp)
			}
			wantResponse(t, resp, map[string]any{"status": "accepted", "provider": "http", "provider_ref": tc.ref,
				"route": "phone", "recipient_version": h.svc.versions["phone"]})
			if status, resp := h.deliver(testPage(17, ""), "inst/test/17/primary"); status != http.StatusOK {
				t.Fatalf("test page = %d %v", status, resp)
			}
			calls := h.gateway.recorded()
			if len(calls) != 2 || calls[0].path != "/v1/gateway/custom_api/conn_c"+tc.path {
				t.Fatalf("gateway calls = %+v", calls)
			}
			if got := string(calls[0].body); got != tc.page {
				t.Errorf("page body = %s\nwant %s", got, tc.page)
			}
			if got := string(calls[1].body); got != tc.test {
				t.Errorf("test page body = %s\nwant %s", got, tc.test)
			}
			if ct := calls[0].header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("content type = %q", ct)
			}
			if h.logs.String() == "" || strings.Contains(h.logs.String(), "123456") {
				t.Error("the log is empty or holds the body")
			}
		})
	}
}

// Every message kind that has no case goes out through a primary channel.
func TestNoticesThroughPrimaryChannel(t *testing.T) {
	h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(telegram()), primaryPhone)
	version := h.svc.versions["phone"]
	for key, body := range map[string][]byte{
		"inst/notice/18/primary": []byte(`{"kind": "notice", "delivery_id": 18, "watch_ids": ["W-1"]}`),
		"inst/notice/19/primary": watchNoticeBody(t, "phone", version, nil),
	} {
		if status, resp := h.deliver(body, key); status != http.StatusOK || resp["route"] != "phone" {
			t.Errorf("%s = %d %v", key, status, resp)
		}
	}
	calls := h.gateway.recorded()
	if len(calls) != 2 {
		t.Fatalf("gateway calls = %d, want 2", len(calls))
	}
	for _, c := range calls {
		var body struct{ Text string }
		if err := json.Unmarshal(c.body, &body); err != nil || !strings.HasPrefix(body.Text, "Nightwatch notice - 1 watch needs") &&
			!strings.HasPrefix(body.Text, "Monitoring degraded - W-1\n") || strings.HasSuffix(body.Text, "\n") || strings.Contains(body.Text, "`") {
			t.Errorf("notice body = %s", c.body)
		}
	}
}

func TestChannelOutcome(t *testing.T) {
	plain := func(c *Channel) { c.Receipt, c.OK = "", "" }
	receiptOnly := func(c *Channel) { c.OK = "" }
	okOnly := func(c *Channel) { c.Receipt = "" }
	for _, tc := range []struct {
		name   string
		change func(*Channel)
		status int
		body   string
		// ref is the reference of an accepted message, and code the error
		// code of a failed one.
		ref, code string
		retryable bool
		// calls counts the provider calls of three attempts.
		calls int
	}{
		{"receipt number", nil, 200, telegramOK, "123", "", false, 1},
		{"no body", plain, 204, "", "http-204", "", false, 1},
		{"no pointer, text body", plain, 201, "created", "http-201", "", false, 1},
		{"ok without a receipt pointer", okOnly, 200, `{"ok": true}`, "http-200", "", false, 1},
		{"receipt in a list", func(c *Channel) { c.OK, c.Receipt = "", "/a~1b/0/id" }, 200, `{"a/b": [{"id": "m-1"}]}`, "m-1", "", false, 1},
		{"refused", nil, 200, `{"ok": false, "description": "chat not found"}`, "", "provider_refused", false, 3},
		{"rate limit", nil, 429, `{"ok": false}`, "", "http_429", true, 3},
		{"server error", nil, 502, "bad gateway", "", "http_502", true, 3},
		{"client error", nil, 400, `{"ok": false}`, "", "http_400", false, 3},
		{"redirect", nil, 302, "", "", "http_302", false, 3},
		// The service took these. Only one call may reach it.
		{"ok is missing", nil, 200, `{"result": {"message_id": 1}}`, "", "bad_provider_response", false, 1},
		{"ok is no boolean", nil, 200, `{"ok": "yes", "result": {"message_id": 1}}`, "", "bad_provider_response", false, 1},
		{"not JSON", nil, 200, "sent", "", "bad_provider_response", false, 1},
		{"receipt is missing", nil, 200, `{"ok": true}`, "", "bad_provider_receipt", false, 1},
		{"receipt is an object", receiptOnly, 200, `{"result": {"message_id": {}}}`, "", "bad_provider_receipt", false, 1},
		{"receipt is a fraction", receiptOnly, 200, `{"result": {"message_id": 1.5}}`, "", "bad_provider_receipt", false, 1},
		{"receipt with a space", receiptOnly, 200, `{"result": {"message_id": "a b"}}`, "", "bad_provider_receipt", false, 1},
		{"receipt but no body", receiptOnly, 204, "", "", "bad_provider_receipt", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := telegram()
			if tc.change != nil {
				tc.change(&c)
			}
			h := newHarness(t, answer(tc.status, tc.body), withChannel(c), primaryPhone)
			for i := range 3 {
				status, resp := h.deliver(testPage(17, ""), "inst/test/17/primary")
				if tc.code == "" {
					if status != http.StatusOK || resp["provider_ref"] != tc.ref || resp["provider"] != "http" {
						t.Errorf("attempt %d = %d %v, want receipt %s", i+1, status, resp, tc.ref)
					}
				} else if status != http.StatusBadGateway || resp["error_code"] != tc.code || resp["retryable"] != tc.retryable {
					t.Errorf("attempt %d = %d %v, want %s", i+1, status, resp, tc.code)
				}
				// The Sprite restarts between attempts.
				h.restart()
			}
			if n := len(h.gateway.recorded()); n != tc.calls {
				t.Errorf("three attempts made %d calls, want %d", n, tc.calls)
			}
			if strings.Contains(h.logs.String(), "chat not found") {
				t.Error("the log holds provider text")
			}
		})
	}
}

func TestChannelIdempotencyHeader(t *testing.T) {
	c := telegram()
	c.IdempotencyHeader = "X-Request-Id"
	h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(c))
	version := h.svc.versions["phone"]
	h.deliver(testPage(17, "phone"), "inst/test/17/primary")
	h.deliver(approvedPage(t, "phone", version), "inst/NW-42/1/primary")
	calls := h.gateway.recorded()
	if len(calls) != 2 || calls[0].header.Get("X-Request-Id") != "inst/test/17/primary" ||
		calls[1].header.Get("X-Request-Id") != "inst/NW-42/1/primary/"+version {
		t.Errorf("gateway calls = %+v", calls)
	}
}

func TestChannelHostileText(t *testing.T) {
	c := telegram()
	c.Body = json.RawMessage(`{"text": "{text}", "nested": [{"a": "{title}|{link}|{severity}|{case_id}"}]}`)
	h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(c), primaryPhone, func(cfg *Config, _ *deps) {
		cfg.CaseLinkBase = "https://nightwatch.example/@ops/cases"
	})
	const link = "https://nightwatch.example/@ops/cases/NW-42"
	symptom := `"}], "x": {link} {text} \n @everyone @here <@123> <!channel> `
	symptom += strings.Repeat("é", maxSymptomRunes-len(symptom))
	status, resp := h.deliver(pageBody(t, func(m map[string]any) { m["symptom"], m["case_link"] = symptom, link }), "k-1")
	if status != http.StatusOK {
		t.Fatalf("page = %d %v", status, resp)
	}
	var body struct {
		Text   string
		Nested []map[string]string
	}
	dec := json.NewDecoder(bytes.NewReader(h.gateway.recorded()[0].body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		t.Fatalf("the text changed the structure: %v", err)
	}
	for name, s := range map[string]string{"text": body.Text, "title": body.Nested[0]["a"]} {
		shown, _, _ := strings.Cut(s, "|")
		for _, bad := range []string{"@everyone", "@here", "<@", "<!", "@1"} {
			if strings.Contains(shown, bad) {
				t.Errorf("%s holds the mention %q", name, bad)
			}
		}
		if plain := strings.ReplaceAll(shown, "\u200b", ""); !strings.Contains(plain, symptom) {
			t.Errorf("%s = %q, want the symptom as written", name, plain)
		}
	}
	if !strings.HasSuffix(body.Nested[0]["a"], "|"+link+"|Critical|NW-42") {
		t.Errorf("fields = %q, want the link unchanged", body.Nested[0]["a"])
	}

	// The detector never sends an empty line in a symptom.
	if status, _ := h.deliver(pageBody(t, func(m map[string]any) { m["symptom"] = "a\n\nb" }), "k-2"); status != http.StatusUnprocessableEntity {
		t.Errorf("a symptom with a newline = %d, want 422", status)
	}
}

func TestChannelTextLimit(t *testing.T) {
	c := telegram()
	c.TextLimit = 60
	h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(c), primaryPhone)
	h.deliver(pageBody(t, nil), "k-1")
	var body struct{ Text string }
	if err := json.Unmarshal(h.gateway.recorded()[0].body, &body); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(body.Text, "\n")
	if text := strings.Join(lines[1:len(lines)-1], "\n"); len([]rune(text)) != 60 || !strings.HasSuffix(text, "…") {
		t.Errorf("text = %q, want 60 characters", text)
	}
	if lines[len(lines)-1] != "https://nightwatch.example/cases/NW-42" {
		t.Errorf("link = %q", lines[len(lines)-1])
	}
}

func TestFillDropsLinesWithoutValues(t *testing.T) {
	values := map[string]string{"title": "T", "text": "{link} {title}"}
	for in, want := range map[string]string{
		"{severity}":                      "",
		"[{severity}] {title}":            "[] T",
		"{title}\nSee {link}\nEnd {other": "T\nEnd {other",
		"{text}":                          "{link} {title}",
		"{{title}}":                       "{T}",
		"plain\n\nlines":                  "plain\n\nlines",
	} {
		if got := fill(in, values); got != want {
			t.Errorf("fill(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestChannelRecipientVersion(t *testing.T) {
	key := bytes.Repeat([]byte{7}, recipientKeySize)
	version := func(change func(*Channel)) string {
		c := telegram()
		if change != nil {
			change(&c)
		}
		cfg := testConfig()
		cfg.Channels = map[string]Channel{"phone": c}
		return recipientVersions(cfg.withSectionDefaults(), key)["phone"]
	}
	want := version(nil)
	if !validRecipientVersion(want) {
		t.Fatalf("version = %q", want)
	}
	for name, change := range map[string]func(*Channel){
		"text limit": func(c *Channel) { c.TextLimit = 20 },
		"spacing and key order": func(c *Channel) {
			c.Body = json.RawMessage(`{"text":"{title}\n{text}\n{link}","chat_id":"\u003123456"}`)
		},
	} {
		if version(change) != want {
			t.Errorf("%s changes the version", name)
		}
	}
	seen := map[string]string{want: "the original"}
	for name, change := range map[string]func(*Channel){
		"type":        func(c *Channel) { c.Type = "other" },
		"connector":   func(c *Channel) { c.Connector = "other" },
		"path":        func(c *Channel) { c.Path = "/other" },
		"body":        func(c *Channel) { c.Body = json.RawMessage(`{"chat_id": "999", "text": "{text}"}`) },
		"number body": func(c *Channel) { c.Body = json.RawMessage(`{"chat_id": 999, "text": "{text}"}`) },
		"receipt":     func(c *Channel) { c.Receipt = "/id" },
		"ok":          func(c *Channel) { c.OK = "" },
		"header":      func(c *Channel) { c.IdempotencyHeader = "Idempotency-Key" },
	} {
		v := version(change)
		if other, dup := seen[v]; dup {
			t.Errorf("%s gives the version of %s", name, other)
		}
		seen[v] = name
	}
}

// A page names the approval of a channel. A changed body or a removed
// channel stops it before any call.
func TestChannelApproval(t *testing.T) {
	h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(telegram()))
	old := h.svc.versions["phone"]
	refused := func(name, code string) {
		t.Helper()
		status, resp := h.deliver(approvedPage(t, "phone", old), "k-"+name)
		wantResponse(t, resp, map[string]any{"status": "rejected", "provider": "http", "route": "phone", "error_code": code})
		if status != http.StatusConflict {
			t.Errorf("%s: status = %d", name, status)
		}
	}
	if status, resp := h.deliver(approvedPage(t, "phone", old), "k-first"); status != http.StatusOK {
		t.Fatalf("page = %d %v", status, resp)
	}
	c := telegram()
	c.Body = json.RawMessage(`{"chat_id": "999", "text": "{text}"}`)
	h.cfg.Channels = map[string]Channel{"phone": c}
	h.restart()
	refused("changed", codeRecipientsChanged)
	h.cfg.Channels = nil
	h.restart()
	refused("removed", codeRouteNotConfigured)
	if status, resp := h.deliver(testPage(18, "phone"), "k-test"); status != http.StatusConflict || resp["error_code"] != codeRouteNotConfigured {
		t.Errorf("test page to a removed channel = %d %v", status, resp)
	}

	// The receipt of the removed channel still answers its key.
	status, resp := h.deliver(approvedPage(t, "phone", old), "k-first")
	if status != http.StatusOK || resp["route"] != "phone" || resp["provider_ref"] != "123" {
		t.Errorf("stored receipt = %d %v", status, resp)
	}
	if n := len(h.gateway.recorded()); n != 1 {
		t.Errorf("gateway calls = %d, want 1", n)
	}
}

func TestChannelsShareAConnector(t *testing.T) {
	h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(telegram()))
	other := telegram()
	other.Body = json.RawMessage(`{"chat_id": "777", "text": "{text}"}`)
	h.cfg.Channels = map[string]Channel{"phone": telegram(), "team": other}
	h.restart()
	for i, route := range []string{"phone", "team"} {
		if status, resp := h.deliver(testPage(20+i, route), "k-"+route); status != http.StatusOK || resp["route"] != route {
			t.Errorf("%s = %d %v", route, status, resp)
		}
	}
	h.resolver.set("telegram-bot", connector.Lookup{Match: connector.MatchRestricted})
	h.restart()
	if status, resp := h.deliver(testPage(30, "team"), "k-restricted"); status != http.StatusServiceUnavailable ||
		resp["error_code"] != "connector_not_connected" || resp["route"] != "team" {
		t.Errorf("restricted connector = %d %v", status, resp)
	}
}

func TestExportStaysOnResend(t *testing.T) {
	h := newHarness(t, answer(http.StatusOK, telegramOK), withChannel(telegram()), primaryPhone)
	h.clock.Advance(time.Second)
	status, resp := h.request(routeExport, approvedExport(t, "phone", h.svc.versions["phone"]), "k-1", h.signer)
	if status != http.StatusUnprocessableEntity || resp["error_code"] != "invalid_route" {
		t.Errorf("case file on a channel = %d %v", status, resp)
	}
}

func TestParseChannels(t *testing.T) {
	channel := func(change string) string {
		return `{"phone": {"type": "http", "connector": "c", "path": "/", "body": {"text": "{text}"}` + change + `}}`
	}
	got, err := ParseChannels([]byte(channel(`, "idempotency_header": "Idempotency-Key"`)))
	if err != nil || got["phone"].TextLimit != defaultTextLimit || got["phone"].Path != "/" {
		t.Fatalf("ParseChannels() = %+v, %v", got, err)
	}
	body := func(b string) string {
		return `{"phone": {"type": "http", "connector": "c", "path": "/", "body": ` + b + `}}`
	}
	for in, want := range map[string]string{
		`{"Phone": {}}`:  `the name "Phone" must be`,
		`{"slack": {}}`:  "the name slack is reserved",
		`{"resend": {}}`: "the name resend is reserved",
		`{"phone": {}}`:  `channels.phone.type must be "http"`,
		`{"phone": {"type": "http", "connector": "-x"}}`: "channels.phone.connector must be",
		channel(`, "headers": {}`):                       "unknown field",
		channel(`, "path": "/a?b=c"`):                    "channels.phone.path must be an absolute path",
		channel(`, "path": "/a/../b"`):                   "channels.phone.path must not contain",
		channel(`, "text_limit": 4001`):                  "text_limit must be 1 to 4000",
		channel(`, "text_limit": -1`):                    "text_limit must be 1 to 4000",
		channel(`, "receipt": "id"`):                     "receipt must be a JSON pointer",
		channel(`, "ok": "/a~2"`):                        "ok must be a JSON pointer",
		body(`null`):                                     "must be a JSON object",
		body(`["{text}"]`):                               "must be a JSON object",
		body(`{"a": "{symptom} {text}"}`):                "unknown placeholder {symptom}: use {title}",
		body(`{"a": "{text} {case-id}"}`):                "unknown placeholder {case-id}",
		body(`{"a": "{text} { link }"}`):                 "unknown placeholder { link }",
		body(`{"a": "{text} {Título}"}`):                 "unknown placeholder {Título}",
		body(`{"{text}": "x"}`):                          "must show {text} or {title}",
		body(`{"a": "{link}"}`):                          "must show {text} or {title}",
		body(`{"a": "{text}", "b": ` + strings.Repeat("[", 8) + strings.Repeat("]", 8) + `}`): "at most 8 levels deep",
		body(`{"a": "{text}` + strings.Repeat("x", maxChannelBody) + `"}`):                    "must be at most 8192 bytes",
	} {
		if _, err := ParseChannels([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseChannels(%.80s) = %v, want %q", in, err, want)
		}
	}
	for _, h := range []string{"Authorization", "cookie", "Host", "content-type", "Content-Length", "X-Api-Key", "Proxy-Authorization",
		"X-Auth-Token", "Transfer-Encoding", "Bad Header", "X-Forwarded-For", "Range", "X-HTTP-Method-Override", "Password"} {
		if _, err := ParseChannels([]byte(channel(`, "idempotency_header": "` + h + `"`))); err == nil {
			t.Errorf("idempotency_header %q passed", h)
		}
	}
}

func TestBracesAndHeadersThatPass(t *testing.T) {
	for _, h := range []string{"Idempotency-Key", "X-Idempotency-Key", "X-Request-ID", "Dedup-Id"} {
		c := `{"phone": {"type": "http", "connector": "c", "path": "/", "body": {"text": "{} {123} {:} {\"a\": 1} {{text}}"}, "idempotency_header": "` + h + `"}}`
		if _, err := ParseChannels([]byte(c)); err != nil {
			t.Errorf("header %s: %v", h, err)
		}
	}
	if got := fill("{123} {} {{text}}", map[string]string{"text": "T"}); got != "{123} {} {T}" {
		t.Errorf("fill() = %q", got)
	}
}

// A success whose body breaks off reached the service, so no attempt may
// repeat it. A failure that breaks off is retried.
func TestChannelAnswerThatBreaksOff(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		change func(*Channel)
		want   int
		code   any
		calls  int
	}{
		{"no pointers", 200, func(c *Channel) { c.Receipt, c.OK = "", "" }, http.StatusOK, nil, 1},
		{"receipt", 200, func(c *Channel) { c.OK = "" }, http.StatusBadGateway, "bad_provider_receipt", 1},
		{"ok", 200, func(*Channel) {}, http.StatusBadGateway, "bad_provider_response", 1},
		{"failure", 500, func(*Channel) {}, http.StatusBadGateway, "provider_response_cut", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := telegram()
			tc.change(&c)
			h := newHarness(t, func(_ int, _ gatewayCall, w http.ResponseWriter) {
				w.Header().Set("Content-Length", "500")
				w.WriteHeader(tc.status)
				io.WriteString(w, telegramOK)
			}, withChannel(c), primaryPhone)
			for range 2 {
				status, resp := h.deliver(testPage(17, ""), "k-1")
				if status != tc.want || resp["error_code"] != tc.code || (resp["taken"] == true) != (tc.calls == 1 && tc.code != nil) {
					t.Errorf("answer = %d %v", status, resp)
				}
			}
			if n := len(h.gateway.recorded()); n != tc.calls {
				t.Errorf("calls = %d, want %d", n, tc.calls)
			}
		})
	}
}

func TestPrimaryNamesAChannel(t *testing.T) {
	cfg := testConfig()
	cfg.Slack, cfg.Resend = nil, nil
	cfg.Primary = "phone"
	cfg.StateDir = t.TempDir()
	if err := cfg.withDefaults().validate(); err == nil || !strings.Contains(err.Error(), `primary "phone" is unknown`) {
		t.Errorf("validate() without the channel = %v", err)
	}
	cfg.Channels = map[string]Channel{"phone": telegram()}
	if err := cfg.withDefaults().validate(); err != nil {
		t.Errorf("validate() = %v", err)
	}
	if got := strings.Join(cfg.Target("phone"), "\n"); got != "Channel phone: connector telegram-bot, path /sendMessage" {
		t.Errorf("Target() = %q", got)
	}
}

// The files in the state directory hold a channel's failure and never its
// body.
func TestReceiptFileOfAChannel(t *testing.T) {
	h := newHarness(t, answer(http.StatusOK, `{"ok": true}`), withChannel(telegram()), primaryPhone)
	h.deliver(testPage(17, ""), "k-1")
	b, err := os.ReadFile(filepath.Join(h.cfg.StateDir, receiptFile))
	if err != nil || !contains(string(b), `"status":"failed"`, `"route":"phone"`, `"error_code":"bad_provider_receipt"`) || strings.Contains(string(b), "123456") {
		t.Errorf("receipt file = %s, %v", b, err)
	}
}
