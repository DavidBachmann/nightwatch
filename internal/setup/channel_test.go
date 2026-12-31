package setup

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

const phoneChannel = `{"phone": {"type": "http", "connector": "telegram-bot", "path": "/sendMessage",
	"body": {"chat_id": 12345678901234567890, "text": "{title}\n{text}"}, "receipt": "/result/message_id"}}`

// writeNotifier writes deploy/notifier.json: the example with changes. A
// null value deletes its key.
func writeNotifier(t *testing.T, repo, changes string) {
	t.Helper()
	doc, err := readConfig(filepath.Join(repo, "deploy", "notifier.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var change map[string]json.RawMessage
	if err := json.Unmarshal([]byte(changes), &change); err != nil {
		t.Fatal(err)
	}
	for k, v := range change {
		if doc[k] = v; string(v) == "null" {
			delete(doc, k)
		}
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "deploy", "notifier.json"), b)
}

func (s *fakeSprites) addCustom(id, name string, policy map[string]any) {
	s.addConn(id, "custom_api", policy)
	s.conns[len(s.conns)-1]["provider_account_name"] = name
}

func TestSetupWithAChannelAndNoEmail(t *testing.T) {
	h := newHarness(t)
	writeNotifier(t, h.repo, `{"resend": null, "primary": "phone", "channels": `+phoneChannel+`}`)
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.addCustom("conn_other", "other", labels("other-team"))
	h.api.onList = func(n int, s *fakeSprites) {
		if n == 4 {
			s.addCustom("conn_tg", "telegram-bot", map[string]any{"name_prefix": "nightwatch-notifier"})
		}
	}
	// The script holds no answer for an address, so a question about one
	// fails the test.
	p := &fakePrompter{t: t,
		answers: map[string]string{"App prefix": ""},
		confirm: map[string]bool{"Deploy the demo app": false, "Apply this plan?": true, "Switch it to the label": true, "Send the test page?": true},
	}
	out, err := h.run(context.Background(), Options{}, p)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"The notifier config has no resend section, so Nightwatch sends no case files.",
		"connector telegram-bot for nightwatch-notifier",
		"A Custom API connector needs exactly that name.",
		"the telegram-bot connection conn_tg admits only Sprites with the label nightwatch-notifier",
		"  Channel phone: connector telegram-bot, path /sendMessage",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"connector Resend", "12345678901234567890", "@"} {
		if strings.Contains(out, bad) {
			t.Errorf("output holds %q:\n%s", bad, out)
		}
	}
	if h.detector.sent != 1 {
		t.Errorf("test pages = %d, want 1", h.detector.sent)
	}

	b, err := os.ReadFile(configPath(h.repo, "detector"))
	if err != nil || !strings.Contains(string(b), `"export": ""`) {
		t.Errorf("detector config, %v:\n%s", err, b)
	}
	cfg, err := notifier.LoadConfig(configPath(h.repo, "notifier"))
	if err != nil || cfg.Primary != "phone" || cfg.Resend != nil || !strings.Contains(string(cfg.Channels["phone"].Body), "12345678901234567890") {
		t.Errorf("notifier config = %+v, %v", cfg, err)
	}

	out, err = h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil || !strings.Contains(out, "Everything exists. Nothing to change.") {
		t.Errorf("second run: %v\n%s", err, out)
	}
	if _, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{}); err == nil || !strings.Contains(err.Error(), "need a resend section") {
		t.Errorf("-email without a resend section: %v", err)
	}
}

// Setup keeps a channel beside Resend, and the case files stay on.
func TestSetupKeepsAChannelBesideResend(t *testing.T) {
	h := newHarness(t)
	writeNotifier(t, h.repo, `{"primary": "phone", "channels": `+phoneChannel+`}`)
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addCustom("conn_tg", "telegram-bot", labels(LabelNotifier))
	out, err := h.run(context.Background(), Options{Yes: true, TestEmail: true, Email: "ops@nightwatch.test"}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "exists  connector telegram-bot for nightwatch-notifier") || !strings.Contains(out, "Channel phone: connector") ||
		strings.Contains(out, "Check the inbox") {
		t.Errorf("output:\n%s", out)
	}
	cfg, err := notifier.LoadConfig(configPath(h.repo, "notifier"))
	if err != nil || cfg.Primary != "phone" || cfg.Resend == nil || cfg.Resend.To[0] != "ops@nightwatch.test" || len(cfg.Channels) != 1 {
		t.Errorf("notifier config = %+v, %v", cfg, err)
	}
	b, _ := os.ReadFile(configPath(h.repo, "detector"))
	if !strings.Contains(string(b), `"export": "email"`) {
		t.Errorf("detector config:\n%s", b)
	}
}

// When the API shows another name for the connector, the lookup inside the
// Sprite says which connection it is.
func TestSetupIdentifiesAChannelConnectorInTheSprite(t *testing.T) {
	h := newHarness(t)
	writeNotifier(t, h.repo, `{"resend": null, "primary": "phone", "channels": `+phoneChannel+`}`)
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.addConn("conn_tg", "custom_api", labels(LabelNotifier))
	h.fly.find["nightwatch-notifier"] = `{"query": "telegram-bot", "match": "connected", "next_step": "Call it.",
		"connector": {"provider": "custom_api", "gateway_base_url": "http://sprite.internal/v1/gateway/custom_api/conn_tg"}}`
	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if !strings.Contains(out, "the telegram-bot connection conn_tg admits only") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestBadNotifierConfigStopsSetupEarly(t *testing.T) {
	for changes, want := range map[string]string{
		`{"resend": null}`: "has no resend section",
		`{"resend": null, "primary": "pager", "channels": ` + phoneChannel + `}`:        `primary route "pager"`,
		`{"channels": {"phone": {"type": "http", "connector": "c", "path": "/a?b=c"}}}`: "channels.phone.path must be",
		`{"archive": {"type": "box", "folder_id": "0"}}`:                                "archive.folder_id must be",
		`{"archive": {"type": "http", "connector": "c"}}`:                               "archive.label must be",
	} {
		h := newHarness(t)
		writeNotifier(t, h.repo, changes)
		out, err := h.run(context.Background(), Options{Yes: true, Demo: new(false)}, Auto{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q\n%s", changes, err, want, out)
		}
		if n := len(h.fly.mutations()); n != 0 {
			t.Errorf("%s: setup made %d changes", changes, n)
		}
	}
}

func TestReceiptNamesTheChannel(t *testing.T) {
	tp := TestPage{DeliveryID: 7, Provider: "http", ProviderRef: "http-204", Route: "phone"}
	if got := tp.Receipt(); got != "the service of route phone accepted the test page (delivery 7, receipt http-204)" {
		t.Errorf("Receipt() = %q", got)
	}
}

func TestPendingTestPageShowsItsLastError(t *testing.T) {
	c := &TestPageClient{Base: "http://detector.test", Token: "t",
		HTTP: clientFor(hostTransport{"detector.test": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"delivery_id": 7, "status": "pending", "attempts": 2, "last_error": "notifier returned status 502, error code http_401"}`)
		})}),
		Sleep: func(context.Context, time.Duration) error { return context.DeadlineExceeded }}
	if _, err := c.Wait(context.Background(), 7, time.Minute); err == nil || !strings.HasSuffix(err.Error(), "after 2 attempts: notifier returned status 502, error code http_401") {
		t.Errorf("Wait() = %v", err)
	}
}
