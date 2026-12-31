package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

const testBotToken = "123456789:AAFtestTokenForTheFakeBotApi_0123456789"

// fakeTelegram is the Bot API for one bot. Its messages come from a stranger
// first, and then from the person who opened the link in the output.
type fakeTelegram struct {
	t       *testing.T
	out     *bytes.Buffer
	sent    []map[string]any
	polls   int
	offsets []float64
	// conflict makes another program the reader of the bot's messages.
	conflict bool
}

var pairLink = regexp.MustCompile(`https://t\.me/watch_test_bot\?(start|startgroup)=([0-9a-f]{24})\n`)

func (f *fakeTelegram) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	var body map[string]any
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &body)
	method, ok := strings.CutPrefix(r.URL.Path, "/bot"+testBotToken+"/")
	switch {
	case !ok:
		reply(401, map[string]any{"ok": false, "error_code": 401, "description": "Unauthorized"})
	case method == "getMe":
		reply(200, map[string]any{"ok": true, "result": map[string]any{"id": 1, "username": "watch_test_bot"}})
	case method == "getUpdates" && f.conflict:
		reply(409, map[string]any{"ok": false, "error_code": 409})
	case method == "getUpdates":
		f.polls++
		f.offsets = append(f.offsets, body["offset"].(float64))
		if f.polls == 1 {
			reply(200, map[string]any{"ok": true, "result": []any{
				update(7, 666, "private", "/start"), update(8, 666, "private", "/start 000000000000000000000000"),
				map[string]any{"update_id": 9}}})
			return
		}
		m := pairLink.FindStringSubmatch(f.out.String())
		if m == nil {
			f.t.Errorf("no link in the output:\n%s", f.out)
			reply(500, nil)
			return
		}
		if m[1] == "startgroup" {
			reply(200, map[string]any{"ok": true, "result": []any{update(10, -1001234567890, "supergroup", "/start@watch_test_bot "+m[2])}})
			return
		}
		reply(200, map[string]any{"ok": true, "result": []any{update(10, 4242, "private", "/start "+m[2])}})
	case method == "sendMessage":
		f.sent = append(f.sent, body)
		reply(200, map[string]any{"ok": true, "result": map[string]any{"message_id": 1}})
	default:
		f.t.Errorf("unexpected Telegram call %s", method)
		reply(404, nil)
	}
}

func update(id, chat int64, kind, text string) map[string]any {
	return map[string]any{"update_id": id, "message": map[string]any{"text": text,
		"chat": map[string]any{"id": chat, "type": kind, "title": "On call"}}}
}

// secretPrompter types one secret after the other.
type secretPrompter struct {
	*fakePrompter
	secrets []string
}

func (p *secretPrompter) Secret(_ context.Context, question string) (string, error) {
	if len(p.secrets) == 0 {
		return "", errors.New("no secret left for " + question)
	}
	s := p.secrets[0]
	p.secrets = p.secrets[1:]
	return s, nil
}

func (h *harness) addTelegram(group bool, confirm map[string]bool, secrets ...string) (string, *fakeTelegram, error) {
	var out bytes.Buffer
	tg := &fakeTelegram{t: h.t, out: &out}
	err := h.addTelegramWith(tg, group, confirm, secrets...)
	return out.String(), tg, err
}

func (h *harness) addTelegramWith(tg *fakeTelegram, group bool, confirm map[string]bool, secrets ...string) error {
	deps := h.deps(&secretPrompter{&fakePrompter{t: h.t, confirm: confirm}, secrets})
	deps.HTTP.Transport.(hostTransport)["api.telegram.org"] = tg
	return AddTelegram(context.Background(), Options{Repo: h.repo}, group, deps, tg.out)
}

func requireNoBotToken(t *testing.T, name, text string) {
	t.Helper()
	if _, secret, _ := strings.Cut(testBotToken, ":"); strings.Contains(text, secret) {
		t.Errorf("%s holds the bot's token:\n%s", name, text)
	}
}

// From the token to the notifier: on an installation that runs, the command
// needs the bot's token and the opened link, and nothing by hand.
func TestAddTelegramToAnInstallation(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	if out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	delete(h.env, "SPRITES_TOKEN")
	out, tg, err := h.addTelegram(false, map[string]bool{"Send every alert to Telegram": false, "Put the channel on the notifier now?": true},
		testSpritesToken, "not a token", strings.Replace(testBotToken, "AAF", "BBF", 1), testBotToken+"\n")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"That is not a bot token.", "Telegram does not know this token.", "Found your private chat with the bot.",
		"exists  connector nightwatch-telegram for nightwatch-notifier", "nightwatch watch test W-1 -route telegram"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	requireNoBotToken(t, "the output", out)
	if strings.Contains(out, testSpritesToken) {
		t.Error("the output holds the Sprites token")
	}
	// A stranger's message pairs nothing.
	if len(tg.sent) != 1 || tg.sent[0]["chat_id"] != float64(4242) || !slices.Equal(tg.offsets, []float64{0, 10}) {
		t.Errorf("sent %v after the offsets %v", tg.sent, tg.offsets)
	}
	policy, _ := json.Marshal(h.api.custom["access_policy"])
	if c := h.api.custom; c["access_token"] != testBotToken || c["auth_method"] != "url_path" || c["auth_url_path_template"] != "/bot{token}" ||
		c["base_api_url"] != "https://api.telegram.org" || c["name"] != "nightwatch-telegram" ||
		string(policy) != `{"allowed_endpoints":["/sendMessage"],"sprite_labels":["nightwatch-notifier"]}` {
		t.Errorf("connector with the policy %s", policy)
	}
	for _, path := range []string{filepath.Join(h.repo, "deploy", "notifier.json"), configPath(h.repo, "notifier"), statePath(h.repo)} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		requireNoBotToken(t, path, string(b))
	}
	cfg, err := notifier.LoadConfig(configPath(h.repo, "notifier"))
	if err != nil || cfg.Primary != "resend" || cfg.Resend == nil || !strings.Contains(string(cfg.Channels["telegram"].Body), "4242") {
		t.Errorf("notifier config = %+v, %v", cfg, err)
	}

	// A second run replaces nothing without a yes.
	h.api.custom = nil
	if out, _, err := h.addTelegram(false, map[string]bool{"Replace its bot and its chat?": false}, testSpritesToken); !errors.Is(err, ErrDeclined) || h.api.custom != nil {
		t.Errorf("second run: %v\n%s", err, out)
	}
}

// Before the first setup, the command prepares the channel for it.
func TestAddTelegramGroupBeforeSetup(t *testing.T) {
	h := newHarness(t)
	out, _, err := h.addTelegram(true, map[string]bool{"Send every alert to Telegram": true}, testBotToken)
	if err != nil || !strings.Contains(out, "Found the group On call.") || !strings.Contains(out, "Next: run nightwatch setup.") {
		t.Fatalf("%v\n%s", err, out)
	}
	doc, err := readConfig(filepath.Join(h.repo, "deploy", "notifier.json"))
	if err != nil || doc["primary"] != "telegram" || doc["resend"] == nil {
		t.Errorf("notifier.json = %v, %v", doc, err)
	}
	if b, _ := json.Marshal(doc["channels"]); !strings.Contains(string(b), `"chat_id":-1001234567890`) {
		t.Errorf("channels = %s", b)
	}
}

// Telegram takes the token in the URL, and a network error names its URL.
func TestTelegramErrorsHideTheToken(t *testing.T) {
	h := newHarness(t)
	bot := &telegramBot{http: clientFor(hostTransport{}), token: testBotToken}
	err := bot.call(context.Background(), "getMe", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "call Telegram getMe") {
		t.Fatalf("err = %v", err)
	}
	requireNoBotToken(t, "the error", err.Error())

	tg := &fakeTelegram{t: t, out: &bytes.Buffer{}, conflict: true}
	err = h.addTelegramWith(tg, false, nil, testBotToken)
	if err == nil || !strings.Contains(err.Error(), "another program reads this bot's messages") || h.api.custom != nil {
		t.Errorf("err = %v, connector %v", err, h.api.custom != nil)
	}
}
