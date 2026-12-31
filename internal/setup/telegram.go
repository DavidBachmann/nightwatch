package setup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

const (
	telegramAPI       = "https://api.telegram.org"
	telegramChannel   = "telegram"
	telegramConnector = "nightwatch-telegram"
	// telegramPoll is how long Telegram holds one request for new messages.
	telegramPoll = 25 * time.Second
	telegramWait = 10 * time.Minute
)

var botToken = regexp.MustCompile(`^[0-9]{5,20}:[A-Za-z0-9_-]{30,100}$`)

// CustomConnection is a Custom API connector. Token is the credential, a
// secret.
type CustomConnection struct {
	Name         string
	BaseURL      string
	Token        string
	PathTemplate string
	Labels       []string
	Endpoints    []string
}

func (c CustomConnection) String() string   { return "Custom API connector " + c.Name }
func (c CustomConnection) GoString() string { return c.String() }

// SaveCustomConnection creates the connector. The API updates a connector
// of the same name in place.
func (c *SpritesClient) SaveCustomConnection(ctx context.Context, cc CustomConnection) error {
	body := map[string]any{
		"name": cc.Name, "base_api_url": cc.BaseURL, "access_token": cc.Token,
		"auth_method": "url_path", "auth_url_path_template": cc.PathTemplate,
		"access_policy": map[string]any{"sprite_labels": cc.Labels, "allowed_endpoints": cc.Endpoints},
	}
	return c.do(ctx, http.MethodPost, "/oauth/connections/custom_api", body, true, nil)
}

// AddTelegram connects a Telegram bot as a channel: it finds the chat, puts
// the bot's token into a Sprites connector, writes the channel to
// deploy/notifier.json and offers to run setup.
func AddTelegram(ctx context.Context, opts Options, group bool, deps Deps, out io.Writer) error {
	if err := checkRepo(opts.Repo); err != nil {
		return err
	}
	state, err := loadState(opts.Repo)
	if err != nil {
		return err
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	r := &run{opts: opts, deps: deps, out: out, p: deps.Prompter, state: state}
	doc, path, err := baseConfig(opts.Repo, "notifier", exampleOf("notifier"))
	if err != nil {
		return err
	}
	channels, ok := doc["channels"].(map[string]any)
	if !ok {
		if doc["channels"] != nil {
			return fmt.Errorf("%s: channels must be a JSON object", path)
		}
		channels = map[string]any{}
	}

	if r.spritesKey = deps.Getenv("SPRITES_TOKEN"); r.spritesKey == "" {
		r.say("Nightwatch keeps the bot's token in a Sprites connector. To create it, it needs a Sprites organization token")
		r.say("from the Sprites dashboard. It never stores or prints that token.")
		if r.spritesKey, err = r.p.Secret(ctx, "Sprites token"); err != nil {
			return err
		}
	}
	if err := r.connectSprites(ctx); err != nil {
		return err
	}
	if err := r.mayReplaceTelegram(ctx, channels); err != nil {
		return err
	}

	r.say("\n1. In Telegram, open https://t.me/BotFather and send /newbot. Choose a name. BotFather answers with a token.")
	bot, err := r.askBot(ctx)
	if err != nil {
		return err
	}
	chat, err := r.pairChat(ctx, bot, group)
	if err != nil {
		return err
	}
	if err := bot.call(ctx, "sendMessage", map[string]any{"chat_id": chat.ID, "text": "Nightwatch found this chat."}, nil); err != nil {
		return err
	}
	r.say("Found %s. The bot sent a first message there.", chat)

	primary := false
	if old, _ := doc["primary"].(string); old != telegramChannel {
		if primary, err = r.p.Confirm(ctx, fmt.Sprintf("\nSend every alert to Telegram instead of %s? With no, only a watch that you test on this channel uses it.",
			printable(old, false)), false); err != nil {
			return err
		}
	}

	err = r.sprites.SaveCustomConnection(ctx, CustomConnection{Name: telegramConnector, BaseURL: telegramAPI, Token: bot.token,
		PathTemplate: "/bot{token}", Labels: []string{LabelNotifier}, Endpoints: []string{"/sendMessage"}})
	if err != nil {
		return fmt.Errorf("create the connector %s: %w", telegramConnector, err)
	}
	r.say("The connector %s holds the token. Only the notifier Sprite may use it, and only to send messages.", telegramConnector)

	channels[telegramChannel] = map[string]any{
		"type": "http", "connector": telegramConnector, "path": "/sendMessage",
		"body":    map[string]any{"chat_id": chat.ID, "text": "{text}\n{link}"},
		"receipt": "/result/message_id", "ok": "/ok",
	}
	doc["channels"] = channels
	if primary {
		doc["primary"] = telegramChannel
	}
	if err := saveNotifier(opts.Repo, doc); err != nil {
		return err
	}
	r.say("The channel %s is in deploy/notifier.json.", telegramChannel)
	return r.installChannel(ctx)
}

// mayReplaceTelegram asks before the command replaces the token or the chat
// of an earlier run.
func (r *run) mayReplaceTelegram(ctx context.Context, channels map[string]any) error {
	_, exists := channels[telegramChannel]
	for _, c := range r.conns.Connections {
		if slices.Contains(c.Names, telegramConnector) {
			exists = true
		}
	}
	if !exists {
		return nil
	}
	ok, err := r.p.Confirm(ctx, "A Telegram channel or its connector exists already. Replace its bot and its chat?", false)
	if err == nil && !ok {
		err = ErrDeclined
	}
	return err
}

func (r *run) askBot(ctx context.Context) (*telegramBot, error) {
	for {
		token, err := r.p.Secret(ctx, "   Paste the token here")
		if err != nil {
			return nil, err
		}
		bot := &telegramBot{http: r.deps.HTTP, token: strings.TrimSpace(token)}
		if !botToken.MatchString(bot.token) {
			r.say("   That is not a bot token. It looks like 123456789:AAF..., with a colon in it.")
			continue
		}
		var me struct {
			Username string `json:"username"`
		}
		var refused *telegramError
		switch err := bot.call(ctx, "getMe", nil, &me); {
		case errors.As(err, &refused) && (refused.Code == http.StatusUnauthorized || refused.Code == http.StatusNotFound):
			r.say("   Telegram does not know this token. Copy it from BotFather again.")
			continue
		case err != nil:
			return nil, err
		}
		if !botName.MatchString(me.Username) {
			return nil, errors.New("no usable name for this bot in the answer of Telegram")
		}
		bot.name = me.Username
		return bot, nil
	}
}

var botName = regexp.MustCompile(`^[A-Za-z0-9_]{3,64}$`)

// pairChat waits for the one message that holds a random code, so nobody
// else who finds the bot can receive the alerts.
func (r *run) pairChat(ctx context.Context, bot *telegramBot, group bool) (telegramChat, error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return telegramChat{}, err
	}
	code := hex.EncodeToString(raw)
	kind, act := "start", "press Start"
	if group {
		kind, act = "startgroup", "choose the group"
	}
	r.say("\n2. Open this link on your phone or computer and %s:\n   https://t.me/%s?%s=%s", act, bot.name, kind, code)
	r.say("   Waiting for you. Press Ctrl-C to stop.")

	ctx, cancel := context.WithTimeout(ctx, telegramWait)
	defer cancel()
	for next := int64(0); ; {
		var updates []struct {
			ID      int64 `json:"update_id"`
			Message struct {
				Text string       `json:"text"`
				Chat telegramChat `json:"chat"`
			} `json:"message"`
		}
		err := bot.call(ctx, "getUpdates", map[string]any{"offset": next, "timeout": int(telegramPoll / time.Second),
			"allowed_updates": []string{"message"}}, &updates)
		var refused *telegramError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return telegramChat{}, fmt.Errorf("nobody opened the link within %s; run the command again", telegramWait)
		case errors.As(err, &refused) && refused.Code == http.StatusConflict:
			return telegramChat{}, errors.New("another program reads this bot's messages; make a new bot for Nightwatch with /newbot")
		case err != nil:
			return telegramChat{}, err
		}
		for _, u := range updates {
			next = u.ID + 1
			if f := strings.Fields(u.Message.Text); len(f) == 2 && f[1] == code && u.Message.Chat.ID != 0 {
				return u.Message.Chat, nil
			}
		}
	}
}

// installChannel offers a setup run with the answers of the last one.
func (r *run) installChannel(ctx context.Context) error {
	if r.state.Prefix == "" {
		r.say("\nNext: run nightwatch setup. It puts the channel on the notifier.")
		return nil
	}
	ok, err := r.p.Confirm(ctx, "\n3. Put the channel on the notifier now? This runs nightwatch setup with your last answers and deploys this checkout.", true)
	if err != nil {
		return err
	}
	if !ok {
		r.say("Next: run nightwatch setup. It puts the channel on the notifier.")
		return nil
	}
	opts, deps, getenv := r.opts, r.deps, r.deps.Getenv
	opts.Yes, deps.Prompter = true, Auto{}
	deps.Getenv = func(k string) string {
		if k == "SPRITES_TOKEN" {
			return r.spritesKey
		}
		return getenv(k)
	}
	if err := Run(ctx, opts, deps, r.out); err != nil {
		return err
	}
	r.say("\nTelegram is ready. To send the alerts of one watch there, test it on this channel and enable it:")
	r.say("    nightwatch watch test W-1 -route %s\n    nightwatch watch enable W-1", telegramChannel)
	return nil
}

func saveNotifier(repo string, doc map[string]any) error {
	raw, err := json.Marshal(doc["channels"])
	if err != nil {
		return err
	}
	if _, err := notifier.ParseChannels(raw); err != nil {
		return err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	return writePublic(filepath.Join(repo, "deploy", "notifier.json"), b.Bytes())
}

type telegramChat struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Title string `json:"title"`
	First string `json:"first_name"`
}

func (c telegramChat) String() string {
	if c.Type == "private" {
		return "your private chat with the bot"
	}
	return "the group " + printable(c.Title, false)
}

// telegramBot calls the Bot API. The token is part of every URL, so no
// error of a request may show its URL.
type telegramBot struct {
	http  *http.Client
	token string
	name  string
}

type telegramError struct {
	Method string
	Code   int
}

func (e *telegramError) Error() string {
	return fmt.Sprintf("call Telegram %s: refused with code %d", e.Method, e.Code)
}

func (b *telegramBot) call(ctx context.Context, method string, params, result any) error {
	ctx, cancel := context.WithTimeout(ctx, telegramPoll+15*time.Second)
	defer cancel()
	body, err := json.Marshal(params)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramAPI+"/bot"+b.token+"/"+method, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build the Telegram request %s", method)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.http.Do(req)
	if err != nil {
		var withURL *url.Error
		if errors.As(err, &withURL) {
			err = withURL.Err
		}
		return fmt.Errorf("call Telegram %s: %w", method, err)
	}
	defer resp.Body.Close()
	var answer struct {
		OK     bool            `json:"ok"`
		Code   int             `json:"error_code"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&answer); err != nil {
		return fmt.Errorf("call Telegram %s: HTTP %d without the expected JSON", method, resp.StatusCode)
	}
	if !answer.OK {
		if answer.Code == 0 {
			answer.Code = resp.StatusCode
		}
		return &telegramError{Method: method, Code: answer.Code}
	}
	if result != nil {
		if err := json.Unmarshal(answer.Result, result); err != nil {
			return fmt.Errorf("call Telegram %s: unexpected result", method)
		}
	}
	return nil
}
