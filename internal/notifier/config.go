package notifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// The providers in receipts. slack and resend are also route names. A
// channel's route is its name, and its provider is http. Resend also sends
// the case file email.
const (
	ProviderSlack  = "slack"
	ProviderResend = "resend"
	ProviderHTTP   = "http"
	// ProviderArchive stands for the storage of the archive section. It
	// takes no pages.
	ProviderArchive = "archive"
)

// Config is the notifier configuration. It holds no secrets: the connector
// gateway adds every provider credential, and checking a request signature
// needs only the detector's public key.
type Config struct {
	ListenAddr string `json:"listen_addr"`
	// CaseLinkBase must equal the detector's notifier.case_link_base. Every
	// case_link must start with it.
	CaseLinkBase string `json:"case_link_base"`
	// Primary is the route of built-in alerts and notices: "slack",
	// "resend" or the name of a channel.
	Primary string `json:"primary"`
	// CopyTo is another route that also gets each alert of a built-in rule,
	// once the primary route took it. Nothing repeats a copy that fails.
	CopyTo string `json:"copy_to,omitempty"`
	// Questions lets the people in the Slack channel ask about a case in its
	// thread.
	Questions bool `json:"questions,omitempty"`
	// ProviderTimeout bounds one call through the gateway.
	ProviderTimeout Duration `json:"provider_timeout"`
	// StateDir holds the receipt and nonce files and the recipient key. It
	// must be on the Sprite's disk, which keeps it while the Sprite sleeps.
	StateDir    string      `json:"state_dir"`
	WakeSigning WakeSigning `json:"wake_signing"`
	// A nil provider section means the provider is not used. POST
	// /v1/export needs the resend section, even when pages go to Slack.
	Slack  *Slack  `json:"slack,omitempty"`
	Resend *Resend `json:"resend,omitempty"`
	// Channels are more routes by name. Each one posts JSON through a
	// connector.
	Channels map[string]Channel `json:"channels,omitempty"`
	// Archive is the storage that keeps a PDF of each case, or nil.
	Archive *Archive `json:"archive,omitempty"`
}

// WakeSigning holds the detector's public key, which checks request signatures.
type WakeSigning struct {
	KeyID string `json:"key_id"`
	// PublicKey is the standard base64 Ed25519 public key.
	PublicKey string `json:"public_key"`
}

// Slack posts pages to one channel through the Slack (Bot) connector.
type Slack struct {
	// Connector is the lookup name for `sprite-env connectors find`.
	Connector       string `json:"connector"`
	ChannelID       string `json:"channel_id"`
	PostMessagePath string `json:"post_message_path"`
}

// Resend emails pages and case files to a fixed recipient list through the
// Resend connector.
type Resend struct {
	Connector  string   `json:"connector"`
	From       string   `json:"from"`
	To         []string `json:"to"`
	EmailsPath string   `json:"emails_path"`
}

// Duration is a time.Duration written in JSON as a string such as "20s".
type Duration time.Duration

// UnmarshalJSON parses a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"20s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a string such as "20s".
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

const (
	// maxProviderTimeout stays below the gateway's 120-second limit.
	maxProviderTimeout = Duration(110 * time.Second)
	// maxRecipients is Resend's limit for one email.
	maxRecipients = 50
)

var (
	// connectorName follows the connector lookup rule: no leading '-', which
	// sprite-env would read as a flag, and only plain characters.
	connectorName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	slackChannelID = regexp.MustCompile(`^[CG][A-Z0-9]{8,20}$`)
	upstreamPath   = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)
)

// The defaults of the top-level settings.
const (
	defaultListenAddr      = "0.0.0.0:8080"
	defaultProviderTimeout = Duration(20 * time.Second)
	defaultStateDir        = "/home/sprite/nightwatch/state"
)

// withDefaults fills empty settings with their defaults. LoadConfig fills the
// top-level defaults before it decodes, so an explicit "0s" or "" in the
// file stays and fails validation.
func (c Config) withDefaults() Config {
	if c.ListenAddr == "" {
		c.ListenAddr = defaultListenAddr
	}
	if c.ProviderTimeout == 0 {
		c.ProviderTimeout = defaultProviderTimeout
	}
	if c.StateDir == "" {
		c.StateDir = defaultStateDir
	}
	return c.withSectionDefaults()
}

func (c Config) withSectionDefaults() Config {
	if c.Slack != nil {
		s := *c.Slack
		s.Connector = orDefault(s.Connector, "slack_bot")
		// The connector's base URL ends in /api already.
		s.PostMessagePath = orDefault(s.PostMessagePath, "/chat.postMessage")
		c.Slack = &s
	}
	if c.Resend != nil {
		r := *c.Resend
		r.Connector = orDefault(r.Connector, "resend")
		r.EmailsPath = orDefault(r.EmailsPath, "/emails")
		c.Resend = &r
	}
	c.Channels = channelDefaults(c.Channels)
	return c
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// LoadConfig reads the config file at path, fills defaults and validates the
// result. The error lists every problem found.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func parseConfig(data []byte) (Config, error) {
	cfg := Config{ListenAddr: defaultListenAddr, ProviderTimeout: defaultProviderTimeout, StateDir: defaultStateDir}
	if err := decodeStrict(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode: %w", err)
	}
	cfg = cfg.withSectionDefaults()
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decodeStrict decodes JSON and refuses a field that into does not have.
func decodeStrict(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

func (c Config) validate() error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}

	if c.ListenAddr == "" {
		add("listen_addr is required")
	}
	if err := checkBaseURL(c.CaseLinkBase); err != nil {
		add("case_link_base %v", err)
	}
	if c.ProviderTimeout <= 0 || c.ProviderTimeout > maxProviderTimeout {
		add("provider_timeout must be above 0s and at most %s", time.Duration(maxProviderTimeout))
	}
	if !filepath.IsAbs(c.StateDir) {
		add("state_dir must be an absolute path")
	}

	if err := wakesig.CheckKeyID(c.WakeSigning.KeyID); err != nil {
		add("wake_signing.key_id: %w", err)
	}
	if c.WakeSigning.PublicKey == "" {
		add("wake_signing.public_key is required")
	} else if _, err := wakesig.ParsePublicKey(c.WakeSigning.PublicKey); err != nil {
		add("wake_signing.public_key: %w", err)
	}

	switch c.Primary {
	case ProviderSlack:
		if c.Slack == nil {
			add("primary is slack, but the slack section is missing")
		}
	case ProviderResend:
		if c.Resend == nil {
			add("primary is resend, but the resend section is missing")
		}
	case "":
		add("primary is required: slack, resend or the name of a channel")
	default:
		if _, ok := c.Channels[c.Primary]; !ok {
			add("primary %q is unknown: use slack, resend or the name of a channel", c.Primary)
		}
	}
	checkChannels(add, c.Channels)
	checkCopyTo(add, c)
	checkQuestions(add, c)

	if s := c.Slack; s != nil {
		if !slackChannelID.MatchString(s.ChannelID) {
			add("slack.channel_id must be a channel ID such as C0123456789")
		}
		checkConnector(add, "slack", s.Connector)
		checkPath(add, "slack.post_message_path", s.PostMessagePath)
	}

	if r := c.Resend; r != nil {
		if _, err := mail.ParseAddress(r.From); err != nil {
			add("resend.from must be an email address: %v", err)
		}
		if len(r.To) == 0 || len(r.To) > maxRecipients {
			add("resend.to must list 1 to %d recipients", maxRecipients)
		}
		seen := map[string]bool{}
		for i, to := range r.To {
			a, err := mail.ParseAddress(to)
			switch {
			case err != nil:
				add("resend.to[%d] must be an email address: %v", i, err)
			case seen[strings.ToLower(a.Address)]:
				add("resend.to[%d] is a duplicate", i)
			default:
				seen[strings.ToLower(a.Address)] = true
			}
		}
		checkConnector(add, "resend", r.Connector)
		checkPath(add, "resend.emails_path", r.EmailsPath)
	}

	if c.Archive != nil {
		checkArchive(add, *c.Archive)
		if _, ok := c.Channels[ProviderArchive]; ok {
			add("channels: the name archive is reserved for the archive section")
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid config:\n%w", errors.Join(problems...))
	}
	return nil
}

func checkConnector(add func(string, ...any), section, name string) {
	if !connectorName.MatchString(name) {
		add("%s.connector must be 1 to 64 letters, digits and ._- that start with a letter or digit", section)
	}
}

// checkPath accepts an absolute path of plain segments, without a query, so a
// setting can never point the gateway call anywhere else.
func checkPath(add func(string, ...any), field, p string) {
	if !upstreamPath.MatchString(p) {
		add("%s must be an absolute path of letters, digits and ._~- such as /chat.postMessage", field)
		return
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "." || seg == ".." {
			add("%s must not contain . or .. segments", field)
			return
		}
	}
}

// checkBaseURL accepts an absolute http or https URL without credentials,
// query or fragment. A path is allowed.
func checkBaseURL(raw string) error {
	if raw == "" {
		return errors.New("is required")
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil, u.Scheme != "http" && u.Scheme != "https", u.Host == "":
		return errors.New("must be an absolute http or https URL")
	case u.User != nil:
		return errors.New("must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#"):
		return errors.New("must not contain a query or a fragment")
	}
	return nil
}

// Target says where route sends, one line for each fact, or nothing when
// the config does not have the route. For a channel it leaves out the body,
// which may name a person.
func (c Config) Target(route string) []string {
	switch {
	case route == ProviderSlack && c.Slack != nil:
		return []string{"Slack channel: " + c.Slack.ChannelID}
	case route == ProviderResend && c.Resend != nil:
		return []string{"From: " + c.Resend.From, "To:   " + strings.Join(c.Resend.To, ", ")}
	}
	if ch, ok := c.Channels[route]; ok {
		return []string{fmt.Sprintf("Channel %s: connector %s, path %s", route, ch.Connector, ch.Path)}
	}
	return nil
}

// The config holds no secrets, so String and GoString print it as JSON, the
// same format as the detector's config.

// String returns the config as JSON.
func (c Config) String() string { return asJSON(c) }

// GoString makes %#v print the same JSON as String.
func (c Config) GoString() string { return c.String() }

// String returns the settings as JSON.
func (w WakeSigning) String() string { return asJSON(w) }

// GoString makes %#v print the same JSON as String.
func (w WakeSigning) GoString() string { return w.String() }

// String returns the settings as JSON.
func (s Slack) String() string { return asJSON(s) }

// GoString makes %#v print the same JSON as String.
func (s Slack) GoString() string { return s.String() }

// String returns the settings as JSON.
func (r Resend) String() string { return asJSON(r) }

// GoString makes %#v print the same JSON as String.
func (r Resend) GoString() string { return r.String() }

func asJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("<config: %v>", err)
	}
	return string(b)
}
