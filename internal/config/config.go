package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// Config is the Watchman configuration. Fields tagged `json:"-"` hold secrets
// that Load reads from the environment.
type Config struct {
	ListenAddr   string `json:"listen_addr"`
	DatabasePath string `json:"database_path"`
	// CaseIDStart is the number of the first incident, as in NW-42.
	CaseIDStart      int          `json:"case_id_start"`
	Lateness         Duration     `json:"lateness"`
	EvaluateInterval Duration     `json:"evaluate_interval"`
	DeliverInterval  Duration     `json:"deliver_interval"`
	DispatchInterval Duration     `json:"dispatch_interval"`
	Sources          []Source     `json:"sources"`
	Baselines        []Baseline   `json:"baselines"`
	Notifier         Notifier     `json:"notifier"`
	Investigator     Investigator `json:"investigator"`
	Evidence         Evidence     `json:"evidence"`
	Grant            Grant        `json:"grant"`
	Operator         Operator     `json:"operator"`
	WakeSigning      WakeSigning  `json:"wake_signing"`
}

// Source is an approved collector.
type Source struct {
	Name     string   `json:"name"`
	TokenEnv string   `json:"token_env"`
	Kinds    []string `json:"kinds"`
	Token    string   `json:"-"`
}

// Baseline is the fixed normal activity of one monitored credential.
type Baseline struct {
	Service           string   `json:"service"`
	Environment       string   `json:"environment"`
	IntegrationRef    string   `json:"integration_ref"`
	CredentialRef     string   `json:"credential_ref"`
	ExpectedPerMinute int      `json:"expected_per_minute"`
	ExpectedRegions   []string `json:"expected_regions"`
}

// Key returns the credential this baseline describes.
func (b Baseline) Key() detect.CredentialKey {
	return detect.CredentialKey{
		Service:        b.Service,
		Environment:    b.Environment,
		IntegrationRef: b.IntegrationRef,
		CredentialRef:  b.CredentialRef,
	}
}

// Notifier configures the outbox's delivery target and its retry policy.
type Notifier struct {
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
	Token    string `json:"-"`
	// Destination names the delivery route in each delivery's logical key.
	Destination  string   `json:"destination"`
	CaseLinkBase string   `json:"case_link_base"`
	Timeout      Duration `json:"timeout"`
	RetryBase    Duration `json:"retry_base"`
	RetryCap     Duration `json:"retry_cap"`
	MaxAttempts  int      `json:"max_attempts"`
	// Export is "email" to email the case file of a resolved incident, or
	// empty for no export. The email needs the resend section of the
	// notifier config, even when pages go to Slack.
	Export string `json:"export"`
}

// ExportEmail is the only export destination the notifier offers: an email
// through Resend with the case file attached.
const ExportEmail = "email"

// Investigator is the investigator Sprite that runs each job.
type Investigator struct {
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
	Token    string `json:"-"`
	// Deadline bounds one job on the investigator.
	Deadline Duration `json:"deadline"`
}

// Evidence is the private evidence service. Watchman registers each signal
// there and fetches the evidence to check every report.
type Evidence struct {
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
	Token    string `json:"-"`
}

// Grant is the HMAC key for case grants. The evidence service holds the
// same key and reads it as raw bytes too.
type Grant struct {
	KeyEnv string `json:"key_env"`
	Key    []byte `json:"-"`
}

// Operator is the private listener for the operator API and the case pages.
type Operator struct {
	ListenAddr string `json:"listen_addr"`
	TokenEnv   string `json:"token_env"`
	Token      string `json:"-"`
}

// WakeSigning is the key that signs every request to a Sprite. The Sprites
// hold the matching public key under the same key ID.
type WakeSigning struct {
	KeyID string `json:"key_id"`
	// PrivateKeyEnv names the variable that holds the base64 Ed25519 seed.
	PrivateKeyEnv string             `json:"private_key_env"`
	PrivateKey    ed25519.PrivateKey `json:"-"`
}

// Duration is a time.Duration written in JSON as a string such as "10s".
type Duration time.Duration

// UnmarshalJSON parses a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"10s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// Upper bounds that keep a typo from producing a config that never pages.
const (
	maxLateness          = Duration(5 * time.Minute)
	maxExpectedPerMinute = 1_000_000
	maxRetryCap          = Duration(time.Hour)
	maxAttempts          = 100
	// maxDeadline is the longest job the investigator runs.
	maxDeadline = Duration(300 * time.Second)
)

// minOperatorToken keeps a short, guessable operator token out of a config.
const minOperatorToken = 16

// Defaults that match the names in deploy/watchman.example.json and the
// output of nightwatch keys generate.
const (
	DefaultEvidenceURL      = "http://nightwatch-evidence.internal:8080"
	DefaultEvidenceTokenEnv = "NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN"
	DefaultGrantKeyEnv      = "NIGHTWATCH_GRANT_KEY"
	DefaultOperatorAddr     = ":8081"
	DefaultOperatorTokenEnv = "NIGHTWATCH_OPERATOR_TOKEN"
)

// MarshalJSON writes the duration as a string such as "10s".
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// String returns the config as JSON. Secrets are left out, because their
// fields carry the json:"-" tag.
func (c Config) String() string { return redactedJSON(c) }

// GoString makes %#v print the redacted JSON too.
func (c Config) GoString() string { return c.String() }

// LogValue keeps secrets out of logs.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// String returns the source as JSON without its token.
func (s Source) String() string { return redactedJSON(s) }

// GoString makes %#v print the redacted JSON too.
func (s Source) GoString() string { return s.String() }

// LogValue keeps the token out of logs.
func (s Source) LogValue() slog.Value { return slog.StringValue(s.String()) }

// String returns the notifier settings as JSON without the token.
func (n Notifier) String() string { return redactedJSON(n) }

// GoString makes %#v print the redacted JSON too.
func (n Notifier) GoString() string { return n.String() }

// LogValue keeps the token out of logs.
func (n Notifier) LogValue() slog.Value { return slog.StringValue(n.String()) }

// String returns the signing settings as JSON without the private key.
func (w WakeSigning) String() string { return redactedJSON(w) }

// GoString makes %#v print the redacted JSON too.
func (w WakeSigning) GoString() string { return w.String() }

// LogValue keeps the private key out of logs.
func (w WakeSigning) LogValue() slog.Value { return slog.StringValue(w.String()) }

// String returns the investigator settings as JSON without the token.
func (i Investigator) String() string { return redactedJSON(i) }

// GoString makes %#v print the redacted JSON too.
func (i Investigator) GoString() string { return i.String() }

// LogValue keeps the token out of logs.
func (i Investigator) LogValue() slog.Value { return slog.StringValue(i.String()) }

// String returns the evidence settings as JSON without the token.
func (e Evidence) String() string { return redactedJSON(e) }

// GoString makes %#v print the redacted JSON too.
func (e Evidence) GoString() string { return e.String() }

// LogValue keeps the token out of logs.
func (e Evidence) LogValue() slog.Value { return slog.StringValue(e.String()) }

// String returns the grant settings as JSON without the key.
func (g Grant) String() string { return redactedJSON(g) }

// GoString makes %#v print the redacted JSON too.
func (g Grant) GoString() string { return g.String() }

// LogValue keeps the key out of logs.
func (g Grant) LogValue() slog.Value { return slog.StringValue(g.String()) }

// String returns the operator settings as JSON without the token.
func (o Operator) String() string { return redactedJSON(o) }

// GoString makes %#v print the redacted JSON too.
func (o Operator) GoString() string { return o.String() }

// LogValue keeps the token out of logs.
func (o Operator) LogValue() slog.Value { return slog.StringValue(o.String()) }

func redactedJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("<config: %v>", err)
	}
	return string(b)
}

func defaults() Config {
	return Config{
		ListenAddr:       ":8080",
		DatabasePath:     "nightwatch.db",
		CaseIDStart:      1,
		Lateness:         Duration(10 * time.Second),
		EvaluateInterval: Duration(time.Second),
		DeliverInterval:  Duration(time.Second),
		DispatchInterval: Duration(time.Second),
		Notifier: Notifier{
			Destination: "primary",
			Timeout:     Duration(30 * time.Second),
			RetryBase:   Duration(2 * time.Second),
			RetryCap:    Duration(60 * time.Second),
			MaxAttempts: 10,
		},
		Investigator: Investigator{Deadline: maxDeadline},
		Evidence:     Evidence{URL: DefaultEvidenceURL, TokenEnv: DefaultEvidenceTokenEnv},
		Grant:        Grant{KeyEnv: DefaultGrantKeyEnv},
		Operator:     Operator{ListenAddr: DefaultOperatorAddr, TokenEnv: DefaultOperatorTokenEnv},
	}
}

// Load reads the config file at path, reads secrets through getenv and
// validates the result. The error lists every problem found.
func Load(path string, getenv func(string) string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, err := parse(data, getenv)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func parse(data []byte, getenv func(string) string) (Config, error) {
	cfg := defaults()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode: %w", err)
	}

	for i := range cfg.Sources {
		if cfg.Sources[i].TokenEnv != "" {
			cfg.Sources[i].Token = getenv(cfg.Sources[i].TokenEnv)
		}
	}
	for _, secret := range []struct {
		env string
		dst *string
	}{
		{cfg.Notifier.TokenEnv, &cfg.Notifier.Token},
		{cfg.Investigator.TokenEnv, &cfg.Investigator.Token},
		{cfg.Evidence.TokenEnv, &cfg.Evidence.Token},
		{cfg.Operator.TokenEnv, &cfg.Operator.Token},
	} {
		if secret.env != "" {
			*secret.dst = getenv(secret.env)
		}
	}
	if cfg.Grant.KeyEnv != "" {
		cfg.Grant.Key = []byte(getenv(cfg.Grant.KeyEnv))
	}

	problems := cfg.validate()
	if key, err := readSigningKey(cfg.WakeSigning.PrivateKeyEnv, getenv); err != nil {
		problems = append(problems, err)
	} else {
		cfg.WakeSigning.PrivateKey = key
	}
	if len(problems) > 0 {
		return Config{}, fmt.Errorf("invalid config:\n%w", errors.Join(problems...))
	}
	return cfg, nil
}

func (c Config) validate() []error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}

	if c.ListenAddr == "" {
		add("listen_addr is required")
	}
	if c.DatabasePath == "" {
		add("database_path is required")
	}
	if c.CaseIDStart < 1 {
		add("case_id_start must be at least 1")
	}
	if c.Lateness < 0 || c.Lateness > maxLateness {
		add("lateness must be between 0s and %s", time.Duration(maxLateness))
	}
	if c.EvaluateInterval <= 0 {
		add("evaluate_interval must be positive")
	}
	if c.DeliverInterval <= 0 {
		add("deliver_interval must be positive")
	}
	if c.DispatchInterval <= 0 {
		add("dispatch_interval must be positive")
	}

	if len(c.Sources) == 0 {
		add("sources must list at least one source")
	}
	sourceNames := map[string]bool{}
	tokenOwners := map[string]string{}
	for i, s := range c.Sources {
		if s.Name == "" {
			add("sources[%d].name is required", i)
		} else if sourceNames[s.Name] {
			add("sources[%d].name %q is a duplicate", i, s.Name)
		}
		sourceNames[s.Name] = true

		switch {
		case s.TokenEnv == "":
			add("sources[%d].token_env is required", i)
		case s.Token == "":
			add("sources[%d]: environment variable %s is unset or empty", i, s.TokenEnv)
		case tokenOwners[s.Token] != "":
			add("sources[%d]: the token in %s is also used by source %q", i, s.TokenEnv, tokenOwners[s.Token])
		default:
			tokenOwners[s.Token] = s.Name
		}

		if len(s.Kinds) == 0 {
			add("sources[%d].kinds must list at least one kind", i)
		}
		for _, k := range s.Kinds {
			if !ingest.KnownKind(k) {
				add("sources[%d].kinds: unknown kind %q", i, k)
			}
		}
	}

	baselineKeys := map[detect.CredentialKey]bool{}
	for i, b := range c.Baselines {
		if b.Service == "" || b.Environment == "" || b.IntegrationRef == "" || b.CredentialRef == "" {
			add("baselines[%d] needs service, environment, integration_ref and credential_ref", i)
		}
		if baselineKeys[b.Key()] {
			add("baselines[%d] duplicates the baseline for %s/%s", i, b.IntegrationRef, b.CredentialRef)
		}
		baselineKeys[b.Key()] = true
		if b.ExpectedPerMinute < 0 || b.ExpectedPerMinute > maxExpectedPerMinute {
			add("baselines[%d].expected_per_minute must be between 0 and %d", i, maxExpectedPerMinute)
		}
	}

	n := c.Notifier
	if err := checkBaseURL(n.URL); err != nil {
		add("notifier.url %v", err)
	}
	switch {
	case n.TokenEnv == "":
		add("notifier.token_env is required")
	case n.Token == "":
		add("notifier: environment variable %s is unset or empty", n.TokenEnv)
	}
	if n.Destination == "" {
		add("notifier.destination is required")
	}
	if err := checkBaseURL(n.CaseLinkBase); err != nil {
		add("notifier.case_link_base %v", err)
	}
	if n.Timeout <= 0 {
		add("notifier.timeout must be positive")
	}
	if n.RetryBase <= 0 {
		add("notifier.retry_base must be positive")
	}
	if n.RetryCap < n.RetryBase || n.RetryCap > maxRetryCap {
		add("notifier.retry_cap must be between notifier.retry_base and %s", time.Duration(maxRetryCap))
	}
	if n.MaxAttempts < 1 || n.MaxAttempts > maxAttempts {
		add("notifier.max_attempts must be between 1 and %d", maxAttempts)
	}
	if n.Export != "" && n.Export != ExportEmail {
		add("notifier.export must be empty or %q", ExportEmail)
	}

	inv := c.Investigator
	if err := checkBaseURL(inv.URL); err != nil {
		add("investigator.url %v", err)
	}
	switch {
	case inv.TokenEnv == "":
		add("investigator.token_env is required")
	case inv.Token == "":
		add("investigator: environment variable %s is unset or empty", inv.TokenEnv)
	}
	if inv.Deadline <= 0 || inv.Deadline > maxDeadline {
		add("investigator.deadline must be between 1s and %s", time.Duration(maxDeadline))
	}

	if err := checkBaseURL(c.Evidence.URL); err != nil {
		add("evidence.url %v", err)
	}
	switch {
	case c.Evidence.TokenEnv == "":
		add("evidence.token_env is required")
	case c.Evidence.Token == "":
		add("evidence: environment variable %s is unset or empty", c.Evidence.TokenEnv)
	}

	switch {
	case c.Grant.KeyEnv == "":
		add("grant.key_env is required")
	case len(c.Grant.Key) == 0:
		add("grant: environment variable %s is unset or empty", c.Grant.KeyEnv)
	case len(c.Grant.Key) < grant.MinKeyBytes:
		add("grant: environment variable %s must hold at least %d bytes", c.Grant.KeyEnv, grant.MinKeyBytes)
	}

	op := c.Operator
	switch {
	case op.ListenAddr == "":
		add("operator.listen_addr is required")
	case op.ListenAddr == c.ListenAddr:
		add("operator.listen_addr must differ from listen_addr, so the case pages never share the intake listener")
	}
	switch {
	case op.TokenEnv == "":
		add("operator.token_env is required")
	case op.Token == "":
		add("operator: environment variable %s is unset or empty", op.TokenEnv)
	case len(op.Token) < minOperatorToken:
		add("operator: environment variable %s must hold at least %d characters", op.TokenEnv, minOperatorToken)
	default:
		if name := c.secretHolding(op.Token); name != "" {
			add("operator: the token in %s is also %s; give operators their own token", op.TokenEnv, name)
		}
	}

	if err := wakesig.CheckKeyID(c.WakeSigning.KeyID); err != nil {
		add("wake_signing.key_id: %w", err)
	}
	return problems
}

// secretHolding names the other secret that equals token, or returns "".
// An operator token that another component also holds would let that
// component read every case.
func (c Config) secretHolding(token string) string {
	for _, src := range c.Sources {
		if src.Token == token {
			return "the token of source " + src.Name
		}
	}
	switch token {
	case c.Evidence.Token:
		return "the evidence token"
	case string(c.Grant.Key):
		return "the grant key"
	case c.Notifier.Token:
		return "the notifier token"
	case c.Investigator.Token:
		return "the investigator token"
	}
	return ""
}

// readSigningKey reads and parses the signing key. Its errors name the
// variable and never the value.
func readSigningKey(env string, getenv func(string) string) (ed25519.PrivateKey, error) {
	if env == "" {
		return nil, errors.New("wake_signing.private_key_env is required")
	}
	raw := getenv(env)
	if raw == "" {
		return nil, fmt.Errorf("wake_signing: environment variable %s is unset or empty", env)
	}
	key, err := wakesig.ParsePrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("wake_signing: environment variable %s: %w", env, err)
	}
	return key, nil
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
