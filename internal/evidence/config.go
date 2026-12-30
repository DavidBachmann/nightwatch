package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// Config is the evidence service configuration. Fields tagged `json:"-"` hold
// secrets that LoadConfig reads from the environment variables the file
// names.
type Config struct {
	ListenAddr   string `json:"listen_addr"`
	DatabasePath string `json:"database_path"`
	// FixturesDir holds the demo's synthetic identities.json and
	// deployments.json. Without it, the identity and deployment tools
	// answer with the source_not_configured gap.
	FixturesDir    string          `json:"fixtures_dir"`
	Credentials    []Credential    `json:"credentials"`
	ReceiptSources []ReceiptSource `json:"receipt_sources"`
	// Scheduler is the job source: the scheduler that signs job receipts.
	// Without it, no job history is connected. match_jobs and the detector's
	// request check then answer job_source_not_connected, and the
	// scheduler routes refuse every post.
	Scheduler Scheduler `json:"scheduler"`
	// Installation names the Nightwatch installation that this service
	// serves. A gateway record or a job record links a request only when it
	// names this installation.
	Installation string `json:"installation"`
	// Gateway is the API gateway that reports the principal and the job of
	// each request. Without it, link_request and job_activity answer with
	// the source_not_configured gap.
	Gateway Gateway `json:"gateway"`
	// Changes is the issuer of signed change records: credential handovers
	// and checkpoints. Without it, ownership_history answers with the
	// source_not_configured gap.
	Changes Changes `json:"changes"`
	// HistoryWait is how long the service holds a repeated ownership_history
	// call while the history is incomplete. Zero turns the wait off.
	HistoryWait Duration `json:"history_wait"`

	// GrantCallBudget is how many tool calls one grant may make.
	GrantCallBudget int `json:"grant_call_budget"`
	// MaxGrantLifetime is the longest time a grant may have left before it
	// expires.
	MaxGrantLifetime Duration `json:"max_grant_lifetime"`

	DetectorTokenEnv string `json:"detector_token_env"`
	GrantKeyEnv      string `json:"grant_key_env"`
	DetectorToken    string `json:"-"`
	// GrantKey is the HMAC key for case grants, used as raw bytes.
	GrantKey string `json:"-"`
}

// Duration is a time.Duration written in JSON as a string such as "1h".
type Duration time.Duration

// UnmarshalJSON parses a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"1h\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Credential is the fixed baseline and the approved dataset scope of one
// monitored credential.
type Credential struct {
	CredentialRef     string   `json:"credential_ref"`
	ExpectedPerMinute int      `json:"expected_per_minute"`
	ExpectedRegions   []string `json:"expected_regions"`
	// DatasetScope is the scope a job receipt must name to account for this
	// credential's requests.
	DatasetScope string `json:"dataset_scope"`
}

// ReceiptSource is a collector that may post response receipts. With
// Sessions, it may also post the session records of one application.
type ReceiptSource struct {
	Name     string `json:"name"`
	TokenEnv string `json:"token_env"`
	Token    string `json:"-"`
	// Sessions binds the source to the sessions of one service in one
	// environment. A source without it may not post session records.
	Sessions *SessionScope `json:"sessions,omitempty"`
}

// SessionScope is the service and the environment whose sessions a source
// reports. A sign-in case of that service and environment reads the
// sessions of that source and of no other.
type SessionScope struct {
	Service     string `json:"service"`
	Environment string `json:"environment"`
}

// Scheduler is the trusted scheduler that posts signed job receipts.
type Scheduler struct {
	TokenEnv     string `json:"token_env"`
	PublicKeyEnv string `json:"public_key_env"`
	Token        string `json:"-"`
	// PublicKey is the base64 Ed25519 public key.
	PublicKey string `json:"-"`
}

// configured reports whether the config names a scheduler.
func (s Scheduler) configured() bool { return s.TokenEnv != "" || s.PublicKeyEnv != "" }

// Gateway is the API gateway that posts request records. It is independent
// of the workers whose requests it records.
type Gateway struct {
	TokenEnv string `json:"token_env"`
	Token    string `json:"-"`
}

// configured reports whether the config names a gateway.
func (g Gateway) configured() bool { return g.TokenEnv != "" }

// Changes is the issuer that posts signed change records. It has its own
// token and its own signing key, apart from the scheduler.
type Changes struct {
	TokenEnv     string `json:"token_env"`
	PublicKeyEnv string `json:"public_key_env"`
	Token        string `json:"-"`
	// PublicKey is the base64 Ed25519 public key.
	PublicKey string `json:"-"`
}

// configured reports whether the config names a change source.
func (c Changes) configured() bool { return c.TokenEnv != "" || c.PublicKeyEnv != "" }

// DefaultHistoryWait is the history wait without a configured one.
const DefaultHistoryWait = Duration(30 * time.Second)

func defaultConfig() Config {
	return Config{
		ListenAddr:       ":8080",
		HistoryWait:      DefaultHistoryWait,
		GrantCallBudget:  20,
		MaxGrantLifetime: Duration(time.Hour),
	}
}

// LoadConfig reads the config file at path, reads secrets from the
// environment and validates the result. The error lists every problem found.
func LoadConfig(path string) (Config, error) {
	return loadConfig(path, os.Getenv)
}

func loadConfig(path string, getenv func(string) string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, err := parseConfig(data, getenv)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func parseConfig(data []byte, getenv func(string) string) (Config, error) {
	cfg := defaultConfig()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode: %w", err)
	}

	read := func(name string) string {
		if name == "" {
			return ""
		}
		return getenv(name)
	}
	for i := range cfg.ReceiptSources {
		cfg.ReceiptSources[i].Token = read(cfg.ReceiptSources[i].TokenEnv)
	}
	cfg.Scheduler.Token = read(cfg.Scheduler.TokenEnv)
	cfg.Scheduler.PublicKey = read(cfg.Scheduler.PublicKeyEnv)
	cfg.Gateway.Token = read(cfg.Gateway.TokenEnv)
	cfg.Changes.Token = read(cfg.Changes.TokenEnv)
	cfg.Changes.PublicKey = read(cfg.Changes.PublicKeyEnv)
	cfg.DetectorToken = read(cfg.DetectorTokenEnv)
	cfg.GrantKey = read(cfg.GrantKeyEnv)

	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// validate checks the settings and the secrets. The messages name
// environment variables and never include a secret value.
func (c Config) validate() error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}

	if c.ListenAddr == "" {
		add("listen_addr is required")
	}
	switch {
	case c.DatabasePath == "":
		add("database_path is required")
	case strings.Contains(c.DatabasePath, "?"):
		add("database_path must not contain '?'")
	}
	if c.GrantCallBudget < 1 {
		add("grant_call_budget must be at least 1")
	}
	if c.MaxGrantLifetime <= 0 {
		add("max_grant_lifetime must be positive")
	}
	// The investigator's client gives an ownership_history call only
	// MaxHistoryWait more than any other call.
	if c.HistoryWait < 0 || c.HistoryWait > Duration(client.MaxHistoryWait) {
		add("history_wait must be between 0s and %s", client.MaxHistoryWait)
	}

	if len(c.Credentials) == 0 {
		add("credentials must list at least one credential")
	}
	seenCreds := map[string]bool{}
	for i, cr := range c.Credentials {
		if cr.CredentialRef == "" {
			add("credentials[%d].credential_ref is required", i)
		} else if seenCreds[cr.CredentialRef] {
			add("credentials[%d].credential_ref %q is a duplicate", i, cr.CredentialRef)
		}
		seenCreds[cr.CredentialRef] = true
		if cr.ExpectedPerMinute < 0 {
			add("credentials[%d].expected_per_minute must not be negative", i)
		}
		if cr.DatasetScope == "" {
			add("credentials[%d].dataset_scope is required", i)
		}
		for j, r := range cr.ExpectedRegions {
			if r == "" {
				add("credentials[%d].expected_regions[%d] is empty", i, j)
			}
		}
	}

	// Each token must map to exactly one caller.
	tokenOwners := map[string]string{}
	checkToken := func(field, env, token, owner string) {
		switch {
		case env == "":
			add("%s is required", field)
		case token == "":
			add("%s: environment variable %s is unset or empty", field, env)
		case tokenOwners[token] != "":
			add("%s: the token in %s is also used by %s", field, env, tokenOwners[token])
		default:
			tokenOwners[token] = owner
		}
	}

	if len(c.ReceiptSources) == 0 {
		add("receipt_sources must list at least one source")
	}
	sourceNames := map[string]bool{}
	sessionOwners := map[SessionScope]string{}
	for i, s := range c.ReceiptSources {
		if s.Name == "" {
			add("receipt_sources[%d].name is required", i)
		} else if sourceNames[s.Name] {
			add("receipt_sources[%d].name %q is a duplicate", i, s.Name)
		}
		sourceNames[s.Name] = true
		checkToken(fmt.Sprintf("receipt_sources[%d].token_env", i), s.TokenEnv, s.Token, fmt.Sprintf("receipt source %q", s.Name))
		if sc := s.Sessions; sc != nil {
			field := fmt.Sprintf("receipt_sources[%d].sessions", i)
			err := errors.Join(checkField("service", sc.Service, true), checkField("environment", sc.Environment, true))
			switch other, dup := sessionOwners[*sc]; {
			case err != nil:
				add("%s: %v", field, err)
			case dup:
				// One case must never read the sessions of two applications.
				add("%s: the sessions of service %q in environment %q already belong to %s", field, sc.Service, sc.Environment, other)
			default:
				sessionOwners[*sc] = fmt.Sprintf("receipt source %q", s.Name)
			}
		}
	}
	if c.Scheduler.configured() {
		checkToken("scheduler.token_env", c.Scheduler.TokenEnv, c.Scheduler.Token, "the scheduler")
	}
	checkToken("detector_token_env", c.DetectorTokenEnv, c.DetectorToken, "the detector")
	if c.Gateway.configured() {
		checkToken("gateway.token_env", c.Gateway.TokenEnv, c.Gateway.Token, "the gateway")
		if c.Installation == "" {
			add("installation is required with a gateway, so gateway and job records can name it")
		}
	}
	if c.Changes.configured() {
		checkToken("changes.token_env", c.Changes.TokenEnv, c.Changes.Token, "the change source")
		if c.Installation == "" {
			add("installation is required with a change source, so change records can name it")
		}
		switch {
		case c.Changes.PublicKeyEnv == "":
			add("changes.public_key_env is required")
		case c.Changes.PublicKey == "":
			add("changes.public_key_env: environment variable %s is unset or empty", c.Changes.PublicKeyEnv)
		default:
			key, err := receipt.ParsePublicKey(c.Changes.PublicKey)
			schedulerKey, _ := receipt.ParsePublicKey(c.Scheduler.PublicKey)
			if err != nil {
				add("changes.public_key_env: environment variable %s: %w", c.Changes.PublicKeyEnv, err)
			} else if key.Equal(schedulerKey) {
				// One key for both would let the scheduler sign handovers.
				add("changes.public_key_env: the key in %s is also the scheduler key", c.Changes.PublicKeyEnv)
			}
		}
	}
	if err := checkField("installation", c.Installation, false); err != nil {
		add("%v", err)
	}

	switch {
	case !c.Scheduler.configured():
	case c.Scheduler.PublicKeyEnv == "":
		add("scheduler.public_key_env is required")
	case c.Scheduler.PublicKey == "":
		add("scheduler.public_key_env: environment variable %s is unset or empty", c.Scheduler.PublicKeyEnv)
	default:
		if _, err := receipt.ParsePublicKey(c.Scheduler.PublicKey); err != nil {
			add("scheduler.public_key_env: environment variable %s: %w", c.Scheduler.PublicKeyEnv, err)
		}
	}

	switch {
	case c.GrantKeyEnv == "":
		add("grant_key_env is required")
	case c.GrantKey == "":
		add("grant_key_env: environment variable %s is unset or empty", c.GrantKeyEnv)
	case len(c.GrantKey) < grant.MinKeyBytes:
		add("grant_key_env: environment variable %s holds %d bytes, at least %d are required", c.GrantKeyEnv, len(c.GrantKey), grant.MinKeyBytes)
	case tokenOwners[c.GrantKey] != "":
		// A caller that knows the key can mint grants for any case.
		add("grant_key_env: the key in %s is also the bearer token of %s", c.GrantKeyEnv, tokenOwners[c.GrantKey])
	}

	if len(problems) > 0 {
		return fmt.Errorf("invalid config:\n%w", errors.Join(problems...))
	}
	return nil
}

// sessionSource returns the receipt source bound to the sessions of a
// service in an environment, and false when none is.
func (c Config) sessionSource(service, environment string) (ReceiptSource, bool) {
	for _, s := range c.ReceiptSources {
		if s.Sessions != nil && *s.Sessions == (SessionScope{Service: service, Environment: environment}) {
			return s, true
		}
	}
	return ReceiptSource{}, false
}

// sessionsAllowed reports whether the receipt source with the name may post
// session records.
func (c Config) sessionsAllowed(source string) bool {
	for _, s := range c.ReceiptSources {
		if s.Name == source {
			return s.Sessions != nil
		}
	}
	return false
}

func (c Config) credential(ref string) (Credential, bool) {
	for _, cr := range c.Credentials {
		if cr.CredentialRef == ref {
			return cr, true
		}
	}
	return Credential{}, false
}
