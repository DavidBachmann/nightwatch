package config

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// Config is the detector configuration. Fields tagged `json:"-"` hold secrets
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
	Feeds            []Feed       `json:"feeds"`
	Baseline         FeedBaseline `json:"baseline,omitzero"`
	Baselines        []Baseline   `json:"baselines"`
	WatchHealth      WatchHealth  `json:"watch_health,omitzero"`
	Live             Live         `json:"live,omitzero"`
	Notifier         Notifier     `json:"notifier"`
	Investigator     Investigator `json:"investigator"`
	Evidence         Evidence     `json:"evidence"`
	Grant            Grant        `json:"grant"`
	Operator         Operator     `json:"operator"`
	WakeSigning      WakeSigning  `json:"wake_signing"`
	Tracing          Tracing      `json:"tracing"`
	Containment      Containment  `json:"containment,omitzero"`
}

// Source is an approved collector.
type Source struct {
	Name     string   `json:"name"`
	TokenEnv string   `json:"token_env"`
	Kinds    []string `json:"kinds"`
	Token    string   `json:"-"`
}

// Feed pairs the detector with one Fly app's live log stream. The collector
// subscribes to that app's logs only and applies the saved mapping, bound to
// the app, its environment and the confirmed routes. nightwatch pair-feed
// writes this entry after a preview, so the mapping file needs no edit.
type Feed struct {
	Name   string `json:"name"`
	FlyApp string `json:"fly_app"`
	// Environment is the app's environment, such as "production".
	Environment string `json:"environment"`
	// OrgSlug is the Fly organization. The stream takes it as the user.
	OrgSlug string `json:"org_slug"`
	// TokenEnv names the variable that holds the stream password: a
	// read-only token from fly tokens create readonly ORG.
	TokenEnv string `json:"token_env"`
	// MappingPath is the saved mapping of the app's logs, as nightwatch
	// investigate -save-mapping writes it.
	MappingPath string `json:"mapping_path"`
	// MappingSHA256 is the hex digest of the mapping file that pairing
	// previewed. When set, a changed file stops the config from loading.
	MappingSHA256 string `json:"mapping_sha256,omitempty"`
	// AllowedRoutes are the confirmed route templates. Empty takes the
	// mapping's allowed_routes.
	AllowedRoutes []string `json:"allowed_routes"`
	// DetectNewRoutes stores a completion on another valid route template,
	// marked as unapproved, so the baseline can see a new operation. It is
	// off by default: such a completion is then counted as excluded and
	// never stored.
	DetectNewRoutes bool `json:"detect_new_routes,omitempty"`
	// SignIn names the app's sign-in operation and its session refs. It
	// is empty for an app without one.
	SignIn FeedSignIn `json:"sign_in,omitzero"`
	// ServerURL is the stream's NATS server. It defaults to
	// feed.DefaultServer.
	ServerURL string `json:"server_url,omitempty"`
	Token     string `json:"-"`
	// Mapping is the mapping file as the owner approved it, before the
	// binding.
	Mapping observe.Mapping `json:"-"`
}

// FeedSignIn is a feed's "sign_in" section. Operation is the app's sign-in
// operation, such as "POST /auth/login", on one of the feed's routes. The
// baseline opens a case when the failed sign-ins of a window reach the
// surge rule of the baseline section: surge_factor times the median of the
// ordinary prior windows, and at least surge_floor. SessionPrefix is the
// start of the session refs that the app logs as credential_ref after a
// sign-in, such as "sess-". Every sign-in issues a new one, so the
// baseline leaves those requests out: a session never counts as a new
// caller. Each part is optional.
type FeedSignIn struct {
	Operation     string `json:"operation,omitempty"`
	SessionPrefix string `json:"session_prefix,omitempty"`
}

// NamesAccounts reports whether the feed's mapping reads tenant_ref from a
// field that the owner trusts. The detector reads that field as the account of
// a sign-in or a session request when it counts the effect of an account
// reset.
func (f Feed) NamesAccounts() bool {
	p := f.Mapping.Fields.TenantRef
	return p != "" && slices.Contains(f.Mapping.TrustedFields, p)
}

// signInRoute is the route template of the sign-in operation.
func (s FeedSignIn) signInRoute() string {
	_, route, _ := strings.Cut(s.Operation, " ")
	return route
}

// FeedBaseline is how the detector compares each paired feed with its own
// history, in the "baseline" section. After each closed window and the
// allowance for late lines, it compares the window with the windows one
// period, two periods and so on earlier, and opens a case for a break. It
// is not a Baseline, which fixes the normal activity of one credential.
type FeedBaseline struct {
	Window    Duration `json:"window"`
	Period    Duration `json:"period"`
	Allowance Duration `json:"allowance"`
	// A volume surge is at least SurgeFactor times the median of the
	// ordinary prior windows and at least SurgeFloor completions.
	SurgeFactor int `json:"surge_factor"`
	SurgeFloor  int `json:"surge_floor"`
	// A breadth change is at least BreadthFactor times the median distinct
	// records of the ordinary prior windows and at least BreadthFloor
	// distinct records, for one operation and credential.
	BreadthFactor int `json:"breadth_factor"`
	BreadthFloor  int `json:"breadth_floor"`
	// MaxRows bounds the stored completions that one evaluation copies,
	// over a window and its seven prior windows, so a busy feed never
	// exhausts the detector's memory. The detector counts a window over it in SQL
	// instead: it opens counted surge and new-operation cases, and
	// coverage shows the baseline as impaired.
	MaxRows int `json:"max_rows"`
}

// Defaults of the baseline section.
const (
	DefaultBaselineWindow    = Duration(10 * time.Minute)
	DefaultBaselinePeriod    = Duration(24 * time.Hour)
	DefaultBaselineAllowance = Duration(time.Minute)
	DefaultSurgeFactor       = 10
	DefaultSurgeFloor        = 500
	DefaultBreadthFactor     = 5
	DefaultBreadthFloor      = 50
	// DefaultBaselineMaxRows keeps one evaluation near 30 MB on a
	// detector Machine with 256 MB. One evaluation needs about 1.3 KB of
	// memory per row.
	DefaultBaselineMaxRows = 20_000
)

// OrDefaults returns b with each zero setting replaced by its default, for
// a config that did not come from Load.
func (b FeedBaseline) OrDefaults() FeedBaseline {
	if b.Window == 0 {
		b.Window = DefaultBaselineWindow
	}
	if b.Period == 0 {
		b.Period = DefaultBaselinePeriod
	}
	if b.SurgeFactor == 0 {
		b.SurgeFactor = DefaultSurgeFactor
	}
	if b.SurgeFloor == 0 {
		b.SurgeFloor = DefaultSurgeFloor
	}
	if b.BreadthFactor == 0 {
		b.BreadthFactor = DefaultBreadthFactor
	}
	if b.BreadthFloor == 0 {
		b.BreadthFloor = DefaultBreadthFloor
	}
	if b.MaxRows == 0 {
		b.MaxRows = DefaultBaselineMaxRows
	}
	return b
}

// Bounds of the baseline section.
const (
	maxBaselineAllowance = Duration(time.Hour)
	maxSurgeFactor       = 1000
	maxSurgeFloor        = 1_000_000_000
	minBaselineMaxRows   = 100
	// maxBaselineMaxRows keeps one evaluation near 65 MB.
	maxBaselineMaxRows = 50_000
)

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
	// TriageDeadline is how long the first page of a critical case waits
	// under the triage hold: the time a late signed receipt may take.
	// The detector's fixed rule drops the page when its own scheduler check
	// accounts for every request of the case before the final check, five
	// seconds before the deadline (less for a deadline under 40 seconds).
	// Otherwise the page goes out at the deadline.
	TriageDeadline Duration `json:"triage_deadline"`
	// TriageMode says whether the investigator works during the hold. In
	// both modes the fixed rule alone decides the held page, at the same
	// times, so a mode never changes whether or when a page goes out.
	// "agent", the default, runs the investigator during the hold, unless
	// the check at detection explains every request; the page carries its
	// checked finding. "rules_only" runs no Expert for a critical case. In
	// both modes the page of a case about one read goes out at once, and a
	// moderate case still gets its triage: the Guard, or the Expert with
	// the access recipe when the case has one read.
	TriageMode string `json:"triage_mode"`
	// ThreadProgress adds the progress messages of a case to its chat
	// thread: what the detector investigates and what the job receipts
	// explain. They stay in the thread. It is off by default, so the
	// thread starts with the paging decision.
	ThreadProgress bool `json:"thread_progress,omitempty"`
	// Sprite is the notifier Sprite's name, which the operator pages show
	// while a page goes out. It is optional.
	Sprite string `json:"sprite,omitempty"`
}

// The triage modes.
const (
	TriageModeAgent     = "agent"
	TriageModeRulesOnly = "rules_only"
)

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
	// Sprite is the investigator Sprite's name, which the operator pages
	// show while a job runs. It is optional.
	Sprite string `json:"sprite,omitempty"`
}

// Evidence is the private evidence service. The detector registers each signal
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

// Tracing exports the spans of each recorded job attempt to an
// OpenTelemetry collector over OTLP/HTTP. Export is off while Endpoint is
// empty.
type Tracing struct {
	// Endpoint is the OTLP/HTTP traces URL, such as
	// https://collector.example.com:4318/v1/traces. A URL without a path
	// gets /v1/traces.
	Endpoint string `json:"endpoint"`
	// HeadersEnv maps each extra request header, such as the header of a
	// collector's API key, to the environment variable that holds its
	// value.
	HeadersEnv map[string]string `json:"headers_env"`
	Headers    map[string]string `json:"-"`
	// ServiceName is the service.name resource attribute of every span.
	ServiceName string `json:"service_name"`
	// ModelProvider is the gen_ai.provider.name of model call spans. It
	// must match model.provider in the investigator config.
	ModelProvider string `json:"model_provider"`
}

// Enabled reports whether the detector exports spans.
func (t Tracing) Enabled() bool { return t.Endpoint != "" }

// Defaults of the tracing section.
const (
	DefaultTracingServiceName   = "nightwatch-detector"
	DefaultTracingModelProvider = "openrouter"
)

// tracingModelProviders are the investigator's model providers.
var tracingModelProviders = []string{"openrouter", "anthropic"}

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
	// maxTriageDeadline bounds how long a critical page may wait for a
	// checked answer.
	maxTriageDeadline = Duration(10 * time.Minute)
	// DefaultTriageDeadline is the triage deadline without a configured one.
	DefaultTriageDeadline = Duration(2 * time.Minute)
)

// minOperatorToken keeps a short, guessable operator token out of a config.
const minOperatorToken = 16

// Defaults that match the names in deploy/detector.example.json and the
// output of nightwatch keys generate.
const (
	DefaultEvidenceURL      = "http://nightwatch-evidence.internal:8080"
	DefaultEvidenceTokenEnv = "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN"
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

// String returns the feed as JSON without its token.
func (f Feed) String() string { return redactedJSON(f) }

// GoString makes %#v print the redacted JSON too.
func (f Feed) GoString() string { return f.String() }

// LogValue keeps the token out of logs.
func (f Feed) LogValue() slog.Value { return slog.StringValue(f.String()) }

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

// String returns the tracing settings as JSON without the header values.
func (t Tracing) String() string { return redactedJSON(t) }

// GoString makes %#v print the redacted JSON too.
func (t Tracing) GoString() string { return t.String() }

// LogValue keeps the header values out of logs.
func (t Tracing) LogValue() slog.Value { return slog.StringValue(t.String()) }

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
		Baseline: FeedBaseline{Window: DefaultBaselineWindow, Period: DefaultBaselinePeriod,
			Allowance: DefaultBaselineAllowance, SurgeFactor: DefaultSurgeFactor, SurgeFloor: DefaultSurgeFloor,
			BreadthFactor: DefaultBreadthFactor, BreadthFloor: DefaultBreadthFloor, MaxRows: DefaultBaselineMaxRows},
		WatchHealth: WatchHealth{}.OrDefaults(),
		Notifier: Notifier{
			Destination:    "primary",
			Timeout:        Duration(30 * time.Second),
			RetryBase:      Duration(2 * time.Second),
			RetryCap:       Duration(60 * time.Second),
			MaxAttempts:    10,
			TriageDeadline: DefaultTriageDeadline,
			TriageMode:     TriageModeAgent,
		},
		Investigator: Investigator{Deadline: maxDeadline},
		Evidence:     Evidence{URL: DefaultEvidenceURL, TokenEnv: DefaultEvidenceTokenEnv},
		Grant:        Grant{KeyEnv: DefaultGrantKeyEnv},
		Operator:     Operator{ListenAddr: DefaultOperatorAddr, TokenEnv: DefaultOperatorTokenEnv},
		Tracing:      Tracing{ServiceName: DefaultTracingServiceName, ModelProvider: DefaultTracingModelProvider},
		Containment:  Containment{Responder: Responder{Timeout: DefaultResponderTimeout}},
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
	var mappingProblems []error
	for i := range cfg.Feeds {
		f := &cfg.Feeds[i]
		if f.TokenEnv != "" {
			f.Token = getenv(f.TokenEnv)
		}
		if f.ServerURL == "" {
			f.ServerURL = feed.DefaultServer
		}
		if f.MappingPath == "" {
			continue
		}
		m, err := loadFeedMapping(*f)
		if err != nil {
			mappingProblems = append(mappingProblems, fmt.Errorf("feeds[%d]: %w", i, err))
			continue
		}
		f.Mapping = m
	}
	for _, secret := range []struct {
		env string
		dst *string
	}{
		{cfg.Notifier.TokenEnv, &cfg.Notifier.Token},
		{cfg.Investigator.TokenEnv, &cfg.Investigator.Token},
		{cfg.Evidence.TokenEnv, &cfg.Evidence.Token},
		{cfg.Operator.TokenEnv, &cfg.Operator.Token},
		{cfg.Containment.Responder.TokenEnv, &cfg.Containment.Responder.Token},
	} {
		if secret.env != "" {
			*secret.dst = getenv(secret.env)
		}
	}
	if cfg.Grant.KeyEnv != "" {
		cfg.Grant.Key = []byte(getenv(cfg.Grant.KeyEnv))
	}
	for name, env := range cfg.Tracing.HeadersEnv {
		if env == "" {
			continue
		}
		if cfg.Tracing.Headers == nil {
			cfg.Tracing.Headers = map[string]string{}
		}
		cfg.Tracing.Headers[name] = getenv(env)
	}

	problems := append(cfg.validate(), mappingProblems...)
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

	if len(c.Sources) == 0 && len(c.Feeds) == 0 {
		add("sources must list at least one source, or feeds at least one feed")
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

	problems = append(problems, c.feedProblems()...)
	problems = append(problems, c.Baseline.problems()...)
	problems = append(problems, c.WatchHealth.problems()...)
	problems = append(problems, c.liveProblems()...)
	problems = append(problems, c.containmentProblems()...)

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
	if n.TriageDeadline < Duration(time.Second) || n.TriageDeadline > maxTriageDeadline {
		add("notifier.triage_deadline must be between 1s and %s", time.Duration(maxTriageDeadline))
	}
	if n.TriageMode != TriageModeAgent && n.TriageMode != TriageModeRulesOnly {
		add("notifier.triage_mode must be %q or %q", TriageModeAgent, TriageModeRulesOnly)
	}
	if n.Sprite != "" && !spriteNamePattern.MatchString(n.Sprite) {
		add("notifier.sprite must be 1 to 63 lowercase letters, digits or '-', and start and end with a letter or digit")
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
	if inv.Sprite != "" && !spriteNamePattern.MatchString(inv.Sprite) {
		add("investigator.sprite must be 1 to 63 lowercase letters, digits or '-', and start and end with a letter or digit")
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

	if c.Tracing.Enabled() {
		problems = append(problems, c.tracingProblems()...)
	} else if len(c.Tracing.HeadersEnv) > 0 {
		add("tracing.headers_env needs tracing.endpoint")
	}
	return problems
}

var (
	// feedNamePattern keeps a feed name safe to store and to show.
	feedNamePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	environmentPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// sessionPrefixPattern keeps a session prefix short and plain.
	sessionPrefixPattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,14}-$`)
	// spriteNamePattern keeps a Sprite name safe to show.
	spriteNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// loadFeedMapping reads the feed's mapping file and checks that it binds to
// the feed's app, environment and routes. With a digest set, the file must
// be the one that pairing previewed.
func loadFeedMapping(f Feed) (observe.Mapping, error) {
	data, err := os.ReadFile(f.MappingPath)
	if err != nil {
		return observe.Mapping{}, fmt.Errorf("mapping_path: %w", err)
	}
	if f.MappingSHA256 != "" {
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != strings.ToLower(f.MappingSHA256) {
			return observe.Mapping{}, fmt.Errorf("the mapping in %s changed after pairing; run nightwatch pair-feed again", f.MappingPath)
		}
	}
	m, err := observe.ParseMapping(data)
	if err != nil {
		return observe.Mapping{}, fmt.Errorf("mapping_path: %w", err)
	}
	if f.DetectNewRoutes && m.Fields.RawURL != "" {
		return observe.Mapping{}, errors.New("detect_new_routes needs a mapping with a route template field; raw paths never become templates")
	}
	if feed.ValidFlyApp(f.FlyApp) && environmentPattern.MatchString(f.Environment) {
		bound, err := observe.Bind(m, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
		if err != nil {
			return observe.Mapping{}, err
		}
		// feedEntryProblems checks the route against the feed's own
		// allowed_routes.
		if op := f.SignIn.Operation; len(f.AllowedRoutes) == 0 && observe.ValidOperation(op) &&
			!slices.Contains(bound.AllowedRoutes, f.SignIn.signInRoute()) {
			return observe.Mapping{}, errors.New("sign_in.operation must use one of the mapping's allowed_routes")
		}
	}
	return m, nil
}

// CheckFeeds checks feed entries as nightwatch pair-feed writes them:
// names, apps, environments, organizations, variables, mapping paths and
// servers. It reads no secret and no file, so the mapping and the token
// may live only on the detector Machine.
func CheckFeeds(feeds []Feed) error { return errors.Join(feedEntryProblems(feeds)...) }

func feedEntryProblems(feeds []Feed) []error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	names, apps := map[string]bool{}, map[string]bool{}
	for i, f := range feeds {
		switch {
		case !feedNamePattern.MatchString(f.Name):
			add("feeds[%d].name must be 1 to 64 lowercase letters, digits, '-' or '_'", i)
		case names[f.Name]:
			add("feeds[%d].name %q is a duplicate", i, f.Name)
		}
		names[f.Name] = true
		switch {
		case !feed.ValidFlyApp(f.FlyApp):
			add("feeds[%d].fly_app must be a Fly app name: lowercase letters, digits and '-'", i)
		case apps[f.FlyApp]:
			add("feeds[%d].fly_app %q is paired twice, so its lines would count twice", i, f.FlyApp)
		}
		apps[f.FlyApp] = true
		if !environmentPattern.MatchString(f.Environment) {
			add("feeds[%d].environment is required, such as \"production\"", i)
		}
		if !feed.ValidFlyApp(f.OrgSlug) {
			add("feeds[%d].org_slug must be a Fly organization slug: lowercase letters, digits and '-'", i)
		}
		if f.TokenEnv == "" {
			add("feeds[%d].token_env is required", i)
		}
		if f.MappingPath == "" {
			add("feeds[%d].mapping_path is required", i)
		}
		switch op := f.SignIn.Operation; {
		case op == "":
		case !observe.ValidOperation(op):
			add("feeds[%d].sign_in.operation must be an upper-case method, one space and a route template, such as \"POST /auth/login\"", i)
		case len(f.AllowedRoutes) > 0 && !slices.Contains(f.AllowedRoutes, f.SignIn.signInRoute()):
			add("feeds[%d].sign_in.operation must use one of the feed's allowed_routes", i)
		}
		if p := f.SignIn.SessionPrefix; p != "" && !sessionPrefixPattern.MatchString(p) {
			add("feeds[%d].sign_in.session_prefix must be 2 to 16 lowercase letters and digits that start with a letter and end with '-', such as \"sess-\"", i)
		}
		server := f.ServerURL
		if server == "" {
			server = feed.DefaultServer
		}
		if _, err := feed.ParseServer(server); err != nil {
			add("feeds[%d].server_url %v", i, err)
		}
	}
	return problems
}

// feedProblems checks the feeds and their tokens. loadFeedMapping checks
// each mapping.
func (c Config) feedProblems() []error {
	problems := feedEntryProblems(c.Feeds)
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	for i, f := range c.Feeds {
		switch {
		case f.TokenEnv == "":
		case f.Token == "":
			add("feeds[%d]: environment variable %s is unset or empty", i, f.TokenEnv)
		case !singleLine(f.Token):
			add("feeds[%d]: environment variable %s must hold the token on one line", i, f.TokenEnv)
		case f.Token == c.Operator.Token:
			add("feeds[%d]: the token in %s is also the operator token; give the stream its own read-only token", i, f.TokenEnv)
		default:
			if other := c.componentSecret(f.Token); other != "" {
				add("feeds[%d]: the token in %s is also %s; give the stream its own read-only token", i, f.TokenEnv, other)
			}
		}
	}
	return problems
}

// problems checks the baseline section. The period must be a whole number
// of windows, so every prior window is a window that the evaluation also
// closes.
func (b FeedBaseline) problems() []error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	w, p := time.Duration(b.Window), time.Duration(b.Period)
	switch {
	case w < time.Minute || w%time.Second != 0:
		add("baseline.window must be whole seconds and at least 1m")
	case p < w || p > inquiry.MaxPeriod || p%w != 0:
		add("baseline.period must be a whole number of windows, from baseline.window to %s", inquiry.MaxPeriod)
	}
	if b.Allowance < 0 || b.Allowance > maxBaselineAllowance {
		add("baseline.allowance must be between 0s and %s", time.Duration(maxBaselineAllowance))
	}
	if b.SurgeFactor < 1 || b.SurgeFactor > maxSurgeFactor {
		add("baseline.surge_factor must be between 1 and %d", maxSurgeFactor)
	}
	if b.SurgeFloor < 1 || b.SurgeFloor > maxSurgeFloor {
		add("baseline.surge_floor must be between 1 and %d", maxSurgeFloor)
	}
	if b.BreadthFactor < 1 || b.BreadthFactor > maxSurgeFactor {
		add("baseline.breadth_factor must be between 1 and %d", maxSurgeFactor)
	}
	if b.BreadthFloor < 1 || b.BreadthFloor > maxSurgeFloor {
		add("baseline.breadth_floor must be between 1 and %d", maxSurgeFloor)
	}
	if b.MaxRows < minBaselineMaxRows || b.MaxRows > maxBaselineMaxRows {
		add("baseline.max_rows must be between %d and %d", minBaselineMaxRows, maxBaselineMaxRows)
	}
	return problems
}

// headerNamePattern is an HTTP field name: an RFC 9110 token.
var headerNamePattern = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// tracingProblems checks an enabled tracing section. Its messages name
// headers and variables, never a header value.
func (c Config) tracingProblems() []error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	t := c.Tracing
	if err := checkBaseURL(t.Endpoint); err != nil {
		add("tracing.endpoint %v", err)
	} else if u, _ := url.Parse(t.Endpoint); u.Scheme == "http" && len(t.HeadersEnv) > 0 && !privateHost(u.Hostname()) {
		add("tracing.endpoint must use https when tracing.headers_env is set, unless the host is loopback, .internal or .flycast")
	}
	seen := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(t.HeadersEnv)) {
		env, value := t.HeadersEnv[name], t.Headers[name]
		canonical := http.CanonicalHeaderKey(name)
		switch {
		case !headerNamePattern.MatchString(name):
			add("tracing.headers_env: %q is not a valid header name", name)
		case canonical == "Content-Type" || canonical == "Content-Encoding" || canonical == "Content-Length":
			add("tracing.headers_env: the exporter sets %s itself", canonical)
		case seen[canonical]:
			add("tracing.headers_env names %s twice", canonical)
		}
		seen[canonical] = true
		switch {
		case env == "":
			add("tracing.headers_env: header %s needs an environment variable", name)
		case value == "":
			add("tracing: environment variable %s is unset or empty", env)
		case !singleLine(value):
			add("tracing: environment variable %s must hold a header value on one line", env)
		case value == c.Operator.Token:
			add("tracing: the value in %s is also the operator token; a collector must not receive it", env)
		default:
			if other := c.secretHolding(value); other != "" {
				add("tracing: the value in %s is also %s; a collector must not receive it", env, other)
			}
		}
	}
	if strings.TrimSpace(t.ServiceName) == "" {
		add("tracing.service_name must not be empty")
	}
	if !slices.Contains(tracingModelProviders, t.ModelProvider) {
		add("tracing.model_provider must be openrouter or anthropic, as in the investigator config")
	}
	return problems
}

// privateHost reports whether traffic to host stays off the internet: a
// loopback host or a host on the Fly private network, which WireGuard
// encrypts.
func privateHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".flycast") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// singleLine reports whether s holds no control characters other than tab,
// as an HTTP header value must.
func singleLine(s string) bool {
	for _, b := range []byte(s) {
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return false
		}
	}
	return true
}

// secretHolding names the other secret that equals token, or returns "".
// An operator token that another component also holds would let that
// component read every case.
func (c Config) secretHolding(token string) string {
	if name := c.componentSecret(token); name != "" {
		return name
	}
	for _, f := range c.Feeds {
		if f.Token == token {
			return "the token of feed " + f.Name
		}
	}
	return ""
}

// componentSecret names the secret of a source or another component that
// equals token, or returns "". Two feeds may share one organization token.
func (c Config) componentSecret(token string) string {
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
