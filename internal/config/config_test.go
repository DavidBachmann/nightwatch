package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"testing"
	"time"
)

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

// signingSeed has distinctive bytes, so a test can spot them in output.
var signingSeed = func() []byte {
	b := make([]byte, ed25519.SeedSize)
	for i := range b {
		b[i] = byte(200 + i)
	}
	return b
}()

const (
	grantSecret    = "grant-secret-grant-secret-grant-secret"
	operatorSecret = "operator-secret-operator"
)

var demoEnv = env(map[string]string{
	"NIGHTWATCH_ACCESS_AUDIT_TOKEN":      "source-secret",
	"NIGHTWATCH_SPRITES_TOKEN":           "sprites-secret",
	"NIGHTWATCH_WAKE_SIGNING_KEY":        base64.StdEncoding.EncodeToString(signingSeed),
	"NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN": "evidence-secret",
	"NIGHTWATCH_GRANT_KEY":               grantSecret,
	"NIGHTWATCH_OPERATOR_TOKEN":          operatorSecret,
})

func TestLoadExample(t *testing.T) {
	cfg, err := Load("../../deploy/watchman.example.json", demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CaseIDStart != 42 {
		t.Errorf("CaseIDStart = %d, want 42", cfg.CaseIDStart)
	}
	if time.Duration(cfg.Lateness) != 10*time.Second {
		t.Errorf("Lateness = %v, want 10s", time.Duration(cfg.Lateness))
	}
	if got := cfg.Sources[0].Token; got != "source-secret" {
		t.Errorf("source token = %q, want it read from the environment", got)
	}
	if got := cfg.Notifier.Token; got != "sprites-secret" {
		t.Errorf("notifier token = %q, want it read from the environment", got)
	}
	if ws := cfg.WakeSigning; ws.KeyID != "watchman-1" || !bytes.Equal(ws.PrivateKey, ed25519.NewKeyFromSeed(signingSeed)) {
		t.Errorf("wake signing = key ID %q, key read: %v; want the key from the environment", ws.KeyID, ws.PrivateKey != nil)
	}
	b := cfg.Baselines[0]
	if b.IntegrationRef != "analytics-sync" || b.CredentialRef != "cred-17" || b.ExpectedPerMinute != 12 ||
		len(b.ExpectedRegions) != 1 || b.ExpectedRegions[0] != "fly-iad" {
		t.Errorf("baseline = %+v, want the demo baseline", b)
	}
	if inv := cfg.Investigator; inv.Token != "sprites-secret" || time.Duration(inv.Deadline) != 300*time.Second ||
		inv.Sprite != "nightwatch-investigator" || cfg.Notifier.Sprite != "nightwatch-notifier" {
		t.Errorf("investigator = token read: %v, deadline %v, Sprites %q and %q", inv.Token != "", time.Duration(inv.Deadline),
			inv.Sprite, cfg.Notifier.Sprite)
	}
	if cfg.Evidence.URL != "http://nightwatch-evidence.internal:8080" || cfg.Evidence.Token != "evidence-secret" {
		t.Errorf("evidence = %s, token read: %v", cfg.Evidence, cfg.Evidence.Token != "")
	}
	if string(cfg.Grant.Key) != grantSecret || cfg.Operator.Token != operatorSecret || cfg.Operator.ListenAddr != ":8081" {
		t.Errorf("grant and operator = %s %s, want the keys from the environment", cfg.Grant, cfg.Operator)
	}
	if cfg.Notifier.Export != ExportEmail {
		t.Errorf("notifier.export = %q, want email", cfg.Notifier.Export)
	}
}

const minimal = `{
	"sources": [{"name": "access-audit", "token_env": "NIGHTWATCH_ACCESS_AUDIT_TOKEN", "kinds": ["read.completed"]}],
	"notifier": {"url": "http://localhost:9000", "token_env": "NIGHTWATCH_SPRITES_TOKEN", "case_link_base": "http://localhost/cases"},
	"investigator": {"url": "http://localhost:9001", "token_env": "NIGHTWATCH_SPRITES_TOKEN"},
	"wake_signing": {"key_id": "watchman-1", "private_key_env": "NIGHTWATCH_WAKE_SIGNING_KEY"}
}`

func TestParseDefaults(t *testing.T) {
	cfg, err := parse([]byte(minimal), demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	n := cfg.Notifier
	if cfg.CaseIDStart != 1 || time.Duration(cfg.Lateness) != 10*time.Second || n.Destination != "primary" ||
		time.Duration(n.Timeout) != 30*time.Second || time.Duration(n.RetryBase) != 2*time.Second ||
		time.Duration(n.RetryCap) != 60*time.Second || n.MaxAttempts != 10 || n.Export != "" ||
		time.Duration(n.TriageDeadline) != 2*time.Minute || n.TriageMode != TriageModeAgent || n.ThreadProgress {
		t.Errorf("defaults not applied: %+v", cfg)
	}
	withProgress := strings.Replace(minimal, `"case_link_base"`, `"thread_progress": true, "case_link_base"`, 1)
	if cfg, err := parse([]byte(withProgress), demoEnv); err != nil || !cfg.Notifier.ThreadProgress {
		t.Errorf("notifier.thread_progress true = %+v, %v; want progress in the thread", cfg.Notifier, err)
	}
	if time.Duration(cfg.DispatchInterval) != time.Second || time.Duration(cfg.Investigator.Deadline) != 300*time.Second {
		t.Errorf("dispatch defaults not applied: %+v", cfg)
	}
	if e := cfg.Evidence; e.URL != DefaultEvidenceURL || e.TokenEnv != DefaultEvidenceTokenEnv || e.Token != "evidence-secret" {
		t.Errorf("evidence defaults not applied: %s", e)
	}
	if cfg.Grant.KeyEnv != DefaultGrantKeyEnv || string(cfg.Grant.Key) != grantSecret {
		t.Errorf("grant defaults not applied: %s", cfg.Grant)
	}
	if o := cfg.Operator; o.ListenAddr != DefaultOperatorAddr || o.TokenEnv != DefaultOperatorTokenEnv || o.Token != operatorSecret {
		t.Errorf("operator defaults not applied: %s", o)
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name   string
		config string
		env    func(string) string
		want   []string
	}{
		{
			name:   "unknown field",
			config: `{"lateness_seconds": 10}`,
			env:    demoEnv,
			want:   []string{"unknown field"},
		},
		{
			name:   "bad duration",
			config: `{"lateness": 10}`,
			env:    demoEnv,
			want:   []string{"duration must be a string"},
		},
		{
			name:   "missing secrets",
			config: minimal,
			env:    env(nil),
			want: []string{
				"environment variable NIGHTWATCH_ACCESS_AUDIT_TOKEN is unset",
				"notifier: environment variable NIGHTWATCH_SPRITES_TOKEN is unset",
				"investigator: environment variable NIGHTWATCH_SPRITES_TOKEN is unset",
				"evidence: environment variable NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN is unset",
				"grant: environment variable NIGHTWATCH_GRANT_KEY is unset",
				"operator: environment variable NIGHTWATCH_OPERATOR_TOKEN is unset",
				"environment variable NIGHTWATCH_WAKE_SIGNING_KEY is unset",
			},
		},
		{
			name:   "operator token shared with the evidence service",
			config: minimal,
			env: env(map[string]string{
				"NIGHTWATCH_ACCESS_AUDIT_TOKEN":      "source-secret",
				"NIGHTWATCH_SPRITES_TOKEN":           "sprites-secret",
				"NIGHTWATCH_WAKE_SIGNING_KEY":        base64.StdEncoding.EncodeToString(signingSeed),
				"NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN": "same-token-same-token",
				"NIGHTWATCH_GRANT_KEY":               grantSecret,
				"NIGHTWATCH_OPERATOR_TOKEN":          "same-token-same-token",
			}),
			want: []string{"operator: the token in NIGHTWATCH_OPERATOR_TOKEN is also the evidence token"},
		},
		{
			name: "dispatch and operator settings",
			config: `{
				"dispatch_interval": "0s",
				"sources": [{"name": "a", "token_env": "NIGHTWATCH_ACCESS_AUDIT_TOKEN", "kinds": ["heartbeat"]}],
				"notifier": {"url": "http://localhost:9000", "token_env": "NIGHTWATCH_SPRITES_TOKEN", "case_link_base": "http://localhost/cases",
					"export": "dropbox"},
				"investigator": {"url": "http://localhost:9001?x=1", "deadline": "301s"},
				"evidence": {"url": "", "token_env": ""},
				"grant": {"key_env": "SHORT_KEY"},
				"operator": {"listen_addr": ":8080", "token_env": "SHORT_TOKEN"},
				"wake_signing": {"key_id": "watchman-1", "private_key_env": "NIGHTWATCH_WAKE_SIGNING_KEY"}
			}`,
			env: env(map[string]string{
				"NIGHTWATCH_ACCESS_AUDIT_TOKEN": "a",
				"NIGHTWATCH_SPRITES_TOKEN":      "b",
				"NIGHTWATCH_WAKE_SIGNING_KEY":   base64.StdEncoding.EncodeToString(signingSeed),
				"SHORT_KEY":                     "same-token",
				"SHORT_TOKEN":                   "same-token",
			}),
			want: []string{
				"dispatch_interval must be positive",
				`notifier.export must be empty or "email"`,
				"investigator.url must not contain a query or a fragment",
				"investigator.token_env is required",
				"investigator.deadline must be between 1s and 5m0s",
				"evidence.url is required",
				"evidence.token_env is required",
				"grant: environment variable SHORT_KEY must hold at least 32 bytes",
				"operator.listen_addr must differ from listen_addr",
				"operator: environment variable SHORT_TOKEN must hold at least 16 characters",
			},
		},
		{
			name: "every problem is reported at once",
			config: `{
				"case_id_start": 0,
				"lateness": "-1s",
				"sources": [
					{"name": "a", "token_env": "T", "kinds": ["write.completed"]},
					{"name": "a", "token_env": "T", "kinds": []}
				],
				"baselines": [
					{"service": "s", "environment": "e", "integration_ref": "i", "credential_ref": "c", "expected_per_minute": -1},
					{"service": "s", "environment": "e", "integration_ref": "i", "credential_ref": "c"},
					{"integration_ref": "i"}
				],
				"notifier": {"url": "ftp://x", "retry_base": "5s", "retry_cap": "1s", "max_attempts": 0, "triage_deadline": "0s", "triage_mode": "model", "sprite": "Notifier_1"}
			}`,
			env: env(map[string]string{"T": "same-token"}),
			want: []string{
				"case_id_start must be at least 1",
				"lateness must be between 0s and 5m0s",
				`sources[0].kinds: unknown kind "write.completed"`,
				`sources[1].name "a" is a duplicate`,
				`sources[1]: the token in T is also used by source "a"`,
				"sources[1].kinds must list at least one kind",
				"baselines[0].expected_per_minute must be between 0 and 1000000",
				"baselines[1] duplicates the baseline",
				"baselines[2] needs service",
				"notifier.url must be an absolute http or https URL",
				"notifier.token_env is required",
				"notifier.case_link_base is required",
				"notifier.retry_cap must be between notifier.retry_base and 1h0m0s",
				"notifier.max_attempts must be between 1 and 100",
				"notifier.triage_deadline must be between 1s and 10m0s",
				`notifier.triage_mode must be "agent" or "rules_only"`,
				"notifier.sprite must be 1 to 63 lowercase letters, digits or '-', and start and end with a letter or digit",
				"wake_signing.key_id: wakesig: key ID must have 1 to 64 characters",
				"wake_signing.private_key_env is required",
			},
		},
		{
			name: "upper bounds",
			config: `{
				"lateness": "6m",
				"sources": [{"name": "a", "token_env": "NIGHTWATCH_ACCESS_AUDIT_TOKEN", "kinds": ["heartbeat"]}],
				"baselines": [{"service": "s", "environment": "e", "integration_ref": "i", "credential_ref": "c", "expected_per_minute": 1000001}],
				"notifier": {"url": "http://localhost:9000", "token_env": "NIGHTWATCH_SPRITES_TOKEN", "case_link_base": "http://localhost/cases",
					"retry_cap": "2h", "max_attempts": 101, "triage_deadline": "11m"}
			}`,
			env: demoEnv,
			want: []string{
				"lateness must be between 0s and 5m0s",
				"baselines[0].expected_per_minute must be between 0 and 1000000",
				"notifier.retry_cap must be between notifier.retry_base and 1h0m0s",
				"notifier.max_attempts must be between 1 and 100",
				"notifier.triage_deadline must be between 1s and 10m0s",
			},
		},
		{
			name:   "notifier URL with credentials",
			config: strings.Replace(minimal, "http://localhost:9000", "https://user:pass@notifier.example", 1),
			env:    demoEnv,
			want:   []string{"notifier.url must not contain credentials"},
		},
		{
			name:   "case link with a query",
			config: strings.Replace(minimal, "http://localhost/cases", "https://nightwatch.example/cases?token=x", 1),
			env:    demoEnv,
			want:   []string{"notifier.case_link_base must not contain a query or a fragment"},
		},
		{
			name:   "case link with a fragment",
			config: strings.Replace(minimal, "http://localhost/cases", "https://nightwatch.example/cases#x", 1),
			env:    demoEnv,
			want:   []string{"notifier.case_link_base must not contain a query or a fragment"},
		},
		{
			name:   "signing key that does not parse",
			config: strings.Replace(minimal, `"key_id": "watchman-1"`, `"key_id": "watchman 1"`, 1),
			env: env(map[string]string{
				"NIGHTWATCH_ACCESS_AUDIT_TOKEN": "a",
				"NIGHTWATCH_SPRITES_TOKEN":      "b",
				"NIGHTWATCH_WAKE_SIGNING_KEY":   "same-token",
			}),
			want: []string{
				"wake_signing.key_id: wakesig: key ID may hold only letters",
				"wake_signing: environment variable NIGHTWATCH_WAKE_SIGNING_KEY: wakesig: private key is not standard base64",
			},
		},
		{
			name:   "signing key of the wrong length",
			config: minimal,
			env: env(map[string]string{
				"NIGHTWATCH_ACCESS_AUDIT_TOKEN": "a",
				"NIGHTWATCH_SPRITES_TOKEN":      "b",
				"NIGHTWATCH_WAKE_SIGNING_KEY":   base64.StdEncoding.EncodeToString(signingSeed[:16]),
			}),
			want: []string{"private key has 16 bytes"},
		},
		{
			name:   "relative case link",
			config: strings.Replace(minimal, "http://localhost/cases", "/cases", 1),
			env:    demoEnv,
			want:   []string{"notifier.case_link_base must be an absolute http or https URL"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parse([]byte(tt.config), tt.env)
			if err == nil {
				t.Fatal("parse() succeeded, want an error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error does not mention %q:\n%v", w, err)
				}
			}
			if strings.Contains(err.Error(), "same-token") {
				t.Error("error message contains a secret")
			}
		})
	}
}

func TestStringAndLogValueHideSecrets(t *testing.T) {
	cfg, err := Load("../../deploy/watchman.example.json", demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	var logs strings.Builder
	log := slog.New(slog.NewTextHandler(&logs, nil))
	sections := []any{"config", cfg, "source", cfg.Sources[0], "notifier", cfg.Notifier, "wake_signing", cfg.WakeSigning,
		"investigator", cfg.Investigator, "evidence", cfg.Evidence, "grant", cfg.Grant, "operator", cfg.Operator}
	log.Info("config", sections...)
	json := slog.New(slog.NewJSONHandler(&logs, nil))
	json.Info("config", sections...)

	outputs := map[string]string{
		"String":       cfg.String(),
		"%v":           fmt.Sprintf("%v", cfg),
		"%+v":          fmt.Sprintf("%+v", cfg),
		"%v source":    fmt.Sprintf("%v", cfg.Sources[0]),
		"%+v notifier": fmt.Sprintf("%+v", cfg.Notifier),
		"%+v signing":  fmt.Sprintf("%+v", cfg.WakeSigning),
		"%#v":          fmt.Sprintf("%#v", cfg),
		"%#v source":   fmt.Sprintf("%#v", cfg.Sources[0]),
		"%#v notifier": fmt.Sprintf("%#v", cfg.Notifier),
		"%#v signing":  fmt.Sprintf("%#v", cfg.WakeSigning),
		"%#v grant":    fmt.Sprintf("%#v", cfg.Grant),
		"%+v grant":    fmt.Sprintf("%+v", cfg.Grant),
		"%#v operator": fmt.Sprintf("%#v", cfg.Operator),
		"%+v evidence": fmt.Sprintf("%+v", cfg.Evidence),
		"%+v inv":      fmt.Sprintf("%+v", cfg.Investigator),
		"slog":         logs.String(),
	}
	seedText := base64.StdEncoding.EncodeToString(signingSeed)
	for name, out := range outputs {
		if strings.Contains(out, "source-secret") || strings.Contains(out, "sprites-secret") ||
			strings.Contains(out, "evidence-secret") || strings.Contains(out, "grant-secret") ||
			strings.Contains(out, operatorSecret) || strings.Contains(out, "103 114 97") ||
			strings.Contains(out, seedText) || strings.Contains(out, "200 201 202") || strings.Contains(out, "c8c9ca") {
			t.Errorf("%s shows a secret: %s", name, out)
		}
	}
	if !strings.Contains(cfg.WakeSigning.String(), "NIGHTWATCH_WAKE_SIGNING_KEY") {
		t.Errorf("WakeSigning.String() lost the variable name: %s", cfg.WakeSigning)
	}
	if !strings.Contains(cfg.String(), `"lateness":"10s"`) || !strings.Contains(cfg.String(), "NIGHTWATCH_SPRITES_TOKEN") {
		t.Errorf("String() lost non-secret settings: %s", cfg.String())
	}
}

func TestOperatorTokenMustBeItsOwn(t *testing.T) {
	base := map[string]string{
		"NIGHTWATCH_ACCESS_AUDIT_TOKEN":      "source-secret-source-secret",
		"NIGHTWATCH_SPRITES_TOKEN":           "sprites-secret-sprites-secret",
		"NIGHTWATCH_WAKE_SIGNING_KEY":        base64.StdEncoding.EncodeToString(signingSeed),
		"NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN": "evidence-secret-evidence-secret",
		"NIGHTWATCH_GRANT_KEY":               grantSecret,
	}
	for name, shared := range map[string]string{
		"source token of access-audit": "NIGHTWATCH_ACCESS_AUDIT_TOKEN",
		"evidence token":               "NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN",
		"grant key":                    "NIGHTWATCH_GRANT_KEY",
		"investigator token":           "NIGHTWATCH_SPRITES_TOKEN",
	} {
		vars := maps.Clone(base)
		vars["NIGHTWATCH_OPERATOR_TOKEN"] = vars[shared]
		_, err := parse([]byte(minimal), env(vars))
		if err == nil || !strings.Contains(err.Error(), "NIGHTWATCH_OPERATOR_TOKEN is also") {
			t.Errorf("operator token equal to the %s: error = %v", name, err)
		}
	}
	base["NIGHTWATCH_OPERATOR_TOKEN"] = operatorSecret
	if _, err := parse([]byte(minimal), env(base)); err != nil {
		t.Errorf("own operator token: %v", err)
	}
}

// withTracing returns the minimal config with a tracing section.
func withTracing(section string) string {
	return strings.Replace(minimal, "{", `{"tracing": `+section+`,`, 1)
}

func tracingEnv(extra map[string]string) func(string) string {
	vars := map[string]string{
		"NIGHTWATCH_ACCESS_AUDIT_TOKEN":      "source-secret",
		"NIGHTWATCH_SPRITES_TOKEN":           "sprites-secret",
		"NIGHTWATCH_WAKE_SIGNING_KEY":        base64.StdEncoding.EncodeToString(signingSeed),
		"NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN": "evidence-secret",
		"NIGHTWATCH_GRANT_KEY":               grantSecret,
		"NIGHTWATCH_OPERATOR_TOKEN":          operatorSecret,
	}
	maps.Copy(vars, extra)
	return env(vars)
}

func TestTracingOffByDefault(t *testing.T) {
	cfg, err := parse([]byte(minimal), demoEnv)
	if err != nil {
		t.Fatal(err)
	}
	tr := cfg.Tracing
	if tr.Enabled() || tr.ServiceName != DefaultTracingServiceName || tr.ModelProvider != DefaultTracingModelProvider || tr.Headers != nil {
		t.Errorf("tracing = %s, want it off with the defaults", tr)
	}
	// A section without an endpoint leaves tracing off too.
	if cfg, err = parse([]byte(withTracing(`{"service_name": "watchman"}`)), demoEnv); err != nil || cfg.Tracing.Enabled() {
		t.Errorf("tracing without an endpoint = %s, %v; want it off", cfg.Tracing, err)
	}
}

func TestTracingConfig(t *testing.T) {
	key := map[string]string{"NIGHTWATCH_TRACING_KEY": "tracing-secret"}
	section := `{"endpoint": "https://collector.example.com:4318/v1/traces",
		"headers_env": {"X-Api-Key": "NIGHTWATCH_TRACING_KEY"}, "service_name": "watchman-prod", "model_provider": "anthropic"}`
	cfg, err := parse([]byte(withTracing(section)), tracingEnv(key))
	if err != nil {
		t.Fatal(err)
	}
	tr := cfg.Tracing
	if !tr.Enabled() || tr.Endpoint != "https://collector.example.com:4318/v1/traces" || tr.Headers["X-Api-Key"] != "tracing-secret" ||
		tr.ServiceName != "watchman-prod" || tr.ModelProvider != "anthropic" {
		t.Errorf("tracing = %s, %d headers read; want the section with the key from the environment", tr, len(tr.Headers))
	}
	for name, out := range map[string]string{
		"config String": cfg.String(), "String": tr.String(), "%#v": fmt.Sprintf("%#v", tr), "%+v": fmt.Sprintf("%+v", tr),
	} {
		if strings.Contains(out, "tracing-secret") || !strings.Contains(out, "NIGHTWATCH_TRACING_KEY") {
			t.Errorf("%s = %s, want the variable name and not its value", name, out)
		}
	}

	// Plain HTTP is fine without headers, and with headers to a host that
	// the internet never sees.
	for endpoint, headers := range map[string]string{
		"http://collector.example.com:4318":   "",
		"http://127.0.0.1:4318":               `, "headers_env": {"Authorization": "NIGHTWATCH_TRACING_KEY"}`,
		"http://localhost:4318":               `, "headers_env": {"Authorization": "NIGHTWATCH_TRACING_KEY"}`,
		"http://otel-collector.internal:4318": `, "headers_env": {"Authorization": "NIGHTWATCH_TRACING_KEY"}`,
		"http://otel.flycast":                 `, "headers_env": {"Authorization": "NIGHTWATCH_TRACING_KEY"}`,
	} {
		section := `{"endpoint": "` + endpoint + `"` + headers + `}`
		if _, err := parse([]byte(withTracing(section)), tracingEnv(key)); err != nil {
			t.Errorf("endpoint %s: %v", endpoint, err)
		}
	}
}

func TestTracingRejects(t *testing.T) {
	key := map[string]string{"NIGHTWATCH_TRACING_KEY": "tracing-secret"}
	tests := []struct {
		name    string
		section string
		env     map[string]string
		want    string
	}{
		{"relative endpoint", `{"endpoint": "collector:4318"}`, nil, "tracing.endpoint must be an absolute http or https URL"},
		{"endpoint with query", `{"endpoint": "https://c.example.com/v1/traces?key=tracing-secret"}`, nil,
			"tracing.endpoint must not contain a query"},
		{"endpoint with credentials", `{"endpoint": "https://user:tracing-secret@c.example.com"}`, nil,
			"tracing.endpoint must not contain credentials"},
		{"key over plain http", `{"endpoint": "http://c.example.com:4318", "headers_env": {"X-Api-Key": "NIGHTWATCH_TRACING_KEY"}}`, key,
			"tracing.endpoint must use https"},
		{"headers without endpoint", `{"headers_env": {"X-Api-Key": "NIGHTWATCH_TRACING_KEY"}}`, key,
			"tracing.headers_env needs tracing.endpoint"},
		{"unset variable", `{"endpoint": "https://c.example.com", "headers_env": {"X-Api-Key": "NIGHTWATCH_TRACING_KEY"}}`, nil,
			"tracing: environment variable NIGHTWATCH_TRACING_KEY is unset or empty"},
		{"no variable", `{"endpoint": "https://c.example.com", "headers_env": {"X-Api-Key": ""}}`, nil,
			"header X-Api-Key needs an environment variable"},
		{"two lines", `{"endpoint": "https://c.example.com", "headers_env": {"X-Api-Key": "NIGHTWATCH_TRACING_KEY"}}`,
			map[string]string{"NIGHTWATCH_TRACING_KEY": "tracing-secret\r\nX-Other: 1"}, "must hold a header value on one line"},
		{"bad header name", `{"endpoint": "https://c.example.com", "headers_env": {"X Api Key": "NIGHTWATCH_TRACING_KEY"}}`, key,
			`"X Api Key" is not a valid header name`},
		{"exporter header", `{"endpoint": "https://c.example.com", "headers_env": {"content-type": "NIGHTWATCH_TRACING_KEY"}}`, key,
			"the exporter sets Content-Type itself"},
		{"same header twice",
			`{"endpoint": "https://c.example.com", "headers_env": {"X-Api-Key": "NIGHTWATCH_TRACING_KEY", "x-api-key": "NIGHTWATCH_TRACING_KEY"}}`,
			key, "tracing.headers_env names X-Api-Key twice"},
		{"evidence token", `{"endpoint": "https://c.example.com", "headers_env": {"Authorization": "NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN"}}`, nil,
			"the value in NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN is also the evidence token"},
		{"operator token", `{"endpoint": "https://c.example.com", "headers_env": {"Authorization": "NIGHTWATCH_OPERATOR_TOKEN"}}`, nil,
			"the value in NIGHTWATCH_OPERATOR_TOKEN is also the operator token"},
		{"unknown provider", `{"endpoint": "https://c.example.com", "model_provider": "openai"}`, nil,
			"tracing.model_provider must be openrouter or anthropic"},
		{"empty service name", `{"endpoint": "https://c.example.com", "service_name": " "}`, nil,
			"tracing.service_name must not be empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parse([]byte(withTracing(tt.section)), tracingEnv(tt.env))
			if err == nil {
				t.Fatal("parse() succeeded, want an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error does not mention %q:\n%v", tt.want, err)
			}
			if strings.Contains(err.Error(), "tracing-secret") || strings.Contains(err.Error(), "evidence-secret") ||
				strings.Contains(err.Error(), operatorSecret) {
				t.Errorf("error message contains a secret: %v", err)
			}
		})
	}
}
