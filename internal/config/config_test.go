package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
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

var demoEnv = env(map[string]string{
	"NIGHTWATCH_ACCESS_AUDIT_TOKEN": "source-secret",
	"NIGHTWATCH_SPRITES_TOKEN":      "sprites-secret",
	"NIGHTWATCH_WAKE_SIGNING_KEY":   base64.StdEncoding.EncodeToString(signingSeed),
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
}

const minimal = `{
	"sources": [{"name": "access-audit", "token_env": "NIGHTWATCH_ACCESS_AUDIT_TOKEN", "kinds": ["read.completed"]}],
	"notifier": {"url": "http://localhost:9000", "token_env": "NIGHTWATCH_SPRITES_TOKEN", "case_link_base": "http://localhost/cases"},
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
		time.Duration(n.RetryCap) != 60*time.Second || n.MaxAttempts != 10 {
		t.Errorf("defaults not applied: %+v", cfg)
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
				"environment variable NIGHTWATCH_SPRITES_TOKEN is unset",
				"environment variable NIGHTWATCH_WAKE_SIGNING_KEY is unset",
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
				"notifier": {"url": "ftp://x", "retry_base": "5s", "retry_cap": "1s", "max_attempts": 0}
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
					"retry_cap": "2h", "max_attempts": 101}
			}`,
			env: demoEnv,
			want: []string{
				"lateness must be between 0s and 5m0s",
				"baselines[0].expected_per_minute must be between 0 and 1000000",
				"notifier.retry_cap must be between notifier.retry_base and 1h0m0s",
				"notifier.max_attempts must be between 1 and 100",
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
	log.Info("config", "config", cfg, "source", cfg.Sources[0], "notifier", cfg.Notifier, "wake_signing", cfg.WakeSigning)
	json := slog.New(slog.NewJSONHandler(&logs, nil))
	json.Info("config", "config", cfg, "source", cfg.Sources[0], "notifier", cfg.Notifier, "wake_signing", cfg.WakeSigning)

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
		"slog":         logs.String(),
	}
	seedText := base64.StdEncoding.EncodeToString(signingSeed)
	for name, out := range outputs {
		if strings.Contains(out, "source-secret") || strings.Contains(out, "sprites-secret") ||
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
