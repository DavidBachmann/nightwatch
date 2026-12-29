package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func exampleEnv(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN":  "demo-app-token",
		"NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN": "scheduler-token",
		"NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN":  "watchman-token",
		"NIGHTWATCH_SCHEDULER_PUBLIC_KEY":     base64.StdEncoding.EncodeToString(otherKey().Public().(ed25519.PublicKey)),
		"NIGHTWATCH_GRANT_KEY":                strings.Repeat("k", 32),
	}
}

func TestExampleConfigLoads(t *testing.T) {
	env := exampleEnv(t)
	cfg, err := loadConfig(filepath.Join("..", "..", "fixtures", "evidence", "evidence.example.json"),
		func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.ListenAddr != ":8080" || cfg.WatchmanToken != "watchman-token" || len(cfg.Credentials) != 1 ||
		cfg.GrantCallBudget != 20 || cfg.MaxGrantLifetime != Duration(time.Hour) || cfg.HistoryWait != DefaultHistoryWait {
		t.Errorf("config = %+v", cfg)
	}
}

func TestConfigReportsEveryProblem(t *testing.T) {
	env := exampleEnv(t)
	env["NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN"] = "demo-app-token"
	env["NIGHTWATCH_GRANT_KEY"] = "short"
	delete(env, "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN")
	env["NIGHTWATCH_SCHEDULER_PUBLIC_KEY"] = "not base64"

	data := `{"database_path": "a.db?x=1", "fixtures_dir": "f", "grant_call_budget": 0, "max_grant_lifetime": "0s", "history_wait": "2m",
		"credentials": [{"credential_ref": "cred-17", "expected_per_minute": -1}],
		"receipt_sources": [{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"}],
		"scheduler": {"token_env": "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN", "public_key_env": "NIGHTWATCH_SCHEDULER_PUBLIC_KEY"},
		"watchman_token_env": "NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN", "grant_key_env": "NIGHTWATCH_GRANT_KEY"}`
	_, err := parseConfig([]byte(data), func(k string) string { return env[k] })
	if err == nil {
		t.Fatal("parseConfig succeeded")
	}
	msg := err.Error()
	for _, want := range []string{
		"database_path must not contain",
		"expected_per_minute must not be negative",
		"dataset_scope is required",
		"NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN is unset",
		"also used by receipt source",
		"NIGHTWATCH_SCHEDULER_PUBLIC_KEY",
		"holds 5 bytes",
		"grant_call_budget must be at least 1",
		"max_grant_lifetime must be positive",
		"history_wait must be between 0s and 1m0s",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	for _, secret := range []string{"demo-app-token", "short"} {
		if strings.Contains(msg, `"`+secret+`"`) || strings.Contains(msg, " "+secret+"\n") {
			t.Errorf("error leaks secret %q:\n%s", secret, msg)
		}
	}
}

// A sessions block names a service and an environment, and one service in
// one environment has at most one session source.
func TestConfigChecksSessionScopes(t *testing.T) {
	env := exampleEnv(t)
	env["OTHER_TOKEN"], env["THIRD_TOKEN"] = "other-app-token", "third-app-token"
	data := `{"database_path": "a.db", "credentials": [{"credential_ref": "cred-17", "dataset_scope": "analytics.records"}],
		"receipt_sources": [
			{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN", "sessions": {"service": "nightwatch-demo", "environment": "production"}},
			{"name": "other-app", "token_env": "OTHER_TOKEN", "sessions": {"service": "nightwatch-demo", "environment": "production"}},
			{"name": "third-app", "token_env": "THIRD_TOKEN", "sessions": {"service": "", "environment": "production"}}],
		"watchman_token_env": "NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN", "grant_key_env": "NIGHTWATCH_GRANT_KEY"}`
	_, err := parseConfig([]byte(data), func(k string) string { return env[k] })
	if err == nil {
		t.Fatal("parseConfig succeeded")
	}
	for _, want := range []string{
		`receipt_sources[1].sessions: the sessions of service "nightwatch-demo" in environment "production" already belong to receipt source "demo-app"`,
		`receipt_sources[2].sessions: missing field "service"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}

	cfg, err := loadConfig(filepath.Join("..", "..", "fixtures", "evidence", "evidence.example.json"), func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if src, ok := cfg.sessionSource("nightwatch-demo", "production"); !ok || src.Name != "demo-app" || !cfg.sessionsAllowed("demo-app") {
		t.Errorf("the example binds %+v, %t; want the demo app to the demo's sessions", src, ok)
	}
	if _, ok := cfg.sessionSource("nightwatch-demo", "demo"); ok {
		t.Error("the example binds the sessions of another environment")
	}
}

func TestConfigRejectsUnknownFields(t *testing.T) {
	if _, err := parseConfig([]byte(`{"listen": ":1"}`), func(string) string { return "" }); err == nil {
		t.Error("parseConfig accepted an unknown field")
	}
}

func TestFixturesReportProblems(t *testing.T) {
	dir := t.TempDir()
	_, err := loadFixtures(dir, demoMinute)
	if err == nil || !strings.Contains(err.Error(), identitiesFile) || !strings.Contains(err.Error(), deploymentsFile) {
		t.Errorf("loadFixtures on an empty dir = %v, want both files named", err)
	}

	fx, err := loadFixtures(filepath.Join("..", "..", "fixtures", "evidence"), demoMinute)
	if err != nil {
		t.Fatalf("demo fixtures: %v", err)
	}
	rels := fx.releases["analytics"]
	if len(rels) == 0 || !rels[len(rels)-1].DeployedAt.Equal(demoMinute.Add(-3*day)) {
		t.Errorf("last analytics release = %+v, want three days before load", rels)
	}
}
