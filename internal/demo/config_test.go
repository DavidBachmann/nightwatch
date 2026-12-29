package demo

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func exampleEnv() map[string]string {
	return map[string]string{
		envDemoIntegrationToken:   integrationToken,
		envDemoBookingToken:       otherToken,
		envAccessAuditToken:       watchmanToken,
		envEvidenceDemoAppToken:   evidenceToken,
		envEvidenceSchedulerToken: "scheduler-token",
		envSchedulerPrivateKey:    base64.StdEncoding.EncodeToString(testSchedulerKey().Seed()),
	}
}

func getenv(env map[string]string) func(string) string {
	return func(name string) string { return env[name] }
}

func TestExampleConfigsLoad(t *testing.T) {
	app, err := loadAppConfig("../../deploy/demo-app.example.json", getenv(exampleEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if app.Source != "access-audit" || len(app.Credentials) != 2 || app.Credentials[0].CredentialRef != "cred-17" ||
		app.Credentials[0].IntegrationRef != "analytics-sync" || app.Credentials[0].Token != integrationToken ||
		app.Watchman == nil || app.Watchman.Token != watchmanToken || app.Evidence.Token != evidenceToken ||
		app.Admin == nil || app.Admin.ListenAddr != ":8081" || app.Admin.App != "nightwatch-demo" {
		t.Errorf("app config = %+v", app)
	}
	if b := app.Credentials[1]; b.CredentialRef != "cred-23" || b.IntegrationRef != "booking-app" || b.DisplayName != "Booking app" ||
		b.TokenEnv != envDemoBookingToken || b.Token != otherToken {
		t.Errorf("booking credential = %+v", b)
	}

	sync, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(exampleEnv()), true)
	if err != nil {
		t.Fatal(err)
	}
	if sync.DatasetScope != "analytics.records" || sync.Token != integrationToken || sync.Evidence.Token != "scheduler-token" ||
		!sync.SchedulerKey.Equal(testSchedulerKey()) || sync.BookingTokenEnv != envDemoBookingToken || sync.BookingToken != otherToken {
		t.Errorf("sync config = %+v", sync)
	}
}

// The sync job loads without a booking token and then sends no bookings.
// It refuses the sync job's own token as the booking token, because a
// revoke of that key would stop the bookings too.
func TestSyncConfigBookingToken(t *testing.T) {
	env := exampleEnv()
	delete(env, envDemoBookingToken)
	cfg, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), true)
	if err != nil || cfg.BookingToken != "" {
		t.Errorf("without a booking token: booking token set %v, err %v", cfg.BookingToken != "", err)
	}

	env = exampleEnv()
	env[envDemoBookingToken] = integrationToken
	_, err = loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), true)
	if err == nil || !strings.Contains(err.Error(), envDemoBookingToken) || !strings.Contains(err.Error(), envDemoIntegrationToken) ||
		strings.Contains(err.Error(), integrationToken) {
		t.Errorf("shared token error = %v", err)
	}

	// The signer reads neither token.
	cfg, err = loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), false)
	if err != nil || cfg.BookingToken != "" {
		t.Errorf("signer config: booking token set %v, err %v", cfg.BookingToken != "", err)
	}
}

func TestConfigProblemsNameVariablesNotValues(t *testing.T) {
	env := exampleEnv()
	delete(env, envAccessAuditToken)
	env[envEvidenceDemoAppToken] = ""
	_, err := loadAppConfig("../../deploy/demo-app.example.json", getenv(env))
	if err == nil {
		t.Fatal("config loaded without the Watchman token")
	}
	for _, want := range []string{envAccessAuditToken, envEvidenceDemoAppToken} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s:\n%v", want, err)
		}
	}

	env = exampleEnv()
	env[envSchedulerPrivateKey] = "not a key"
	_, err = loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), true)
	if err == nil || !strings.Contains(err.Error(), envSchedulerPrivateKey) || strings.Contains(err.Error(), "not a key") {
		t.Errorf("bad scheduler key error = %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "app.json")
	body := `{"service": "analytics", "environment": "demo", "source": "access-audit",
		"credentials": [
			{"token_env": "A", "credential_ref": "cred-17", "integration_ref": "analytics-sync"},
			{"token_env": "B", "credential_ref": "cred-18", "integration_ref": ""}
		],
		"watchman": {"url": "nightwatch-watchman.internal:8080", "token_env": "W"},
		"evidence": {"url": "http://evidence.internal?x=1", "token_env": "E"}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	same := map[string]string{"A": "shared-secret", "B": "shared-secret", "W": "w", "E": "e"}
	_, err = loadAppConfig(path, getenv(same))
	for _, want := range []string{"also used by credentials[0]", "credentials[1].integration_ref is required", "watchman.url", "evidence.url"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
	if err != nil && strings.Contains(err.Error(), "shared-secret") {
		t.Error("error contains a secret value")
	}

	if err := os.WriteFile(path, []byte(`{"listen_addr": ":8080", "extra": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAppConfig(path, getenv(nil)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Errorf("unknown field error = %v", err)
	}
}

func TestSyncConfigAcceptsFullPrivateKey(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	env := exampleEnv()
	env[envSchedulerPrivateKey] = base64.StdEncoding.EncodeToString(priv)
	cfg, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), true)
	if err != nil || !cfg.SchedulerKey.Equal(priv) {
		t.Errorf("loadSyncConfig with a 64-byte key = %v", err)
	}
}

func TestSignerConfigSkipsTheIntegrationToken(t *testing.T) {
	env := exampleEnv()
	delete(env, envDemoIntegrationToken)
	if _, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), true); err == nil {
		t.Error("the sync job loaded without the integration token")
	}
	cfg, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(exampleEnv()), false)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Token != "" {
		t.Error("the signer config read the integration token")
	}
	if _, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), false); err != nil {
		t.Errorf("the signer config needs the integration token: %v", err)
	}
}

// An operator copy of the example without the watchman section is the
// config for an app whose logs Watchman reads as a paired feed.
func TestAppConfigWithoutWatchman(t *testing.T) {
	data, err := os.ReadFile("../../deploy/demo-app.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "watchman")
	path := filepath.Join(t.TempDir(), "demo-app.json")
	write := func() {
		b, _ := json.Marshal(doc)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	env := exampleEnv()
	delete(env, envAccessAuditToken)
	cfg, err := loadAppConfig(path, getenv(env))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Watchman != nil {
		t.Errorf("watchman = %+v, want none", cfg.Watchman)
	}
}
