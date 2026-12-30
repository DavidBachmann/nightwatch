package demo

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func exampleEnv() map[string]string {
	env := map[string]string{
		envDemoIntegrationToken:   integrationToken,
		envDemoBookingToken:       otherToken,
		envAccessAuditToken:       detectorToken,
		envEvidenceDemoAppToken:   evidenceToken,
		envEvidenceSchedulerToken: "scheduler-token",
		envSchedulerPrivateKey:    base64.StdEncoding.EncodeToString(testSchedulerKey().Seed()),
	}
	for i := 1; i <= 10; i++ {
		env[fmt.Sprintf("NIGHTWATCH_DEMO_PASSWORD_%02d", i)] = fmt.Sprintf("example-password-%02d", i)
	}
	return env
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
		app.Detector == nil || app.Detector.Token != detectorToken || app.Evidence.Token != evidenceToken ||
		app.Admin == nil || app.Admin.ListenAddr != ":8081" || app.Admin.App != "nightwatch-demo" {
		t.Errorf("app config = %+v", app)
	}
	if b := app.Credentials[1]; b.CredentialRef != "cred-23" || b.IntegrationRef != "booking-app" || b.DisplayName != "Booking app" ||
		b.TokenEnv != envDemoBookingToken || b.Token != otherToken {
		t.Errorf("booking credential = %+v", b)
	}

	if len(app.Accounts) != 10 {
		t.Fatalf("the example lists %d accounts, want 10", len(app.Accounts))
	}
	// Three accounts can export many records: one for a first run, one for a
	// second run with a clean history, and a smaller one for rehearsals, so
	// a rehearsal never gives the first two an earlier export.
	exporters := map[int]struct {
		ref     string
		records int
	}{5: {"acct-0006", 847}, 8: {"acct-0009", 847}, 9: {"acct-0010", 120}}
	for i, want := range exporters {
		if a := app.Accounts[i]; a.AccountRef != want.ref || a.CustomerRecords != want.records ||
			a.Password != fmt.Sprintf("example-password-%02d", i+1) {
			t.Errorf("exporting account %d = %+v", i, a)
		}
	}
	for i, a := range app.Accounts {
		if _, ok := exporters[i]; !ok && a.CustomerRecords > 50 {
			t.Errorf("account %s owns %d records, want a small count", a.AccountRef, a.CustomerRecords)
		}
	}

	sync, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(exampleEnv()), true)
	if err != nil {
		t.Fatal(err)
	}
	if sync.TargetURL != "http://nightwatch-demo.flycast" || sync.DatasetScope != "analytics.records" || sync.Token != integrationToken || sync.Evidence.Token != "scheduler-token" ||
		!sync.SchedulerKey.Equal(testSchedulerKey()) || sync.BookingTokenEnv != envDemoBookingToken || sync.BookingToken != otherToken {
		t.Errorf("sync config = %+v", sync)
	}
	// Every exporting account is a rare account: it has a few earlier
	// sessions that only read it, so a later export stands out, and a
	// session on it looks unusual beside the familiar accounts.
	usernames := map[string]string{}
	for _, a := range app.Accounts {
		usernames[a.Username] = a.PasswordEnv
	}
	if len(sync.SignInAccounts) == 0 {
		t.Errorf("sign-in accounts = %+v", sync.SignInAccounts)
	}
	for i := range exporters {
		name := app.Accounts[i].Username
		if slices.ContainsFunc(sync.SignInAccounts, func(a SignInAccount) bool { return a.Username == name }) ||
			!slices.ContainsFunc(sync.RareSignInAccounts, func(a SignInAccount) bool { return a.Username == name }) {
			t.Errorf("exporting account %s is not only a rare sign-in account", name)
		}
	}
	for _, a := range sync.SignInAccounts {
		if usernames[a.Username] != a.PasswordEnv || a.Password == "" {
			t.Errorf("sign-in account %s does not match an app account", a.Username)
		}
	}
	// The rare accounts are every other account, so each account has
	// earlier sessions that only read it.
	for _, a := range sync.RareSignInAccounts {
		if usernames[a.Username] != a.PasswordEnv || a.Password == "" {
			t.Errorf("rare sign-in account %s does not match an app account", a.Username)
		}
	}
	if n := len(sync.SignInAccounts) + len(sync.RareSignInAccounts); n != len(app.Accounts) {
		t.Errorf("the sign-in client knows %d accounts, want all %d", n, len(app.Accounts))
	}
	if time.Duration(sync.RareSignInInterval) != defaultRareSignInInterval {
		t.Errorf("rare_sign_in_interval = %s, want %s", time.Duration(sync.RareSignInInterval), defaultRareSignInInterval)
	}
}

// Without its password variable, an account loads and cannot sign in.
func TestAccountsWithoutPasswordsLoad(t *testing.T) {
	env := exampleEnv()
	for name := range env {
		if strings.HasPrefix(name, "NIGHTWATCH_DEMO_PASSWORD_") {
			delete(env, name)
		}
	}
	app, err := loadAppConfig("../../deploy/demo-app.example.json", getenv(env))
	if err != nil {
		t.Fatal(err)
	}
	if len(app.Accounts) != 10 || len(newAccounts(app.Accounts)) != 0 {
		t.Errorf("accounts = %d, of which %d can sign in", len(app.Accounts), len(newAccounts(app.Accounts)))
	}
	sync, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(env), true)
	if err != nil || len(sync.SignInAccounts) == 0 || sync.SignInAccounts[0].Password != "" {
		t.Errorf("sync config = %+v, %v", sync.SignInAccounts, err)
	}
	// The signer reads no password.
	signer, err := loadSyncConfig("../../deploy/demo-sync.example.json", getenv(exampleEnv()), false)
	if err != nil || signer.SignInAccounts[0].Password != "" {
		t.Errorf("signer config read a password: %v", err)
	}
}

func TestAccountConfigProblems(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.json")
	body := `{"service": "analytics", "environment": "demo", "source": "access-audit",
		"credentials": [{"token_env": "A", "credential_ref": "sess-0123456789abcdef", "integration_ref": "analytics-sync"}],
		"evidence": {"url": "http://evidence.internal", "token_env": "E"},
		"accounts": [
			{"username": "demo-user-01", "password_env": "P1", "account_ref": "acct-0001", "customer_records": 12},
			{"username": "demo-user-01", "password_env": "P2", "account_ref": "acct-0001", "customer_records": 1001},
			{"username": "", "password_env": "", "account_ref": "", "customer_records": -1},
			{"username": "demo-user-04", "password_env": "P4", "account_ref": "acct-0004", "customer_records": 0}
		]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("p", maxLoginField+1)
	env := map[string]string{"A": "a", "E": "e", "P1": "secret-one", "P4": long}
	_, err := loadAppConfig(path, getenv(env))
	for _, want := range []string{
		"credentials[0].credential_ref has the form of a session ref",
		"accounts[1].username is also the username of accounts[0]",
		"accounts[1].account_ref is also the account_ref of accounts[0]",
		"accounts[1].customer_records must be between 0 and 1000",
		"accounts[2].username is required",
		"accounts[2].password_env is required",
		"accounts[2].account_ref is required",
		"accounts[2].customer_records must be between 0 and 1000",
		"accounts[3].password_env: the password in P4 exceeds 256 bytes",
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
	if err != nil && (strings.Contains(err.Error(), "secret-one") || strings.Contains(err.Error(), long)) {
		t.Error("error contains a password")
	}

	body = `{"service": "analytics", "environment": "demo", "source": "access-audit",
		"credentials": [{"token_env": "A", "credential_ref": "cred-17", "integration_ref": "analytics-sync"}],
		"evidence": {"url": "http://evidence.internal", "token_env": "E"},
		"accounts": [`
	for i := range 85 {
		if i > 0 {
			body += ","
		}
		body += fmt.Sprintf(`{"username": "u%d", "password_env": "P", "account_ref": "acct-%04d", "customer_records": 1000}`, i, i)
	}
	body += `]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAppConfig(path, getenv(env)); err == nil || !strings.Contains(err.Error(), "accounts own 85000 customer records together") {
		t.Errorf("error for too many records = %v", err)
	}

	syncPath := filepath.Join(t.TempDir(), "sync.json")
	if err := os.WriteFile(syncPath, []byte(`{"target_url": "https://demo.fly.dev", "token_env": "T", "credential_ref": "cred-17",
		"dataset_scope": "analytics.records", "sign_in_accounts": [
			{"username": "demo-user-01", "password_env": "P1"}, {"username": "demo-user-01", "password_env": ""}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = loadSyncConfig(syncPath, getenv(map[string]string{"T": "t", "P1": "secret-one"}), true)
	for _, want := range []string{"sign_in_accounts[1].username is also the username of sign_in_accounts[0]", "sign_in_accounts[1].password_env is required"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("sync error does not mention %q:\n%v", want, err)
		}
	}

	// An account is familiar or rare, and the interval stays within its
	// bounds.
	for _, tt := range []struct{ interval, want string }{
		{`"30s"`, "rare_sign_in_interval must be between 1m0s and 24h0m0s"},
		{`"25h"`, "rare_sign_in_interval must be between 1m0s and 24h0m0s"},
		{`25`, "duration must be a string"},
	} {
		if err := os.WriteFile(syncPath, []byte(`{"target_url": "https://demo.fly.dev", "token_env": "T", "credential_ref": "cred-17",
			"dataset_scope": "analytics.records", "sign_in_accounts": [{"username": "demo-user-01", "password_env": "P1"}],
			"rare_sign_in_accounts": [{"username": "demo-user-02", "password_env": "P2"}, {"username": "demo-user-01", "password_env": "P1"}],
			"rare_sign_in_interval": `+tt.interval+`}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = loadSyncConfig(syncPath, getenv(map[string]string{"T": "t", "P1": "secret-one"}), true)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("interval %s: sync error does not mention %q:\n%v", tt.interval, tt.want, err)
		}
		if tt.interval != `25` && err != nil && !strings.Contains(err.Error(), "rare_sign_in_accounts[1].username is also the username of sign_in_accounts[0]") {
			t.Errorf("sync error does not name the account that is familiar and rare:\n%v", err)
		}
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
		t.Fatal("config loaded without the detector token")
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
		"detector": {"url": "nightwatch-detector.internal:8080", "token_env": "W"},
		"evidence": {"url": "http://evidence.internal?x=1", "token_env": "E"}}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	same := map[string]string{"A": "shared-secret", "B": "shared-secret", "W": "w", "E": "e"}
	_, err = loadAppConfig(path, getenv(same))
	for _, want := range []string{"also used by credentials[0]", "credentials[1].integration_ref is required", "detector.url", "evidence.url"} {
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

// An operator copy of the example without the detector section is the
// config for an app whose logs the detector reads as a paired feed.
func TestAppConfigWithoutDetector(t *testing.T) {
	data, err := os.ReadFile("../../deploy/demo-app.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "detector")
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
	if cfg.Detector != nil {
		t.Errorf("detector = %+v, want none", cfg.Detector)
	}
}

// The traffic generators reach the demo app at its Flycast address, which
// serves plain HTTP on the private network.
func TestCheckBaseURLAcceptsTheFlycastAddress(t *testing.T) {
	for raw, ok := range map[string]bool{
		"http://nightwatch-demo.flycast":      true,
		"http://nw-demo.flycast/":             true,
		"https://nightwatch-demo.fly.dev":     true,
		"nightwatch-demo.flycast":             false,
		"ftp://nightwatch-demo.flycast":       false,
		"http://nightwatch-demo.flycast?x=1":  false,
		"http://nightwatch-demo.flycast#page": false,
	} {
		if err := checkBaseURL(raw); (err == nil) != ok {
			t.Errorf("checkBaseURL(%q) = %v, want ok %v", raw, err, ok)
		}
	}
}
