package config

import (
	"strings"
	"testing"
	"time"
)

// containmentConfig is a feed config with a containment section.
func containmentConfig(t *testing.T, section string) string {
	t.Helper()
	return strings.Replace(feedConfig(`[`+feedEntry(writeMapping(t, nil), "")+`]`), "{", `{"containment": `+section+`,`, 1)
}

const containmentSection = `{
	"responder": {"url": "https://nightwatch-responder-abc.sprites.app", "token_env": "NIGHTWATCH_SPRITES_TOKEN",
		"sprite": "nightwatch-responder"},
	"apps": [{"app": "nightwatch-demo", "name": "Demo analytics API", "feed": "api", "reversal": "Issue a new key",
		"credentials": [{"credential_ref": "cred-17", "name": "vendor key"}]}]}`

func TestContainmentConfig(t *testing.T) {
	cfg, err := parse([]byte(containmentConfig(t, containmentSection)), feedEnv(map[string]string{"NIGHTWATCH_SPRITES_TOKEN": "sprites-secret"}))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Containment
	if !c.Enabled() || c.Responder.Token != "sprites-secret" || time.Duration(c.Responder.Timeout) != 150*time.Second {
		t.Errorf("containment = %+v", c)
	}
	app, cred, ok := c.App("cred-17")
	if !ok || app.App != "nightwatch-demo" || app.Feed != "api" || cred.Name != "vendor key" {
		t.Errorf("App(cred-17) = %+v %+v %v", app, cred, ok)
	}
	if _, _, ok := c.App("cred-18"); ok {
		t.Error("App found a credential that no application lists")
	}
	if strings.Contains(cfg.String(), "sprites-secret") || strings.Contains(c.Responder.String(), "sprites-secret") {
		t.Error("the config text holds the Sprites token")
	}

	cfg, err = parse([]byte(feedConfig(`[`+feedEntry(writeMapping(t, nil), "")+`]`)), feedEnv(nil))
	if err != nil || cfg.Containment.Enabled() {
		t.Errorf("a config without containment = %+v, %v; want it off", cfg.Containment, err)
	}
}

func TestContainmentConfigRejects(t *testing.T) {
	section := `{"responder": {"url": "nightwatch-responder", "token_env": "MISSING", "timeout": "5s"},
		"apps": [
			{"app": "Demo", "name": "", "feed": "other", "reversal": "a\u0007b",
				"credentials": [{"credential_ref": "cred 17", "name": "vendor key"}]},
			{"app": "nightwatch-demo", "name": "Demo", "reversal": "Issue a new key",
				"credentials": [{"credential_ref": "cred-17", "name": "a"}, {"credential_ref": "cred-17", "name": ""}]}]}`
	_, err := parse([]byte(containmentConfig(t, section)), feedEnv(nil))
	for _, want := range []string{
		"containment.responder.url", "environment variable MISSING", "containment.responder.timeout",
		"containment.apps[0].app", "containment.apps[0].name", "containment.apps[0].feed must name a paired feed",
		"containment.apps[0].reversal", "containment.apps[0].credentials[0].credential_ref",
		"containment.apps[1].credentials[1].credential_ref \"cred-17\" is also listed", "containment.apps[1].credentials[1].name",
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

// sessionsConfig is a config whose feed has a sign_in section with the
// session prefix sess-, and whose containment section is section.
func sessionsConfig(t *testing.T, section string) string {
	t.Helper()
	feeds := `[` + signInEntry(writeMapping(t, nil), `{"operation": "POST /auth/login", "session_prefix": "sess-"}`) + `]`
	return strings.Replace(feedConfig(feeds), "{", `{"containment": `+section+`,`, 1)
}

// An application with sessions takes the session refs of its feed's
// sign-in section, and may list no credential.
func TestContainmentSessions(t *testing.T) {
	section := `{"responder": {"url": "https://nightwatch-responder-abc.sprites.app", "token_env": "NIGHTWATCH_SPRITES_TOKEN"},
		"apps": [{"app": "nightwatch-demo", "name": "Demo analytics API", "feed": "api", "reversal": "Issue a new key",
			"sessions": true, "credentials": []}]}`
	cfg, err := parse([]byte(sessionsConfig(t, section)), feedEnv(map[string]string{"NIGHTWATCH_SPRITES_TOKEN": "sprites-secret"}))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Containment
	if app, ok := c.SessionApp(cfg.Feeds, "api", "sess-0123456789abcdef"); !ok || app.App != "nightwatch-demo" || !app.Sessions {
		t.Errorf("SessionApp = %+v, %v", app, ok)
	}
	for name, try := range map[string][2]string{
		"another feed":    {"other", "sess-0123456789abcdef"},
		"a key":           {"api", "cred-17"},
		"the prefix only": {"api", "sess-"},
		"a bad ref":       {"api", "sess-0123 456789"},
		"no feed":         {"", "sess-0123456789abcdef"},
	} {
		if app, ok := c.SessionApp(cfg.Feeds, try[0], try[1]); ok {
			t.Errorf("%s: SessionApp = %+v", name, app)
		}
	}
	if app, ok := c.AppNamed("nightwatch-demo"); !ok || app.Name != "Demo analytics API" {
		t.Errorf("AppNamed = %+v, %v", app, ok)
	}
	if _, ok := c.AppNamed("acme-demo"); ok {
		t.Error("AppNamed found an application that the section does not list")
	}
	// The same application without sessions offers none.
	c.Apps[0].Sessions = false
	if _, ok := c.SessionApp(cfg.Feeds, "api", "sess-0123456789abcdef"); ok {
		t.Error("SessionApp matched an application without sessions")
	}
}

// An application with sessions may offer the account reset too. Its feed
// names accounts only when the mapping trusts a tenant_ref field.
func TestContainmentAccountReset(t *testing.T) {
	section := `{"responder": {"url": "https://nightwatch-responder-abc.sprites.app", "token_env": "NIGHTWATCH_SPRITES_TOKEN"},
		"apps": [{"app": "nightwatch-demo", "name": "Demo analytics API", "feed": "api", "reversal": "Issue a new key",
			"sessions": true, "account_reset": true, "credentials": []}]}`
	env := feedEnv(map[string]string{"NIGHTWATCH_SPRITES_TOKEN": "sprites-secret"})
	cfg, err := parse([]byte(sessionsConfig(t, section)), env)
	if err != nil {
		t.Fatal(err)
	}
	if app, ok := cfg.Containment.SessionApp(cfg.Feeds, "api", "sess-0123456789abcdef"); !ok || !app.AccountReset {
		t.Errorf("SessionApp = %+v, %v; want the application with account_reset", app, ok)
	}
	if cfg.Feeds[0].NamesAccounts() {
		t.Error("a feed whose mapping has no tenant_ref names accounts")
	}

	for name, c := range map[string]struct {
		change func(string) string
		want   bool
	}{
		"a trusted tenant_ref": {func(m string) string {
			m = strings.Replace(m, `"credential_ref": "keyId"`, `"credential_ref": "keyId", "tenant_ref": "account_ref"`, 1)
			return strings.Replace(m, `"trusted_fields": ["keyId"]`, `"trusted_fields": ["keyId", "account_ref"]`, 1)
		}, true},
		"an untrusted tenant_ref": {func(m string) string {
			return strings.Replace(m, `"credential_ref": "keyId"`, `"credential_ref": "keyId", "tenant_ref": "account_ref"`, 1)
		}, false},
	} {
		feeds := `[` + signInEntry(writeMapping(t, c.change), `{"operation": "POST /auth/login", "session_prefix": "sess-"}`) + `]`
		cfg, err := parse([]byte(strings.Replace(feedConfig(feeds), "{", `{"containment": `+section+`,`, 1)), env)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := cfg.Feeds[0].NamesAccounts(); got != c.want {
			t.Errorf("%s: NamesAccounts = %v, want %v", name, got, c.want)
		}
	}
}

func TestContainmentSessionsRejects(t *testing.T) {
	responder := `"responder": {"url": "https://nightwatch-responder-abc.sprites.app", "token_env": "NIGHTWATCH_SPRITES_TOKEN"}`
	env := feedEnv(map[string]string{"NIGHTWATCH_SPRITES_TOKEN": "sprites-secret"})
	for _, c := range []struct {
		name, doc, want string
	}{
		{"sessions without a feed", sessionsConfig(t, `{`+responder+`, "apps": [{"app": "nightwatch-demo", "name": "Demo",
			"reversal": "Issue a new key", "sessions": true, "credentials": []}]}`),
			"containment.apps[0].sessions needs a feed whose sign_in section names a session_prefix"},
		{"a feed without a session prefix", containmentConfig(t, `{`+responder+`, "apps": [{"app": "nightwatch-demo", "name": "Demo",
			"feed": "api", "reversal": "Issue a new key", "sessions": true, "credentials": []}]}`),
			"containment.apps[0].sessions needs a feed whose sign_in section names a session_prefix"},
		{"two applications for one feed's sessions", sessionsConfig(t, `{`+responder+`, "apps": [
			{"app": "nightwatch-demo", "name": "Demo", "feed": "api", "reversal": "Issue a new key", "sessions": true, "credentials": []},
			{"app": "acme-demo", "name": "Acme", "feed": "api", "reversal": "Issue a new key", "sessions": true, "credentials": []}]}`),
			`containment.apps[1].sessions: the sessions of feed "api" already belong to containment.apps[0]`},
		{"a key that looks like a session", sessionsConfig(t, `{`+responder+`, "apps": [{"app": "nightwatch-demo", "name": "Demo",
			"feed": "api", "reversal": "Issue a new key", "sessions": true,
			"credentials": [{"credential_ref": "sess-key", "name": "vendor key"}]}]}`),
			`containment.apps[0].credentials[0].credential_ref "sess-key" starts with the session prefix "sess-"`},
		{"no credential without sessions", sessionsConfig(t, `{`+responder+`, "apps": [{"app": "nightwatch-demo", "name": "Demo",
			"feed": "api", "reversal": "Issue a new key", "credentials": []}]}`),
			"containment.apps[0].credentials must list 1 to 32 credentials"},
		{"an account reset without sessions", sessionsConfig(t, `{`+responder+`, "apps": [{"app": "nightwatch-demo", "name": "Demo",
			"feed": "api", "reversal": "Issue a new key", "account_reset": true,
			"credentials": [{"credential_ref": "cred-17", "name": "vendor key"}]}]}`),
			"containment.apps[0].account_reset needs sessions set to true"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if _, err := parse([]byte(c.doc), env); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error does not mention %q:\n%v", c.want, err)
			}
		})
	}
}
