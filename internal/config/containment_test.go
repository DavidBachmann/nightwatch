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
