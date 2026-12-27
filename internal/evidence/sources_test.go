package evidence

import (
	"strings"
	"testing"
	"time"
)

// TestNoFixturesMeansNoSource runs the service without fixtures_dir, as a
// real installation does. The identity and deployment tools must answer
// with an explicit gap and never with the demo's synthetic history.
func TestNoFixturesMeansNoSource(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.FixturesDir = "" })
	minute := h.clock.Now().Add(-time.Minute).Truncate(time.Minute)
	h.postSignal("NW-42", demoSignal(minute))
	token := h.grant("NW-42", minuteWindow(minute))

	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"get_identity_history", map[string]any{"credential_ref": testCredential}},
		{"get_deployment", map[string]any{"at": minute.Add(30 * time.Second)}},
	} {
		res := h.tool(token, "NW-42", call.tool, call.args)
		if res.Status != statusMissing || res.ErrorCode != codeSourceNotConfigured || res.Coverage != coverageNone ||
			!res.hasGap(codeSourceNotConfigured) || res.EvidenceID == "" {
			t.Errorf("%s without a source = %s", call.tool, res.Raw)
		}
		for _, demo := range []string{"active", "183", "D1", "sha256:"} {
			if strings.Contains(string(res.Data), demo) {
				t.Errorf("%s answered with demo data %q: %s", call.tool, demo, res.Raw)
			}
		}
	}
	// The case credential's other refusals still come first.
	if res := h.tool(token, "NW-42", "get_identity_history", map[string]any{"credential_ref": "cred-99"}); res.ErrorCode != codeCredentialNotInCase {
		t.Errorf("other credential = %s", res.Raw)
	}
}

func TestConfigWithoutFixtures(t *testing.T) {
	env := exampleEnv(t)
	data := `{"database_path": "evidence.db",
		"credentials": [{"credential_ref": "cred-17", "expected_per_minute": 12, "dataset_scope": "analytics.records"}],
		"receipt_sources": [{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"}],
		"scheduler": {"token_env": "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN", "public_key_env": "NIGHTWATCH_SCHEDULER_PUBLIC_KEY"},
		"watchman_token_env": "NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN", "grant_key_env": "NIGHTWATCH_GRANT_KEY"}`
	cfg, err := parseConfig([]byte(data), func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("a config without fixtures_dir: %v", err)
	}
	if cfg.FixturesDir != "" {
		t.Errorf("fixtures_dir = %q", cfg.FixturesDir)
	}
}
