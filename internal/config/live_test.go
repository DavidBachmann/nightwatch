package config

import (
	"strings"
	"testing"
)

// liveConfig is a feed config with a live section.
func liveConfig(t *testing.T, section string) string {
	t.Helper()
	return strings.Replace(feedConfig(`[`+feedEntry(writeMapping(t, nil), "")+`]`), "{", `{"live": `+section+`,`, 1)
}

func TestLiveConfig(t *testing.T) {
	cfg, err := parse([]byte(liveConfig(t, `{"feed": "api", "operation": "GET /api/v1/items/:id/export.csv",
		"credential_ref": "cred_sync", "display_name": "Report sync key"}`)), feedEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Live; !l.Enabled() || l.Feed != "api" || l.CredentialRef != "cred_sync" || l.Name() != "Report sync key" {
		t.Errorf("live = %+v", l)
	}
	if l := (Live{Feed: "api", Operation: "GET /x", CredentialRef: "cred_sync"}); l.Name() != "cred_sync" {
		t.Errorf("Name() = %q, want the credential ref without a display name", l.Name())
	}
	cfg, err = parse([]byte(feedConfig(`[`+feedEntry(writeMapping(t, nil), "")+`]`)), feedEnv(nil))
	if err != nil || cfg.Live.Enabled() {
		t.Errorf("a config without a live section = %+v, %v; want the view off", cfg.Live, err)
	}
}

func TestLiveConfigRejects(t *testing.T) {
	tests := []struct {
		name, section, want string
	}{
		{"unknown feed", `{"feed": "other", "operation": "GET /x", "credential_ref": "cred_sync"}`,
			"live.feed must name a paired feed"},
		{"raw path", `{"feed": "api", "operation": "GET /x/42", "credential_ref": "cred_sync"}`,
			"live.operation must be an upper-case method"},
		{"no credential", `{"feed": "api", "operation": "GET /x"}`, "live.credential_ref must be"},
		{"control character", `{"feed": "api", "operation": "GET /x", "credential_ref": "cred_sync", "display_name": "a\u0007b"}`,
			"live.display_name must be"},
		{"format character", `{"feed": "api", "operation": "GET /x", "credential_ref": "cred_sync", "display_name": "a\u202eb"}`,
			"live.display_name must be"},
		{"long name", `{"feed": "api", "operation": "GET /x", "credential_ref": "cred_sync", "display_name": "` +
			strings.Repeat("n", 65) + `"}`, "live.display_name must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parse([]byte(liveConfig(t, tt.section)), feedEnv(nil))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}
