package notifier

import (
	"strings"
	"testing"
	"time"
)

func TestLoadExample(t *testing.T) {
	cfg, err := LoadConfig("../../deploy/notifier.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Primary != ProviderResend || cfg.Slack != nil || cfg.Box.FolderID != "123456789" {
		t.Errorf("config = %+v", cfg)
	}
	// Resend's shared test sender works with no domain setup, but only
	// delivers to the address of the operator's own Resend account.
	if cfg.Resend.From != "Nightwatch <onboarding@resend.dev>" || len(cfg.Resend.To) != 1 {
		t.Errorf("resend = %+v", *cfg.Resend)
	}
	if time.Duration(cfg.ProviderTimeout) != 20*time.Second {
		t.Errorf("provider_timeout = %v", time.Duration(cfg.ProviderTimeout))
	}
}

func TestParseConfigDefaults(t *testing.T) {
	cfg, err := parseConfig([]byte(`{
		"case_link_base": "https://nightwatch.example/cases",
		"primary": "slack",
		"wake_signing": {"key_id": "watchman-1", "public_key": "lIosm5o1NAPKQiOo6cOQPvv+QoYw8c5jTz7HCimXiiI="},
		"slack": {"channel_id": "C0123456789"},
		"resend": {"from": "alerts@nightwatch.example", "to": ["oncall@nightwatch.example"]},
		"box": {"folder_id": "1"}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "0.0.0.0:8080" || time.Duration(cfg.ProviderTimeout) != 20*time.Second {
		t.Errorf("defaults = %q %v", cfg.ListenAddr, time.Duration(cfg.ProviderTimeout))
	}
	if cfg.Slack.Connector != "slack_bot" || cfg.Slack.PostMessagePath != "/api/chat.postMessage" {
		t.Errorf("slack = %+v", *cfg.Slack)
	}
	if cfg.Resend.Connector != "resend" || cfg.Resend.EmailsPath != "/emails" {
		t.Errorf("resend = %+v", *cfg.Resend)
	}
	if cfg.Box.Connector != "box" || cfg.Box.UploadPath != "/api/2.0/files/content" || cfg.Box.VersionPath != "/api/2.0/files/{file_id}/content" {
		t.Errorf("box = %+v", *cfg.Box)
	}
}

func TestParseConfigRejects(t *testing.T) {
	tests := []struct {
		name   string
		config string
		want   []string
	}{
		{"unknown field", `{"slack_channel": "C1"}`, []string{"unknown field"}},
		{"bad duration", `{"provider_timeout": 20}`, []string{"duration must be a string"}},
		{
			name:   "every problem at once",
			config: `{"provider_timeout": "2m", "wake_signing": {"key_id": "a b", "public_key": "AAAA"}}`,
			want: []string{
				"case_link_base is required",
				"provider_timeout must be above 0s and at most 1m50s",
				"wake_signing.key_id: wakesig: key ID may hold only letters",
				"wake_signing.public_key: wakesig: public key has 3 bytes, want 32",
				"primary is required",
			},
		},
		{
			name: "bad sections",
			config: `{
				"case_link_base": "https://nightwatch.example/cases?x=1",
				"primary": "resend",
				"wake_signing": {"key_id": "k"},
				"slack": {"channel_id": "#alerts", "post_message_path": "/api/../admin"},
				"resend": {"from": "not an address", "to": ["a@x.example", "A@x.example", "bad"], "emails_path": "https://evil.example/emails"},
				"box": {"folder_id": "root", "version_path": "/api/2.0/files/content", "upload_path": "/a?b"}
			}`,
			want: []string{
				"case_link_base must not contain a query or a fragment",
				"wake_signing.public_key is required",
				"slack.channel_id must be a channel ID",
				"slack.post_message_path must not contain . or .. segments",
				"resend.from must be an email address",
				"resend.to[1] is a duplicate",
				"resend.to[2] must be an email address",
				"resend.emails_path must be an absolute path",
				"box.folder_id must be a numeric Box folder ID",
				"box.upload_path must be an absolute path",
				"box.version_path must contain {file_id} once",
			},
		},
		{"unknown primary", `{"primary": "pagerduty"}`, []string{`primary "pagerduty" is unknown`}},
		{"explicit zero values", `{"provider_timeout": "0s", "state_dir": "", "listen_addr": ""}`, []string{
			"provider_timeout must be above 0s",
			"state_dir must be an absolute path",
			"listen_addr is required",
		}},
		{"relative state dir", `{"state_dir": "state"}`, []string{"state_dir must be an absolute path"}},
		{"connector names", `{"slack": {"connector": "-x", "channel_id": "C0123456789"}, "resend": {"connector": "re send"}, "box": {"connector": ""}}`, []string{
			"slack.connector must be 1 to 64 letters",
			"resend.connector must be 1 to 64 letters",
		}},
		{"primary without its section", `{"primary": "slack"}`, []string{"primary is slack, but the slack section is missing"}},
		{"too many recipients", `{"resend": {"from": "a@x.example", "to": [` + strings.Repeat(`"b@x.example",`, 50) + `"c@x.example"]}}`,
			[]string{"resend.to must list 1 to 50 recipients"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseConfig([]byte(tt.config))
			if err == nil {
				t.Fatal("parseConfig() succeeded, want an error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error does not mention %q:\n%v", w, err)
				}
			}
		})
	}
}

func TestLoadConfigMissingFile(t *testing.T) {
	if _, err := LoadConfig("does-not-exist.json"); err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("err = %v", err)
	}
}
