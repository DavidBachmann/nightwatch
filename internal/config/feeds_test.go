package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/feed"
)

const feedToken = "FlyV1 fm2_feed-token-do-not-print"

// savedMapping is what investigate -save-mapping writes for an app it does
// not know: a temporary source label, no environment and no route list.
const savedMapping = `{
  "version": 1,
  "source": "local-app",
  "completed": {"field": "event", "equals": "http.completed"},
  "fields": {"time": "time", "request_id": "reqId", "method": "method", "route_template": "route",
    "status": "res.statusCode", "credential_ref": "keyId"},
  "time_unit": "unix_ms",
  "trusted_fields": ["keyId"],
  "allowed_routes": [],
  "request_ids_unique": true
}`

func writeMapping(t *testing.T, change func(string) string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mapping.json")
	data := savedMapping
	if change != nil {
		data = change(data)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func feedEnv(extra map[string]string) func(string) string {
	vars := map[string]string{
		"NIGHTWATCH_SPRITES_TOKEN":           "sprites-secret",
		"NIGHTWATCH_WAKE_SIGNING_KEY":        base64.StdEncoding.EncodeToString(signingSeed),
		"NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN": "evidence-secret",
		"NIGHTWATCH_GRANT_KEY":               grantSecret,
		"NIGHTWATCH_OPERATOR_TOKEN":          operatorSecret,
		"FLY_LOGS_TOKEN":                     feedToken,
	}
	for k, v := range extra {
		vars[k] = v
	}
	return env(vars)
}

// feedConfig is a detector config with feeds and no HTTP sources.
func feedConfig(feeds string) string {
	return `{
	"feeds": ` + feeds + `,
	"notifier": {"url": "http://localhost:9000", "token_env": "NIGHTWATCH_SPRITES_TOKEN", "case_link_base": "http://localhost/cases"},
	"investigator": {"url": "http://localhost:9001", "token_env": "NIGHTWATCH_SPRITES_TOKEN"},
	"wake_signing": {"key_id": "detector-1", "private_key_env": "NIGHTWATCH_WAKE_SIGNING_KEY"}
}`
}

// feedEntry is one paired feed for the unedited saved mapping at path.
// extra holds more fields, each with a leading comma.
func feedEntry(path, extra string) string {
	return fmt.Sprintf(`{"name": "api", "fly_app": "fictionalco-api", "environment": "production", "org_slug": "acme",
		"token_env": "FLY_LOGS_TOKEN", "mapping_path": %q, "allowed_routes": ["/api/v1/items/:id/export.csv"]%s}`, path, extra)
}

func TestFeedConfig(t *testing.T) {
	path := writeMapping(t, nil)
	sum := sha256.Sum256([]byte(savedMapping))
	cfg, err := parse([]byte(feedConfig(`[`+feedEntry(path, `, "mapping_sha256": "`+hex.EncodeToString(sum[:])+`"`)+`]`)), feedEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	f := cfg.Feeds[0]
	if f.Token != feedToken || f.ServerURL != feed.DefaultServer || f.Environment != "production" || f.OrgSlug != "acme" ||
		len(f.AllowedRoutes) != 1 {
		t.Errorf("feed = %+v", f)
	}
	// The mapping stays as the owner approved it; the collector binds it.
	if f.Mapping.Source != "local-app" || f.Mapping.Environment != "" || len(f.Mapping.AllowedRoutes) != 0 ||
		len(f.Mapping.TrustedFields) != 1 {
		t.Errorf("mapping = %+v", f.Mapping)
	}

	var logs strings.Builder
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("config", "config", cfg, "feed", f)
	for name, out := range map[string]string{
		"String": cfg.String(), "%+v": fmt.Sprintf("%+v", cfg), "%#v feed": fmt.Sprintf("%#v", f),
		"%v feed": fmt.Sprintf("%v", f), "slog": logs.String(),
	} {
		if strings.Contains(out, "fm2_") {
			t.Errorf("%s shows the feed token: %s", name, out)
		}
	}
	if !strings.Contains(f.String(), "FLY_LOGS_TOKEN") {
		t.Errorf("Feed.String() lost the variable name: %s", f)
	}
}

func TestFeedConfigTakesTheMappingRoutes(t *testing.T) {
	path := writeMapping(t, func(s string) string {
		return strings.Replace(s, `"allowed_routes": []`, `"allowed_routes": ["/api/v1/items/:id"]`, 1)
	})
	entry := fmt.Sprintf(`{"name": "api", "fly_app": "fictionalco-api", "environment": "production", "org_slug": "acme",
		"token_env": "FLY_LOGS_TOKEN", "mapping_path": %q}`, path)
	if _, err := parse([]byte(feedConfig(`[`+entry+`]`)), feedEnv(nil)); err != nil {
		t.Errorf("a mapping with its own routes needs no allowed_routes in the feed: %v", err)
	}
}

func TestFeedConfigRejects(t *testing.T) {
	good := writeMapping(t, nil)
	otherApp := writeMapping(t, func(s string) string {
		return strings.Replace(s, `"source": "local-app",`, `"source": "local-app", "fly_app": "other-api",`, 1)
	})
	staging := writeMapping(t, func(s string) string {
		return strings.Replace(s, `"source": "local-app",`, `"source": "local-app", "environment": "staging",`, 1)
	})
	tests := []struct {
		name  string
		feeds string
		env   map[string]string
		want  []string
	}{
		{"no sources and no feeds", `[]`, nil, []string{"sources must list at least one source, or feeds at least one feed"}},
		{"bad names", `[{"name": "API feed", "fly_app": "a.b", "org_slug": "Acme Org", "token_env": "FLY_LOGS_TOKEN", "mapping_path": "` + good + `"}]`, nil,
			[]string{"feeds[0].name must be", "feeds[0].fly_app must be a Fly app name", "feeds[0].org_slug must be",
				"feeds[0].environment is required"}},
		{"duplicates", `[` + feedEntry(good, "") + `, ` + feedEntry(good, "") + `]`, nil,
			[]string{`feeds[1].name "api" is a duplicate`, `feeds[1].fly_app "fictionalco-api" is paired twice`}},
		{"missing token", `[` + feedEntry(good, "") + `]`, map[string]string{"FLY_LOGS_TOKEN": ""},
			[]string{"feeds[0]: environment variable FLY_LOGS_TOKEN is unset or empty"}},
		{"token on two lines", `[` + feedEntry(good, "") + `]`, map[string]string{"FLY_LOGS_TOKEN": feedToken + "\nx"},
			[]string{"feeds[0]: environment variable FLY_LOGS_TOKEN must hold the token on one line"}},
		{"token shared with the operator", `[` + feedEntry(good, "") + `]`, map[string]string{"FLY_LOGS_TOKEN": operatorSecret},
			[]string{"feeds[0]: the token in FLY_LOGS_TOKEN is also the operator token", "operator: the token in NIGHTWATCH_OPERATOR_TOKEN is also the token of feed api"}},
		{"token shared with the evidence service", `[` + feedEntry(good, "") + `]`, map[string]string{"FLY_LOGS_TOKEN": "evidence-secret"},
			[]string{"feeds[0]: the token in FLY_LOGS_TOKEN is also the evidence token"}},
		{"no mapping", `[{"name": "api", "fly_app": "fictionalco-api", "environment": "production", "org_slug": "acme", "token_env": "FLY_LOGS_TOKEN"}]`, nil,
			[]string{"feeds[0].mapping_path is required"}},
		{"missing mapping file", `[` + feedEntry("/nonexistent/mapping.json", "") + `]`, nil,
			[]string{"feeds[0]: mapping_path: open /nonexistent/mapping.json"}},
		{"no routes anywhere", `[` + strings.Replace(feedEntry(good, ""), `"allowed_routes": ["/api/v1/items/:id/export.csv"]`, `"allowed_routes": []`, 1) + `]`, nil,
			[]string{"feeds[0]: binding: a live feed needs the route templates to accept"}},
		{"raw path as a route", `[` + strings.Replace(feedEntry(good, ""), `:id/export.csv`, `42/export.csv`, 1) + `]`, nil,
			[]string{"allowed_routes[0] must be a route template"}},
		{"mapping for another app", `[` + feedEntry(otherApp, "") + `]`, nil,
			[]string{`feeds[0]: binding: the mapping belongs to the Fly app "other-api"`}},
		{"mapping approved for staging", `[` + feedEntry(staging, "") + `]`, nil,
			[]string{`feeds[0]: binding: the mapping was approved for the environment "staging"`}},
		{"mapping changed after pairing", `[` + feedEntry(good, `, "mapping_sha256": "`+strings.Repeat("0", 64)+`"`) + `]`, nil,
			[]string{"feeds[0]: the mapping in " + good + " changed after pairing"}},
		{"server with credentials", `[` + feedEntry(good, `, "server_url": "nats://acme:secret@[fdaa::3]:4223"`) + `]`, nil,
			[]string{"feeds[0].server_url must not contain credentials"}},
		{"TLS server", `[` + feedEntry(good, `, "server_url": "tls://[fdaa::3]:4223"`) + `]`, nil,
			[]string{"feeds[0].server_url must be a nats:// URL"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse([]byte(feedConfig(tc.feeds)), feedEnv(tc.env))
			if err == nil {
				t.Fatal("parse() succeeded, want an error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error does not mention %q:\n%v", w, err)
				}
			}
			if strings.Contains(err.Error(), "fm2_") || strings.Contains(err.Error(), operatorSecret) {
				t.Errorf("error holds a secret:\n%v", err)
			}
		})
	}
}

// signInEntry is one paired feed for the saved mapping at path, with the
// sign-in routes approved and the given sign_in section.
func signInEntry(path, signIn string) string {
	return fmt.Sprintf(`{"name": "api", "fly_app": "fictionalco-api", "environment": "production", "org_slug": "acme",
		"token_env": "FLY_LOGS_TOKEN", "mapping_path": %q, "allowed_routes": ["/auth/login", "/v1/account"],
		"sign_in": %s}`, path, signIn)
}

func TestFeedSignIn(t *testing.T) {
	path := writeMapping(t, nil)
	cfg, err := parse([]byte(feedConfig(`[`+signInEntry(path, `{"operation": "POST /auth/login", "session_prefix": "sess-"}`)+`]`)),
		feedEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.Feeds[0].SignIn; s.Operation != "POST /auth/login" || s.SessionPrefix != "sess-" {
		t.Errorf("sign_in = %+v", s)
	}
	// Pairing writes no sign_in key for a feed without the section.
	f := cfg.Feeds[0]
	f.SignIn = FeedSignIn{}
	if strings.Contains(f.String(), "sign_in") {
		t.Errorf("an empty section is written: %s", f)
	}
	// A feed without allowed_routes takes the mapping's, and so does the
	// sign-in operation.
	withRoutes := writeMapping(t, func(s string) string {
		return strings.Replace(s, `"allowed_routes": []`, `"allowed_routes": ["/auth/login"]`, 1)
	})
	entry := fmt.Sprintf(`{"name": "api", "fly_app": "fictionalco-api", "environment": "production", "org_slug": "acme",
		"token_env": "FLY_LOGS_TOKEN", "mapping_path": %q, "sign_in": {"operation": "POST /auth/login"}}`, withRoutes)
	if _, err := parse([]byte(feedConfig(`[`+entry+`]`)), feedEnv(nil)); err != nil {
		t.Errorf("a sign-in operation on a route of the mapping: %v", err)
	}
}

func TestFeedSignInRejects(t *testing.T) {
	path := writeMapping(t, nil)
	withRoutes := writeMapping(t, func(s string) string {
		return strings.Replace(s, `"allowed_routes": []`, `"allowed_routes": ["/auth/login"]`, 1)
	})
	mappingRoutes := fmt.Sprintf(`{"name": "api", "fly_app": "fictionalco-api", "environment": "production", "org_slug": "acme",
		"token_env": "FLY_LOGS_TOKEN", "mapping_path": %q, "sign_in": {"operation": "POST /auth/signin"}}`, withRoutes)
	operation := "feeds[0].sign_in.operation must be an upper-case method, one space and a route template"
	prefix := "feeds[0].sign_in.session_prefix must be 2 to 16 lowercase letters and digits"
	for _, tc := range []struct {
		name, feed, want string
	}{
		{"lower-case method", signInEntry(path, `{"operation": "post /auth/login"}`), operation},
		{"no method", signInEntry(path, `{"operation": "/auth/login"}`), operation},
		{"raw path", signInEntry(path, `{"operation": "POST /auth/login/42"}`), operation},
		{"route outside the feed", signInEntry(path, `{"operation": "POST /auth/logout"}`),
			"feeds[0].sign_in.operation must use one of the feed's allowed_routes"},
		{"route outside the mapping", mappingRoutes, "feeds[0]: sign_in.operation must use one of the mapping's allowed_routes"},
		{"upper-case prefix", signInEntry(path, `{"operation": "POST /auth/login", "session_prefix": "Sess-"}`), prefix},
		{"prefix without a hyphen", signInEntry(path, `{"session_prefix": "sess"}`), prefix},
		{"prefix of a hyphen", signInEntry(path, `{"session_prefix": "-"}`), prefix},
		{"prefix with wildcards", signInEntry(path, `{"session_prefix": "s_%-"}`), prefix},
		{"long prefix", signInEntry(path, `{"session_prefix": "sessionsessionses-"}`), prefix},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse([]byte(feedConfig(`[`+tc.feed+`]`)), feedEnv(nil))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("parse() = %v, want an error with %q", err, tc.want)
			}
		})
	}
	// pair-feed checks the entry without the mapping file.
	if err := CheckFeeds([]Feed{{Name: "api", FlyApp: "fictionalco-api", Environment: "production", OrgSlug: "acme",
		TokenEnv: "FLY_LOGS_TOKEN", MappingPath: path, AllowedRoutes: []string{"/auth/login"},
		SignIn: FeedSignIn{Operation: "POST /auth/logout"}}}); err == nil {
		t.Error("CheckFeeds accepts a sign-in operation outside the feed's routes")
	}
}
