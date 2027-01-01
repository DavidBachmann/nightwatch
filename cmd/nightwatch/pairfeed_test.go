package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/feed/natstest"
)

const (
	pairApp      = "fictionalco-api"
	pairPassword = "FlyV1 fm2_pairing-token-do-not-log"
)

// detectorConfig is an operator's detector config without feeds. Its
// formatting must survive pairing.
const detectorConfig = `{
  "listen_addr": ":8080",
  "sources": [{"name": "access-audit", "token_env": "AUDIT_TOKEN", "kinds": ["read.completed", "heartbeat"]}],
  "notifier": {"url": "http://localhost:9000", "token_env": "SPRITES_TOKEN", "case_link_base": "http://localhost/cases"},
  "investigator": {"url": "http://localhost:9001", "token_env": "SPRITES_TOKEN"},
  "wake_signing": {"key_id": "detector-1", "private_key_env": "WAKE_KEY"}
}
`

func detectorEnv(k string) string {
	return map[string]string{
		"AUDIT_TOKEN":                        "audit-secret",
		"SPRITES_TOKEN":                      "sprites-secret",
		"WAKE_KEY":                           base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, ed25519.SeedSize)),
		"NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN": "evidence-secret",
		"NIGHTWATCH_GRANT_KEY":               strings.Repeat("g", 32),
		"NIGHTWATCH_OPERATOR_TOKEN":          "operator-secret-operator",
		defaultFeedTokenEnv:                  pairPassword,
	}[k]
}

// savedHandoff runs investigate on the export as a user would and returns
// the mapping file it saved.
func savedHandoff(t *testing.T, export string) string {
	t.Helper()
	mappingPath := filepath.Join(t.TempDir(), "mapping.json")
	var stdout, stderr bytes.Buffer
	f := investigateFlags{date: "2026-12-10", from: "02:00", to: "02:30", ids: "yes", trust: "keyId", asJSON: true, saveMapping: mappingPath}
	if err := investigate(context.Background(), export, f, session{}, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, stderr.String())
	}
	var saved struct {
		Source        string   `json:"source"`
		Environment   string   `json:"environment"`
		AllowedRoutes []string `json:"allowed_routes"`
		TrustedFields []string `json:"trusted_fields"`
	}
	data, err := os.ReadFile(mappingPath)
	if err != nil || json.Unmarshal(data, &saved) != nil {
		t.Fatalf("read the saved mapping: %v", err)
	}
	if !strings.HasPrefix(saved.Source, "local-") || saved.Environment != "" || len(saved.AllowedRoutes) != 0 || len(saved.TrustedFields) != 1 {
		t.Fatalf("the saved mapping is not the handoff this test needs: %s", data)
	}
	return mappingPath
}

func writeConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "detector.json")
	if err := os.WriteFile(path, []byte(detectorConfig), 0o640); err != nil {
		t.Fatal(err)
	}
	return path
}

func pairFlags(mapping, export, configPath string) pairFeedFlags {
	return pairFeedFlags{mappingPath: mapping, exportPath: export, flyApp: pairApp, environment: "production",
		org: "personal", tokenEnv: defaultFeedTokenEnv, configPath: configPath, yes: true}
}

// TestPairTheInvestigateHandoff pairs the unedited mapping from a real
// investigate run, then proves that a live completion from the app in
// production verifies the feed and a staging one never does.
func TestPairTheInvestigateHandoff(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	before, _ := os.ReadFile(mappingPath)
	configPath := writeConfig(t)

	var stdout, stderr bytes.Buffer
	if err := pairFeed(context.Background(), pairFlags(mappingPath, export, configPath), session{}, &stdout, &stderr); err != nil {
		t.Fatalf("pair-feed: %v\n%s", err, stderr.String())
	}
	preview := stderr.String()
	for _, want := range []string{
		"fictionalco-api in production", "logs.fictionalco-api.> on " + feed.DefaultServer,
		"mapping.json, unchanged. Its source label local-api becomes fictionalco-api.",
		"Trusted   credential (keyId)", "2 route templates seen in the export:",
		"GET " + usualRoute, "GET " + exportRoute, "20 completions in the export",
		"Fly organization personal, from NIGHTWATCH_FLY_LOGS_TOKEN", "can read every app in the organization",
		`"Waiting for first verified request"`, "staging too, never count",
	} {
		if !strings.Contains(preview, want) {
			t.Errorf("the preview lacks %q:\n%s", want, preview)
		}
	}
	if after, _ := os.ReadFile(mappingPath); !bytes.Equal(before, after) {
		t.Error("pairing edited the mapping file")
	}
	if strings.Contains(preview+stdout.String(), "fm2_") {
		t.Error("pairing printed the token")
	}

	cfg, err := config.Load(configPath, detectorEnv)
	if err != nil {
		t.Fatalf("load the paired config: %v", err)
	}
	f := cfg.Feeds[0]
	if f.Name != pairApp || f.FlyApp != pairApp || f.Environment != "production" || f.OrgSlug != "personal" ||
		f.TokenEnv != defaultFeedTokenEnv || f.Token != pairPassword || len(f.AllowedRoutes) != 2 || f.MappingSHA256 == "" {
		t.Fatalf("paired feed = %+v", f)
	}

	srv := natstest.NewServer(t, f.OrgSlug, f.Token)
	store, err := cases.Open(context.Background(), filepath.Join(t.TempDir(), "nightwatch.db"), cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://x"})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	c, err := feed.New(feed.Config{
		Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes, Mapping: f.Mapping,
		NATS:          feed.NATSOptions{Server: srv.URL(), User: f.OrgSlug, Password: f.Token, PingInterval: 20 * time.Millisecond},
		FlushInterval: 10 * time.Millisecond,
	}, store, clock.System{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		c.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	record := func() cases.FeedStatus {
		list, err := store.FeedStatuses(context.Background())
		if err != nil || len(list) != 1 {
			return cases.FeedStatus{}
		}
		return list[0]
	}
	waitFor(t, "the feed connects", func() bool { return record().Connected })

	line := func(app, id string) []byte {
		inner := fmt.Sprintf(`{"event":"http.completed","time":%d,"reqId":%q,"method":"GET","route":%q,"res":{"statusCode":200},"keyId":"key_1","tenant":"t_1"}`,
			time.Date(2026, 12, 11, 2, 10, 0, 0, time.UTC).UnixMilli(), id, exportRoute)
		b, _ := json.Marshal(map[string]any{
			"fly": map[string]any{"app": map[string]any{"name": app, "instance": "m1"}, "region": "fra"}, "message": inner,
			"timestamp": "2026-12-11T02:10:01Z",
		})
		return b
	}
	staging := pairApp + "-staging"
	srv.Publish("logs."+pairApp+".fra.m1", line(staging, "s-1"))
	staged := line(staging, "s-2")
	srv.SendRaw(fmt.Sprintf("MSG logs.%s.fra.m1 1 %d\r\n%s\r\n", staging, len(staged), staged))
	waitFor(t, "the staging lines are refused", func() bool { return record().OtherApps == 2 })
	if st := record(); !st.FirstVerifiedAt.IsZero() || feed.Assess(st, 0, time.Now()).State != feed.StateWaiting {
		t.Fatalf("staging lines changed coverage: %+v", st)
	}

	srv.Publish("logs."+pairApp+".fra.m1", line(pairApp, "p-1"))
	waitFor(t, "a production completion verifies the feed", func() bool { return !record().FirstVerifiedAt.IsZero() })
	obs, err := store.ObservationsSince(context.Background(), 0, 10)
	if err != nil || len(obs) != 1 || obs[0].Source != pairApp || obs[0].Environment != "production" ||
		obs[0].CredentialRef != "key_1" || obs[0].TenantRef != "" || obs[0].Operation != "GET "+exportRoute {
		t.Errorf("stored observations = %+v, %v; the credential trust must come from the file, and nothing more", obs, err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPairFeedKeepsTheConfigAndReplacesItsEntry(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	configPath := writeConfig(t)
	var stdout, stderr bytes.Buffer
	if err := pairFeed(context.Background(), pairFlags(mappingPath, export, configPath), session{}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "Config    "+configPath+": adds the feed fictionalco-api") {
		t.Errorf("the preview does not name the config:\n%s", stderr.String())
	}
	narrow := pairFlags(mappingPath, export, configPath)
	narrow.routes = exportRoute
	stderr.Reset()
	if err := pairFeed(context.Background(), narrow, session{}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "Exclude   lines on any other route") || !strings.Contains(stderr.String(), "GET "+usualRoute+"  ") {
		t.Errorf("the preview does not show the excluded operation:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), configPath+": replaces the feed fictionalco-api") {
		t.Errorf("the preview does not say that it replaces the feed:\n%s", stderr.String())
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	head := strings.TrimSuffix(detectorConfig, "\n}\n")
	if !strings.HasPrefix(string(data), head+",\n  \"feeds\": [\n    {") {
		t.Errorf("pairing changed the rest of the config:\n%s", data)
	}
	cfg, err := config.Load(configPath, detectorEnv)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Feeds) != 1 || len(cfg.Feeds[0].AllowedRoutes) != 1 || cfg.Feeds[0].AllowedRoutes[0] != exportRoute {
		t.Errorf("feeds after pairing again = %+v", cfg.Feeds)
	}
	if info, _ := os.Stat(configPath); info.Mode().Perm() != 0o640 {
		t.Errorf("config mode = %v, want 0640", info.Mode().Perm())
	}

	// A changed mapping no longer matches what pairing previewed.
	if err := os.WriteFile(mappingPath, append(data[:0:0], []byte(`{"version": 1}`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(configPath, detectorEnv); err == nil || !strings.Contains(err.Error(), "changed after pairing") {
		t.Errorf("load after the mapping changed: %v", err)
	}
}

func TestPairFeedNeedsConsent(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	configPath := writeConfig(t)
	f := pairFlags(mappingPath, export, configPath)
	f.yes = false

	var stdout, stderr bytes.Buffer
	if err := pairFeed(context.Background(), f, session{}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "-yes") {
		t.Errorf("a script without -yes: err = %v", err)
	}
	s, _ := scripted("n")
	if err := pairFeed(context.Background(), f, s, &stdout, &stderr); err != nil {
		t.Errorf("declining: %v", err)
	}
	closed, _ := scripted()
	closed.in.Reset(strings.NewReader(""))
	if err := pairFeed(context.Background(), f, closed, &stdout, &stderr); err != errInputClosed {
		t.Errorf("closed input: err = %v", err)
	}
	if data, _ := os.ReadFile(configPath); string(data) != detectorConfig {
		t.Errorf("the config changed without consent:\n%s", data)
	}
}

func TestPairFeedRefuses(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	for name, change := range map[string]func(*pairFeedFlags){
		"no routes":           func(f *pairFeedFlags) { f.exportPath = "" },
		"bad app":             func(f *pairFeedFlags) { f.flyApp = "Fictionalco API" },
		"no environment":      func(f *pairFeedFlags) { f.environment = "" },
		"raw path as a route": func(f *pairFeedFlags) { f.routes = "/api/v1/items/42" },
		"bad name":            func(f *pairFeedFlags) { f.name = "API Feed" },
		"bad org":             func(f *pairFeedFlags) { f.org = "Fictionalco Org" },
		"plain http server":   func(f *pairFeedFlags) { f.server = "http://[fdaa::3]:4223" },
		"empty token env":     func(f *pairFeedFlags) { f.tokenEnv = "" },
	} {
		t.Run(name, func(t *testing.T) {
			f := pairFlags(mappingPath, export, "")
			change(&f)
			var stdout, stderr bytes.Buffer
			if err := pairFeed(context.Background(), f, session{}, &stdout, &stderr); err == nil {
				t.Error("pair-feed succeeded")
			}
			if stdout.Len() > 0 {
				t.Errorf("a refused pairing wrote an entry: %s", stdout.String())
			}
		})
	}
}

// TestPairFeedRefusesAnAppPairedTwice pairs the app under a second name.
// The detector would refuse that config, so pairing must not write it.
func TestPairFeedRefusesAnAppPairedTwice(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	configPath := writeConfig(t)
	var stdout, stderr bytes.Buffer
	if err := pairFeed(context.Background(), pairFlags(mappingPath, export, configPath), session{}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(configPath)
	second := pairFlags(mappingPath, export, configPath)
	second.name = "api-second"
	err := pairFeed(context.Background(), second, session{}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), `fly_app "fictionalco-api" is paired twice`) {
		t.Errorf("pairing the app twice: err = %v", err)
	}
	if after, _ := os.ReadFile(configPath); !bytes.Equal(before, after) {
		t.Error("a refused pairing changed the config")
	}
}

// TestPairFeedListsEveryAcceptedRoute names a route that the export lacks
// and reads an export of Fly envelopes with the unedited mapping.
func TestPairFeedListsEveryAcceptedRoute(t *testing.T) {
	plain := writeExport(t)
	mappingPath := savedHandoff(t, plain)
	data, err := os.ReadFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	var fly bytes.Buffer
	for line := range bytes.SplitSeq(bytes.TrimSpace(data), []byte("\n")) {
		b, _ := json.Marshal(map[string]any{
			"fly":     map[string]any{"app": map[string]any{"name": pairApp, "instance": "m1"}, "region": "fra"},
			"message": string(line), "timestamp": "2026-12-10T02:10:01Z",
		})
		fly.Write(append(b, '\n'))
	}
	export := filepath.Join(t.TempDir(), "fly.jsonl")
	if err := os.WriteFile(export, fly.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	f := pairFlags(mappingPath, export, "")
	f.routes = exportRoute + ",/api/v1/items/:itemId/history"
	var stdout, stderr bytes.Buffer
	if err := pairFeed(context.Background(), f, session{}, &stdout, &stderr); err != nil {
		t.Fatalf("pair-feed: %v\n%s", err, stderr.String())
	}
	preview := stderr.String()
	for _, want := range []string{
		`Accept +2 route templates:`, `GET ` + regexp.QuoteMeta(exportRoute) + ` +20 completions in the export`,
		`/api/v1/items/:itemId/history +not in the export`, `(?s)Exclude.*GET ` + regexp.QuoteMeta(usualRoute) + ` +2380 completions`,
	} {
		if !regexp.MustCompile(want).MatchString(preview) {
			t.Errorf("the preview does not match %q:\n%s", want, preview)
		}
	}
	var entry config.Feed
	if err := json.Unmarshal(stdout.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(entry.MappingPath) || entry.MappingPath != mappingPath {
		t.Errorf("mapping path = %q, want the absolute path %q", entry.MappingPath, mappingPath)
	}
}

func TestPairFeedPrintsTheEntryWithoutAConfig(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	f := pairFlags(mappingPath, export, "")
	f.mappingAt = "/data/mapping.json"
	var stdout, stderr bytes.Buffer
	if err := pairFeed(context.Background(), f, session{}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &entry); err != nil {
		t.Fatalf("stdout is not one JSON entry: %v\n%s", err, stdout.String())
	}
	if entry["mapping_path"] != "/data/mapping.json" || entry["fly_app"] != pairApp || entry["environment"] != "production" ||
		entry["token_env"] != defaultFeedTokenEnv || entry["server_url"] != nil {
		t.Errorf("entry = %v", entry)
	}
}

// pair-feed asks no question, so its preview names a route that may be fixed
// and says how to accept it. It names no other left-out route.
func TestPairFeedNamesRouteWords(t *testing.T) {
	export := writeExport(t)
	mappingPath := savedHandoff(t, export)
	data, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"/api/v1/items/export", "/api/v1/items/acme"} {
		data = fmt.Appendf(data, `{"event":"http.completed","time":%d,"reqId":"r-%s","method":"GET","route":%q,"res":{"statusCode":200},"keyId":"key_1"}`+"\n",
			time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC).UnixMilli(), route, route)
	}
	if err := os.WriteFile(export, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f := pairFlags(mappingPath, export, writeConfig(t))
	p, err := preparePairing(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 completions in the export hold another word where an accepted template has a placeholder",
		"These may be fixed routes of your app: /api/v1/items/export\n", "To accept one, name it and every other route in -routes."} {
		if !strings.Contains(p.text(), want) {
			t.Errorf("the preview lacks %q:\n%s", want, p.text())
		}
	}
	f.routes = strings.Join([]string{usualRoute, exportRoute, "/api/v1/items/export"}, ",")
	if p, err = preparePairing(context.Background(), f); err != nil || !strings.Contains(p.text(), "GET /api/v1/items/export") || strings.Contains(p.text(), "acme") {
		t.Errorf("with -routes: %v\n%s", err, p.text())
	}
}
