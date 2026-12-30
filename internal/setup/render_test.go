package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func testRenderValues(demo bool) renderValues {
	return renderValues{names: names{prefix: "acme", investigator: "acme-investigator", notifier: "acme-notifier"},
		notifierURL: "https://n.sprites.app", investigatorURL: "https://i.sprites.app",
		wake: wakeKey{ID: "watchman-1", PublicKey: "k"}, email: "ops@nightwatch.test", from: DefaultFrom, demo: demo,
		jobReceipts: demo}
}

func TestRenderKeepsOperatorRegions(t *testing.T) {
	repo := testRepo(t)
	data, err := os.ReadFile(filepath.Join(repo, "deploy", "watchman.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	// regions nil leaves expected_regions out.
	baseline := func(cred string, regions []any) map[string]any {
		b := map[string]any{"service": "api", "environment": "production", "integration_ref": "vendor",
			"credential_ref": cred, "expected_per_minute": 12}
		if regions != nil {
			b["expected_regions"] = regions
		}
		return b
	}
	doc["baselines"] = []any{
		baseline("explicit", []any{"fly-fra", "fly-ams"}),
		baseline("empty", []any{}),
		baseline("unset", nil),
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "deploy", "watchman.json"), b)

	out, err := renderConfigs(repo, testRenderValues(true))
	if err != nil {
		t.Fatal(err)
	}
	var rendered struct {
		Baselines []struct {
			CredentialRef   string    `json:"credential_ref"`
			ExpectedRegions *[]string `json:"expected_regions"`
		} `json:"baselines"`
	}
	if err := json.Unmarshal(out["watchman"], &rendered); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"explicit": {"fly-fra", "fly-ams"}, "empty": {}, "unset": {"fly-iad"}}
	if len(rendered.Baselines) != len(want) {
		t.Fatalf("baselines = %+v", rendered.Baselines)
	}
	for _, got := range rendered.Baselines {
		if got.ExpectedRegions == nil || !slices.Equal(*got.ExpectedRegions, want[got.CredentialRef]) {
			t.Errorf("%s regions = %v, want %v", got.CredentialRef, got.ExpectedRegions, want[got.CredentialRef])
		}
	}
}

func TestRenderPointsAtFixturesOnlyForTheDemo(t *testing.T) {
	repo := testRepo(t)
	for _, demo := range []bool{true, false} {
		out, err := renderConfigs(repo, testRenderValues(demo))
		if err != nil {
			t.Fatal(err)
		}
		var evidence map[string]any
		if err := json.Unmarshal(out["evidence"], &evidence); err != nil {
			t.Fatal(err)
		}
		dir, set := evidence["fixtures_dir"]
		switch {
		case demo && dir != "/etc/nightwatch/fixtures/evidence":
			t.Errorf("demo fixtures_dir = %v", dir)
		case !demo && set:
			t.Errorf("an installation without the demo has fixtures_dir %v", dir)
		}
	}
}

// containmentValues are the render values of an installation with
// containment and a wake key that differs from the examples' placeholder.
func containmentValues(on bool) renderValues {
	v := testRenderValues(true)
	v.wake = wakeKey{ID: "watchman-abcd1234", PublicKey: "wake-public-key"}
	if on {
		v.names.containment, v.names.responder, v.responderURL = true, "acme-responder", "https://acme-responder-x.sprites.app"
	}
	return v
}

// renderRole renders every config and returns the one of role, decoded.
func renderRole(t *testing.T, repo string, v renderValues, role string) (map[string]any, []byte) {
	t.Helper()
	out, err := renderConfigs(repo, v)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out[role], &doc); err != nil {
		t.Fatal(err)
	}
	return doc, out[role]
}

// sameJSON reports whether two decoded documents hold the same values.
func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(ja) == string(jb)
}

// An operator's copy of the demo app config lists one credential and has
// no watchman section, so the app sends no access events. The render adds
// the booking credential, the example's accounts, and with containment the
// example's admin section with the wake key. Every other key stays as the
// copy has it, and the watchman section stays missing. A second render
// changes nothing.
func TestRenderAddsTheBookingAppToAnOperatorCopy(t *testing.T) {
	const copyJSON = `{
  "listen_addr": "0.0.0.0:8080",
  "service": "analytics",
  "environment": "demo",
  "source": "access-audit",
  "credentials": [
    {"token_env": "NIGHTWATCH_DEMO_INTEGRATION_TOKEN", "credential_ref": "cred-17", "integration_ref": "analytics-sync", "display_name": "Report sync"}
  ],
  "evidence": {"url": "http://nightwatch-evidence.internal:8080", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"}
}`
	booking := map[string]any{"token_env": "NIGHTWATCH_DEMO_BOOKING_TOKEN", "credential_ref": "cred-23", "integration_ref": "booking-app",
		"display_name": "Booking app"}
	for _, on := range []bool{false, true} {
		repo := testRepo(t)
		writeFile(t, filepath.Join(repo, "deploy", "demo-app.json"), []byte(copyJSON))
		got, rendered := renderRole(t, repo, containmentValues(on), "demo-app")

		var want map[string]any
		if err := json.Unmarshal([]byte(copyJSON), &want); err != nil {
			t.Fatal(err)
		}
		want["credentials"] = append(want["credentials"].([]any), booking)
		want["accounts"] = readJSON(t, filepath.Join(repo, "deploy", "demo-app.example.json"))["accounts"]
		want["evidence"].(map[string]any)["url"] = "http://acme-evidence.internal:8080"
		if on {
			want["admin"] = map[string]any{"listen_addr": ":8081", "app": "acme-demo",
				"wake_signing": map[string]any{"key_id": "watchman-abcd1234", "public_key": "wake-public-key"}}
		}
		if !sameJSON(t, got, want) {
			t.Errorf("containment %v: rendered demo-app.json =\n%s\nwant\n%v", on, rendered, want)
		}

		writeFile(t, filepath.Join(repo, "deploy", "demo-app.json"), rendered)
		if _, again := renderRole(t, repo, containmentValues(on), "demo-app"); string(again) != string(rendered) {
			t.Errorf("containment %v: a second render changed demo-app.json:\n%s", on, again)
		}
	}
}

// A copy that lists the booking credential already, under its own name,
// keeps it as written and gets no second one.
func TestRenderKeepsAnOperatorsBookingCredential(t *testing.T) {
	repo := testRepo(t)
	writeFile(t, filepath.Join(repo, "deploy", "demo-app.json"), []byte(`{"credentials": [
		{"token_env": "NIGHTWATCH_DEMO_BOOKING_TOKEN", "credential_ref": "cred-99", "integration_ref": "bookings-web"}]}`))
	got, rendered := renderRole(t, repo, containmentValues(false), "demo-app")
	if creds := got["credentials"].([]any); len(creds) != 1 || creds[0].(map[string]any)["credential_ref"] != "cred-99" {
		t.Errorf("rendered demo-app.json = %s", rendered)
	}
}

// An operator's copy of the sync config without booking_token_env gets it,
// with job receipts on and off, so the sync job books. Its old public
// target_url becomes the demo app's Flycast address.
func TestRenderAddsTheBookingTokenToASyncCopy(t *testing.T) {
	for _, receipts := range []bool{true, false} {
		repo := testRepo(t)
		writeFile(t, filepath.Join(repo, "deploy", "demo-sync.json"), []byte(`{"target_url": "https://nightwatch-demo.fly.dev",
			"token_env": "NIGHTWATCH_DEMO_INTEGRATION_TOKEN", "credential_ref": "cred-17", "dataset_scope": "analytics.records"}`))
		v := containmentValues(false)
		v.jobReceipts = receipts
		got, rendered := renderRole(t, repo, v, "demo-sync")
		if got["booking_token_env"] != "NIGHTWATCH_DEMO_BOOKING_TOKEN" || got["target_url"] != "http://acme-demo.flycast" {
			t.Errorf("job receipts %v: rendered demo-sync.json = %s", receipts, rendered)
		}
	}
}

// An operator's Watchman copy without a containment section gets the
// example's with containment on, filled for the demo app and its paired
// feed. With containment off, it has none. Every other key stays.
func TestRenderAddsContainmentToAnOperatorCopy(t *testing.T) {
	repo := testRepo(t)
	example := readExample(t, repo)
	base := readExample(t, repo)
	delete(base, "containment")
	// The feed takes its mapping's routes, and its sign_in section is the
	// operator's, so setup keeps the feed as it is.
	base["feeds"] = []any{map[string]any{"name": "acme-demo-feed", "fly_app": "acme-demo", "environment": "demo",
		"sign_in": map[string]any{"operation": "POST /auth/login"}}}
	base["live"] = map[string]any{"feed": "acme-demo-feed", "operation": "GET /v1/records", "credential_ref": "cred-17"}
	b, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "deploy", "watchman.json"), b)

	got, rendered := renderRole(t, repo, containmentValues(true), "watchman")
	c, _ := got["containment"].(map[string]any)
	r, _ := c["responder"].(map[string]any)
	apps, _ := c["apps"].([]any)
	if r["url"] != "https://acme-responder-x.sprites.app" || r["sprite"] != "acme-responder" || r["token_env"] != "NIGHTWATCH_SPRITES_TOKEN" ||
		len(apps) != 1 {
		t.Fatalf("containment = %v", c)
	}
	app := apps[0].(map[string]any)
	wantCreds := example["containment"].(map[string]any)["apps"].([]any)[0].(map[string]any)["credentials"]
	if app["app"] != "acme-demo" || app["feed"] != "acme-demo-feed" || app["name"] != "Demo analytics API" || !sameJSON(t, app["credentials"], wantCreds) {
		t.Errorf("containment app = %v, want the demo app with its paired feed and the example's credentials", app)
	}
	if !sameJSON(t, got["live"], base["live"]) || !sameJSON(t, got["feeds"], base["feeds"]) {
		t.Errorf("the render changed the copy's own keys:\n%s", rendered)
	}

	got, rendered = renderRole(t, repo, containmentValues(false), "watchman")
	if _, ok := got["containment"]; ok || !sameJSON(t, got["live"], base["live"]) {
		t.Errorf("without containment, rendered watchman.json =\n%s", rendered)
	}
}

// With the demo, the evidence service's receipt source of the demo app may
// post the demo's session records: its sessions block names <prefix>-demo
// and the environment of the demo app's paired feed. Without that feed it
// keeps the copy's environment, or the example's. An operator copy without
// the block gets one.
func TestRenderBindsTheDemoSessions(t *testing.T) {
	sessionsOf := func(evidence map[string]any) any {
		for _, s := range evidence["receipt_sources"].([]any) {
			if m := s.(map[string]any); m["token_env"] == envDemoEvidenceToken {
				return m["sessions"]
			}
		}
		return nil
	}
	for _, tt := range []struct {
		name        string
		feed        map[string]any
		copyEnv     string
		environment string
	}{
		{"a paired demo feed", map[string]any{"name": "nw-demo", "fly_app": "acme-demo", "environment": "staging",
			"allowed_routes": []any{"/v1/records"}}, "", "staging"},
		{"no demo feed", nil, "", "production"},
		{"no demo feed and a copy of its own", nil, "demo", "demo"},
		{"a copy without the block", map[string]any{"name": "nw-demo", "fly_app": "acme-demo", "environment": "production",
			"allowed_routes": []any{"/v1/records"}}, "-", "production"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := testRepo(t)
			if tt.feed != nil {
				base := readExample(t, repo)
				base["feeds"] = []any{tt.feed}
				writeJSON(t, filepath.Join(repo, "deploy", "watchman.json"), base)
			}
			if tt.copyEnv != "" {
				evidence := readJSON(t, filepath.Join(repo, "fixtures", "evidence", "evidence.example.json"))
				src := evidence["receipt_sources"].([]any)[0].(map[string]any)
				if tt.copyEnv == "-" {
					delete(src, "sessions")
				} else {
					src["sessions"] = map[string]any{"service": "old-demo", "environment": tt.copyEnv}
				}
				writeJSON(t, filepath.Join(repo, "deploy", "evidence.json"), evidence)
			}
			got, _ := renderRole(t, repo, testRenderValues(true), "evidence")
			want := map[string]any{"service": "acme-demo", "environment": tt.environment}
			if s := sessionsOf(got); !sameJSON(t, s, want) {
				t.Errorf("demo app sessions = %v, want %v", s, want)
			}
		})
	}
}
