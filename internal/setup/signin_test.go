package setup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	stdmaps "maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/demo"
)

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func writeJSON(t *testing.T, path string, doc any) {
	t.Helper()
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, b)
}

// exampleAccounts is the number of accounts in the example demo config.
const exampleAccounts = 10

// examplePasswords are the password variables of the example accounts.
var examplePasswords = func() []string {
	var out []string
	for i := 1; i <= exampleAccounts; i++ {
		out = append(out, fmt.Sprintf("NIGHTWATCH_DEMO_PASSWORD_%02d", i))
	}
	return out
}()

// passwordsOf returns the account passwords of each app that holds one.
func (h *harness) passwordsOf() map[string]map[string]string {
	h.fly.mu.Lock()
	defer h.fly.mu.Unlock()
	out := map[string]map[string]string{}
	for app, vals := range h.fly.secrets {
		for name, v := range vals {
			if strings.HasPrefix(name, "NIGHTWATCH_DEMO_PASSWORD_") {
				if out[app] == nil {
					out[app] = map[string]string{}
				}
				out[app][name] = v
			}
		}
	}
	return out
}

// checkPasswords checks that the demo app and the sync job hold the same
// eight passwords, each with its own value, and that no other app holds
// one. It returns the passwords.
func checkPasswords(t *testing.T, h *harness) map[string]string {
	t.Helper()
	got := h.passwordsOf()
	demoApp, sync := got["nightwatch-demo"], got["nightwatch-demo-sync"]
	if len(got) != 2 || len(demoApp) != len(examplePasswords) || !stdmaps.Equal(demoApp, sync) {
		t.Fatalf("passwords on %d apps: nightwatch-demo %v, nightwatch-demo-sync %v, same values %v; want the same %d on both demo apps",
			len(got), slices.Sorted(stdmaps.Keys(demoApp)), slices.Sorted(stdmaps.Keys(sync)), stdmaps.Equal(demoApp, sync), len(examplePasswords))
	}
	seen := map[string]bool{}
	for _, name := range examplePasswords {
		v := demoApp[name]
		if len(v) < 20 || seen[v] {
			t.Errorf("%s is shorter than 20 characters or shares its value", name)
		}
		seen[v] = true
	}
	return demoApp
}

// loadDemoConfigs loads the rendered demo configs as the demo apps do,
// with the secrets that setup staged on each app as their environment.
func loadDemoConfigs(t *testing.T, h *harness) (demo.AppConfig, demo.SyncConfig) {
	t.Helper()
	h.fly.mu.Lock()
	appEnv, syncEnv := stdmaps.Clone(h.fly.secrets["nightwatch-demo"]), stdmaps.Clone(h.fly.secrets["nightwatch-demo-sync"])
	h.fly.mu.Unlock()
	setEnv := func(env map[string]string) {
		for name, v := range env {
			t.Setenv(name, v)
		}
	}
	setEnv(appEnv)
	app, err := demo.LoadAppConfig(configPath(h.repo, "demo-app"))
	if err != nil {
		t.Fatalf("the demo app refuses its rendered config: %v", err)
	}
	for name := range appEnv {
		os.Unsetenv(name)
	}
	setEnv(syncEnv)
	sync, err := demo.LoadSyncConfig(configPath(h.repo, "demo-sync"))
	if err != nil {
		t.Fatalf("the sync job refuses its rendered config: %v", err)
	}
	return app, sync
}

// checkSignInConfigs checks that every account of the rendered demo app
// can sign in, that the sync job signs in as each of them, familiar or
// rare, with the password that the app checks, and that the sync config
// holds the example's sign-in client.
func checkSignInConfigs(t *testing.T, h *harness) {
	t.Helper()
	app, sync := loadDemoConfigs(t, h)
	passwords := map[string]string{}
	for _, a := range app.Accounts {
		if a.Password == "" {
			t.Errorf("the demo app's account %s has no password", a.Username)
		}
		passwords[a.Username] = a.Password
	}
	signIns := slices.Concat(sync.SignInAccounts, sync.RareSignInAccounts)
	if len(app.Accounts) != exampleAccounts || len(signIns) != len(app.Accounts) || len(sync.RareSignInAccounts) == 0 {
		t.Errorf("the demo app has %d accounts and the sync job signs in as %d, %d of them rare; want all of them, some rare",
			len(app.Accounts), len(signIns), len(sync.RareSignInAccounts))
	}
	for _, a := range signIns {
		if a.Password == "" || a.Password != passwords[a.Username] {
			t.Errorf("the sync job's password for %s does not match the demo app's", a.Username)
		}
	}
	example := readJSON(t, filepath.Join(h.repo, "deploy", "demo-sync.example.json"))
	rendered := readRendered(t, h, "demo-sync")
	for _, k := range signInClientKeys {
		if !sameJSON(t, rendered[k], example[k]) {
			t.Errorf("rendered demo-sync.json %s = %v, want the example's", k, rendered[k])
		}
	}
}

// A first run with the demo generates every account password, stages the
// same values on the demo app and the sync job inside their secret sets,
// and renders the accounts and the sign-in client. Without a paired feed,
// the next steps say how to pair one. A rerun changes nothing.
func TestSignInOnAFreshInstall(t *testing.T) {
	h := withConnectors(newHarness(t))
	out, err := h.run(context.Background(), yesWith(func(o *Options) { o.Demo = on() }), Auto{})
	if err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	for _, want := range []string{
		"nightwatch-demo: NIGHTWATCH_DEMO_INTEGRATION_TOKEN, NIGHTWATCH_DEMO_BOOKING_TOKEN, NIGHTWATCH_ACCESS_AUDIT_TOKEN, NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN, " +
			strings.Join(examplePasswords, ", ") + "\n",
		"nightwatch-demo-sync: NIGHTWATCH_DEMO_INTEGRATION_TOKEN, NIGHTWATCH_DEMO_BOOKING_TOKEN, NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN, NIGHTWATCH_SCHEDULER_PRIVATE_KEY, " +
			strings.Join(examplePasswords, ", ") + "\n",
		fmt.Sprintf("staged %d secrets for nightwatch-demo", 4+exampleAccounts),
		"The detector sees the demo's sign-ins only through a paired log feed of nightwatch-demo.",
		"-routes /v1/records,/v1/bookings,/auth/login,/v1/account,/v1/customers/export",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	for _, app := range []string{"nightwatch-demo", "nightwatch-demo-sync"} {
		if n := countPrefix(h.ev.all(), "fly secrets import "+app+" "); n != 1 {
			t.Errorf("%d secret imports for %s, want one with its whole set", n, app)
		}
	}
	passwords := checkPasswords(t, h)
	checkSignInConfigs(t, h)
	if _, ok := readRendered(t, h, "detector")["feeds"]; ok {
		t.Error("the rendered detector config has feeds, but nothing paired one")
	}
	checkNoSecretLeaks(t, h, out)

	before := len(h.fly.mutations())
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	if m := h.fly.mutations()[before:]; len(m) != 0 {
		t.Errorf("the rerun changed %q", m)
	}
	if !stdmaps.Equal(checkPasswords(t, h), passwords) {
		t.Error("the rerun replaced a password")
	}
}

// operatorDemoApp is an operator's copy of the demo app config from before
// the accounts: the integration credential, no detector section, no
// accounts.
const operatorDemoApp = `{
  "listen_addr": "0.0.0.0:8080",
  "service": "analytics",
  "environment": "demo",
  "source": "access-audit",
  "credentials": [
    {"token_env": "NIGHTWATCH_DEMO_INTEGRATION_TOKEN", "credential_ref": "cred-17", "integration_ref": "analytics-sync", "display_name": "Report sync"}
  ],
  "evidence": {"url": "http://nightwatch-evidence.internal:8080", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"}
}`

// operatorSync is an operator's copy of the sync config without a sign-in
// client.
const operatorSync = `{
  "target_url": "https://nightwatch-demo.fly.dev",
  "token_env": "NIGHTWATCH_DEMO_INTEGRATION_TOKEN",
  "credential_ref": "cred-17",
  "dataset_scope": "analytics.records",
  "evidence": {"url": "http://nightwatch-evidence.internal:8080", "token_env": "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN"},
  "scheduler_key_env": "NIGHTWATCH_SCHEDULER_PRIVATE_KEY"
}`

// pairedMapping is a saved mapping of the demo app's logs that lists no
// routes of its own, so the feed's routes decide.
const pairedMapping = `{
  "version": 1,
  "source": "local-first-run",
  "completed": {"field": "msg", "equals": "request.completed"},
  "fields": {"time": "time", "request_id": "request_ref", "method": "method", "route_template": "route", "status": "status",
    "credential_ref": "credential_ref"},
  "time_unit": "rfc3339",
  "trusted_fields": ["credential_ref"],
  "allowed_routes": [],
  "request_ids_unique": false
}`

// withOperatorCopies writes the operator's copies of an installation from
// before sign-in: the demo configs above, and a detector config with a
// paired feed of the demo app that allows the records and bookings routes
// only. The feed's mapping is at mappingPath.
func withOperatorCopies(t *testing.T, h *harness, mappingPath string) map[string]any {
	t.Helper()
	writeFile(t, filepath.Join(h.repo, "deploy", "demo-app.json"), []byte(operatorDemoApp))
	writeFile(t, filepath.Join(h.repo, "deploy", "demo-sync.json"), []byte(operatorSync))
	sum := sha256.Sum256([]byte(pairedMapping))
	feed := map[string]any{"name": "nw-demo", "fly_app": "nightwatch-demo", "environment": "production", "org_slug": "personal",
		"token_env": "NIGHTWATCH_FLY_LOGS_TOKEN", "mapping_path": mappingPath, "mapping_sha256": hex.EncodeToString(sum[:]),
		"allowed_routes": []any{"/v1/records", "/v1/bookings"}}
	detector := readExample(t, h.repo)
	detector["feeds"] = []any{feed}
	writeJSON(t, filepath.Join(h.repo, "deploy", "detector.json"), detector)
	return feed
}

// An installation from before sign-in has no account passwords, and its
// rendered configs have no accounts, no sign-in client and no sign_in
// section in the demo feed. The next run adds the passwords to both demo
// apps and keeps every other secret, renders all of it into the configs,
// and deploys the detector before the demo apps. The detector accepts the rendered
// config with the feed's unchanged mapping. A second run changes nothing.
func TestSignInOnAnExistingInstall(t *testing.T) {
	h := withConnectors(newHarness(t))
	mappingPath := filepath.Join(t.TempDir(), "nw-demo.mapping.json")
	writeFile(t, mappingPath, []byte(pairedMapping))
	feed := withOperatorCopies(t, h, mappingPath)
	opts := yesWith(func(o *Options) { o.Demo, o.Containment = on(), on() })
	if out, err := h.run(context.Background(), opts, Auto{}); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}

	// Turn the installation into one from before sign-in.
	h.fly.mu.Lock()
	for _, app := range []string{"nightwatch-demo", "nightwatch-demo-sync"} {
		for _, name := range examplePasswords {
			delete(h.fly.secrets[app], name)
		}
	}
	others := maps2(h.fly.secrets)
	h.fly.mu.Unlock()
	old := map[string]map[string]any{}
	for _, role := range []string{"detector", "demo-app", "demo-sync"} {
		old[role] = readRendered(t, h, role)
	}
	delete(old["demo-app"], "accounts")
	for _, k := range signInClientKeys {
		delete(old["demo-sync"], k)
	}
	old["detector"]["feeds"] = []any{feed}
	for role, doc := range old {
		writeJSON(t, configPath(h.repo, role), doc)
	}
	state, err := loadState(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	for app := range state.Deployed {
		state.Deployed[app] = "before sign-in"
	}
	if err := state.save(h.repo); err != nil {
		t.Fatal(err)
	}
	start := len(h.ev.all())

	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	wantSecrets := "change  secrets: add new account passwords " + strings.Join(examplePasswords, ", ") +
		" to nightwatch-demo and nightwatch-demo-sync; keep every other secret"
	if l := planLine(out, "change  secrets"); l != wantSecrets {
		t.Errorf("secrets plan line = %q\nwant %q", l, wantSecrets)
	}
	for _, want := range []string{
		"change  configs in deploy/generated: render detector.json, demo-app.json, demo-sync.json\n",
		"the feed nw-demo gets the routes /auth/login, /v1/account, /v1/customers/export and a sign_in section; " +
			"if its mapping lists allowed_routes, they must hold these routes, or the detector refuses its config\n",
		fmt.Sprintf("staged %d account passwords for nightwatch-demo\n", exampleAccounts),
		fmt.Sprintf("staged %d account passwords for nightwatch-demo-sync\n", exampleAccounts),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(out, "generated secrets exist") {
		t.Error("setup asked for -rotate-keys")
	}
	evs := h.ev.all()[start:]
	passwordNames := strings.Join(examplePasswords, ",")
	if countPrefix(evs, "fly secrets import") != 2 ||
		countPrefix(evs, "fly secrets import nightwatch-demo "+passwordNames) != 1 ||
		countPrefix(evs, "fly secrets import nightwatch-demo-sync "+passwordNames) != 1 {
		t.Errorf("imports after the run: %q", evs)
	}
	assertOrder(t, evs, []string{
		"fly secrets import nightwatch-demo ",
		"fly deploy --app nightwatch-evidence ",
		"fly deploy --app nightwatch-detector ",
		"fly deploy --app nightwatch-demo ",
		"fly deploy --app nightwatch-demo-sync ",
	})
	checkPasswords(t, h)
	h.fly.mu.Lock()
	for app, vals := range others {
		for name, v := range vals {
			if h.fly.secrets[app][name] != v {
				t.Errorf("%s %s changed; setup must keep every other secret", app, name)
			}
		}
	}
	h.fly.mu.Unlock()
	checkSignInConfigs(t, h)
	app := readRendered(t, h, "demo-app")
	if creds := app["credentials"].([]any); len(creds) != 2 || app["detector"] != nil {
		t.Errorf("rendered demo-app.json lost the copy's own keys: %v", app)
	}

	w := readRendered(t, h, "detector")
	got := w["feeds"].([]any)[0].(map[string]any)
	want := stdmaps.Clone(feed)
	want["allowed_routes"] = []any{"/v1/records", "/v1/bookings", "/auth/login", "/v1/account", "/v1/customers/export"}
	want["sign_in"] = map[string]any{"operation": "POST /auth/login", "session_prefix": "sess-"}
	if !sameJSON(t, got, want) {
		t.Errorf("rendered feed = %v\nwant %v", got, want)
	}
	if a := w["containment"].(map[string]any)["apps"].([]any)[0].(map[string]any); a["feed"] != "nw-demo" {
		t.Errorf("containment app = %v, want the paired feed", a)
	}
	checkDetectorLoads(t, h)
	checkNoSecretLeaks(t, h, out)

	before := len(h.fly.mutations())
	out, err = h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("third run: %v\n%s", err, out)
	}
	if m := h.fly.mutations()[before:]; len(m) != 0 {
		t.Errorf("the third run changed %q", m)
	}
}

// checkDetectorLoads loads the rendered detector config as the detector does:
// with the secrets that setup staged on the detector, a stand-in for the log
// stream's token, and the feed's mapping file.
func checkDetectorLoads(t *testing.T, h *harness) {
	t.Helper()
	h.fly.mu.Lock()
	env := stdmaps.Clone(h.fly.secrets["nightwatch-detector"])
	h.fly.mu.Unlock()
	env["NIGHTWATCH_FLY_LOGS_TOKEN"] = "fly-logs-token-for-tests"
	cfg, err := config.Load(configPath(h.repo, "detector"), func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("the detector refuses the rendered config: %v", err)
	}
	if len(cfg.Feeds) != 1 || cfg.Feeds[0].SignIn.Operation != "POST /auth/login" || cfg.Feeds[0].SignIn.SessionPrefix != "sess-" {
		t.Errorf("feeds = %+v", cfg.Feeds)
	}
}

// A password that one demo app lacks gets a new value on both, and every
// other password stays. Only the two demo apps deploy again.
func TestOnePasswordIsMissing(t *testing.T) {
	h := deployed(t)
	before := checkPasswords(t, h)
	h.fly.mu.Lock()
	delete(h.fly.secrets["nightwatch-demo-sync"], "NIGHTWATCH_DEMO_PASSWORD_03")
	h.fly.mu.Unlock()
	start := len(h.ev.all())

	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	want := "change  secrets: add new account passwords NIGHTWATCH_DEMO_PASSWORD_03 to nightwatch-demo and nightwatch-demo-sync; keep every other secret"
	if l := planLine(out, "change  secrets"); l != want {
		t.Errorf("secrets plan line = %q\nwant %q", l, want)
	}
	evs := h.ev.all()[start:]
	if countPrefix(evs, "fly secrets import") != 2 ||
		countPrefix(evs, "fly secrets import nightwatch-demo NIGHTWATCH_DEMO_PASSWORD_03") != 1 ||
		countPrefix(evs, "fly secrets import nightwatch-demo-sync NIGHTWATCH_DEMO_PASSWORD_03") != 1 {
		t.Errorf("imports after the run: %q", evs)
	}
	after := checkPasswords(t, h)
	for _, name := range examplePasswords {
		if changed := after[name] != before[name]; changed != (name == "NIGHTWATCH_DEMO_PASSWORD_03") {
			t.Errorf("%s changed %v", name, changed)
		}
	}
	for app, n := range map[string]int{"nightwatch-demo": 1, "nightwatch-demo-sync": 1, "nightwatch-detector": 0, "nightwatch-evidence": 0} {
		if got := countPrefix(evs, "fly deploy --app "+app+" "); got != n {
			t.Errorf("%s deployed %d times, want %d; events: %q", app, got, n, evs)
		}
	}
	checkNoSecretLeaks(t, h, out)
}

// Sections that the operator wrote stay as written: their own accounts,
// their own sign-in client without rare accounts, and their own sign_in
// section in the demo feed. The feed's allowed_routes still gain the
// sign-in routes. The passwords follow the operator's variables, and the
// sync job gets only a password whose account the demo app has with the
// same variable.
func TestRenderKeepsOperatorSignInSections(t *testing.T) {
	repo := testRepo(t)
	accounts := []any{
		map[string]any{"username": "ops-user", "password_env": "OPS_PASSWORD", "account_ref": "acct-9", "customer_records": json.Number("3")},
		map[string]any{"username": "ops-admin", "password_env": "OPS_ADMIN_PASSWORD", "account_ref": "acct-10", "customer_records": json.Number("1")},
	}
	app := readJSON(t, filepath.Join(repo, "deploy", "demo-app.example.json"))
	app["accounts"] = accounts
	writeJSON(t, filepath.Join(repo, "deploy", "demo-app.json"), app)
	signIns := []any{
		map[string]any{"username": "ops-user", "password_env": "OPS_PASSWORD"},
		map[string]any{"username": "ops-admin", "password_env": "OTHER_PASSWORD"},
	}
	sync := readJSON(t, filepath.Join(repo, "deploy", "demo-sync.example.json"))
	sync["sign_in_accounts"] = signIns
	delete(sync, "rare_sign_in_accounts")
	delete(sync, "rare_sign_in_interval")
	writeJSON(t, filepath.Join(repo, "deploy", "demo-sync.json"), sync)
	signIn := map[string]any{"operation": "POST /login", "session_prefix": "ops-"}
	detector := readExample(t, repo)
	detector["feeds"] = []any{map[string]any{"name": "acme-demo", "fly_app": "acme-demo", "allowed_routes": []any{"/v1/records", "/login"},
		"sign_in": signIn}}
	writeJSON(t, filepath.Join(repo, "deploy", "detector.json"), detector)

	v := containmentValues(false)
	out, err := renderConfigs(repo, v)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(role string) map[string]any {
		var doc map[string]any
		if err := json.Unmarshal(out[role], &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	if got := decode("demo-app")["accounts"]; !sameJSON(t, got, accounts) {
		t.Errorf("rendered accounts = %v, want the operator's", got)
	}
	gotSync := decode("demo-sync")
	if !sameJSON(t, gotSync["sign_in_accounts"], signIns) || gotSync["rare_sign_in_accounts"] != nil || gotSync["rare_sign_in_interval"] != nil {
		t.Errorf("rendered sign-in client = %v, %v, %v; want the operator's and no rare accounts",
			gotSync["sign_in_accounts"], gotSync["rare_sign_in_accounts"], gotSync["rare_sign_in_interval"])
	}
	feed := decode("detector")["feeds"].([]any)[0].(map[string]any)
	if !sameJSON(t, feed["sign_in"], signIn) ||
		!sameJSON(t, feed["allowed_routes"], []any{"/v1/records", "/login", "/auth/login", "/v1/account", "/v1/customers/export"}) {
		t.Errorf("rendered feed = %v", feed)
	}
	if again, err := renderConfigs(repo, v); err != nil || string(again["detector"]) != string(out["detector"]) {
		t.Errorf("a second render changed detector.json: %v", err)
	}

	set, err := newSecretSet("acme")
	if err != nil {
		t.Fatal(err)
	}
	defer set.wipe()
	passwords, err := demoPasswords(repo, v, set)
	if err != nil {
		t.Fatal(err)
	}
	want := []demoPassword{{"OPS_PASSWORD", []string{"acme-demo", "acme-demo-sync"}}, {"OPS_ADMIN_PASSWORD", []string{"acme-demo"}}}
	if !slices.EqualFunc(passwords, want, func(a, b demoPassword) bool { return a.name == b.name && slices.Equal(a.apps, b.apps) }) {
		t.Errorf("passwords = %v, want %v", passwords, want)
	}
}

// Setup refuses a password variable that is not a plain variable name, or
// that names a secret it generates for another use.
func TestDemoPasswordProblems(t *testing.T) {
	for _, tt := range []struct{ env, want string }{
		{"bad name", "accounts[0].password_env must be upper-case letters, digits and '_'"},
		{"NIGHTWATCH_DEMO_INTEGRATION_TOKEN", "accounts[0].password_env names NIGHTWATCH_DEMO_INTEGRATION_TOKEN, which setup generates for another use"},
	} {
		repo := testRepo(t)
		app := readJSON(t, filepath.Join(repo, "deploy", "demo-app.example.json"))
		app["accounts"] = []any{map[string]any{"username": "u", "password_env": tt.env, "account_ref": "acct-1", "customer_records": 1}}
		writeJSON(t, filepath.Join(repo, "deploy", "demo-app.json"), app)
		set, err := newSecretSet("acme")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := demoPasswords(repo, containmentValues(false), set); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("password_env %q: error = %v, want %q", tt.env, err, tt.want)
		}
		set.wipe()
	}
}

// A demo feed that takes its mapping's routes stops setup before any
// change, with what to do. A sign_in section of the operator's keeps the
// feed as it is, and setup goes on.
func TestDemoFeedWithoutRoutesStops(t *testing.T) {
	h := deployed(t)
	detector := readExample(t, h.repo)
	feed := map[string]any{"name": "nw-demo", "fly_app": "nightwatch-demo", "environment": "production", "org_slug": "personal",
		"token_env": "NIGHTWATCH_FLY_LOGS_TOKEN", "mapping_path": "/data/nw-demo.mapping.json", "allowed_routes": []any{}}
	detector["feeds"] = []any{feed}
	writeJSON(t, filepath.Join(h.repo, "deploy", "detector.json"), detector)
	start := len(h.fly.mutations())

	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err == nil {
		t.Fatalf("setup went on:\n%s", out)
	}
	for _, want := range []string{
		"stop    configs in deploy/generated: see below",
		"- configs in deploy/generated: the feed nw-demo of nightwatch-demo takes the routes of its mapping, " +
			"so setup cannot add the sign-in routes /auth/login, /v1/account, /v1/customers/export.",
		"To keep the feed as it is, give it a sign_in section in deploy/detector.json",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if m := h.fly.mutations()[start:]; len(m) != 0 {
		t.Errorf("setup changed %q", m)
	}

	feed["sign_in"] = map[string]any{"operation": "POST /auth/login", "session_prefix": "sess-"}
	writeJSON(t, filepath.Join(h.repo, "deploy", "detector.json"), detector)
	if out, err := h.run(context.Background(), Options{Yes: true}, Auto{}); err != nil {
		t.Fatalf("with the operator's sign_in section: %v\n%s", err, out)
	}
	if got := readRendered(t, h, "detector")["feeds"].([]any)[0]; !sameJSON(t, got, feed) {
		t.Errorf("rendered feed = %v, want the operator's as written", got)
	}
}
