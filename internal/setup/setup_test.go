package setup

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// firstRunPrompter answers the questions of a first interactive run: the
// defaults, the test address, yes to the plan, to the label switch and to
// the test email.
func firstRunPrompter(t *testing.T) *fakePrompter {
	return &fakePrompter{t: t,
		answers: map[string]string{"App prefix": "", "Alert email address": "ops@nightwatch.test", "Sender address": ""},
		confirm: map[string]bool{"Deploy the demo app": true, "Turn on assisted containment": false, "Apply this plan?": true, "Switch it to the label": true, "Send the test email?": true},
	}
}

// operatorAddsConnectors makes the connectors appear while setup waits:
// Resend first with the dashboard's name prefix, then OpenRouter with the
// label.
func operatorAddsConnectors(n int, s *fakeSprites) {
	has := func(id string) bool {
		return slices.ContainsFunc(s.conns, func(c map[string]any) bool { return c["id"] == id })
	}
	if n >= 3 && !has("conn_resend") {
		s.addConn("conn_resend", "resend", map[string]any{"name_prefix": "nightwatch-notifier"})
	}
	if n >= 6 && !has("conn_openrouter") {
		s.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	}
}

func TestFullRunThenNoOp(t *testing.T) {
	h := newHarness(t)
	// Someone else's connectors stay out of every decision.
	h.api.addConn("conn_other", "slack_bot", labels("other-team"))
	h.api.onList = operatorAddsConnectors
	h.fly.find["nightwatch-notifier"] = `{"query":"resend","match":"available","next_step":"Ask a person to connect Resend.",` +
		`"connector":{"provider":"resend","setup_url":"https://fly.io/dashboard/personal/sprites/connectors/new?type=resend&sprite=nightwatch-notifier"}}`

	out, err := h.run(context.Background(), Options{}, firstRunPrompter(t))
	if err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}

	wantOrder := []string{
		"fly apps create nightwatch-detector",
		"fly apps create nightwatch-evidence",
		"fly apps create nightwatch-demo",
		"fly apps create nightwatch-demo-sync",
		"fly apps create nightwatch-demo-crawl",
		"fly volumes create nightwatch-detector detector_data",
		"fly volumes create nightwatch-evidence evidence_data",
		"fly secrets import nightwatch-detector ",
		"fly secrets import nightwatch-evidence ",
		"fly secrets import nightwatch-demo ",
		"fly secrets import nightwatch-demo-sync ",
		"fly secrets import nightwatch-demo-crawl ",
		"api create sprite nightwatch-investigator [nightwatch-investigator]",
		"api create sprite nightwatch-notifier [nightwatch-notifier]",
		`api set egress policy nightwatch-investigator [{"action":"allow","domain":"sprite.internal"},{"action":"allow","domain":"nightwatch-evidence.flycast"},{"action":"deny","domain":"*"}]`,
		"sprites exec nightwatch-investigator true",
		`api set egress policy nightwatch-notifier [{"action":"allow","domain":"sprite.internal"},{"action":"deny","domain":"*"}]`,
		"sprites exec nightwatch-notifier true",
		`api create token {"description":"nightwatch-detector","services":{"http":[8080]},"sprites":{"nightwatch-investigator":["proxy"],"nightwatch-notifier":["proxy"]},"ttl":31536000}`,
		"fly secrets import nightwatch-detector NIGHTWATCH_SPRITES_TOKEN",
		"fly tokens create org personal",
		`api create fly connection policy={"sprite_labels":["nightwatch-investigator"]} destinations=[{"host":"nightwatch-evidence.flycast","ports":[8080]}]`,
		"fly ips allocate-v6 nightwatch-evidence",
		// The evidence service deploys before the Sprites and the detector, so
		// it never refuses the fields that a new investigator or the detector
		// sends.
		"fly deploy --build-only --app nightwatch-detector",
		"fly deploy --app nightwatch-evidence --image registry.fly.io/nightwatch-detector:nightwatch-",
		// The Sprites install before the detector deploys, so a new detector
		// never talks to an old notifier.
		"sprites push nightwatch-investigator nightwatch",
		"sprites push nightwatch-investigator investigator.json",
		"sprites service nightwatch-investigator /home/sprite/nightwatch/current/nightwatch investigator -config /home/sprite/nightwatch/current/investigator.json",
		"sprites push nightwatch-notifier notifier.json",
		"sprites service nightwatch-notifier /home/sprite/nightwatch/current/nightwatch notifier -config /home/sprite/nightwatch/current/notifier.json",
		"fly deploy --app nightwatch-detector --image registry.fly.io/nightwatch-detector:nightwatch-",
		"fly deploy --app nightwatch-demo --image registry.fly.io/nightwatch-detector:nightwatch-",
		"fly deploy --app nightwatch-demo-sync --image registry.fly.io/nightwatch-detector:nightwatch-",
		"sprite-env connectors find resend in nightwatch-notifier",
		`api patch connection conn_resend {"access_policy":{"sprite_labels":["nightwatch-notifier"]}}`,
		"sprite-env connectors find openrouter in nightwatch-investigator",
		"ssh nightwatch-detector /usr/local/bin/nightwatch doctor -role detector -investigator-sprite nightwatch-investigator -notifier-sprite nightwatch-notifier -after-sleep",
		"doctor investigator in nightwatch-investigator",
		"doctor notifier in nightwatch-notifier",
		"fly proxy nightwatch-detector 8081",
	}
	assertOrder(t, h.ev.all(), wantOrder)
	if n := countPrefix(h.ev.all(), "fly deploy --build-only"); n != 1 {
		t.Errorf("built the image %d times, want once", n)
	}
	if h.builder.builds != 1 {
		t.Errorf("built the Sprite binary %d times, want once", h.builder.builds)
	}
	if v := h.api.versions["POST /v1/oauth/connections/fly"]; v != "" {
		t.Errorf("the Fly connection request sent Sprites-Api-Version %q, want none", v)
	}
	for route, v := range h.api.versions {
		if route != "POST /v1/oauth/connections/fly" && v != SpritesAPIVersion {
			t.Errorf("%s sent Sprites-Api-Version %q, want %s", route, v, SpritesAPIVersion)
		}
	}
	if !slices.Contains(h.sleeps, coldWait) {
		t.Errorf("sleeps = %v, want the 45-second cold wait before the detector doctor", h.sleeps)
	}
	if h.detector.sent != 1 || h.fly.stopped != 1 {
		t.Errorf("test pages sent = %d, proxies stopped = %d; want 1 and 1", h.detector.sent, h.fly.stopped)
	}
	for _, want := range []string{
		"From: Nightwatch <onboarding@resend.dev>",
		"To:   ops@nightwatch.test",
		"resend accepted the test page (delivery 7, receipt re_receipt_1)",
		"https://fly.io/dashboard/personal/sprites/connectors/new?type=resend&sprite=nightwatch-notifier",
		"Expected monthly cost",
		"4 always-on Fly Machines, shared-cpu-1x with 256 MB in iad $8.76",
		"The demo's 2 Machines, and the evidence Machine that they keep on, cost $6.57 of it.",
		"fly proxy 18081:8081 -a nightwatch-detector",
		"Then open http://localhost:18081/cases and paste the operator token to sign in.",
		filepath.Join(h.config, "nightwatch", "nightwatch.operator-token"),
		"NIGHTWATCH_APP_PREFIX=nightwatch scripts/demo-attack.sh",
		"PASS  demo app flycast address: the traffic generators reach nightwatch-demo at http://nightwatch-demo.flycast",
		"PASS  demo app public addresses: nightwatch-demo has no public IP address",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}

	checkRendered(t, h)
	checkNoSecretLeaks(t, h, out)

	// The second run asks the questions again, takes every default, and
	// finds nothing to do. It asks for no plan confirmation and offers no
	// second test email.
	before := len(h.fly.mutations())
	second := &fakePrompter{t: t,
		answers: map[string]string{"App prefix": "", "Alert email address": "", "Sender address": ""},
		confirm: map[string]bool{"Deploy the demo app": true, "Turn on assisted containment": false},
	}
	out2, err := h.run(context.Background(), Options{}, second)
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, out2)
	}
	if got := h.fly.mutations()[before:]; len(got) != 0 {
		t.Errorf("the second run changed something: %q", got)
	}
	planLines := planSection(out2)
	if len(planLines) == 0 {
		t.Fatalf("the second run printed no plan:\n%s", out2)
	}
	for _, l := range planLines {
		if !strings.HasPrefix(l, "exists  ") {
			t.Errorf("the second run's plan has a line that is not exists: %q", l)
		}
	}
	if !strings.Contains(out2, "Everything exists. Nothing to change.") || strings.Contains(out2, "Expected monthly cost") {
		t.Errorf("the second run's output:\n%s", out2)
	}
	for _, q := range second.asked {
		if strings.Contains(q, "Apply") || strings.Contains(q, "test email") {
			t.Errorf("the second run asked %q", q)
		}
	}
	checkNoSecretLeaks(t, h, out+out2)

	// A third run without questions is a no-op too.
	out3, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("third run: %v\n%s", err, out3)
	}
	if got := h.fly.mutations()[before:]; len(got) != 0 {
		t.Errorf("the run with -yes changed something: %q", got)
	}
}

// planSection returns the status lines between the plan header and the
// summary line.
func planSection(out string) []string {
	var lines []string
	in := false
	for l := range strings.Lines(out) {
		l = strings.TrimRight(l, "\n")
		switch {
		case strings.HasPrefix(l, "Plan for the app prefix"):
			in = true
		case !in || strings.HasPrefix(l, " "):
		case summaryLine.MatchString(l):
			return lines
		default:
			lines = append(lines, l)
		}
	}
	return lines
}

var summaryLine = regexp.MustCompile(`^[0-9]+ exist`)

func assertOrder(t *testing.T, got, want []string) {
	t.Helper()
	i := 0
	for _, e := range got {
		if i < len(want) && strings.HasPrefix(e, want[i]) {
			i++
		}
	}
	if i < len(want) {
		t.Errorf("event %q is missing or out of order; events:\n%s", want[i], strings.Join(got, "\n"))
	}
}

func countPrefix(list []string, prefix string) int {
	n := 0
	for _, e := range list {
		if strings.HasPrefix(e, prefix) {
			n++
		}
	}
	return n
}

func checkRendered(t *testing.T, h *harness) {
	t.Helper()
	read := func(role string) map[string]any {
		b, err := os.ReadFile(configPath(h.repo, role))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	w := read("detector")
	n := w["notifier"].(map[string]any)
	if n["url"] != "https://nightwatch-notifier-abcd.sprites.app" || n["case_link_base"] != caseLinkBase {
		t.Errorf("detector notifier section = %v", n)
	}
	if w["evidence"].(map[string]any)["url"] != "http://nightwatch-evidence.flycast:8080" {
		t.Errorf("detector evidence = %v", w["evidence"])
	}
	if read("demo-app")["detector"].(map[string]any)["url"] != "http://nightwatch-detector.internal:8080" {
		t.Error("demo-app detector URL is wrong")
	}
	if read("demo-sync")["target_url"] != "http://nightwatch-demo.flycast" {
		t.Error("demo-sync target URL is wrong")
	}
	r := read("notifier")["resend"].(map[string]any)
	if r["from"] != DefaultFrom || len(r["to"].([]any)) != 1 || r["to"].([]any)[0] != "ops@nightwatch.test" {
		t.Errorf("notifier resend = %v", r)
	}
	m := read("investigator")["model"].(map[string]any)
	prices := m["prices"].(map[string]any)
	price, _ := prices["deepseek/deepseek-v4.1-flash-1214"].(map[string]any)
	if m["expert_model"] != "deepseek/deepseek-v4.1-flash-1214" || m["guard_model"] != "deepseek/deepseek-v4.1-flash-1214" ||
		price["input_per_mtok"] != 0.15 || price["output_per_mtok"] != 0.6 || len(prices) != 1 {
		t.Errorf("investigator model = %v", m)
	}
	for _, c := range configRoles {
		fi, err := os.Stat(configPath(h.repo, c.role))
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s.json mode = %v, %v; want 0644", c.role, fi.Mode().Perm(), err)
		}
	}
	saved, _ := readConnection(h.repo)
	if saved != (savedConnection{ID: "conn_fly_1", Host: "nightwatch-evidence.flycast"}) {
		t.Errorf("saved connection = %+v", saved)
	}
}

// checkNoSecretLeaks looks for every secret in the output, in fly's argv
// and in every file under the repo. It checks the operator token file's
// mode and that it matches the token on the detector.
func checkNoSecretLeaks(t *testing.T, h *harness, out string) {
	t.Helper()
	var secrets []string
	h.fly.mu.Lock()
	for _, vals := range h.fly.secrets {
		for _, v := range vals {
			secrets = append(secrets, v)
		}
	}
	secrets = append(secrets, h.fly.orgTokens...)
	args := strings.Join(h.fly.args, "\n")
	opToken := h.fly.secrets["nightwatch-detector"][envOperatorToken]
	h.fly.mu.Unlock()
	secrets = append(secrets, h.api.tokens...)
	secrets = append(secrets, testSpritesToken)
	if len(secrets) < 20 {
		t.Fatalf("only %d secrets collected", len(secrets))
	}
	events := strings.Join(h.ev.all(), "\n")
	for _, s := range secrets {
		if len(s) < 16 {
			continue
		}
		if strings.Contains(out, s) {
			t.Errorf("the output holds a secret: %.12s...", s)
		}
		if strings.Contains(args, s) {
			t.Errorf("fly's argv holds a secret: %.12s...", s)
		}
		if strings.Contains(events, s) {
			t.Errorf("a request or command line holds a secret: %.12s...", s)
		}
	}
	err := filepath.WalkDir(h.repo, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			if len(s) >= 16 && strings.Contains(string(b), s) {
				t.Errorf("%s holds a secret: %.12s...", path, s)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.config, "nightwatch", "nightwatch.operator-token")
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("operator token file mode = %v, %v; want 0600", fi.Mode().Perm(), err)
	}
	di, _ := os.Stat(filepath.Dir(path))
	if di.Mode().Perm() != 0o700 {
		t.Errorf("operator token directory mode = %v, want 0700", di.Mode().Perm())
	}
	if tok, _ := readOperatorToken(path); tok == "" || tok != opToken {
		t.Error("the operator token file does not hold the token that the detector has")
	}
}

func TestNonInteractiveListsMissingFlags(t *testing.T) {
	h := newHarness(t)
	h.fly.orgs = []string{"acme", "beta"}
	delete(h.env, "SPRITES_TOKEN")
	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err == nil {
		t.Fatalf("no error; output:\n%s", out)
	}
	want := "setup: a run without questions needs -org, -email, SPRITES_TOKEN in the environment"
	if err.Error() != want {
		t.Errorf("error = %q\nwant    %q", err, want)
	}
	if m := h.fly.mutations(); len(m) != 0 {
		t.Errorf("setup changed something: %q", m)
	}

	// With personal among the organizations and the flags given, the run
	// gets past the answers.
	h.fly.orgs = []string{"acme", "personal"}
	h.env["SPRITES_TOKEN"] = testSpritesToken
	h.fly.taken["nightwatch-detector"] = true
	_, err = h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "the Fly app name nightwatch-detector is taken; choose another app prefix with -prefix") {
		t.Errorf("error = %v, want the name-taken hint", err)
	}
}

func TestInvalidFlagsFailBeforeAnyCall(t *testing.T) {
	h := newHarness(t)
	_, err := h.run(context.Background(), Options{Prefix: "Bad_Prefix", Email: "not an address"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "-prefix") || !strings.Contains(err.Error(), "-email") {
		t.Errorf("error = %v", err)
	}
	if len(h.fly.args) != 0 {
		t.Errorf("fly ran: %q", h.fly.args)
	}
	for _, s := range []string{"proxy,read", "start", ""} {
		if _, err := ParseTokenActions(s); err == nil {
			t.Errorf("ParseTokenActions(%q) accepted", s)
		}
	}
	if got, err := ParseTokenActions("start,proxy"); err != nil || !slices.Equal(got, []string{"proxy", "start"}) {
		t.Errorf("ParseTokenActions(start,proxy) = %v, %v", got, err)
	}
}

// deployed puts the fakes into the state of a finished first run.
func deployed(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test", Demo: new(true)}, Auto{})
	if err != nil {
		t.Fatalf("setup: %v\n%s", err, out)
	}
	return h
}

func TestOnlyTheOperatorTokenIsMissing(t *testing.T) {
	h := deployed(t)
	h.fly.mu.Lock()
	before := maps2(h.fly.secrets)
	delete(h.fly.secrets["nightwatch-detector"], envOperatorToken)
	h.fly.mu.Unlock()
	start := len(h.ev.all())

	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "change  secrets: add NIGHTWATCH_OPERATOR_TOKEN to nightwatch-detector from") {
		t.Errorf("plan:\n%s", out)
	}
	imports := countPrefix(h.ev.all()[start:], "fly secrets import")
	if imports != 1 || countPrefix(h.ev.all()[start:], "fly secrets import nightwatch-detector NIGHTWATCH_OPERATOR_TOKEN") != 1 {
		t.Errorf("imports after the run: %q", h.ev.all()[start:])
	}
	h.fly.mu.Lock()
	defer h.fly.mu.Unlock()
	for app, vals := range before {
		for name, v := range vals {
			if h.fly.secrets[app][name] != v {
				t.Errorf("%s %s changed; setup must keep every other secret", app, name)
			}
		}
	}
	if countPrefix(h.ev.all()[start:], "fly deploy --app nightwatch-detector") != 1 || countPrefix(h.ev.all()[start:], "fly deploy --app nightwatch-evidence") != 0 {
		t.Errorf("deploys after the run: %q", h.ev.all()[start:])
	}
}

func maps2(m map[string]map[string]string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for k, v := range m {
		out[k] = map[string]string{}
		for k2, v2 := range v {
			out[k][k2] = v2
		}
	}
	return out
}

func TestPartialSecretsStop(t *testing.T) {
	h := deployed(t)
	h.fly.mu.Lock()
	delete(h.fly.secrets["nightwatch-evidence"], "NIGHTWATCH_GRANT_KEY")
	h.fly.mu.Unlock()
	start := len(h.fly.mutations())
	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err == nil || !strings.Contains(out, "Run setup again with -rotate-keys") || !strings.Contains(out, "nightwatch-evidence lacks NIGHTWATCH_GRANT_KEY") {
		t.Errorf("err = %v\n%s", err, out)
	}
	if m := h.fly.mutations()[start:]; len(m) != 0 {
		t.Errorf("setup changed something: %q", m)
	}

	// -rotate-keys replaces every secret, then deploys and installs again.
	out, err = h.run(context.Background(), Options{Yes: true, RotateKeys: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	m := h.fly.mutations()[start:]
	if countPrefix(m, "fly secrets import") != 5 || countPrefix(m, "fly deploy --app") != 4 || countPrefix(m, "sprites service") != 2 {
		t.Errorf("rotation: %q", m)
	}
}

func TestRotateSpritesToken(t *testing.T) {
	h := deployed(t)
	start := len(h.fly.mutations())
	out, err := h.run(context.Background(), Options{Yes: true, RotateSpritesToken: true, TokenActions: []string{"proxy", "start"}}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	m := h.fly.mutations()[start:]
	want := []string{
		`api create token {"description":"nightwatch-detector","services":{"http":[8080]},"sprites":{"nightwatch-investigator":["proxy","start"],"nightwatch-notifier":["proxy","start"]},"ttl":31536000}`,
		"fly secrets import nightwatch-detector NIGHTWATCH_SPRITES_TOKEN",
		"fly deploy --app nightwatch-detector",
	}
	assertOrder(t, m, want)
	if countPrefix(m, "fly deploy --app") != 1 {
		t.Errorf("deploys: %q", m)
	}
	if !strings.Contains(out, "revoke the old nightwatch-detector token in the Sprites dashboard") {
		t.Error("no revoke hint")
	}
}

// The doctor names -reinstall when a Sprite service does not answer. It
// installs both Sprites again although nothing changed.
func TestReinstallInstallsBothSpritesAgain(t *testing.T) {
	h := deployed(t)
	start := len(h.ev.all())
	out, err := h.run(context.Background(), Options{Yes: true, Reinstall: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	evs := h.ev.all()[start:]
	for _, sprite := range []string{"nightwatch-investigator", "nightwatch-notifier"} {
		if countPrefix(evs, "sprites service "+sprite+" ") != 1 {
			t.Errorf("%s was not installed again: %q", sprite, evs)
		}
	}
	if countPrefix(evs, "fly deploy --app") != 0 {
		t.Errorf("-reinstall deployed apps: %q", evs)
	}
	// fly sprites file push writes as root, and exec runs as the user
	// sprite, so the release switch must run with sudo.
	for _, sprite := range []string{"nightwatch-investigator", "nightwatch-notifier"} {
		if countPrefix(evs, "sprites exec "+sprite+" sudo") != 1 {
			t.Errorf("the release switch on %s did not run with sudo: %q", sprite, evs)
		}
	}
	// The service runs as sprite and must write its state directory, while
	// the release tree stays owned by root.
	h.fly.mu.Lock()
	args := strings.Join(h.fly.args, "\n")
	h.fly.mu.Unlock()
	if !strings.Contains(args, "install -d -o sprite -g sprite -m 0700 /home/sprite/nightwatch/state") {
		t.Error("the install does not give the state directory to the user sprite")
	}
	if strings.Contains(args, "chown -R root:root /home/sprite/nightwatch\n") {
		t.Error("the install takes the whole tree, state included, back to root")
	}
}

func TestTokenActionsWithoutRotateWarns(t *testing.T) {
	h := deployed(t)
	start := len(h.fly.mutations())
	out, err := h.run(context.Background(), Options{Yes: true, TokenActions: []string{"proxy", "start"}}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "-sprites-token-actions takes effect only with -rotate-sprites-token") {
		t.Errorf("no warning:\n%s", out)
	}
	for _, m := range h.fly.mutations()[start:] {
		if strings.HasPrefix(m, "api create token") {
			t.Errorf("setup minted a token without -rotate-sprites-token: %q", m)
		}
	}
}

func TestDeclinedPlanChangesNothing(t *testing.T) {
	h := newHarness(t)
	p := firstRunPrompter(t)
	p.confirm["Apply this plan?"] = false
	_, err := h.run(context.Background(), Options{}, p)
	if !errors.Is(err, ErrDeclined) {
		t.Errorf("err = %v", err)
	}
	if m := h.fly.mutations(); len(m) != 0 {
		t.Errorf("setup changed something: %q", m)
	}
	if _, err := os.Stat(statePath(h.repo)); err == nil {
		t.Error("a declined plan saved the answers")
	}
}

func TestCtrlCStopsTheConnectorWait(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h.api.onList = func(n int, _ *fakeSprites) {
		if n == 4 {
			cancel()
		}
	}
	out, err := h.run(ctx, Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || err.Error() != "setup: stopped waiting for the Resend connector; run nightwatch setup again to continue from here" {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if !strings.Contains(out, "Press Ctrl-C to stop; a new run continues here.") {
		t.Errorf("output:\n%s", out)
	}

	// The next run finds everything but the connectors, and continues at
	// the wait. The canceled request's handler may still run, so take the
	// fake's lock.
	h.api.mu.Lock()
	h.api.onList = nil
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.api.mu.Unlock()
	start := len(h.fly.mutations())
	out, err = h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if m := h.fly.mutations()[start:]; len(m) != 0 {
		t.Errorf("the run after Ctrl-C changed something: %q", m)
	}
	if !strings.Contains(out, "every doctor role passed") {
		t.Errorf("the doctor did not run after the connectors:\n%s", out)
	}
}

func TestDoctorFailureStopsBeforeTheTestEmail(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	h.fly.doctor["notifier"] = "nightwatch doctor -role notifier\nFAIL  resend: not connected\n0 passed, 0 warned, 1 failed\n"
	h.fly.doctor["investigator"] = "nightwatch doctor -role investigator\nPASS  model: fine\n"
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test", TestEmail: true}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "the doctor failed for investigator, notifier") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if h.detector.sent != 0 {
		t.Error("setup sent a test email after a failed doctor")
	}
	// The next run runs the doctor again, because it never passed.
	h.fly.doctor["notifier"] = "nightwatch doctor -role notifier\n1 passed, 0 warned, 0 failed\n"
	h.fly.doctor["investigator"] = h.fly.doctor["notifier"]
	out, err = h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil || !strings.Contains(out, "check   doctor") {
		t.Errorf("err = %v\n%s", err, out)
	}
}

func TestTestEmailNeedsAnExplicitYes(t *testing.T) {
	h := deployed(t)
	if h.detector.sent != 0 {
		t.Fatal("a run with -yes sent a test email without -test-email")
	}
	// An interactive no-op run offers it, because none was sent yet, and
	// a no sends nothing.
	p := &fakePrompter{t: t,
		answers: map[string]string{"App prefix": "", "Alert email address": "", "Sender address": ""},
		confirm: map[string]bool{"Deploy the demo app": true, "Turn on assisted containment": false, "Send the test email?": false},
	}
	out, err := h.run(context.Background(), Options{}, p)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if h.detector.sent != 0 || !strings.Contains(out, "From: Nightwatch <onboarding@resend.dev>") {
		t.Errorf("sent = %d\n%s", h.detector.sent, out)
	}
	// With -yes and -test-email it prints the addresses and sends.
	out, err = h.run(context.Background(), Options{Yes: true, TestEmail: true}, Auto{})
	if err != nil || h.detector.sent != 1 || !strings.Contains(out, "To:   ops@nightwatch.test") {
		t.Errorf("err = %v, sent = %d\n%s", err, h.detector.sent, out)
	}
}

func TestCustomSenderIsWarnedAndRemembered(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test", From: "Alerts <alerts@ops.nightwatch.test>",
		ExpertModel: "anthropic/claude-opus-5.5", GuardModel: "anthropic/claude-haiku-5.5", Demo: new(bool)}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "must be on a domain that you own and may send from") {
		t.Error("no warning about the sender's domain")
	}
	if !strings.Contains(out, "1 always-on Fly Machine,") || strings.Contains(out, "nightwatch-demo") {
		t.Errorf("a run without the demo:\n%s", out)
	}
	b, _ := os.ReadFile(configPath(h.repo, "investigator"))
	if !strings.Contains(string(b), `"anthropic/claude-opus-5.5": {
        "input_per_mtok": 4,
        "output_per_mtok": 20
      }`) {
		t.Errorf("investigator config:\n%s", b)
	}
	b, _ = os.ReadFile(configPath(h.repo, "notifier"))
	if !strings.Contains(string(b), `"from": "Alerts <alerts@ops.nightwatch.test>"`) {
		t.Errorf("notifier config:\n%s", b)
	}
}

// A fresh installation watches the operator's own application, so the demo
// is opt-in, and the plan shows the cost against the monthly target.
func TestFreshInstallationLeavesTheDemoOut(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, e := range h.ev.all() {
		if strings.Contains(e, "nightwatch-demo") {
			t.Errorf("a fresh installation without -demo ran %q", e)
		}
	}
	for _, want := range []string{
		"1 always-on Fly Machine, shared-cpu-1x with 256 MB in iad  $2.19",
		"1 evidence Machine that sleeps, for its storage            $0.01",
		"Total before model calls and other usage                   $2.68",
		"Other usage is Sprite storage, transfer and delivery.",
		"A 31-day month costs $2.76.",
		"records every few minutes keeps it on, for up to $2.19 more a month.",
		"Nightwatch aims for less than $3.00 a month for one small application. That leaves $0.32",
		"A case with one of each costs $0.01,",
		"so 100 cases a month add $1.19 and 1,000 add $11.85.",
		"It sets no monthly limit.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(out, "demo-attack.sh") || strings.Contains(out, "The demo's") {
		t.Errorf("a run without the demo names it:\n%s", out)
	}

	// The interactive question names the demo's cost, and a later run keeps
	// the earlier choice.
	p := &fakePrompter{t: t,
		answers: map[string]string{"App prefix": "", "Alert email address": "", "Sender address": ""},
		confirm: map[string]bool{"Deploy the demo app": false, "Send the test email?": false},
	}
	if out, err = h.run(context.Background(), Options{}, p); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !slices.Contains(p.asked, "Deploy the demo app to try Nightwatch? It adds 2 Machines and keeps the evidence Machine on, about $6.57 a month.") {
		t.Errorf("questions: %q", p.asked)
	}
}

// A later run keeps the models that an earlier run saved, and a run without
// a saved choice takes the default. A new -expert-model also moves the
// triage, unless the saved guard model is another one.
func TestSavedModelsAndNewChoices(t *testing.T) {
	const (
		def   = "deepseek/deepseek-v4.1-flash-1214"
		opus  = "anthropic/claude-opus-5.5"
		haiku = "anthropic/claude-haiku-5.5"
	)
	for _, tt := range []struct {
		name                    string
		savedExpert, savedGuard string
		expert, guard           string
		wantExpert, wantGuard   string
	}{
		{"nothing saved", "", "", "", "", def, def},
		{"nothing saved, new model", "", "", opus, "", opus, opus},
		{"no saved guard model, new model", def, "", opus, "", opus, opus},
		{"an equal pair", opus, opus, "", "", opus, opus},
		{"an equal pair, new model", def, def, opus, "", opus, opus},
		{"a pair that differs", opus, haiku, "", "", opus, haiku},
		{"a pair that differs, new model", opus, haiku, def, "", def, haiku},
		{"a new guard model", def, def, "", haiku, def, haiku},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := deployed(t)
			s, err := loadState(h.repo)
			if err != nil {
				t.Fatal(err)
			}
			s.ExpertModel, s.GuardModel = tt.savedExpert, tt.savedGuard
			b, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(statePath(h.repo), b, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := h.run(context.Background(), Options{Yes: true, ExpertModel: tt.expert, GuardModel: tt.guard}, Auto{})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if got, want := strings.Contains(out, "Triage model: "+tt.wantGuard), tt.wantGuard != tt.wantExpert; got != want {
				t.Errorf("the output names a triage model: %v, want %v\n%s", got, want, out)
			}
			b, err = os.ReadFile(configPath(h.repo, "investigator"))
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Model struct {
					ExpertModel string         `json:"expert_model"`
					GuardModel  string         `json:"guard_model"`
					Prices      map[string]any `json:"prices"`
				} `json:"model"`
			}
			if err := json.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			m := cfg.Model
			if m.ExpertModel != tt.wantExpert || m.GuardModel != tt.wantGuard || m.Prices[tt.wantExpert] == nil || m.Prices[tt.wantGuard] == nil {
				t.Errorf("model = %+v, want %s and %s with prices", m, tt.wantExpert, tt.wantGuard)
			}
		})
	}
}

func TestUnknownOrToollessModelIsRefused(t *testing.T) {
	for model, want := range map[string]string{
		"example/missing":  "is not in OpenRouter's model list",
		"example/no-tools": "cannot call tools",
		"openrouter/auto":  "has no fixed price",
	} {
		h := newHarness(t)
		_, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test", ExpertModel: model}, Auto{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want %q", model, err, want)
		}
		if m := h.fly.mutations(); len(m) != 0 {
			t.Errorf("%s: setup changed something: %q", model, m)
		}
	}
}

func TestPublicSpriteURLStops(t *testing.T) {
	h := newHarness(t)
	h.api.sprites["nightwatch-notifier"] = &Sprite{Name: "nightwatch-notifier", URL: "https://n.sprites.app", URLSettings: urlSettings{Auth: "public"}}
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(out, "fly sprites config update nightwatch-notifier --url-auth sprite") {
		t.Errorf("err = %v\n%s", err, out)
	}
	if m := h.fly.mutations(); len(m) != 0 {
		t.Errorf("setup changed something: %q", m)
	}

	h = newHarness(t)
	h.api.sprites["nightwatch-notifier"] = &Sprite{Name: "nightwatch-notifier", URL: "https://n.sprites.app"}
	out, err = h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(out, "does not say who may reach the URL of the Sprite nightwatch-notifier") {
		t.Errorf("err = %v\n%s", err, out)
	}
}

func TestOldFlyIsRefused(t *testing.T) {
	h := newHarness(t)
	h.fly.version = "0.5.19"
	_, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "fly 0.5.19 has no fly sprites commands") {
		t.Errorf("err = %v", err)
	}
	h.fly.version = "0.5.42"
	h.fly.loggedIn = false
	_, err = h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "fly auth login") {
		t.Errorf("err = %v", err)
	}
}

func TestPrefixNamesEverything(t *testing.T) {
	h := newHarness(t)
	h.env["NIGHTWATCH_APP_PREFIX"] = "acme"
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test", Demo: new(true)}, Auto{})
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	assertOrder(t, h.ev.all(), []string{
		"fly apps create acme-detector",
		"fly apps create acme-demo-crawl",
		"fly secrets import acme-demo-crawl NIGHTWATCH_DEMO_INTEGRATION_TOKEN",
		"api create sprite acme-investigator [nightwatch-investigator]",
		"api create sprite acme-notifier [nightwatch-notifier]",
		`api create token {"description":"acme-detector","services":{"http":[8080]},"sprites":{"acme-investigator":["proxy"],"acme-notifier":["proxy"]},"ttl":31536000}`,
		`api create fly connection policy={"sprite_labels":["nightwatch-investigator"]} destinations=[{"host":"acme-evidence.flycast","ports":[8080]}]`,
		"fly deploy --build-only --app acme-detector",
		"fly deploy --app acme-detector --image registry.fly.io/acme-detector:nightwatch-",
		"fly deploy --app acme-demo-sync --image registry.fly.io/acme-detector:nightwatch-",
		"ssh acme-detector /usr/local/bin/nightwatch doctor -role detector -investigator-sprite acme-investigator -notifier-sprite acme-notifier -after-sleep",
	})
	var notifierDoctor string
	for _, a := range h.fly.args {
		if strings.Contains(a, "doctor -role notifier") {
			notifierDoctor = a
		}
	}
	if !strings.HasSuffix(notifierDoctor, "-evidence-addr acme-evidence.flycast:8080") {
		t.Errorf("notifier doctor = %q", notifierDoctor)
	}
	if _, err := os.Stat(filepath.Join(h.config, "nightwatch", "acme.operator-token")); err != nil {
		t.Errorf("no acme operator token file: %v", err)
	}
	for _, want := range []string{"fly proxy 18081:8081 -a acme-detector", "NIGHTWATCH_APP_PREFIX=acme scripts/demo-attack.sh"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}

	// deploy/generated now belongs to acme. Another prefix stops before any
	// call, so two deployments never share Sprites, a wake key or a
	// connection.
	before := len(h.ev.all())
	h.env["NIGHTWATCH_APP_PREFIX"] = ""
	out, err = h.run(context.Background(), Options{Yes: true, Prefix: "other", Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), `set up the prefix "acme", not "other"; use another checkout or delete deploy/generated`) {
		t.Fatalf("second prefix: err = %v\n%s", err, out)
	}
	if evs := h.ev.all(); len(evs) != before {
		t.Errorf("second prefix made calls: %q", evs[before:])
	}
}

// A key that a service no longer knows stops setup before any change, also
// when an earlier release already rendered it.
func TestUnknownConfigKeyStopsSetupEarly(t *testing.T) {
	for role, c := range map[string]struct{ key, value string }{
		"investigator": {"activity_prompt", "expert.v6"},
		"detector":     {"tracing", "x"},
		"evidence":     {"gone", "x"},
	} {
		h := withConnectors(newHarness(t))
		if out, err := h.run(context.Background(), yes, Auto{}); err != nil {
			t.Fatalf("first run: %v\n%s", err, out)
		}
		for _, dir := range []string{"deploy", "deploy/generated"} {
			path := filepath.Join(h.repo, dir, role+".json")
			b, err := os.ReadFile(path)
			if err != nil {
				b, err = os.ReadFile(filepath.Join(h.repo, "deploy/generated", role+".json"))
			}
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatal(err)
			}
			doc[c.key] = c.value
			b, _ = json.MarshalIndent(doc, "", "  ")
			writeFile(t, path, append(b, '\n'))
		}
		before := len(h.fly.mutations())
		for range 2 {
			out, err := h.run(context.Background(), yes, Auto{})
			if err == nil || !strings.Contains(out, "/deploy/"+role+`.json: json: unknown field "`+c.key+`"`) {
				t.Errorf("%s: err = %v\n%s", role, err, out)
			}
		}
		if n := len(h.fly.mutations()) - before; n != 0 {
			t.Errorf("%s: setup made %d changes", role, n)
		}
	}
}
