package setup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/demo"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/responder"
)

// configRoles are the rendered configs. The first four go into the image;
// the Sprites get the last three. Setup renders the responder's config
// always, and installs it only with containment.
var configRoles = []struct {
	role    string
	example string
}{
	{"detector", "deploy/detector.example.json"},
	{"evidence", "fixtures/evidence/evidence.example.json"},
	{"demo-app", "deploy/demo-app.example.json"},
	{"demo-sync", "deploy/demo-sync.example.json"},
	{"investigator", "deploy/investigator.example.json"},
	{"notifier", "deploy/notifier.example.json"},
	{"responder", "deploy/responder.example.json"},
}

// exampleOf returns the example config of a role.
func exampleOf(role string) string {
	for _, c := range configRoles {
		if c.role == role {
			return c.example
		}
	}
	return ""
}

// imageRoles are the configs that the Dockerfile copies into the image.
var imageRoles = []string{"detector", "evidence", "demo-app", "demo-sync"}

func configPath(repo, role string) string {
	return filepath.Join(generatedDir(repo), role+".json")
}

// renderValues are the values setup puts into the configs. An empty URL or
// wake key means it is not known yet, because a later step creates it.
type renderValues struct {
	names           names
	notifierURL     string
	investigatorURL string
	// responderURL is set only with containment.
	responderURL string
	wake         wakeKey
	email        string
	from         string
	expertModel  string
	guardModel   string
	// prices replaces model.prices when the provider is OpenRouter.
	prices model.PriceTable
	// demo points the evidence service at the synthetic identity and
	// deployment fixtures. Without the demo it has no such source.
	demo bool
	// jobReceipts keeps the scheduler in the evidence config and the
	// signing key in the sync job's config. Without it, no job history is
	// connected and the sync job signs nothing.
	jobReceipts bool
	// detectorConfig replaces deploy/detector.json, when it is not written
	// yet.
	detectorConfig []byte
}

func (v renderValues) complete() bool {
	return v.notifierURL != "" && v.investigatorURL != "" && v.wake.ID != "" && v.wake.PublicKey != "" &&
		(!v.names.containment || v.responderURL != "")
}

// baseConfig reads the operator's deploy/<role>.json, or else the example.
func baseConfig(repo, role, example string) (map[string]any, string, error) {
	path := OperatorConfigPath(repo, role)
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(repo, example)
	}
	doc, err := readConfig(path)
	return doc, path, err
}

// base is baseConfig with the detector config that is not written yet.
func (v renderValues) base(repo, role, example string) (map[string]any, string, error) {
	if role == "detector" && v.detectorConfig != nil {
		path := OperatorConfigPath(repo, role)
		doc, err := parseConfig(v.detectorConfig, path)
		return doc, path, err
	}
	return baseConfig(repo, role, example)
}

// OperatorConfigPath is the operator's own config of a role.
func OperatorConfigPath(repo, role string) string { return filepath.Join(repo, "deploy", role+".json") }

// readConfig parses a JSON config and keeps its numbers as written.
func readConfig(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config base: %w", err)
	}
	return parseConfig(data, path)
}

func parseConfig(data []byte, path string) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return doc, nil
}

// examplePattern finds a placeholder host such as nightwatch.example that a
// rendered config must not keep.
var examplePattern = regexp.MustCompile(`\.example([^A-Za-z0-9]|$)`)

// renderConfigs renders every config in memory. Each config starts from
// its base and changes only the keys below, and only where the base has
// them, so the configs can grow without changes here. A section that a
// chosen feature needs comes from the example when an operator's copy
// lacks it; every other key of the copy stays as written.
func renderConfigs(repo string, v renderValues) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, c := range configRoles {
		doc, path, err := renderDoc(repo, c.role, c.example, v)
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(doc); err != nil {
			return nil, err
		}
		if v.complete() {
			if loc := examplePattern.FindIndex(b.Bytes()); loc != nil {
				line := bytes.Count(b.Bytes()[:loc[0]], []byte("\n")) + 1
				return nil, fmt.Errorf("the rendered %s.json still holds an example value on line %d (from %s); put a real value in deploy/%s.json and run setup again",
					c.role, line, path, c.role)
			}
		}
		if err := checkKeys(c.role, b.Bytes()); err != nil {
			return nil, fmt.Errorf("%s: %w; correct or delete it and run setup again", path, err)
		}
		out[c.role] = b.Bytes()
	}
	return out, nil
}

// checkKeys reports the first key that the service of a role would refuse
// at its start. Setup runs it on every plan, so a config with a key from an
// older release stops setup before it changes anything.
func checkKeys(role string, data []byte) error {
	into, ok := map[string]any{
		"detector":     &config.Config{},
		"evidence":     &evidence.Config{},
		"demo-app":     &demo.AppConfig{},
		"demo-sync":    &demo.SyncConfig{},
		"investigator": &investigator.Config{},
		"notifier":     &notifier.Config{},
		"responder":    &responder.Config{},
	}[role]
	if !ok {
		return fmt.Errorf("no service reads the config %q", role)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

// renderDoc renders the config of one role in memory and returns it with
// the path of its base.
func renderDoc(repo, role, examplePath string, v renderValues) (map[string]any, string, error) {
	n := v.names
	doc, path, err := v.base(repo, role, examplePath)
	if err != nil {
		return nil, "", err
	}
	example, err := readConfig(filepath.Join(repo, examplePath))
	if err != nil {
		return nil, "", err
	}
	switch role {
	case "detector":
		set(doc, "/data/nightwatch.db", "database_path")
		set(doc, v.notifierURL, "notifier", "url")
		set(doc, caseLinkBase, "notifier", "case_link_base")
		set(doc, v.investigatorURL, "investigator", "url")
		set(doc, n.notifier, "notifier", "sprite")
		set(doc, n.investigator, "investigator", "sprite")
		set(doc, n.evidenceURL(), "evidence", "url")
		set(doc, v.wake.ID, "wake_signing", "key_id")
		routes, err := readRoutes(repo)
		if err != nil {
			return nil, "", err
		}
		// Case files go only by email.
		if routes.resend == "" {
			set(doc, "", "notifier", "export")
		}
		if m, ok := doc["notifier"].(map[string]any); ok {
			delete(m, "archive")
			delete(m, "weekly_report")
			delete(m, "questions")
			if routes.questions {
				m["questions"] = true
			}
			if a := routes.archive; a != nil {
				m["archive"] = a.Label
				if a.ReportsWeekly() {
					m["weekly_report"] = a.Place()
				}
			}
		}
		if v.demo {
			if err := addDemoSignIn(doc, n.app("demo")); err != nil {
				return nil, "", err
			}
		}
		// After the sign-in section, so containment sees the feed's
		// session prefix.
		renderContainment(doc, example, v)
		// The demo app runs in the setup region. An operator's explicit
		// regions, even an empty list, stay as written.
		if baselines, ok := doc["baselines"].([]any); ok {
			for _, b := range baselines {
				if m, ok := b.(map[string]any); ok {
					if _, has := m["expected_regions"]; !has {
						m["expected_regions"] = []any{"fly-" + region}
					}
				}
			}
		}
	case "evidence":
		set(doc, "/data/evidence.db", "database_path")
		if v.demo {
			set(doc, "/etc/nightwatch/fixtures/evidence", "fixtures_dir")
			if err := bindDemoSessions(repo, doc, example, v); err != nil {
				return nil, "", err
			}
		} else {
			delete(doc, "fixtures_dir")
		}
		if !v.jobReceipts {
			delete(doc, "scheduler")
		}
	case "demo-app":
		set(doc, n.detectorURL(), "detector", "url")
		set(doc, n.evidenceURL(), "evidence", "url")
		addBookingCredential(doc, example)
		addMissing(doc, example, "accounts")
		if n.containment {
			addMissing(doc, example, "admin")
			set(doc, n.app("demo"), "admin", "app")
			set(doc, v.wake.ID, "admin", "wake_signing", "key_id")
			set(doc, v.wake.PublicKey, "admin", "wake_signing", "public_key")
		} else {
			delete(doc, "admin")
		}
	case "demo-sync":
		set(doc, n.demoURL(), "target_url")
		set(doc, n.evidenceURL(), "evidence", "url")
		addMissing(doc, example, "booking_token_env")
		addSignInClient(doc, example)
		if !v.jobReceipts {
			delete(doc, "evidence")
			delete(doc, "scheduler_key_env")
		}
	case "investigator":
		set(doc, n.evidenceURL(), "evidence_base_url")
		set(doc, v.wake.ID, "wake_signing", "key_id")
		set(doc, v.wake.PublicKey, "wake_signing", "public_key")
		set(doc, v.expertModel, "model", "expert_model")
		// The example has no guard_model, so set would skip it.
		if m, ok := doc["model"].(map[string]any); ok {
			m["guard_model"] = v.guardModel
		}
		if v.prices != nil {
			prices := map[string]any{}
			for id, p := range v.prices {
				prices[id] = map[string]any{"input_per_mtok": p.InputPerMTok, "output_per_mtok": p.OutputPerMTok}
			}
			set(doc, prices, "model", "prices")
		}
	case "notifier":
		set(doc, caseLinkBase, "case_link_base")
		set(doc, v.wake.ID, "wake_signing", "key_id")
		set(doc, v.wake.PublicKey, "wake_signing", "public_key")
		if _, err := readRoutes(repo); err != nil {
			return nil, "", err
		}
		set(doc, v.from, "resend", "from")
		set(doc, []any{v.email}, "resend", "to")
	case "responder":
		set(doc, v.wake.ID, "wake_signing", "key_id")
		set(doc, v.wake.PublicKey, "wake_signing", "public_key")
		if apps, ok := doc["apps"].([]any); ok && len(apps) > 0 {
			if a, ok := apps[0].(map[string]any); ok {
				set(a, n.app("demo"), "app")
				set(a, n.adminURL(), "admin_url")
			}
		}
	}
	return doc, path, nil
}

// renderContainment fills the detector's containment section for the demo app,
// or removes it without containment. A copy without the section gets the
// example's. The demo app's feed is the paired feed of the demo app, when
// the config pairs one; without it, the detector checks no effect of a revoke.
// When that feed's sign_in section names a session_prefix, the demo app
// offers its sessions and its account reset too, so a sign-in failure case
// can end every session of an account and require a password reset.
func renderContainment(doc, example map[string]any, v renderValues) {
	n := v.names
	if !n.containment {
		delete(doc, "containment")
		return
	}
	addMissing(doc, example, "containment")
	set(doc, v.responderURL, "containment", "responder", "url")
	set(doc, n.responder, "containment", "responder", "sprite")
	c, _ := doc["containment"].(map[string]any)
	apps, _ := c["apps"].([]any)
	if len(apps) == 0 {
		return
	}
	a, ok := apps[0].(map[string]any)
	if !ok {
		return
	}
	set(a, n.app("demo"), "app")
	delete(a, "feed")
	delete(a, "sessions")
	delete(a, "account_reset")
	feeds, _ := doc["feeds"].([]any)
	for _, f := range feeds {
		if m, ok := f.(map[string]any); ok && m["fly_app"] == n.app("demo") {
			if name, ok := m["name"].(string); ok {
				a["feed"] = name
				signIn, _ := m["sign_in"].(map[string]any)
				if prefix, _ := signIn["session_prefix"].(string); prefix != "" {
					a["sessions"], a["account_reset"] = true, true
				}
			}
			break
		}
	}
}

// envDemoEvidenceToken holds the demo app's token for the evidence
// service. It names the demo app's receipt source.
const envDemoEvidenceToken = "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"

// bindDemoSessions binds the evidence service's receipt source of the demo
// app to the demo app's sessions. A sign-in case names the Fly app and the
// environment of the paired feed, so the source reports for the demo app in
// the environment of the paired feed whose fly_app is that app. Without such
// a feed, the source keeps the environment of its sessions block, or takes
// the example's.
func bindDemoSessions(repo string, doc, example map[string]any, v renderValues) error {
	app := v.names.app("demo")
	demoSource := func(doc map[string]any) map[string]any {
		sources, _ := doc["receipt_sources"].([]any)
		for _, s := range sources {
			if m, ok := s.(map[string]any); ok && m["token_env"] == envDemoEvidenceToken {
				return m
			}
		}
		return nil
	}
	environment := func(src map[string]any) string {
		sc, _ := src["sessions"].(map[string]any)
		env, _ := sc["environment"].(string)
		return env
	}
	src := demoSource(doc)
	if src == nil {
		return nil
	}
	env := environment(src)
	if env == "" {
		env = environment(demoSource(example))
	}
	detector, _, err := v.base(repo, "detector", exampleOf("detector"))
	if err != nil {
		return err
	}
	feeds, _ := detector["feeds"].([]any)
	for _, f := range feeds {
		if m, ok := f.(map[string]any); ok && m["fly_app"] == app {
			if e, _ := m["environment"].(string); e != "" {
				env = e
			}
			break
		}
	}
	src["sessions"] = map[string]any{"service": app, "environment": env}
	return nil
}

// addMissing copies the top-level key from the example into doc when doc
// has no such key, so that set can fill it. A key that doc has stays as
// written.
func addMissing(doc, example map[string]any, key string) {
	if _, ok := doc[key]; ok {
		return
	}
	if v, ok := example[key]; ok {
		doc[key] = v
	}
}

// addBookingCredential adds the example's booking credential to an
// operator's copy that lists neither its token variable nor its credential
// ref. Setup sets the booking token on the demo app, and the sync job books
// with it, so the app must accept it. Every other credential stays as the
// copy has it.
func addBookingCredential(doc, example map[string]any) {
	field := func(v any, key string) any {
		m, _ := v.(map[string]any)
		return m[key]
	}
	examples, _ := example["credentials"].([]any)
	i := slices.IndexFunc(examples, func(c any) bool { return field(c, "token_env") == envBookingToken })
	creds, ok := doc["credentials"].([]any)
	if i < 0 || !ok {
		return
	}
	booking := examples[i]
	if slices.ContainsFunc(creds, func(c any) bool {
		return field(c, "token_env") == envBookingToken || field(c, "credential_ref") == field(booking, "credential_ref")
	}) {
		return
	}
	doc["credentials"] = append(creds, booking)
}

// signInClientKeys are the sync config's keys of the sign-in client.
var signInClientKeys = []string{"sign_in_accounts", "rare_sign_in_accounts", "rare_sign_in_interval"}

// addSignInClient adds the example's sign-in client to an operator's copy
// of the sync config that has none of its keys. A copy with one of them
// keeps the client as written.
func addSignInClient(doc, example map[string]any) {
	for _, k := range signInClientKeys {
		if _, ok := doc[k]; ok {
			return
		}
	}
	for _, k := range signInClientKeys {
		addMissing(doc, example, k)
	}
}

// The demo app's sign-in operation, the start of its session refs, and
// the routes of a sign-in and of the session after it.
const (
	demoSignInOperation = "POST /auth/login"
	demoSessionPrefix   = "sess-"
)

var demoSignInRoutes = []string{"/auth/login", "/v1/account", "/v1/customers/export"}

// addDemoSignIn lets the paired feed of the demo app see sign-ins. A feed
// without a sign_in section gets the demo's, and its allowed_routes gain
// the sign-in routes that they lack. The feed keeps its mapping, so
// the detector extends the pairing, and the routes that it had keep their
// earlier windows. A feed without allowed_routes takes the routes of its
// mapping, which lives on the detector Machine. Setup cannot add routes
// to it, so it stops, unless the operator gave the feed a sign_in section.
func addDemoSignIn(doc map[string]any, app string) error {
	feeds, _ := doc["feeds"].([]any)
	for _, f := range feeds {
		feed, ok := f.(map[string]any)
		if !ok || feed["fly_app"] != app {
			continue
		}
		_, hasSignIn := feed["sign_in"]
		routes, _ := feed["allowed_routes"].([]any)
		if len(routes) == 0 {
			if hasSignIn {
				return nil
			}
			return fmt.Errorf("the feed %v of %s takes the routes of its mapping, so setup cannot add the sign-in routes %s.\n"+
				"Add them to the mapping with nightwatch investigate, copy the new mapping to the detector Machine, and pair the\n"+
				"feed again with -routes that name every route (see \"Pair a live feed\" in docs/deploy.md). Then run setup again.\n"+
				"To keep the feed as it is, give it a sign_in section in deploy/detector.json",
				feed["name"], app, strings.Join(demoSignInRoutes, ", "))
		}
		for _, r := range demoSignInRoutes {
			if !slices.Contains(routes, any(r)) {
				routes = append(routes, r)
			}
		}
		feed["allowed_routes"] = routes
		if !hasSignIn {
			feed["sign_in"] = map[string]any{"operation": demoSignInOperation, "session_prefix": demoSessionPrefix}
		}
		return nil
	}
	return nil
}

// feedEntry is the part of a detector feed that setup reads back.
type feedEntry struct {
	Name          string          `json:"name"`
	FlyApp        string          `json:"fly_app"`
	AllowedRoutes []string        `json:"allowed_routes"`
	SignIn        json.RawMessage `json:"sign_in"`
}

// feedOf returns the feed of app in a rendered detector config.
func feedOf(detector []byte, app string) (feedEntry, bool) {
	var doc struct {
		Feeds []feedEntry `json:"feeds"`
	}
	if json.Unmarshal(detector, &doc) != nil {
		return feedEntry{}, false
	}
	i := slices.IndexFunc(doc.Feeds, func(f feedEntry) bool { return f.FlyApp == app })
	if i < 0 {
		return feedEntry{}, false
	}
	return doc.Feeds[i], true
}

func hasFeed(detector []byte) bool {
	var doc struct {
		Feeds []json.RawMessage `json:"feeds"`
	}
	return json.Unmarshal(detector, &doc) == nil && len(doc.Feeds) > 0
}

// demoFeedNote says what a render adds to the feed of the demo app, by
// comparing the rendered detector config with the one on disk. It returns
// "" when the render adds nothing.
func demoFeedNote(disk, rendered []byte, app string) string {
	f, ok := feedOf(rendered, app)
	if !ok {
		return ""
	}
	old, _ := feedOf(disk, app)
	var routes, adds []string
	for _, r := range demoSignInRoutes {
		if slices.Contains(f.AllowedRoutes, r) && !slices.Contains(old.AllowedRoutes, r) {
			routes = append(routes, r)
		}
	}
	if len(routes) > 0 {
		adds = append(adds, "the routes "+strings.Join(routes, ", "))
	}
	if len(f.SignIn) > 0 && len(old.SignIn) == 0 {
		adds = append(adds, "a sign_in section")
	}
	if len(adds) == 0 {
		return ""
	}
	note := fmt.Sprintf("the feed %s gets %s", f.Name, strings.Join(adds, " and "))
	if len(routes) > 0 {
		note += "; if its mapping lists allowed_routes, they must hold these routes, or the detector refuses its config"
	}
	return note
}

// set replaces the value at path, but only where the document has that
// key.
func set(doc map[string]any, v any, path ...string) {
	m := doc
	for _, k := range path[:len(path)-1] {
		next, ok := m[k].(map[string]any)
		if !ok {
			return
		}
		m = next
	}
	last := path[len(path)-1]
	if _, ok := m[last]; ok {
		m[last] = v
	}
}

// investigatorProvider returns the model provider of the investigator
// config base, so setup knows whether OpenRouter prices apply.
func investigatorProvider(repo string) (provider, expert, guard string, err error) {
	doc, _, err := baseConfig(repo, "investigator", "deploy/investigator.example.json")
	if err != nil {
		return "", "", "", err
	}
	m, _ := doc["model"].(map[string]any)
	if m == nil {
		return "", "", "", errors.New("the investigator config has no model section")
	}
	provider, _ = m["provider"].(string)
	if provider == "" {
		provider = "openrouter"
	}
	expert, _ = m["expert_model"].(string)
	guard, _ = m["guard_model"].(string)
	return provider, expert, guard, nil
}
