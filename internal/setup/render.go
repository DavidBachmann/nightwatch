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

	"github.com/DavidBachmann/nightwatch/internal/model"
)

// configRoles are the rendered configs. The first four go into the image;
// the Sprites get the last three. Setup renders the responder's config
// always, and installs it only with containment.
var configRoles = []struct {
	role    string
	example string
}{
	{"watchman", "deploy/watchman.example.json"},
	{"evidence", "fixtures/evidence/evidence.example.json"},
	{"demo-app", "deploy/demo-app.example.json"},
	{"demo-sync", "deploy/demo-sync.example.json"},
	{"investigator", "deploy/investigator.example.json"},
	{"notifier", "deploy/notifier.example.json"},
	{"responder", "deploy/responder.example.json"},
}

// imageRoles are the configs that the Dockerfile copies into the image.
var imageRoles = []string{"watchman", "evidence", "demo-app", "demo-sync"}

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
}

func (v renderValues) complete() bool {
	return v.notifierURL != "" && v.investigatorURL != "" && v.wake.ID != "" && v.wake.PublicKey != "" &&
		(!v.names.containment || v.responderURL != "")
}

// baseConfig reads the operator's deploy/<role>.json, or else the example.
func baseConfig(repo, role, example string) (map[string]any, string, error) {
	path := filepath.Join(repo, "deploy", role+".json")
	if _, err := os.Stat(path); err != nil {
		path = filepath.Join(repo, example)
	}
	doc, err := readConfig(path)
	return doc, path, err
}

// readConfig parses a JSON config and keeps its numbers as written.
func readConfig(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config base: %w", err)
	}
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
	n := v.names
	for _, c := range configRoles {
		doc, path, err := baseConfig(repo, c.role, c.example)
		if err != nil {
			return nil, err
		}
		example, err := readConfig(filepath.Join(repo, c.example))
		if err != nil {
			return nil, err
		}
		switch c.role {
		case "watchman":
			set(doc, "/data/nightwatch.db", "database_path")
			set(doc, v.notifierURL, "notifier", "url")
			set(doc, caseLinkBase, "notifier", "case_link_base")
			set(doc, v.investigatorURL, "investigator", "url")
			set(doc, n.notifier, "notifier", "sprite")
			set(doc, n.investigator, "investigator", "sprite")
			set(doc, n.evidenceURL(), "evidence", "url")
			set(doc, v.wake.ID, "wake_signing", "key_id")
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
			} else {
				delete(doc, "fixtures_dir")
			}
			if !v.jobReceipts {
				delete(doc, "scheduler")
			}
		case "demo-app":
			set(doc, n.watchmanURL(), "watchman", "url")
			set(doc, n.evidenceURL(), "evidence", "url")
			addBookingCredential(doc, example)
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
			if !v.jobReceipts {
				delete(doc, "evidence")
				delete(doc, "scheduler_key_env")
			}
		case "investigator":
			set(doc, n.evidenceURL(), "evidence_base_url")
			set(doc, v.wake.ID, "wake_signing", "key_id")
			set(doc, v.wake.PublicKey, "wake_signing", "public_key")
			set(doc, v.expertModel, "model", "expert_model")
			set(doc, v.guardModel, "model", "guard_model")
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
			if _, ok := doc["resend"].(map[string]any); !ok {
				return nil, fmt.Errorf("%s has no resend section, but Nightwatch pages by email through Resend", path)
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
		out[c.role] = b.Bytes()
	}
	return out, nil
}

// renderContainment fills Watchman's containment section for the demo app,
// or removes it without containment. A copy without the section gets the
// example's. The demo app's feed is the paired feed of the demo app, when
// the config pairs one; without it, Watchman checks no effect of a revoke.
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
	feeds, _ := doc["feeds"].([]any)
	for _, f := range feeds {
		if m, ok := f.(map[string]any); ok && m["fly_app"] == n.app("demo") {
			if name, ok := m["name"].(string); ok {
				a["feed"] = name
			}
			break
		}
	}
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
