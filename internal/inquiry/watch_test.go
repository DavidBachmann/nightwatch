package inquiry

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// The preview counts the periods in the supplied history that had at least
// one match, out of the observed periods only.
func TestWatchPreviewHistory(t *testing.T) {
	for _, tc := range []struct {
		variant string
		history string
	}{
		{"app", "History     1 of 8 observed periods had a match, 47 matching requests"},
		{"retained", "History     1 of 7 observed periods had a match, 47 matching requests"},
		{"single", "History     1 of 1 observed period had a match, 47 matching requests"},
		{"express", "History     1 of 8 observed periods had a match, 47 matching completion lines"},
		{"unsure", "History     1 of 8 observed periods had a match, 48 matching completion lines"},
	} {
		t.Run(tc.variant, func(t *testing.T) {
			t.Parallel()
			_, c := exampleCase(t, tc.variant, true)
			text := c.WatchText()
			if !strings.Contains(text, tc.history) || !strings.Contains(text, "Options     Observe only (default)") {
				t.Errorf("preview =\n%s", text)
			}
			if c.Watch.Mode != WatchObserveOnly || c.Watch.Rule.Outcome != observe.OutcomeSuccess {
				t.Errorf("watch = %+v", c.Watch)
			}
		})
	}
}

// A case with nothing to watch proposes nothing, and says why.
func TestNoWatchWithoutMatches(t *testing.T) {
	t.Parallel()
	for focus, want := range map[bool]string{
		true:  "No watch proposed. No date in this export has requests for GET /api/v1/hotels/:hotelId/guests/export.csv.\n",
		false: "No watch proposed. No operation in the window is new, so no single operation leads this case.\n",
	} {
		_, c := exampleCase(t, "ordinary", focus)
		if c.Watch != nil {
			t.Errorf("focus %t: watch = %+v", focus, c.Watch)
		}
		if got := c.WatchText(); got != want {
			t.Errorf("focus %t: preview = %q, want %q", focus, got, want)
		}
	}
	_, single := exampleCase(t, "single", false)
	if want := "No watch proposed. Too few prior windows are fully observed to find a new operation."; !strings.HasPrefix(single.WatchText(), want) {
		t.Errorf("preview = %q, want %q", single.WatchText(), want)
	}
}

// When several credentials call the operation, a route-only rule says
// that, not that the logs cannot identify a credential.
func TestRouteOnlyReason(t *testing.T) {
	t.Parallel()
	history := []night{usual(13), usual(14), usual(15), usual(16), usual(17), usual(18), usual(19)}
	obs := append(smallObservations(history, "k1"), smallObservations([]night{{20, map[string]int{"GET /x": 3}}}, "k1")...)
	obs = append(obs, smallObservations([]night{{20, map[string]int{"GET /x": 2}}}, "k2")...)
	for i := range obs {
		obs[i].RequestID = fmt.Sprint("r", i)
	}
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow, Focus: "GET /x"})
	if c.Watch == nil || !c.Watch.Rule.RouteOnly() {
		t.Fatalf("watch = %+v", c.Watch)
	}
	if want := "Scope       Route only. 2 credentials appear in these completions, so this rule matches every caller.\n"; !strings.Contains(c.WatchText(), want) {
		t.Errorf("preview =\n%s", c.WatchText())
	}
}

// The saved watch holds the rule's scope, the mapping version and the rule:
// no history, no counts, and no customer ID outside the rule.
func TestSaveWatch(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		variant   string
		routeOnly bool
	}{{"app", false}, {"express", true}} {
		_, c := exampleCase(t, tc.variant, true)
		path := filepath.Join(t.TempDir(), "watch.json")
		if err := SaveWatch(path, *c.Watch, 3); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: file mode = %v", tc.variant, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		if keys := slices.Sorted(maps.Keys(doc)); !slices.Equal(keys, []string{"mapping_version", "rule", "scope", "version"}) {
			t.Errorf("%s: keys = %v", tc.variant, keys)
		}
		var rule map[string]any
		if err := json.Unmarshal(doc["rule"], &rule); err != nil {
			t.Fatal(err)
		}
		want := map[string]any{"match": "exact_operation", "operation": example().changed, "route_only": tc.routeOnly,
			"outcome": "success", "mode": "observe_only"}
		if !tc.routeOnly {
			want["credential_ref"] = "int_7f3a"
		}
		if !maps.Equal(rule, want) {
			t.Errorf("%s: rule = %v, want %v", tc.variant, rule, want)
		}
		if string(doc["mapping_version"]) != "3" || strings.Contains(string(data), "hotel_") || strings.Contains(string(data), "47") {
			t.Errorf("%s: saved watch = %s", tc.variant, data)
		}
	}
	if err := SaveWatch(filepath.Join(t.TempDir(), "w.json"), WatchPreview{Rule: Rule{Source: "a", Operation: "GET /x",
		Outcome: observe.OutcomeSuccess}, Mode: "page"}, 1); err == nil {
		t.Error("saved a watch that pages")
	}
	if err := SaveWatch(filepath.Join(t.TempDir(), "w.json"), WatchPreview{Rule: Rule{Source: "a", Operation: "GET /x",
		Outcome: observe.OutcomeSuccess}}, 0); err == nil {
		t.Error("saved a watch with mapping version 0")
	}
}

// LoadWatch reads back what SaveWatch wrote, and refuses a file that would
// page, widen the rule or come from a newer Nightwatch.
func TestLoadWatch(t *testing.T) {
	t.Parallel()
	for _, variant := range []string{"app", "express"} {
		_, c := exampleCase(t, variant, true)
		path := filepath.Join(t.TempDir(), "watch.json")
		if err := SaveWatch(path, *c.Watch, 3); err != nil {
			t.Fatal(err)
		}
		w, version, err := LoadWatch(path)
		if err != nil || version != 3 || w.Rule != c.Watch.Rule || w.Mode != WatchObserveOnly {
			t.Errorf("%s: LoadWatch() = %+v, %d, %v; want %+v", variant, w, version, err, c.Watch.Rule)
		}
	}

	_, c := exampleCase(t, "app", true)
	path := filepath.Join(t.TempDir(), "watch.json")
	if err := SaveWatch(path, *c.Watch, 3); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	asked := filepath.Join(t.TempDir(), "asked.json")
	words := `{"name": "Guest export", "investigate": "Why now?", "notify": "oncall",`
	if err := os.WriteFile(asked, []byte(words+strings.TrimPrefix(string(saved), "{")), 0o600); err != nil {
		t.Fatal(err)
	}
	if w, _, err := LoadWatch(asked); err != nil || w.Name != "Guest export" || w.Investigate != "Why now?" || w.Notify != "oncall" ||
		w.Rule != c.Watch.Rule {
		t.Errorf("LoadWatch with words = %+v, %v", w, err)
	}
	for name, edit := range map[string]func(map[string]any){
		"route only with a credential": func(d map[string]any) { d["rule"].(map[string]any)["route_only"] = true },
		"a lost credential":            func(d map[string]any) { delete(d["rule"].(map[string]any), "credential_ref") },
		"a mode that pages":            func(d map[string]any) { d["rule"].(map[string]any)["mode"] = "enabled" },
		"a newer version":              func(d map[string]any) { d["version"] = 2 },
		"another match":                func(d map[string]any) { d["rule"].(map[string]any)["match"] = "volume" },
		"a raw path":                   func(d map[string]any) { d["rule"].(map[string]any)["operation"] = "GET /api/v1/hotels/42/guests" },
		"an unknown field":             func(d map[string]any) { d["history"] = 47 },
		"a question on two lines":      func(d map[string]any) { d["investigate"] = "a\nb" },
		"no source":                    func(d map[string]any) { d["scope"].(map[string]any)["source"] = "" },
	} {
		var doc map[string]any
		if err := json.Unmarshal(saved, &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		bad := filepath.Join(t.TempDir(), "watch.json")
		if err := os.WriteFile(bad, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadWatch(bad); err == nil {
			t.Errorf("%s: LoadWatch accepted %s", name, data)
		}
	}
}

// An approved watch rule leads the headline when there is no focus, ahead
// of a newly observed operation.
func TestApprovedRuleLeadsHeadline(t *testing.T) {
	t.Parallel()
	history := []night{usual(13), usual(14), usual(15), usual(16), usual(17), usual(18), usual(19)}
	today := night{20, map[string]int{"GET /a": 18, "GET /new": 9}}
	obs := smallObservations(append(history, today), "k1")
	rule := Rule{Source: "app", Environment: "prod", Operation: "GET /a", Credential: "k1", Outcome: observe.OutcomeSuccess}
	other := Rule{Source: "another", Environment: "prod", Operation: "GET /new", Outcome: observe.OutcomeSuccess}
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow, Rules: []Rule{other, rule}})
	head, _ := c.subset(c.Headline.Subset)
	if c.Headline.Kind != HeadlineWatch || head.Selector.Operation != "GET /a" || c.Headline.Novel {
		t.Errorf("headline = %+v, subset %+v", c.Headline, head.Selector)
	}
	if len(c.Rules) != 1 {
		t.Errorf("rules kept = %+v, want only the one in scope", c.Rules)
	}
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	if want := "18 successful requests for GET /a match an approved watch rule.\n"; !strings.HasPrefix(text, want) {
		t.Errorf("text does not start with %q:\n%s", want, text)
	}
}

// Each error names the field as the file writes it and says what to write.
func TestWatchFileErrors(t *testing.T) {
	const file = `{
  "version": 1,
  "mapping_version": 1,
  "scope": {"source": "my-api", "service": "my-api", "environment": "production"},
  "rule": {"match": "exact_operation", "operation": "GET /v1/items/:id", "route_only": true, "count": 5, "within": "10m", "mode": "observe_only"}
}`
	if _, _, err := parseWatch([]byte(file)); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ old, new, want string }{
		{"GET /v1", "get /v1", "rule.operation must look like GET /v1/items/:id: "},
		{":id", "42", "no real ID"},
		{":id", ":id?page=1", "no query"},
		{`5`, `"5"`, "rule.count must be a whole number without quotes"},
		{`5`, `5.5`, "rule.count must be a whole number without quotes"},
		{`"10m"`, `10`, `rule.within must be a time in quotes, such as "15m"`},
		{`"10m"`, `"90s"`, "rule.within must be a time in whole minutes"},
		{`, "within": "10m"`, "", "rule.within is missing"},
		{`true`, `"true"`, "rule.route_only must be true or false without quotes"},
		{`"observe_only"`, `1`, "rule.mode must be text in quotes"},
		{`{"source": "my-api", "service": "my-api", "environment": "production"}`, `"my-api"`, "scope must be a JSON object in braces"},
		{`within`, `window`, `there is no field "window" here; the fields are version, name`},
		{`  "version": 1,
`, "", "version is missing; set it to 1"},
		{`"version": 1,`, `"version": 1`, "line 3 is not valid JSON"},
		{`my-api"`, "my\napi\"", "line 4 is not valid JSON"},
		{"\n}", "", "the file ends before"},
	} {
		if !strings.Contains(file, tt.old) {
			t.Fatalf("the file has no %s", tt.old)
		}
		_, _, err := parseWatch([]byte(strings.Replace(file, tt.old, tt.new, 1)))
		if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "Go ") {
			t.Errorf("%s: error %v, want %q", tt.new, err, tt.want)
		}
	}
	for _, v := range []any{savedWatch{}, savedScope{}, savedWatchRule{}} {
		for f := range reflect.TypeOf(v).Fields() {
			if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); !strings.Contains(watchFields, name) {
				t.Errorf("watchFields lacks %s", name)
			}
		}
	}
}
