package inquiry

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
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
