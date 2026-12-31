package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// Every JSON example of the README and the two guides passes the parser that reads it in
// use, so a reader can copy it.
func TestJSONExamplesOfTheGuides(t *testing.T) {
	config, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	const primary = `"primary": "resend"`
	if !strings.Contains(string(config), primary) {
		t.Fatalf("%s has no line %s", example, primary)
	}
	dir := t.TempDir()
	write := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// Each guide shows these kinds of examples, in this order.
	for guide, want := range map[string][]string{
		"README.md":          {"watch", "channel", "watch", "watch", "watch", "watch"},
		"docs/scenarios.md":  {"watch", "watch", "watch", "watch", "watch"},
		"docs/connectors.md": {"egress", "channel"},
	} {
		text, err := os.ReadFile(filepath.Join("..", "..", guide))
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, block := range strings.Split(string(text), "```json\n")[1:] {
			block, _, _ = strings.Cut(block, "```")
			// The README shows only the parts that change.
			if strings.HasPrefix(block, `"name"`) {
				block = `{"version": 1, "mapping_version": 1, "scope": {"source": "my-api", "service": "my-api", "environment": "production"}, ` +
					strings.Replace(block, `"rule": {`, `"rule": {"match": "exact_operation", "mode": "observe_only", `, 1) + "}"
			}
			if strings.HasPrefix(block, `"channels"`) {
				block = primary + ",\n" + block
			}
			kind := "unknown"
			switch {
			case strings.Contains(block, `"exact_operation"`):
				kind = "watch"
				_, err = runWatchCLI(t, "check", write("watch.json", block))
			case strings.HasPrefix(block, `"primary"`):
				kind = "channel"
				_, err = notifier.LoadConfig(write("notifier.json", strings.Replace(string(config), primary, strings.TrimSpace(block), 1)))
			case strings.HasPrefix(block, `{"rules"`):
				kind = "egress"
				_, err = doctor.ParseEgressPolicy([]byte(block))
			}
			if err != nil {
				t.Errorf("%s: %v\n%s", guide, err, block)
			}
			kinds = append(kinds, kind)
		}
		if !slices.Equal(kinds, want) {
			t.Errorf("%s shows the examples %v, want %v", guide, kinds, want)
		}
	}
}
