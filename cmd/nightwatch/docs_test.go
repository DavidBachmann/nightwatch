package main

import (
	"os"
	"path/filepath"
	"regexp"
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
		"README.md":          {"watch", "channel", "watch", "watch", "watch"},
		"docs/scenarios.md":  {"watch", "watch", "watch", "watch", "watch"},
		"docs/connectors.md": {"egress", "channel"},
		"docs/archive.md":    {"archive"},
	} {
		text, err := os.ReadFile(filepath.Join("..", "..", guide))
		if err != nil {
			t.Fatal(err)
		}
		var kinds []string
		for _, block := range strings.Split(string(text), "```json\n")[1:] {
			block, _, _ = strings.Cut(block, "```")
			// The README tells the reader to replace these fields in its first file.
			if strings.HasPrefix(block, `"name"`) {
				block = `{"version": 1, "mapping_version": 1, "scope": {"source": "my-api", "service": "my-api", "environment": "production"}, ` + block + "}"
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
			case strings.HasPrefix(block, `"archive"`):
				kind = "archive"
				_, err = notifier.LoadConfig(write("notifier.json", strings.Replace(string(config), primary, primary+",\n"+strings.TrimSpace(block), 1)))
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

var (
	docLink    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	docHeading = regexp.MustCompile(`(?m)^#+ (.*)$`)
	docCode    = regexp.MustCompile("(?s)```.*?```")
	inlineCode = regexp.MustCompile("`[^`\n]+`")
	notInSlug  = regexp.MustCompile(`[^\p{L}\p{N}_\- ]`)
)

// Every relative link of the documentation names a file and a heading that
// exist.
func TestLinksOfTheDocs(t *testing.T) {
	root := filepath.Join("..", "..")
	pages, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"README.md", "AGENTS.md", "ROADMAP.md", "CONTRIBUTING.md", "SECURITY.md"} {
		pages = append(pages, filepath.Join(root, name))
	}
	read := func(path string) string {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return docCode.ReplaceAllString(string(text), "")
	}
	for _, page := range pages {
		for _, m := range docLink.FindAllStringSubmatch(inlineCode.ReplaceAllString(read(page), ""), -1) {
			if strings.Contains(m[1], "://") || strings.HasPrefix(m[1], "mailto:") {
				continue
			}
			file, anchor, _ := strings.Cut(m[1], "#")
			target := page
			if file != "" {
				target = filepath.Join(filepath.Dir(page), file)
			}
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s links to %s, which does not exist", page, m[1])
				continue
			}
			if anchor == "" {
				continue
			}
			found := false
			for _, h := range docHeading.FindAllStringSubmatch(read(target), -1) {
				slug := strings.ReplaceAll(notInSlug.ReplaceAllString(strings.ToLower(h[1]), ""), " ", "-")
				found = found || slug == anchor
			}
			if !found {
				t.Errorf("%s links to %s, but no heading has that name", page, m[1])
			}
		}
	}
}
