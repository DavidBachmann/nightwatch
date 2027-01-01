package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The cookbook shows each watch file of the examples. Each one opens its case
// in the sample log at the time that the page gives, and stays quiet on the
// ordinary days before.
func TestCookbook(t *testing.T) {
	const (
		dir     = "examples/watches/"
		mapping = dir + "sample-mapping.json"
		log     = dir + "sample-log.jsonl"
		lastDay = "2026-12-28"
	)
	t.Chdir("../..")
	read := func(path string) string {
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	page := read("docs/cookbook.md")

	before, _, found := strings.Cut(read(log), `{"event":"request.completed","time":"`+lastDay)
	if !found {
		t.Fatalf("%s has no request on %s", log, lastDay)
	}
	ordinary := writeTrialFile(t, "ordinary.jsonl", before)

	opens := map[string]string{}
	for _, row := range regexp.MustCompile(`(?m)^\| .* \| \[(.+)\]\(#(.+)\) \| (\d\d:\d\d:\d\d) \|$`).FindAllStringSubmatch(page, -1) {
		opens[row[1]] = row[3]
		if slug := strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(row[1]), "'", ""), " ", "-"); row[2] != slug {
			t.Errorf("the table links %q to #%s", row[1], row[2])
		}
	}

	shown := map[string]bool{}
	for _, section := range strings.Split(page, "\n### ")[1:] {
		title, _, _ := strings.Cut(section, "\n")
		t.Run(title, func(t *testing.T) {
			block := regexp.MustCompile("(?s)\\[`(examples/watches/[a-z-]+\\.json)`\\]\\(\\.\\./([^)]+)\\)\n\n```json\n(.*?)```").FindStringSubmatch(section)
			if block == nil || block[1] != block[2] {
				t.Fatal("the recipe does not show its file below a link to it")
			}
			watch := block[1]
			shown[watch] = true
			if block[3] != read(watch) {
				t.Errorf("the page does not show %s as it is", watch)
			}
			if opens[title] == "" {
				t.Fatal("the table gives no time for this recipe")
			}

			out, err := runWatchCLI(t, "check", watch, "-log", log, "-mapping", mapping)
			if err != nil {
				t.Fatal(err)
			}
			wantLines(t, out, "\nQuestion ", "\nCase       The first would open at "+lastDay+" "+opens[title]+" UTC.",
				"\nDays       A case could open on 1 of the 8 days.\n")

			out, err = runWatchCLI(t, "check", watch, "-log", ordinary, "-mapping", mapping)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out, "\nMatches    None.") && !strings.Contains(out, "\nCase       None.") {
				t.Errorf("ordinary traffic opens a case:\n%s", out)
			}
			if strings.Contains(out, "No counted request is for this operation") {
				t.Error("the ordinary traffic has no request for the operation, so its silence shows nothing")
			}
		})
	}

	files, err := filepath.Glob(dir + "*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range files {
		if path = filepath.ToSlash(path); path != mapping && !shown[path] {
			t.Errorf("the cookbook does not show %s", path)
		}
	}
	if len(opens) != len(shown) || len(shown) == 0 {
		t.Errorf("the table has %d recipes, and the page shows %d files", len(opens), len(shown))
	}
}
