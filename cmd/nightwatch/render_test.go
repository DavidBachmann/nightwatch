package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/site"
)

// demo render turns a public replay into a site that demo serve loads,
// with the About page and the banner's links from their files.
func TestDemoRenderWritesTheSite(t *testing.T) {
	pub := filepath.Join(t.TempDir(), "public")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"demo", "publish", "-capture", writePublishCapture(t, capture.StopFinal), "-case", "NW-12", "-allow-no-live-case",
		"-out", pub, "-app-name", "Booking API", "-vendor-name", "Acme Analytics"}, &stdout, &stderr); err != nil {
		t.Fatalf("demo publish: %v\n%s", err, stderr.String())
	}
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	about := write("about.json", `{"title": "About", "blocks": [{"kind": "paragraph", "text": "A replay."}]}`)
	links := write("links.json", `[{"label": "Source code", "url": "https://example.com/source"}]`)
	routes := write("routes.txt", "# The operations that a page may name.\nGET /v1/records\n")
	out := filepath.Join(t.TempDir(), "site")
	stdout.Reset()
	args := []string{"demo", "render", "-public", pub, "-site", out, "-about", about, "-links", links, "-routes", routes}
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("demo render: %v\n%s", err, stderr.String())
	}
	if !strings.HasPrefix(stdout.String(), "Rendered "+out+" with ") || !strings.Contains(stdout.String(), "nightwatch demo serve -site") {
		t.Errorf("stdout = %q", stdout.String())
	}
	s, err := site.Load(out)
	if err != nil {
		t.Fatalf("the site does not load: %v", err)
	}
	if len(s.Paths()) < 10 {
		t.Errorf("paths = %q", s.Paths())
	}
	page, err := os.ReadFile(filepath.Join(out, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(page, []byte(`href="https://example.com/source"`)) {
		t.Error("the overview lacks the banner's link")
	}

	for name, args := range map[string][]string{
		"no about":      {"demo", "render", "-public", pub, "-site", filepath.Join(t.TempDir(), "s")},
		"http link":     {"demo", "render", "-public", pub, "-site", filepath.Join(t.TempDir(), "s"), "-about", about, "-links", write("bad.json", `[{"label": "x", "url": "http://example.com"}]`)},
		"links object":  {"demo", "render", "-public", pub, "-site", filepath.Join(t.TempDir(), "s"), "-about", about, "-links", write("obj.json", `{"label": "x"}`)},
		"bad route":     {"demo", "render", "-public", pub, "-site", filepath.Join(t.TempDir(), "s"), "-about", about, "-routes", write("r.txt", "GET records\n")},
		"no public dir": {"demo", "render", "-public", filepath.Join(dir, "none"), "-site", filepath.Join(t.TempDir(), "s"), "-about", about},
	} {
		if err := run(args, &stdout, &stderr); err == nil {
			t.Errorf("%s: demo render passed", name)
		}
	}
}
