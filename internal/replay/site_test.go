package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/site"
)

const testAbout = `{"title": "About", "blocks": [{"kind": "paragraph", "text": "A replay."}]}`

// publicFixture publishes a capture of the fixture views with the route
// list and returns the public directory.
func publicFixture(t *testing.T, routes Routes) string {
	t.Helper()
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	out := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), out, publishNames, routes); err != nil {
		t.Fatal(err)
	}
	return out
}

// RenderSite writes a site that the server loads: the pages, a snapshot of
// the case page for each case view, the frames of the player, its timeline
// and the hashed assets.
func TestRenderSiteWritesALoadableSite(t *testing.T) {
	pub := publicFixture(t, fixtureRoutes)
	out := filepath.Join(t.TempDir(), "site")
	m, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
	if err != nil {
		t.Fatal(err)
	}
	s, err := site.Load(out)
	if err != nil {
		t.Fatal(err)
	}
	paths := s.Paths()
	for _, want := range []string{"/", "/about", "/cases", "/cases/NW-42", "/cases/NW-42/live.json", "/live", "/live.json",
		"/replay/case/000002", "/replay/case/000004", "/replay/frames/case-000003.json", "/replay/frames/live-000001.json",
		"/replay/timeline.json"} {
		if !slices.Contains(paths, want) {
			t.Errorf("the site lacks %s; it has %q", want, paths)
		}
	}
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path, "/assets/") != f.Immutable {
			t.Errorf("%s: immutable %v", f.Path, f.Immutable)
		}
	}
	var tl Timeline
	b, err := os.ReadFile(filepath.Join(out, "replay", "timeline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &tl); err != nil || tl.Format != TimelineFormat || tl.CasePath != "/cases/NW-42" || len(tl.Views) != 2 {
		t.Errorf("timeline = %+v, %v", tl, err)
	}
	if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err == nil ||
		!strings.Contains(err.Error(), "is not empty") {
		t.Errorf("a second render into the same directory = %v, want a refusal", err)
	}
}

// RenderSite refuses a public replay that it cannot trust: a file that
// does not match its hash, a file with a field of no public type, an About
// page with a link out of bounds, and a page that names an operation that
// the route list leaves out.
func TestRenderSiteRefusals(t *testing.T) {
	render := func(pub string, about string, routes Routes) error {
		_, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(about), Routes: routes})
		return err
	}
	pub := publicFixture(t, fixtureRoutes)
	if err := render(pub, testAbout, Routes{}); err == nil || !strings.Contains(err.Error(), "which the route list does not hold") {
		t.Errorf("render without the routes = %v, want a refusal", err)
	}
	if err := render(pub, `{"title": "About", "blocks": [{"kind": "paragraph", "text": "[x](javascript:alert(1))"}]}`,
		fixtureRoutes); err == nil {
		t.Error("an About page with a script link rendered")
	}

	tampered := publicFixture(t, fixtureRoutes)
	frame := filepath.Join(tampered, "live", "000001.json")
	b, err := os.ReadFile(frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(frame, append(b, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := render(tampered, testAbout, fixtureRoutes); err == nil || !strings.Contains(err.Error(), "does not match its hash") {
		t.Errorf("render of a changed frame = %v, want a refusal", err)
	}

	// A frame with an unknown field and a manifest that agrees with it.
	extra := publicFixture(t, fixtureRoutes)
	var pm PublicManifest
	mb, err := os.ReadFile(filepath.Join(extra, "public-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mb, &pm); err != nil {
		t.Fatal(err)
	}
	b = []byte(`{"zq_private": "zq"}`)
	if err := os.WriteFile(filepath.Join(extra, "live", "000001.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	for i := range pm.Files {
		if pm.Files[i].File == "live/000001.json" {
			pm.Files[i].SHA256, pm.Files[i].Bytes = hex.EncodeToString(sum[:]), len(b)
		}
	}
	mb, _ = json.Marshal(pm)
	if err := os.WriteFile(filepath.Join(extra, "public-manifest.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := render(extra, testAbout, fixtureRoutes); err == nil || !strings.Contains(err.Error(), "does not read into its public type") {
		t.Errorf("render of a frame with an unknown field = %v, want a refusal", err)
	}
}
