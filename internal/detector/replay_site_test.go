package detector_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/site"
)

// siteAbout is the About content of the test sites.
const siteAbout = `{"title": "About this replay", "intro": "A **fixture** page.", "blocks": [
	{"kind": "paragraph", "text": "Read [the guide](https://example.com/guide) or open [the live view](/live)."},
	{"kind": "links", "links": [{"label": "Open the live view", "url": "/live"}]}]}`

// renderedSite is a site that a test rendered from a captured run and
// loaded as nightwatch demo serve does.
type renderedSite struct {
	dir   string
	site  *site.Site
	files map[string][]byte
	tl    replay.Timeline
}

// renderRun publishes the capture in dir with the route list, renders its
// site, loads the site and GETs every path through the server.
func renderRun(t *testing.T, dir string, names replay.Names, routes []string) renderedSite {
	t.Helper()
	r, err := replay.NewRoutes(routes)
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(t.TempDir(), "public")
	if _, _, err := replay.Publish(dir, pub, names, r, replay.PublishOptions{CaseID: "NW-42"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "site")
	links := []detector.DemoLink{{Label: "Source code", URL: "https://example.com/source"}}
	if _, err := replay.RenderSite(pub, out, replay.SiteOptions{About: []byte(siteAbout), Links: links, Routes: r}); err != nil {
		t.Fatal(err)
	}
	s, err := site.Load(out)
	if err != nil {
		t.Fatalf("the rendered site does not load: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- site.Serve(ctx, ln, s, site.Options{}) }()
	defer func() {
		http.DefaultClient.CloseIdleConnections()
		stop()
		if err := <-served; err != nil {
			t.Errorf("serve the site: %v", err)
		}
	}()
	rs := renderedSite{dir: out, site: s, files: map[string][]byte{}}
	for _, p := range s.Paths() {
		resp, err := http.Get("http://" + ln.Addr().String() + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s = %d", p, resp.StatusCode)
		}
		rs.files[p] = b
	}
	if err := json.Unmarshal(rs.files["/replay/timeline.json"], &rs.tl); err != nil {
		t.Fatal(err)
	}
	return rs
}

var (
	scriptTag   = regexp.MustCompile(`(?i)<script\b[^>]*>`)
	styleAttr   = regexp.MustCompile(`(?i)<[^>]*\sstyle\s*=`)
	handlerAttr = regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)
	localRef    = regexp.MustCompile(`(?:href|src)="(/[^"#]*)(?:#[^"]*)?"`)
	assetHash   = regexp.MustCompile(`\.([0-9a-f]{12})\.(css|js|svg)$`)
)

// requireSafeSite checks every byte that the server sends: no form, no
// inline script, style or handler, none of the operator-only strings, and
// no route outside the list. Every asset has a hashed path, every local
// link of a page names a path of the site, and no page promises a refresh.
func requireSafeSite(t *testing.T, rs renderedSite, private []string, routes []string) {
	t.Helper()
	var hidden []string
	for _, s := range private {
		if !slices.ContainsFunc(routes, func(r string) bool { return strings.Contains(r, s) }) {
			hidden = append(hidden, s)
		}
	}
	paths := rs.site.Paths()
	for p, b := range rs.files {
		if bytes.Contains(b, []byte("zq")) {
			t.Errorf("%s holds a planted marker", p)
		}
		for _, s := range hidden {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s holds the operator-only string %q", p, s)
			}
		}
		if m := assetHash.FindStringSubmatch(p); strings.HasPrefix(p, "/assets/") {
			sum := sha256.Sum256(b)
			if m == nil || !strings.HasPrefix(hex.EncodeToString(sum[:]), m[1]) {
				t.Errorf("asset %s has no hash of its bytes in its path", p)
			}
		}
		if !strings.HasSuffix(p, ".json") && strings.HasPrefix(string(b), "<!doctype html>") {
			page := string(b)
			if strings.Contains(page, "<form") {
				t.Errorf("%s holds a form", p)
			}
			for _, tag := range scriptTag.FindAllString(page, -1) {
				if !strings.Contains(tag, ` src="/assets/`) {
					t.Errorf("%s holds a script without an asset source: %s", p, tag)
				}
			}
			if m := styleAttr.FindString(page); m != "" {
				t.Errorf("%s holds a style attribute: %s", p, m)
			}
			if m := handlerAttr.FindString(page); m != "" {
				t.Errorf("%s holds an event handler attribute: %s", p, m)
			}
			for _, m := range localRef.FindAllStringSubmatch(page, -1) {
				if !slices.Contains(paths, m[1]) {
					t.Errorf("%s links to %s, which the site does not serve", p, m[1])
				}
			}
			// Both runs end with an operator's resolution, so the Activity
			// closes with that line and never says that an operator would
			// still decide.
			for _, want := range []string{"Read-only demo", `id="activity"`, "An operator resolved the case. The replay ends here."} {
				if !strings.Contains(page, want) {
					t.Errorf("%s lacks %q", p, want)
				}
			}
			if strings.Contains(page, "An operator would decide what to do") {
				t.Errorf("%s says that an operator would decide after the resolution", p)
			}
			// A replay shows a run that has ended, so no page promises a
			// refresh.
			if strings.Contains(page, "Updates every 2 seconds") {
				t.Errorf("%s says that it updates every 2 seconds", p)
			}
		}
	}
	for _, p := range paths {
		if strings.HasPrefix(p, "/protection") || strings.HasPrefix(p, "/coverage") {
			t.Errorf("the site serves %s, which this slice does not publish", p)
		}
	}
	if len(rs.tl.Segments) == 0 || rs.tl.PlayMS <= 0 || len(rs.tl.Live) == 0 || len(rs.tl.Views) == 0 {
		t.Errorf("timeline = %+v, want segments, frames and views", rs.tl)
	}
}

// A captured vendor case, published and rendered, makes a site that the
// server loads, with every page, the case snapshots and the frames of the
// player. No byte holds an operator-only string, and the record route
// shows only because the route list holds it.
func TestReplaySiteOfAVendorRun(t *testing.T) {
	dir, planted, private := detector.CaptureRunForReplay(t)
	routes := []string{detector.VendorRecordsOp}
	rs := renderRun(t, dir, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, routes)
	requireSafeSite(t, rs, append(slices.Clone(planted), private...), routes)

	for _, p := range []string{"/", "/live", "/cases", "/cases/NW-42", "/about", "/live.json", "/cases/NW-42/live.json",
		"/replay/timeline.json"} {
		if rs.files[p] == nil {
			t.Errorf("the site lacks %s", p)
		}
	}
	casePage := string(rs.files["/cases/NW-42"])
	for _, want := range []string{"Request surge by the Northwind Data key", detector.VendorRecordsOp, `data-refresh="on"`,
		`<a id="nav-live" href="/live">`, `id="replay-restart"`} {
		if !strings.Contains(casePage, want) {
			t.Errorf("the case page lacks %q", want)
		}
	}
	for _, bad := range []string{`id="nav-protection"`, `id="nav-coverage"`} {
		if strings.Contains(casePage, bad) {
			t.Errorf("the case page holds %q", bad)
		}
	}
	// A vendor case has no sign-in report, so no page checks one.
	for p, b := range rs.files {
		if bytes.Contains(b, []byte(`id="work"`)) {
			t.Errorf("%s shows a check of the investigator's work", p)
		}
	}
	live := string(rs.files["/live"])
	if !strings.Contains(live, `<script src="/assets/replay.`) || strings.Contains(live, `src="/live.js"`) {
		t.Error("the live page does not load the hashed player and live script")
	}
	// The harness's evidence rows record no origin, so no call reads as a
	// required check or as the investigator's choice.
	act := string(rs.files["/"])
	if strings.Contains(act, `class="activity-kind"`) {
		t.Error("Activity labels a call whose record credits no one")
	}
	for _, want := range []string{`The detector opened <span class="case-id">NW-42</span>`, "successful requests from",
		"The notifier&#39;s provider accepted the alert.", "Scheduled backfill: only partly explains the surge."} {
		if !strings.Contains(act, want) {
			t.Errorf("Activity lacks %q", want)
		}
	}
}

// A captured sign-in case shows the sessions that started in the case
// window, the ones that the investigator followed and the session to
// review, with its new operation, its record count and the detector's check.
// Sessions and accounts show only by replay-local names, which follow the
// start order. The sign-in route stays private, because the route list
// leaves it out.
func TestReplaySiteOfASignInRun(t *testing.T) {
	dir, planted, private := detector.CaptureSignInRunForReplay(t)
	routes := []string{detector.SignInAccountOp, detector.SignInExportOp}
	rs := renderRun(t, dir, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, routes)
	requireSafeSite(t, rs, append(slices.Clone(planted), private...), routes)

	casePage := string(rs.files["/cases/NW-42"])
	for _, want := range []string{"Surge of failed sign-ins on Booking API", `id="sign-in-story"`, "16 sessions started in the case window.",
		"Session to review", "847 distinct records", "The detector checked", `<strong class="data">Account 6</strong>`, detector.SignInExportOp,
		`id="inv-sessions"`, `data-session="Session 16" data-review="true"`, `id="session-mark-16"`,
		`data-session="Session 16" data-flagged="yes"`, `data-session="Session 15" data-flagged="no"`,
		`<p id="ss-listed" class="ss-listed">When listed: Session 16 was flagged for an operation new for its account. ` +
			`Session 16 had more than one request.</p>`, "It chose the flagged session and 2 other sessions."} {
		if !strings.Contains(casePage, want) {
			t.Errorf("the case page lacks %q", want)
		}
	}
	if n := strings.Count(casePage, `class="ss-mark"`); n != 16 {
		t.Errorf("the case page shows %d session marks, want 16", n)
	}
	for _, followed := range []string{"Session 14", "Session 15", "Session 16"} {
		if !strings.Contains(casePage, `class="tree-branch" data-session="`+followed+`"`) {
			t.Errorf("the findings lack the followed %s", followed)
		}
	}
	if strings.Contains(casePage, detector.SignInLoginOp) {
		t.Error("the case page names the sign-in route")
	}
	// The check of the investigator's work lists every session of the
	// list by the names of the marks, and says what the detector found.
	if n := strings.Count(casePage, `<tr data-session="Session `); n != 16 {
		t.Errorf("the check of the investigator's work lists %d sessions, want 16", n)
	}
	work := html.UnescapeString(casePage)
	for _, want := range []string{"<h2 id=\"work-title\">Check the investigator's work</h2>",
		"16 sessions started in the case window. 1 had used an operation new for its account. The investigator followed 3.",
		`<tr data-session="Session 16" data-new="Yes" data-followed="Yes">`, `<tr data-session="Session 1" data-new="No" data-followed="No">`,
		"Session 16 used GET /v1/customers/export, an operation that Account 6 had never used. The app returned 847 distinct records through it.",
		"The detector checked the report against this evidence and verified it.", `<div id="work-after" class="work-after" hidden>`} {
		if !strings.Contains(work, want) {
			t.Errorf("the check of the investigator's work lacks %q", want)
		}
	}
	references := regexp.MustCompile(`sess-[0-9a-f]{16}|acct-[0-9]{4}`)
	for p, b := range rs.files {
		if m := references.Find(b); m != nil {
			t.Errorf("%s holds the reference %s", p, m)
		}
	}
	var frames bytes.Buffer
	for p, b := range rs.files {
		if strings.HasPrefix(p, "/replay/frames/") {
			frames.Write(b)
		}
	}
	for _, want := range []string{`"sessions": {`, `"tree": {`, `"session_ref": "Session 16"`, `"requests": 3,`, `"flagged": "yes",`,
		`"when_listed": "When listed: Session 16 was flagged`,
		"got 847 distinct records from GET /v1/customers/export, an operation its account had never used. It also used GET /v1/account."} {
		if !strings.Contains(frames.String(), want) {
			t.Errorf("the frames lack %q", want)
		}
	}
	act := string(rs.files["/live"])
	for _, want := range []string{"failed from", "16 sessions started in the case window.", "Session to review: Session 16, on Account 6.",
		`data-kind="required"`, `data-kind="chosen"`, "Followed 3 sessions."} {
		if !strings.Contains(act, want) {
			t.Errorf("Activity lacks %q", want)
		}
	}
}
