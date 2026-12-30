package replay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/detector"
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
	if _, _, err := Publish(c.write(), out, publishNames, routes, PublishOptions{CaseID: "NW-42"}); err != nil {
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
	// The case snapshots show the flag of each mark and the line below the
	// marks, as the case page of the detector does.
	pages := 0
	for _, f := range listFiles(t, out) {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte(`id="session-marks"`)) {
			continue
		}
		pages++
		for _, want := range []string{`data-session="Session 1" data-flagged="yes"`, `<p id="ss-listed" class="ss-listed">When listed: ` +
			`Session 1 was flagged for an operation new for its account. Session 1 had more than one request.</p>`} {
			if !bytes.Contains(b, []byte(want)) {
				t.Errorf("%s lacks %s", f, want)
			}
		}
	}
	if pages == 0 {
		t.Error("no page of the site shows the session marks")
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
	for name, banner := range map[string]string{"markup": "A <b>bold</b> replay.", "length": strings.Repeat("x", 161)} {
		about := `{"title": "About", "banner": "` + banner + `", "blocks": []}`
		if err := render(pub, about, fixtureRoutes); err == nil || !strings.Contains(err.Error(), "banner") {
			t.Errorf("render of a banner with %s = %v, want a refusal", name, err)
		}
	}
	// The banner is visible text of the About content, so the scan for
	// operations reads it too.
	if err := render(pub, `{"title": "About", "banner": "The detector saw GET /v1/zqsecret.", "blocks": []}`, fixtureRoutes); err == nil ||
		err.Error() != "the About content names an operation which the route list does not hold" {
		t.Errorf("render of a banner with a private route = %v, want a refusal", err)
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
	if err := os.WriteFile(filepath.Join(extra, "public-manifest.json"), mustJSON(pm), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := render(extra, testAbout, fixtureRoutes); err == nil || !strings.Contains(err.Error(), "does not read into its public type") {
		t.Errorf("render of a frame with an unknown field = %v, want a refusal", err)
	}
}

// tamper changes one file of a public replay and writes a manifest that
// agrees with the change, as someone who edits the files would.
func tamper(t *testing.T, dir, file string, change func([]byte) []byte) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(file))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	nb := change(b)
	if bytes.Equal(nb, b) {
		t.Fatalf("the change of %s changes nothing", file)
	}
	if err := os.WriteFile(path, nb, 0o600); err != nil {
		t.Fatal(err)
	}
	if file == "public-manifest.json" {
		return
	}
	var pm PublicManifest
	mb, err := os.ReadFile(filepath.Join(dir, "public-manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mb, &pm); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(nb)
	for i := range pm.Files {
		if pm.Files[i].File == file {
			pm.Files[i].SHA256, pm.Files[i].Bytes = hex.EncodeToString(sum[:]), len(nb)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "public-manifest.json"), mustJSON(pm), 0o600); err != nil {
		t.Fatal(err)
	}
}

func replace(old, new string) func([]byte) []byte {
	return func(b []byte) []byte { return bytes.Replace(b, []byte(old), []byte(new), 1) }
}

// RenderSite trusts a public file beyond its hash only after it checks it
// as the converters do. A file with a matching hash still fails when it
// shows another case, holds free text in a public field, holds a field
// that the public types no longer have, such as a link or a rationale,
// names a real session reference, or disagrees with the index.
func TestRenderSiteChecksEveryValue(t *testing.T) {
	for _, tt := range []struct {
		name, file string
		change     func([]byte) []byte
		want       string
	}{
		{"a live frame of another case", "live/000001.json", replace(`"case_id": "NW-42"`, `"case_id": "NW-43"`),
			"live/000001.json: case.case_id: not the case of the replay"},
		{"a case frame of another case", "case/000003.json", replace(`"case_id": "NW-42"`, `"case_id": "NW-43"`),
			"case/000003.json: case_id: not the case of the replay"},
		{"free text in a title", "live/000001.json", replace(`"title": "Surge of failed sign-ins on Booking API"`,
			`"title": "zq private zq"`), "live/000001.json: case.title is not what the converter writes"},
		{"free text in a label", "case/000003.json", replace(`"state_label": "Human review"`, `"state_label": "zq private zq"`),
			"case/000003.json: state_label is not what the converter writes"},
		{"a sentence that its count does not tell", "live/000001.json", replace(`"count_text": "Usually 1 in this window."`,
			`"count_text": "Usually 9 in this window."`), "live/000001.json: case.count_text is not what the converter writes"},
		{"a case link from the data", "live/000001.json", replace(`"case_id": "NW-42",`,
			`"case_id": "NW-42", "link": "https://zq.example/cases/NW-42",`), "live/000001.json does not read into its public type"},
		{"a rationale", "case/000003.json", replace(`"case_id": "NW-42",`, `"case_id": "NW-42", "rationale": "zq private zq",`),
			"case/000003.json does not read into its public type"},
		{"a request count that its label does not tell", "live/000001.json", replace(`"requests": 4,`, `"requests": 2,`),
			"live/000001.json: case.investigation.sessions.marks[0].label is not what the converter writes"},
		{"a flag outside the fixed set", "live/000001.json", replace(`"flagged": "yes",`, `"flagged": "zq private zq",`),
			"live/000001.json: case.investigation.sessions.marks[0].flagged: not a known value"},
		{"a line that the marks do not tell", "live/000001.json", replace(`"when_listed": "When listed: Session 1 was flagged`,
			`"when_listed": "When listed: Session 1 was not flagged`),
			"live/000001.json: case.investigation.sessions.when_listed is not what the converter writes"},
		{"a session reference of the app", "live/000001.json", replace(`"session_ref": "Session 1"`,
			`"session_ref": "sess-00000000000000aa"`), "live/000001.json: case.investigation.sessions.marks[0].session_ref"},
		{"a session name out of count", "case/000003.json", func(b []byte) []byte {
			return bytes.ReplaceAll(b, []byte(`Session 1`), []byte(`Session 7`))
		}, "the replay-local names of the sessions or the accounts do not count from 1 without a gap"},
		{"a session of two accounts", "case/000003.json", func(b []byte) []byte {
			return bytes.ReplaceAll(b, []byte(`Account 1`), []byte(`Account 2`))
		}, "case/000003.json: Session 1 belongs to two accounts"},
		{"a technique from the data", "views/000002.json", func(b []byte) []byte {
			var c Case
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			c.Techniques = []Technique{{ID: "T1078", Name: "Valid Accounts"}}
			return mustJSON(c)
		}, "views/000002.json: techniques is not what the converter writes"},
		{"an index of another kind of case", "index.json", replace(`"kind": "baseline_sign_in_failures"`, `"kind": "baseline_volume_surge"`),
			"live/000001.json: case.title: not the title of the case's signal"},
		{"an index with another time", "index.json", replace(`"started_at": "2026-12-30T09:00:00Z"`, `"started_at": "2026-12-30T08:00:00Z"`),
			"index.json: started_at does not match the frames"},
		{"a state that its icon does not tell", "case/000003.json", replace(`"state": "needs_human"`, `"state": "investigating"`),
			"case/000003.json: state_icon is not what the converter writes"},
		{"the reversal of another action", "case/000003.json", replace(`"reversal": "Issue a new key."`,
			`"reversal": "The account can sign in again."`), "case/000003.json: containment.reversal: not the fixed reversal of the action"},
		{"free text in a reversal", "live/000001.json", replace(`"reversal": "Issue a new key."`, `"reversal": "zq private zq"`),
			"live/000001.json: case.containment.reversal: not the fixed reversal of the action"},
		{"no reversal", "views/000002.json", replace(`"reversal": "Issue a new key."`, `"reversal": ""`),
			"views/000002.json: containment.reversal: not the fixed reversal of the action"},
		{"an email state that its words do not tell", "views/000002.json", replace(`"status_text": "Accepted by the email provider."`,
			`"status_text": "Delivered to the inbox."`), "views/000002.json: deliveries[0].status_text is not what the converter writes"},
		{"a test page among the emails", "views/000002.json", replace(`"kind": "page"`, `"kind": "test"`),
			"views/000002.json: deliveries is not what the converter writes"},
		{"an address as the recipient", "views/000002.json", replace(`"recipient": "The on-call address"`, `"recipient": "zq@example.com"`),
			"views/000002.json: deliveries[0].recipient is not what the converter writes"},
		{"a repeated key", "views/000002.json", replace(`"case_id": "NW-42",`, `"case_id": "NW-42", "case_id": "NW-42",`),
			"views/000002.json does not read into its public type"},
		{"data after the value", "views/000002.json", func(b []byte) []byte { return append(b, '}') },
			"views/000002.json does not read into its public type"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pub := publicFixture(t, fixtureRoutes)
			tamper(t, pub, tt.file, tt.change)
			_, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("render = %v, want an error with %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "zq") {
				t.Errorf("the error repeats the data: %v", err)
			}
		})
	}

	// A manifest that lists a file twice, and a symlink in place of a file.
	pub := publicFixture(t, fixtureRoutes)
	tamper(t, pub, "public-manifest.json", func(b []byte) []byte {
		var pm PublicManifest
		if err := json.Unmarshal(b, &pm); err != nil {
			t.Fatal(err)
		}
		pm.Files = append(pm.Files, pm.Files[0])
		return mustJSON(pm)
	})
	if _, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err == nil ||
		!strings.Contains(err.Error(), "twice") {
		t.Errorf("render of a manifest that lists a file twice = %v", err)
	}
	pub = publicFixture(t, fixtureRoutes)
	frame := filepath.Join(pub, "live", "000001.json")
	moved := filepath.Join(t.TempDir(), "frame.json")
	if err := os.Rename(frame, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, frame); err != nil {
		t.Fatal(err)
	}
	if _, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err == nil ||
		!strings.Contains(err.Error(), "is a symlink") {
		t.Errorf("render of a symlinked frame = %v", err)
	}
}

// The site's frames give the page scripts what they read, with fixed
// values: the case link built from the case ID, and empty lists and texts
// where a public frame holds nothing. A route outside the list fails the
// render, and the error never names the route.
func TestSiteFramesHoldFixedValues(t *testing.T) {
	pub := publicFixture(t, fixtureRoutes)
	out := filepath.Join(t.TempDir(), "site")
	if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatal(err)
	}
	read := func(name string) map[string]any {
		b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(b, &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	live := read("live.json")
	lc := live["case"].(map[string]any)
	if lc["link"] != "/cases/NW-42" {
		t.Errorf("live case link = %v", lc["link"])
	}
	hyp := lc["investigation"].(map[string]any)["handoff"].(map[string]any)["hypotheses"].([]any)[0].(map[string]any)
	if hyp["text"] != "" {
		t.Errorf("hypothesis text = %v, want empty", hyp["text"])
	}
	c := read("cases/NW-42/live.json")
	for _, k := range []string{"gaps", "unknowns", "timeline"} {
		if l, ok := c[k].([]any); !ok || len(l) != 0 {
			t.Errorf("case frame %s = %v, want an empty list", k, c[k])
		}
	}
	for _, k := range []string{"rationale", "impact", "next_step", "count_note"} {
		if c[k] != "" {
			t.Errorf("case frame %s = %v, want empty", k, c[k])
		}
	}
	ev := c["evidence"].([]any)[0].(map[string]any)
	if s, ok := ev["strict"].([]any); !ok || len(s) != 0 || ev["error_code"] != "" {
		t.Errorf("evidence row = %v, want empty projections and no error code", ev)
	}

	routes, err := NewRoutes([]string{"GET /v1/records"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = RenderSite(pub, filepath.Join(t.TempDir(), "s"), SiteOptions{About: []byte(testAbout), Routes: routes})
	if err == nil || !strings.Contains(err.Error(), "names an operation which the route list does not hold") {
		t.Fatalf("render with a shorter route list = %v", err)
	}
	for _, r := range fixtureRoutes.Names() {
		if strings.Contains(err.Error(), r) {
			t.Errorf("the error names the route %s: %v", r, err)
		}
	}
}

// Two captures that differ only in private values, strings, numbers,
// times, flags and the references of sessions and accounts, give the same
// site, byte for byte: every page, frame, asset and site.json.
func TestPrivateValuesCannotChangeTheSite(t *testing.T) {
	build := func(tag string, variant int, sessions map[string]string) map[string][]byte {
		live, caseLive, view := fixtureViews(t, newFixture(t, tag, variant))
		swap := func(b []byte) []byte {
			for from, to := range sessions {
				b = bytes.ReplaceAll(b, []byte(from), []byte(to))
			}
			return b
		}
		c := newTestCapture(t, capture.Format)
		c.save("frames", "/live.json", 200, swap(live), "")
		c.save("views", "/v1/incidents/NW-42", 200, swap(view), "case")
		c.save("frames", "/cases/NW-42/live.json", 200, swap(caseLive), "")
		c.save("views", "/v1/incidents/NW-42", 200, swap(view), "end")
		pub := filepath.Join(t.TempDir(), "public")
		if _, _, err := Publish(c.write(), pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"}); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "site")
		if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		for _, f := range listFiles(t, out) {
			b, err := os.ReadFile(filepath.Join(out, f))
			if err != nil {
				t.Fatal(err)
			}
			files[f] = b
		}
		return files
	}
	a := build("zq", 1, nil)
	b := build("zyx", 2, map[string]string{"sess-0000000000000010": "sess-00000000000000ab", "acct-0016": "acct-0042"})
	if len(a) != len(b) {
		t.Fatalf("the sites hold %d and %d files", len(a), len(b))
	}
	for name, data := range a {
		if !bytes.Equal(data, b[name]) {
			t.Errorf("%s changes with private values", name)
		}
		for _, ref := range []string{"sess-", "acct-"} {
			if bytes.Contains(data, []byte(ref)) {
				t.Errorf("%s holds %q", name, ref)
			}
		}
	}
}

// An incomplete capture publishes only when the publisher allows it. The
// site then says on every page that the capture is incomplete, and never
// that the investigation finished.
func TestIncompleteReplaySaysSo(t *testing.T) {
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	held := bytes.Replace(caseLive, []byte(`"page":{"state":"accepted"`), []byte(`"page":{"state":"held"`), 1)
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	c.save("frames", "/cases/NW-42/live.json", 200, held, "")
	c.m.StopReason = capture.StopInterrupted
	dir := c.write()
	if _, _, err := Publish(dir, filepath.Join(t.TempDir(), "p"), publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"}); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("publish of an interrupted capture = %v, want ErrIncomplete", err)
	}
	pub := filepath.Join(t.TempDir(), "public")
	_, idx, err := Publish(dir, pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42", AllowIncomplete: true})
	if err != nil || !idx.Incomplete {
		t.Fatalf("publish with AllowIncomplete = %+v, %v", idx, err)
	}
	out := filepath.Join(t.TempDir(), "site")
	if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"index.html", "live.html", "cases.html", "about.html", "cases/NW-42.html"} {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte(">Incomplete capture<")) || !bytes.Contains(b, []byte(incompleteText)) ||
			bytes.Contains(b, []byte("Investigation finished")) {
			t.Errorf("%s does not say that the capture is incomplete, or says that the investigation finished", f)
		}
	}
	var tl Timeline
	b, err := os.ReadFile(filepath.Join(out, "replay", "timeline.json"))
	if err != nil || json.Unmarshal(b, &tl) != nil || !tl.Incomplete {
		t.Errorf("timeline = %s, %v, want it incomplete", b, err)
	}

	// An index that calls the same run complete fails the render.
	tamper(t, pub, "index.json", replace(`"incomplete": true`, `"incomplete": false`))
	if _, err := RenderSite(pub, filepath.Join(t.TempDir(), "s"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err == nil ||
		!strings.Contains(err.Error(), "calls the run complete") {
		t.Errorf("render of an index that calls an open run complete = %v", err)
	}
}

// Each public file must be in the canonical form that publish writes, so
// the renderer checks the bytes of the file, not only its values.
func TestRenderSiteNeedsCanonicalFiles(t *testing.T) {
	for _, file := range []string{"live/000001.json", "index.json", "public-manifest.json"} {
		pub := publicFixture(t, fixtureRoutes)
		tamper(t, pub, file, func(b []byte) []byte {
			var v any
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
			out, _ := json.Marshal(v)
			return out
		})
		_, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
		if err == nil || !strings.Contains(err.Error(), file+" is not in the canonical form that publish writes") {
			t.Errorf("render of %s without its indentation = %v", file, err)
		}
	}
}

// The About page sets bold and links in tags, which split a method from
// its path in the page's bytes. The render scans the visible text of the
// About content too, so markup cannot hide an operation.
func TestRenderSiteScansTheVisibleAboutText(t *testing.T) {
	pub := publicFixture(t, fixtureRoutes)
	for _, text := range []string{"The detector saw **GET** /v1/zqsecret.", "The detector saw [GET](/live) /v1/zqsecret.",
		"The detector saw **GET /v1/zq**secret."} {
		about := `{"title": "About", "blocks": [{"kind": "paragraph", "text": "` + text + `"}]}`
		out := filepath.Join(t.TempDir(), "site")
		_, err := RenderSite(pub, out, SiteOptions{About: []byte(about), Routes: fixtureRoutes})
		if err == nil || err.Error() != "the About content names an operation which the route list does not hold" {
			t.Errorf("render of About %q = %v", text, err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("render of About %q wrote the site", text)
		}
	}
	about := `{"title": "About", "blocks": [{"kind": "paragraph", "text": "The detector saw **GET** /v1/records."}]}`
	if _, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(about), Routes: fixtureRoutes}); err != nil {
		t.Errorf("render of About with an allowlisted operation = %v", err)
	}
}

// The render stops before it writes a site over its budget, and before
// it renders more case page snapshots than a site may hold.
func TestRenderSiteStaysInItsBudget(t *testing.T) {
	pub := publicFixture(t, fixtureRoutes)
	for name, tt := range map[string]struct {
		change func(*budget)
		want   string
	}{
		"site bytes": {func(b *budget) { b.siteBytes = 64 << 10 }, "the site would hold more than 65536 bytes, so render writes nothing"},
		"case views": {func(b *budget) { b.caseViews = 1 }, "index.json names more than 1 case views"},
	} {
		t.Run(name, func(t *testing.T) {
			lowerLimits(t, tt.change)
			out := filepath.Join(t.TempDir(), "site")
			_, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
			if err == nil || err.Error() != tt.want {
				t.Errorf("render over the budget = %v, want %q", err, tt.want)
			}
			if entries, _ := os.ReadDir(filepath.Dir(out)); len(entries) != 0 {
				t.Errorf("render over the budget left %d entries", len(entries))
			}
		})
	}
}

// The timeline says when the case first shows in a frame. Before that
// moment the player shows the case page as not opened yet. A finished run
// ends its Activity with the line of its outcome: the fixture's case waits
// for human review after a containment with a verified effect.
func TestTimelineSaysWhenTheCaseOpens(t *testing.T) {
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	var before detector.LiveView
	if err := json.Unmarshal(live, &before); err != nil {
		t.Fatal(err)
	}
	before.Case, before.UpdatedAt = nil, fixtureTime.Add(-time.Minute)
	beforeJSON, _ := json.Marshal(before)
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, beforeJSON, "")
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	pub := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "site")
	if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatal(err)
	}
	var tl Timeline
	b, err := os.ReadFile(filepath.Join(out, "replay", "timeline.json"))
	if err != nil || json.Unmarshal(b, &tl) != nil {
		t.Fatalf("timeline = %s, %v", b, err)
	}
	if tl.StartedAt != "2026-12-30T08:59:00.000Z" || tl.OpenedAt != "2026-12-30T09:00:00.000Z" {
		t.Errorf("timeline starts %s and opens %s, want 08:59 and 09:00", tl.StartedAt, tl.OpenedAt)
	}
	page, err := os.ReadFile(filepath.Join(out, "index.html"))
	if err != nil || !bytes.Contains(page, []byte(html.EscapeString(closingTexts[endContainVerified]))) {
		t.Errorf("the overview does not end with the line of a verified containment: %v", err)
	}
}
