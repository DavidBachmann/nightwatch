package replay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

var publishNames = Names{App: "Booking API", Vendor: "Acme Analytics"}

// testCapture writes a capture directory from saved answers.
type testCapture struct {
	t   *testing.T
	dir string
	m   capture.Manifest
}

func newTestCapture(t *testing.T, format string) *testCapture {
	dir := filepath.Join(t.TempDir(), "capture")
	for _, d := range []string{"frames", "pages", "views"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return &testCapture{t: t, dir: dir, m: capture.Manifest{Format: format, CaseID: "NW-42", StopReason: capture.StopFinal,
		Frames: []capture.Saved{}, Pages: []capture.Page{}, Views: []capture.Page{}}}
}

func (c *testCapture) save(kind, path string, status int, body []byte, reason string) {
	c.t.Helper()
	seq := len(c.m.Frames) + len(c.m.Pages) + len(c.m.Views) + 1
	ext := ".json"
	if kind == "pages" {
		ext = ".html"
	}
	file := fmt.Sprintf("%s/%06d-x%s", kind, seq, ext)
	if err := os.WriteFile(filepath.Join(c.dir, file), body, 0o600); err != nil {
		c.t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	s := capture.Saved{Seq: seq, CapturedAt: fixtureTime, Path: path, Status: status, SHA256: hex.EncodeToString(sum[:]), File: file}
	if kind == "frames" && status == 200 {
		at := fixtureTime
		s.UpdatedAt = &at
	}
	switch kind {
	case "frames":
		c.m.Frames = append(c.m.Frames, s)
	case "pages":
		c.m.Pages = append(c.m.Pages, capture.Page{Saved: s, Reason: reason})
	default:
		c.m.Views = append(c.m.Views, capture.Page{Saved: s, Reason: reason})
	}
}

func (c *testCapture) write() string {
	c.t.Helper()
	b, err := json.Marshal(c.m)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.dir, "manifest.json"), b, 0o600); err != nil {
		c.t.Fatal(err)
	}
	return c.dir
}

// fixtureViews fills the three operator views from one fixture.
func fixtureViews(t *testing.T, fx *fixture) (live, caseLive, view []byte) {
	t.Helper()
	var l detector.LiveView
	var cl detector.CaseLive
	var cv detector.CaseView
	for _, v := range []any{&l, &cl, &cv} {
		fx.fill(reflect.ValueOf(v).Elem(), "")
	}
	// The table's examples give the live view a held page. The end of a
	// run shows one agreed state, so the live view shows the case page's.
	l.Case.Page.State = cl.Page.State
	enc := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return enc(l), enc(cl), enc(cv)
}

// listFiles returns the files under dir, as slash paths.
func listFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// Publish converts every 200 frame and case view of a capture, skips the
// other answers and every page, and writes only what the converters
// produced: the public frames, the public case views, the index and the
// public manifest. No private marker reaches a file.
func TestPublishWritesOnlyConvertedFiles(t *testing.T) {
	fx := newFixture(t, "zq", 1)
	live, caseLive, view := fixtureViews(t, fx)
	c := newTestCapture(t, capture.Format)
	c.save("pages", "/live", 200, []byte("<html>zqpagezq</html>"), "start")
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("frames", "/live.json", 503, []byte(`{"error":"zqerrorzq"}`), "")
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	out := filepath.Join(t.TempDir(), "public")

	pm, idx, err := Publish(c.write(), out, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"case/000003.json", "index.json", "live/000001.json", "live/000004.json", "public-manifest.json", "views/000002.json",
		"views/000005.json"}
	if got := listFiles(t, out); !slices.Equal(got, want) {
		t.Fatalf("files = %q, want %q", got, want)
	}
	if pm.Format != PublicFormat || pm.CaseID != "NW-42" || pm.Skipped != 1 || len(pm.Files) != 6 || idx.Incomplete ||
		pm.Review != (Review{CaseShown: 2}) {
		t.Errorf("public manifest = %+v, index incomplete %v", pm, idx.Incomplete)
	}
	for _, f := range pm.Files {
		b, err := os.ReadFile(filepath.Join(out, f.File))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != f.SHA256 || len(b) != f.Bytes {
			t.Errorf("%s does not match the public manifest", f.File)
		}
	}
	if idx.CaseID != "NW-42" || idx.Kind != "baseline_sign_in_failures" || idx.App != "Booking API" || len(idx.Frames) != 3 ||
		len(idx.Views) != 2 || idx.Views[1].Reason != "end" || len(idx.Changes) != 1 || idx.Changes[0].State != "needs_human" ||
		!idx.StartedAt.Equal(fixtureTime) {
		t.Errorf("index = %+v", idx)
	}
	for _, f := range listFiles(t, out) {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("zq")) {
			t.Errorf("%s holds a private marker", f)
		}
	}
	var pub Live
	b, _ := os.ReadFile(filepath.Join(out, "live", "000001.json"))
	if err := json.Unmarshal(b, &pub); err != nil || pub.Case == nil || pub.Case.CaseID != "NW-42" {
		t.Errorf("live frame = %s, %v", b, err)
	}
}

// One value that a converter cannot prove safe refuses the whole run. The
// error names the file and the field, and the output directory never
// appears.
func TestPublishRefusesTheWholeRun(t *testing.T) {
	fx := newFixture(t, "zq", 1)
	live, caseLive, view := fixtureViews(t, fx)
	var bad detector.CaseLive
	if err := json.Unmarshal(caseLive, &bad); err != nil {
		t.Fatal(err)
	}
	bad.Page.State = "zqunknownzq"
	badJSON, _ := json.Marshal(bad)
	other := bytes.Replace(caseLive, []byte(`"case_id":"NW-42"`), []byte(`"case_id":"NW-43"`), 1)
	otherLive := bytes.Replace(live, []byte(`"case_id":"NW-42"`), []byte(`"case_id":"NW-43"`), 1)
	newOperation := bytes.Replace(view, []byte(`"signal":"baseline_sign_in_failures"`), []byte(`"signal":"baseline_new_operation"`), 1)

	for _, tt := range []struct {
		name  string
		build func(c *testCapture)
		want  string
	}{
		{"another case on the live view after the case", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/live.json", 200, otherLive, "")
		}, "file 2 (frames/000002-x.json): case: the live view shows another case after it showed NW-42"},
		{"a case that the replay cannot tell", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("views", "/v1/incidents/NW-42", 200, newOperation, "end")
		}, "file 2 (views/000002-x.json): signal: not a known value"},
		{"no case view", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
		}, "the capture holds no case view of NW-42"},
		{"a capture that stopped at its longest time", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
			c.m.StopReason = capture.StopMax
		}, "the capture is incomplete: the capture stopped before the case reached a final state"},
		{"a last case frame without a final state", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, bytes.Replace(caseLive, []byte(`"page":{"state":"accepted"`),
				[]byte(`"page":{"state":"held"`), 1), "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		}, "the capture is incomplete: the last case frame does not show the case in a final state"},
		{"unknown page state", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, badJSON, "")
		}, "file 2 (frames/000002-x.json): page.state: not a known value"},
		{"another case", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, other, "")
		}, "file 2 (frames/000002-x.json): case_id: not the case of the capture"},
		{"unknown path", func(c *testCapture) { c.save("frames", "/protection.json", 200, []byte(`{}`), "") },
			"file 1 (frames/000001-x.json): a path that the replay does not know"},
		{"not JSON", func(c *testCapture) { c.save("frames", "/live.json", 200, []byte("<html>zq</html>"), "") },
			"file 1 (frames/000001-x.json): not a live view"},
		{"case view of a frame path", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("views", "/live.json", 200, view, "end")
		}, "file 2 (views/000002-x.json): a path that the replay does not know"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCapture(t, capture.Format)
			tt.build(c)
			out := filepath.Join(t.TempDir(), "public")
			_, _, err := Publish(c.write(), out, publishNames, Routes{}, PublishOptions{CaseID: "NW-42"})
			if err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "zq") {
				t.Errorf("the error repeats a value: %v", err)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Errorf("the output directory exists after a refused run")
			}
			if entries, _ := os.ReadDir(filepath.Dir(out)); len(entries) != 0 {
				t.Errorf("a refused run left %d entries beside the output directory", len(entries))
			}
		})
	}
}

// Publish checks the files against the manifest and the output directory
// before it writes. It reads each file as a regular file inside the
// capture. A capture of the first format holds no case view, so it has no
// case to show.
func TestPublishChecksItsInputs(t *testing.T) {
	fx := newFixture(t, "zq", 1)
	live, caseLive, view := fixtureViews(t, fx)
	publish := func(dir, out string) error {
		_, _, err := Publish(dir, out, publishNames, Routes{}, PublishOptions{CaseID: "NW-42"})
		return err
	}

	v1 := newTestCapture(t, capture.FormatV1)
	v1.save("frames", "/live.json", 200, live, "")
	v1.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	if err := publish(v1.write(), filepath.Join(t.TempDir(), "p")); err == nil || !strings.Contains(err.Error(), "holds no case view") {
		t.Errorf("publish of a capture of the first format = %v", err)
	}

	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, live, "")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	dir := c.write()
	out := filepath.Join(t.TempDir(), "public")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := publish(dir, out); err != nil {
		t.Errorf("publish into an empty directory = %v", err)
	}
	if err := publish(dir, out); err == nil || !strings.Contains(err.Error(), "is not empty") {
		t.Errorf("publish into a directory that is not empty = %v", err)
	}
	if _, _, err := Publish(dir, filepath.Join(t.TempDir(), "p"), Names{App: "Booking API", Vendor: ""}, Routes{},
		PublishOptions{CaseID: "NW-42"}); err == nil {
		t.Error("publish took an empty vendor name")
	}

	// A symlink in place of a frame, and a directory in place of one.
	frame := filepath.Join(dir, c.m.Frames[1].File)
	elsewhere := filepath.Join(t.TempDir(), "frame.json")
	if err := os.WriteFile(elsewhere, caseLive, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(frame); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, frame); err != nil {
		t.Fatal(err)
	}
	if err := publish(dir, filepath.Join(t.TempDir(), "p")); err == nil || !strings.Contains(err.Error(), "is a symlink") {
		t.Errorf("publish of a symlinked frame = %v", err)
	}
	if err := os.Remove(frame); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(frame, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := publish(dir, filepath.Join(t.TempDir(), "p")); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Errorf("publish of a directory in place of a frame = %v", err)
	}
	if err := os.Remove(frame); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(frame, append(caseLive, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publish(dir, filepath.Join(t.TempDir(), "p")); err == nil || !strings.Contains(err.Error(), "does not match its hash") {
		t.Errorf("publish of a changed file = %v", err)
	}

	empty := newTestCapture(t, capture.Format)
	empty.m.CaseID = ""
	if err := publish(empty.write(), filepath.Join(t.TempDir(), "p")); err == nil || !strings.Contains(err.Error(), "follows no case") {
		t.Errorf("publish of a capture without a case = %v", err)
	}
}

// A capture of the next case saves the live view before the case opens,
// while it may show an earlier case. Such a frame keeps its window and its
// feed, and nothing of the earlier case reaches a public file: not its ID,
// not its counts, not its investigation. A case frame of the capture's
// case follows as before.
func TestPublishStripsAnEarlierCase(t *testing.T) {
	fx := newFixture(t, "zq", 1)
	live, caseLive, view := fixtureViews(t, fx)
	var earlier detector.LiveView
	if err := json.Unmarshal(live, &earlier); err != nil {
		t.Fatal(err)
	}
	earlier.Case.CaseID, earlier.Case.Observed = "NW-41", 987654
	earlier.Case.Investigation.Calls = 876543
	earlierJSON, err := json.Marshal(earlier)
	if err != nil {
		t.Fatal(err)
	}
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, earlierJSON, "")
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	out := filepath.Join(t.TempDir(), "public")
	pm, _, err := Publish(c.write(), out, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
	if err != nil {
		t.Fatal(err)
	}
	if pm.Review != (Review{OtherCaseStripped: 1, CaseShown: 1}) {
		t.Errorf("review = %+v, want one stripped frame and one frame with the case", pm.Review)
	}
	for _, f := range listFiles(t, out) {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"NW-41", "987654", "876543"} {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s holds %s of the earlier case", f, s)
			}
		}
	}
	var first Live
	b, _ := os.ReadFile(filepath.Join(out, "live", "000001.json"))
	if err := json.Unmarshal(b, &first); err != nil || first.Case != nil || first.Window == nil || first.FeedState == nil {
		t.Errorf("first live frame = %s, %v, want the window and the feed without the case", b, err)
	}
	if _, err := RenderSite(out, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Errorf("render of the replay = %v", err)
	}
}

// Publish needs the operator's approval of the case: a case ID that names
// the capture's case. A capture whose live view never shows that case
// needs AllowNoLiveCase, and the manifest's review notes count the
// stripped frames and the frames with the case.
func TestPublishNeedsTheApprovedCase(t *testing.T) {
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, live, "")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	dir := c.write()
	for _, tt := range []struct{ caseID, want string }{
		{"", "name the case to publish, such as NW-42"},
		{"NW-43", "the capture follows NW-42, not NW-43"},
		{"42", `the case "42" does not look like NW-42`},
	} {
		out := filepath.Join(t.TempDir(), "public")
		if _, _, err := Publish(dir, out, publishNames, fixtureRoutes, PublishOptions{CaseID: tt.caseID}); err == nil || err.Error() != tt.want {
			t.Errorf("publish with case %q = %v, want %q", tt.caseID, err, tt.want)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("publish with case %q wrote the output directory", tt.caseID)
		}
	}

	var other detector.LiveView
	if err := json.Unmarshal(live, &other); err != nil {
		t.Fatal(err)
	}
	other.Case.CaseID = "NW-41"
	otherJSON, _ := json.Marshal(other)
	never := newTestCapture(t, capture.Format)
	never.save("frames", "/live.json", 200, otherJSON, "")
	never.save("frames", "/live.json", 200, otherJSON, "")
	never.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	never.save("views", "/v1/incidents/NW-42", 200, view, "end")
	dir = never.write()
	_, _, err := Publish(dir, filepath.Join(t.TempDir(), "p"), publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
	if !errors.Is(err, ErrNoLiveCase) {
		t.Fatalf("publish of a capture whose live view never shows the case = %v, want ErrNoLiveCase", err)
	}
	pub := filepath.Join(t.TempDir(), "public")
	pm, _, err := Publish(dir, pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42", AllowNoLiveCase: true})
	if err != nil {
		t.Fatal(err)
	}
	if pm.Review != (Review{OtherCaseStripped: 2}) {
		t.Errorf("review = %+v, want two stripped frames and none with the case", pm.Review)
	}
	b, err := os.ReadFile(filepath.Join(pub, "public-manifest.json"))
	if err != nil || !bytes.Contains(b, []byte(`"other_case_stripped": 2`)) || !bytes.Contains(b, []byte(`"case_shown": 0`)) {
		t.Errorf("public-manifest.json lacks the review counts: %s, %v", b, err)
	}
	out := filepath.Join(t.TempDir(), "site")
	if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatal(err)
	}
	for _, f := range listFiles(t, out) {
		if fb, _ := os.ReadFile(filepath.Join(out, f)); bytes.Contains(fb, []byte("other_case_stripped")) || bytes.Contains(fb, []byte("case_shown")) {
			t.Errorf("%s holds a review count", f)
		}
	}
	tamper(t, pub, "public-manifest.json", func(b []byte) []byte {
		return bytes.Replace(b, []byte(`"case_shown": 0`), []byte(`"case_shown": 3`), 1)
	})
	if _, err := RenderSite(pub, filepath.Join(t.TempDir(), "s"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err == nil ||
		!strings.Contains(err.Error(), "counts other live frames with the case") {
		t.Errorf("render of a manifest with a wrong count = %v", err)
	}
}

// The end of a run must show one agreed final state: the case of the last
// live frame, the last case frame and the case view of the end. A failed
// read at the end is no end, even when an older answer would stand in for
// it. Each such capture is incomplete, and renders only as incomplete.
func TestPublishRefusesAnEndWithoutOneFinalState(t *testing.T) {
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	edit := func(b []byte, v any, change func()) []byte {
		t.Helper()
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
		change()
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	var fr detector.CaseLive
	reportedFrame := edit(caseLive, &fr, func() { fr.State = "reported" })
	var lv detector.LiveView
	reportedLive := edit(live, &lv, func() { lv.Case.State = "reported" })
	var lf detector.LiveView
	failedPage := edit(live, &lf, func() { lf.Case.Page.State = "failed" })
	var nc detector.LiveView
	noCase := edit(live, &nc, func() { nc.Case = nil })

	for _, tt := range []struct {
		name  string
		build func(c *testCapture)
		want  string
	}{
		{"a case frame that says reported beside a view that says needs_human", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, reportedFrame, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		}, "the last case frame and the last case view show other states"},
		{"a live frame of another state", func(c *testCapture) {
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("frames", "/live.json", 200, reportedLive, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		}, "the last live frame shows the case in another state"},
		{"a live frame of another page state", func(c *testCapture) {
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("frames", "/live.json", 200, failedPage, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		}, "the last live frame shows the case in another state"},
		{"a live view that stops showing an open case", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("frames", "/live.json", 200, noCase, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		}, "the last live frame shows no case, and the case is not resolved"},
		{"a case view of the end that failed", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "state")
			c.save("views", "/v1/incidents/NW-42", 503, []byte(`{"error":"zq"}`), "end")
		}, "the last case view of the capture is not a 200 answer from its end"},
		{"no case view of the end", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "state")
		}, "the last case view of the capture is not a 200 answer from its end"},
		{"an end error in the manifest", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
			c.m.EndError = "the case view of the end answered 503"
		}, "the capture could not save the case view of its end"},
		{"a last case frame that failed", func(c *testCapture) {
			c.save("frames", "/live.json", 200, live, "")
			c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
			c.save("frames", "/cases/NW-42/live.json", 503, []byte(`{"error":"zq"}`), "")
			c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		}, "the last answer of the live view or of the case frame is not a 200 answer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCapture(t, capture.Format)
			tt.build(c)
			dir := c.write()
			_, _, err := Publish(dir, filepath.Join(t.TempDir(), "p"), publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
			if !errors.Is(err, ErrIncomplete) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("publish = %v, want ErrIncomplete with %q", err, tt.want)
			}
			pub := filepath.Join(t.TempDir(), "public")
			_, idx, err := Publish(dir, pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42", AllowIncomplete: true})
			if err != nil || !idx.Incomplete {
				t.Fatalf("publish with AllowIncomplete = incomplete %v, %v", idx.Incomplete, err)
			}
			out := filepath.Join(t.TempDir(), "site")
			if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
				t.Fatal(err)
			}
			page, err := os.ReadFile(filepath.Join(out, "index.html"))
			if err != nil || !bytes.Contains(page, []byte(incompleteText)) || bytes.Contains(page, []byte("Investigation finished")) {
				t.Errorf("the overview does not end as incomplete: %v", err)
			}
		})
	}

	// An index that calls a run with two final states complete fails the
	// render.
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, live, "")
	c.save("frames", "/cases/NW-42/live.json", 200, reportedFrame, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	pub := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42", AllowIncomplete: true}); err != nil {
		t.Fatal(err)
	}
	tamper(t, pub, "index.json", replace(`"incomplete": true`, `"incomplete": false`))
	_, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
	if err == nil || !strings.Contains(err.Error(), "calls the run complete, but the last case frame and the last case view show other states") {
		t.Errorf("render of a complete index with two final states = %v", err)
	}
}

// A live frame from before the case's window shows another period's
// traffic. Publish leaves out a frame whose window lies before the case's
// window, and removes a closed window or a refusal count of such a period
// from a frame that it keeps. The review notes count both, and the
// renderer refuses a live frame that still shows such a period.
func TestPublishKeepsEarlierWindowsOut(t *testing.T) {
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	hour := fixtureTime.Add(-time.Hour)
	var before, trimmed detector.LiveView
	for _, v := range []*detector.LiveView{&before, &trimmed} {
		if err := json.Unmarshal(live, v); err != nil {
			t.Fatal(err)
		}
		v.Case = nil
	}
	before.Window.Start, before.Window.End = hour.Add(-time.Hour), hour
	before.Window.Requests = 987654
	trimmed.Closed.Start, trimmed.Closed.End = hour, fixtureTime
	trimmed.Closed.Requests = 876543
	trimmed.Refused.Start, trimmed.Refused.End = hour, fixtureTime
	trimmed.Refused.Requests = 765432
	beforeJSON, _ := json.Marshal(before)
	trimmedJSON, _ := json.Marshal(trimmed)

	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, beforeJSON, "")
	c.save("frames", "/live.json", 200, trimmedJSON, "")
	c.save("frames", "/live.json", 200, live, "")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	pub := filepath.Join(t.TempDir(), "public")
	pm, idx, err := Publish(c.write(), pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
	if err != nil {
		t.Fatal(err)
	}
	if pm.Review != (Review{CaseShown: 1, EarlierDropped: 1, EarlierTrimmed: 1}) || len(idx.Frames) != 3 {
		t.Errorf("review = %+v with %d frames, want one frame left out and one trimmed", pm.Review, len(idx.Frames))
	}
	for _, f := range listFiles(t, pub) {
		b, err := os.ReadFile(filepath.Join(pub, f))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"987654", "876543", "765432"} {
			if bytes.Contains(b, []byte(n)) {
				t.Errorf("%s holds the count %s of an earlier period", f, n)
			}
		}
	}
	var first Live
	b, _ := os.ReadFile(filepath.Join(pub, "live", "000001.json"))
	if err := json.Unmarshal(b, &first); err != nil || first.Window == nil || first.Closed != nil || first.Refused != nil {
		t.Errorf("first live frame = %s, %v, want its window without the closed window and the refusals", b, err)
	}

	// A frame that still shows a closed window of an earlier period fails
	// the render.
	tamper(t, pub, "live/000002.json", func(b []byte) []byte {
		var l Live
		if err := json.Unmarshal(b, &l); err != nil {
			t.Fatal(err)
		}
		w := *l.Window
		w.Start, w.End = hour, fixtureTime
		w.Label = windowLabel(w)
		l.Closed = &w
		return mustJSON(l)
	})
	_, err = RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
	if err == nil || !strings.Contains(err.Error(), "live/000002.json: closed: a period before the case's window") {
		t.Errorf("render of a closed window from before the case = %v", err)
	}
}

// lowerLimits sets limits for one test.
func lowerLimits(t *testing.T, change func(*budget)) {
	old := limits
	change(&limits)
	t.Cleanup(func() { limits = old })
}

// Publish holds the public replay in memory, so it stops before the files
// pass their budget, and before it reads more case views than a site may
// show. Its own check reads within the same budget.
func TestPublishStaysInItsBudget(t *testing.T) {
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	build := func() string {
		c := newTestCapture(t, capture.Format)
		c.save("frames", "/live.json", 200, live, "")
		c.save("views", "/v1/incidents/NW-42", 200, view, "case")
		c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
		c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		return c.write()
	}
	dir := build()
	t.Run("public bytes", func(t *testing.T) {
		lowerLimits(t, func(b *budget) { b.publicBytes = 4 << 10 })
		out := filepath.Join(t.TempDir(), "public")
		_, _, err := Publish(dir, out, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
		if err == nil || !strings.Contains(err.Error(), "the public replay would hold more than 4096 bytes") {
			t.Errorf("publish over the budget = %v", err)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Error("publish over the budget wrote the output directory")
		}
	})
	t.Run("case views", func(t *testing.T) {
		lowerLimits(t, func(b *budget) { b.caseViews = 1 })
		_, _, err := Publish(dir, filepath.Join(t.TempDir(), "p"), publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
		if err == nil || err.Error() != "the capture holds more than 1 case views with a 200 answer" {
			t.Errorf("publish over the case view budget = %v", err)
		}
	})
	t.Run("own reads", func(t *testing.T) {
		p := publisher{files: map[string][]byte{"index.json": []byte("0123456789")}, left: 15}
		if _, err := p.readOwn("index.json", maxFrame); err != nil {
			t.Fatal(err)
		}
		if _, err := p.readOwn("index.json", maxFrame); err == nil || !strings.Contains(err.Error(), "more than the 5 that this read allows") {
			t.Errorf("a read past the budget = %v", err)
		}
	})
}

// A capture of the second format holds the keys that the views had when
// the detector was named Watchman. Publish reads it as it reads the same
// answers with today's keys. A capture of today's format with an old key
// is refused, because only an older format can hold one.
func TestPublishReadsTheKeysOfAnOlderCapture(t *testing.T) {
	fx := newFixture(t, "zq", 1)
	live, caseLive, view := fixtureViews(t, fx)
	old := strings.NewReplacer(`"detector":`, `"watchman":`, `"detector_unknowns":`, `"watchman_unknowns":`,
		`"detector_words":`, `"watchman_words":`)
	oldLive, oldCaseLive, oldView := []byte(old.Replace(string(live))), []byte(old.Replace(string(caseLive))), []byte(old.Replace(string(view)))
	all := slices.Concat(oldLive, oldCaseLive, oldView)
	for _, k := range []string{`"watchman":`, `"watchman_unknowns":`, `"watchman_words":`} {
		if !bytes.Contains(all, []byte(k)) {
			t.Fatalf("no fixture view holds a %s key, so the test proves nothing for it", k)
		}
	}
	publish := func(format string, live, caseLive, view []byte) (string, error) {
		c := newTestCapture(t, format)
		c.save("frames", "/live.json", 200, live, "")
		c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
		c.save("views", "/v1/incidents/NW-42", 200, view, "end")
		out := filepath.Join(t.TempDir(), "public")
		_, _, err := Publish(c.write(), out, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"})
		return out, err
	}

	today, err := publish(capture.Format, live, caseLive, view)
	if err != nil {
		t.Fatal(err)
	}
	older, err := publish(capture.FormatV2, oldLive, oldCaseLive, oldView)
	if err != nil {
		t.Fatalf("publish of a capture of the second format with its old keys = %v", err)
	}
	files := listFiles(t, today)
	if got := listFiles(t, older); !slices.Equal(got, files) {
		t.Fatalf("files = %q, want %q", got, files)
	}
	for _, f := range files {
		a, _ := os.ReadFile(filepath.Join(today, f))
		b, _ := os.ReadFile(filepath.Join(older, f))
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs between the older capture and today's", f)
		}
	}

	if _, err := publish(capture.Format, live, caseLive, oldView); err == nil || !strings.Contains(err.Error(), "not a case view") {
		t.Errorf("publish of today's format with an old key = %v", err)
	}
}
