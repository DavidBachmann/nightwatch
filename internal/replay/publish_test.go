package replay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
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
	var l watchman.LiveView
	var cl watchman.CaseLive
	var cv watchman.CaseView
	for _, v := range []any{&l, &cl, &cv} {
		fx.fill(reflect.ValueOf(v).Elem(), "")
	}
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
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	out := filepath.Join(t.TempDir(), "public")

	pm, idx, err := Publish(c.write(), out, publishNames, fixtureRoutes, PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"case/000003.json", "index.json", "live/000001.json", "public-manifest.json", "views/000002.json", "views/000004.json"}
	if got := listFiles(t, out); !slices.Equal(got, want) {
		t.Fatalf("files = %q, want %q", got, want)
	}
	if pm.Format != PublicFormat || pm.CaseID != "NW-42" || pm.Skipped != 1 || len(pm.Files) != 5 || idx.Incomplete {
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
	if idx.CaseID != "NW-42" || idx.Kind != "baseline_sign_in_failures" || idx.App != "Booking API" || len(idx.Frames) != 2 ||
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
	var bad watchman.CaseLive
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
			_, _, err := Publish(c.write(), out, publishNames, Routes{}, PublishOptions{})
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
		_, _, err := Publish(dir, out, publishNames, Routes{}, PublishOptions{})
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
	if _, _, err := Publish(dir, filepath.Join(t.TempDir(), "p"), Names{App: "Booking API", Vendor: ""}, Routes{}, PublishOptions{}); err == nil {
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
	var earlier watchman.LiveView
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
	out := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), out, publishNames, fixtureRoutes, PublishOptions{}); err != nil {
		t.Fatal(err)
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
