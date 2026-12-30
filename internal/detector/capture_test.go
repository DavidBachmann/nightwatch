package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
)

// captureRun runs a capture of the operator listener one poll round at a
// time. The capture's sleep waits for the test and then moves the
// capture's own clock on by the wait. The detector keeps its fake clock.
type captureRun struct {
	clock  *clock.Fake
	rounds chan struct{}
	next   chan struct{}
	done   chan struct{}
	m      capture.Manifest
	err    error

	mu       sync.Mutex
	requests []string
	auth     map[string]bool
}

// startCaptureRun serves the harness's operator listener behind a server
// that notes each request, starts a capture of it in dir, and waits for
// the capture's first round.
func startCaptureRun(t *testing.T, p *pagingHarness, c context.Context, dir string) *captureRun {
	t.Helper()
	return startCaptureOf(t, p.w, c, dir)
}

// startCaptureOf is startCaptureRun for any detector of a harness.
func startCaptureOf(t *testing.T, w *Detector, c context.Context, dir string) *captureRun {
	t.Helper()
	r := &captureRun{clock: clock.NewFake(time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)), rounds: make(chan struct{}),
		next: make(chan struct{}), done: make(chan struct{}), auth: map[string]bool{}}
	h := w.OperatorHandler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.requests = append(r.requests, req.Method+" "+req.URL.Path)
		r.auth[req.Header.Get("Authorization")] = true
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)
	o := capture.Options{BaseURL: srv.URL, Token: operatorToken, Dir: dir, Interval: time.Second, Tail: 3 * time.Second,
		Max: 10 * time.Minute, Now: r.clock.Now, Sleep: r.sleep}
	go func() {
		defer close(r.done)
		r.m, r.err = capture.Run(c, o)
	}()
	select {
	case <-r.rounds:
	case <-r.done:
		t.Fatalf("the capture stopped at the start: %v", r.err)
	case <-time.After(30 * time.Second):
		t.Fatal("the capture did not start")
	}
	return r
}

func (r *captureRun) sleep(c context.Context, d time.Duration) error {
	select {
	case r.rounds <- struct{}{}:
	case <-c.Done():
		return c.Err()
	}
	select {
	case <-r.next:
		r.clock.Advance(d)
		return nil
	case <-c.Done():
		return c.Err()
	}
}

// step lets the capture poll once more. It reports false when the capture
// stopped instead.
func (r *captureRun) step() bool {
	select {
	case r.next <- struct{}{}:
	case <-r.done:
		return false
	}
	select {
	case <-r.rounds:
		return true
	case <-r.done:
		return false
	}
}

func (r *captureRun) wait(t *testing.T) capture.Manifest {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the capture did not stop")
	}
	if r.err != nil {
		t.Fatal(r.err)
	}
	return r.m
}

// requireCaptureClean checks that every request was a GET, and that no file
// of the capture holds the token or an Authorization value that the
// capture sent.
func (r *captureRun) requireCaptureClean(t *testing.T, dir string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	secrets := []string{operatorToken}
	for a := range r.auth {
		_, value, _ := strings.Cut(a, " ")
		secrets = append(secrets, a, value)
	}
	for _, req := range r.requests {
		if !strings.HasPrefix(req, "GET ") {
			t.Errorf("request %q is not a GET", req)
		}
	}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, s := range secrets {
			if s != "" && bytes.Contains(b, []byte(s)) {
				t.Errorf("%s holds the token", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// frameStates reads the frames of path in order and names the state of
// each with name. A run of frames with the same state names it once.
func frameStates(t *testing.T, dir string, m capture.Manifest, path string, name func([]byte) string) []string {
	t.Helper()
	var out []string
	for _, f := range m.Frames {
		if f.Path != path {
			continue
		}
		if f.Status != http.StatusOK || f.UpdatedAt == nil {
			t.Errorf("frame %+v, want a 200 answer with the detector's updated_at", f)
		}
		b, err := os.ReadFile(filepath.Join(dir, f.File))
		if err != nil {
			t.Fatal(err)
		}
		if s := name(b); len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

func liveFrameState(b []byte) string {
	var v LiveView
	if err := json.Unmarshal(b, &v); err != nil {
		return "bad JSON"
	}
	if v.Case == nil {
		return "no case"
	}
	return "job " + v.Case.Investigator.State + ", page " + v.Case.Page.State
}

func caseFrameState(b []byte) string {
	var v CaseLive
	if err := json.Unmarshal(b, &v); err != nil {
		return "bad JSON"
	}
	inv := "none"
	if v.Investigation != nil {
		inv = v.Investigation.State
	}
	return v.State + ", investigation " + inv + ", page " + v.Page.State
}

func pageReasons(m capture.Manifest) []string {
	out := make([]string, len(m.Pages))
	for i, p := range m.Pages {
		out[i] = p.Reason + " " + p.Path
		if p.CaseState != "" {
			out[i] += " " + p.CaseState + "/" + p.PageState
		}
	}
	return out
}

// A capture of the next case follows a real run of the detector through every
// stage: no case, the queued job, the running investigation, the checked
// report with the page held, and the page sent. Each stage is a frame, in
// order. The detector's time alone makes no frame. The capture stops when the
// tail after the final state has passed, with the end pages and a
// complete manifest. It sends only GET requests, and no file holds the
// token.
func TestCaptureFollowsARunThroughEveryStage(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, withLive)
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 640, hourAt(7), time.Minute, unsigned)
	dir := filepath.Join(t.TempDir(), "capture")
	r := startCaptureRun(t, p, ctx, dir)

	p.clock.Advance(time.Second)
	r.step()
	if n := len(mustReadDir(t, filepath.Join(dir, "frames"))); n != 1 {
		t.Fatalf("frames before any case = %d, want 1: the detector's time alone makes no frame", n)
	}

	p.evaluateAt(afterWindow(hourAt(7)))
	caseID := p.caseAt(hourAt(7)).Incident.CaseID()
	r.step()
	p.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		res := p.ev.investigate(job)
		p.clock.Advance(3 * time.Second)
		r.step()
		json.NewEncoder(w).Encode(res)
	})
	p.clock.Advance(3 * time.Second)
	p.dispatch()
	r.step()
	// The fixed rule releases the held page at the deadline.
	p.clock.Set(afterWindow(hourAt(7)).Add(2 * time.Minute))
	p.dispatch()
	p.w.deliverDue(ctx)
	rounds := 0
	for r.step() {
		rounds++
	}
	m := r.wait(t)

	if m.Mode != capture.ModeNext || m.CaseID != caseID || m.StopReason != capture.StopFinal || m.FinalAt == nil ||
		m.EndedAt.Sub(*m.FinalAt) != 3*time.Second || m.PollErrors != 0 || rounds != 3 {
		t.Errorf("manifest = %+v after %d more rounds, want a stop 3s after the final state", m, rounds)
	}
	live := frameStates(t, dir, m, "/live.json", liveFrameState)
	wantLive := []string{"no case", "job queued, page held", "job running, page held", "job done, page held", "job done, page accepted"}
	if !slices.Equal(live, wantLive) {
		t.Errorf("live view frames = %q, want %q", live, wantLive)
	}
	cs := frameStates(t, dir, m, "/cases/"+caseID+"/live.json", caseFrameState)
	wantCase := []string{"investigating, investigation dispatched, page held", "investigating, investigation running, page held",
		"needs_human, investigation reported, page held", "needs_human, investigation reported, page accepted"}
	if !slices.Equal(cs, wantCase) {
		t.Errorf("case frames = %q, want %q", cs, wantCase)
	}
	for _, f := range m.Frames {
		if u := f.UpdatedAt; u == nil || u.Before(hourAt(7)) || u.After(hourAt(8)) {
			t.Errorf("frame %d updated_at = %v, want the detector's time", f.Seq, u)
		}
	}

	others := []string{"/", "/cases", "/protection", "/protection.json", "/coverage"}
	want := []string{"start /live"}
	for _, o := range others {
		want = append(want, "start "+o)
	}
	want = append(want, "case /cases/"+caseID,
		"state /live needs_human/held", "state /cases/"+caseID+" needs_human/held",
		"state /live needs_human/accepted", "state /cases/"+caseID+" needs_human/accepted",
		"end /live", "end /cases/"+caseID)
	for _, o := range others {
		want = append(want, "end "+o)
	}
	if got := pageReasons(m); !slices.Equal(got, want) {
		t.Errorf("pages = %q, want %q", got, want)
	}
	for _, pg := range m.Pages {
		if pg.Status != http.StatusOK {
			t.Errorf("page %s answered %d", pg.Path, pg.Status)
		}
	}
	view := "/v1/incidents/" + caseID
	wantViews := []string{"case " + view, "state " + view + " needs_human/held", "state " + view + " needs_human/accepted", "end " + view}
	if got := pageReasons(capture.Manifest{Pages: m.Views}); !slices.Equal(got, wantViews) {
		t.Errorf("case views = %q, want %q", got, wantViews)
	}
	for _, cv := range m.Views {
		var v CaseView
		b, err := os.ReadFile(filepath.Join(dir, cv.File))
		if err != nil || cv.Status != http.StatusOK || json.Unmarshal(b, &v) != nil || v.CaseID != caseID {
			t.Errorf("case view %s = %d %.200s, %v, want the case view of %s", cv.File, cv.Status, b, err, caseID)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, m.Pages[len(m.Pages)-6].File)); err != nil ||
		!strings.Contains(string(b), caseID) || !strings.Contains(string(b), "<html") {
		t.Errorf("end case page = %.200s, %v", b, err)
	}
	requireSameManifest(t, dir, m)
	r.requireCaptureClean(t, dir)
}

// A capture of the next case ignores the case that the live view shows at
// the start. It follows the next case that opens, and a cancel, as on
// Ctrl-C, still leaves the end pages and a complete manifest.
func TestCaptureOfTheNextCaseIgnoresAnEarlierCase(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, withLive)
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 640, hourAt(7), time.Minute, unsigned)
	p.evaluateAt(afterWindow(hourAt(7)))
	earlier := p.caseAt(hourAt(7)).Incident.CaseID()

	dir := t.TempDir()
	c, cancel := context.WithCancel(ctx)
	defer cancel()
	r := startCaptureRun(t, p, c, dir)
	p.clock.Advance(time.Second)
	r.step()
	r.step()
	if n := len(mustReadDir(t, filepath.Join(dir, "pages"))); n != 6 {
		t.Fatalf("pages before the next case = %d, want the 6 start pages without a case page", n)
	}

	p.reads(recordsRoute, vendorCred, 640, hourAt(8), time.Minute, unsigned)
	p.evaluateAt(afterWindow(hourAt(8)))
	later := p.caseAt(hourAt(8)).Incident.CaseID()
	r.step()
	cancel()
	m := r.wait(t)

	if earlier == later || m.CaseID != later || m.StopReason != capture.StopInterrupted || m.StopError != "" {
		t.Fatalf("manifest = %+v, want %s followed and %s ignored, stopped by the cancel", m, later, earlier)
	}
	for _, f := range m.Frames {
		if strings.HasPrefix(f.Path, "/cases/"+earlier+"/") {
			t.Errorf("frame of the earlier case: %+v", f)
		}
	}
	got := pageReasons(m)
	if len(got) < 8 || got[6] != "case /cases/"+later || got[len(got)-6] != "end /cases/"+later || got[len(got)-1] != "end /coverage" {
		t.Errorf("pages = %q, want the case page of %s and the end pages", got, later)
	}
	requireSameManifest(t, dir, m)
	r.requireCaptureClean(t, dir)
}

func mustReadDir(t *testing.T, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// requireSameManifest checks that manifest.json holds the returned
// manifest and lists every file of the capture once.
func requireSameManifest(t *testing.T, dir string, m capture.Manifest) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.MarshalIndent(m, "", "  ")
	if string(b) != string(want)+"\n" {
		t.Errorf("manifest.json differs from the returned manifest")
	}
	listed := map[string]bool{"manifest.json": true}
	for _, f := range m.Frames {
		listed[f.File] = true
	}
	for _, p := range m.Pages {
		listed[p.File] = true
	}
	for _, v := range m.Views {
		listed[v.File] = true
	}
	if m.FrameCount != len(m.Frames) || m.PageCount != len(m.Pages) || m.ViewCount != len(m.Views) {
		t.Errorf("counts %d, %d and %d, lists %d, %d and %d", m.FrameCount, m.PageCount, m.ViewCount, len(m.Frames), len(m.Pages),
			len(m.Views))
	}
	n := 0
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if !listed[filepath.ToSlash(rel)] {
			t.Errorf("%s is not in the manifest", rel)
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != len(listed) {
		t.Errorf("%d files, manifest lists %d", n, len(listed))
	}
}
