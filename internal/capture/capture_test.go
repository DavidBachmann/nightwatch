package capture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

const testToken = "capture-test-operator-token"

var t0 = time.Date(2026, 12, 30, 3, 41, 0, 0, time.UTC)

// fakeDetector serves the operator paths that a capture reads, from bodies
// that a test sets.
type fakeDetector struct {
	mu       sync.Mutex
	token    string
	bodies   map[string]string
	statuses map[string]int
	headers  map[string]http.Header
	echo     bool
	requests []string
	srv      *httptest.Server
}

func newFakeDetector(t *testing.T) *fakeDetector {
	f := &fakeDetector{token: testToken, bodies: map[string]string{}, statuses: map[string]int{}, headers: map[string]http.Header{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeDetector) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	// The operator API reads the token from a bearer header, and the pages
	// from the HTTP Basic password.
	authorized := r.Header.Get("Authorization") == "Bearer "+f.token
	if !strings.HasPrefix(r.URL.Path, "/v1/") {
		_, password, ok := r.BasicAuth()
		authorized = ok && password == f.token
	}
	if !authorized {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"sign in"}`))
		return
	}
	for k, v := range f.headers[r.URL.Path] {
		w.Header()[k] = v
	}
	if s := f.statuses[r.URL.Path]; s != 0 {
		w.WriteHeader(s)
	}
	body, ok := f.bodies[r.URL.Path]
	if !ok {
		body = "<html><body>" + r.URL.Path + "</body></html>"
	}
	if f.echo {
		body += r.Header.Get("Authorization")
	}
	w.Write([]byte(body))
}

func (f *fakeDetector) set(path, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bodies[path] = body
}

func (f *fakeDetector) setStatus(path string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses[path] = status
}

func (f *fakeDetector) do(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeDetector) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

func liveJSON(at time.Time, caseID string, opened time.Time) string {
	c := "null"
	if caseID != "" {
		c = fmt.Sprintf(`{"case_id":%q,"opened_at":%q}`, caseID, opened.Format(time.RFC3339Nano))
	}
	return fmt.Sprintf(`{"updated_at":%q,"updated_text":"Updated %s UTC","case":%s}`, at.Format(time.RFC3339Nano),
		at.Format("15:04:05"), c)
}

func caseJSON(at time.Time, state, page string) string {
	return fmt.Sprintf(`{"case_id":"NW-12","state":%q,"page":{"state":%q},"updated_at":%q}`, state, page,
		at.Format(time.RFC3339Nano))
}

// stepper runs a capture one poll round at a time. The capture's sleep
// waits for the test, and then moves the capture's clock on by the wait.
type stepper struct {
	clock  *clock.Fake
	rounds chan struct{}
	next   chan struct{}
	done   chan struct{}
	m      Manifest
	err    error
}

func (s *stepper) sleep(ctx context.Context, d time.Duration) error {
	select {
	case s.rounds <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-s.next:
		s.clock.Advance(d)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// step lets the capture run one more round. It reports false when the
// capture stopped instead.
func (s *stepper) step() bool {
	select {
	case s.next <- struct{}{}:
	case <-s.done:
		return false
	}
	select {
	case <-s.rounds:
		return true
	case <-s.done:
		return false
	}
}

func (s *stepper) wait(t *testing.T) (Manifest, error) {
	t.Helper()
	select {
	case <-s.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the capture did not stop")
	}
	return s.m, s.err
}

// startCapture starts a capture and waits for its first round, or for its
// stop.
func startCapture(t *testing.T, ctx context.Context, o Options) *stepper {
	t.Helper()
	s := &stepper{clock: clock.NewFake(t0.Add(-time.Hour)), rounds: make(chan struct{}), next: make(chan struct{}),
		done: make(chan struct{})}
	o.Now, o.Sleep = s.clock.Now, s.sleep
	if o.Token == "" {
		o.Token = testToken
	}
	if o.Interval == 0 {
		o.Interval = time.Second
	}
	if o.Max == 0 {
		o.Max = time.Hour
	}
	go func() {
		defer close(s.done)
		s.m, s.err = Run(ctx, o)
	}()
	select {
	case <-s.rounds:
	case <-s.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the capture did not start")
	}
	return s
}

func readManifest(t *testing.T, dir string) Manifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("manifest.json: %v", err)
	}
	return m
}

func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	ja, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	jb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(ja, jb)
}

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// requireNoToken checks every file of the capture and the log for the
// token and for the Authorization value that carries it.
func requireNoToken(t *testing.T, dir, log string) {
	t.Helper()
	basic := base64.StdEncoding.EncodeToString([]byte(basicUser + ":" + testToken))
	for _, secret := range []string{testToken, basic} {
		if strings.Contains(log, secret) {
			t.Errorf("the log holds the token:\n%s", log)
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
		if bytes.Contains(b, []byte(testToken)) || bytes.Contains(b, []byte(basic)) || bytes.Contains(b, []byte("Authorization")) {
			t.Errorf("%s holds the token or the Authorization header", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func paths(files []Saved) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = fmt.Sprintf("%s %d", f.Path, f.Status)
	}
	return out
}

func reasons(pages []Page) []string {
	out := make([]string, len(pages))
	for i, p := range pages {
		out[i] = p.Reason + " " + p.Path
		if p.CaseState != "" {
			out[i] += " " + p.CaseState + "/" + p.PageState
		}
	}
	return out
}

// A capture of a known case saves a frame for each changed answer, and
// none for an answer that changed only in the detector's time. A non-200
// answer is a frame, and the capture goes on. A new case state or page
// state saves the live view and the case page. A final state stops the
// capture once the tail has passed on the capture's clock, and the end
// pages and a complete manifest follow.
func TestCaptureOfAKnownCase(t *testing.T) {
	f := newFakeDetector(t)
	f.set("/live.json", liveJSON(t0, "NW-12", t0))
	f.set("/cases/NW-12/live.json", caseJSON(t0, "investigating", "held"))
	f.set("/protection.json", fmt.Sprintf(`{"updated_at":%q}`, t0.Format(time.RFC3339)))
	dir := filepath.Join(t.TempDir(), "capture")
	var log bytes.Buffer
	s := startCapture(t, ctx(t), Options{BaseURL: f.srv.URL, Dir: dir, CaseID: "NW-12", Tail: 3 * time.Second, Log: &log})

	// The detector's time moves, and nothing else changes.
	f.set("/live.json", liveJSON(t0.Add(time.Second), "NW-12", t0))
	f.set("/cases/NW-12/live.json", caseJSON(t0.Add(time.Second), "investigating", "held"))
	s.step()
	if n := countFiles(t, filepath.Join(dir, "frames")); n != 2 {
		t.Fatalf("frames after an answer that changed only in time = %d, want 2", n)
	}

	f.set("/cases/NW-12/live.json", caseJSON(t0.Add(2*time.Second), "needs_human", "held"))
	s.step()
	f.setStatus("/live.json", http.StatusServiceUnavailable)
	f.set("/live.json", `{"error":"the live view could not be read"}`)
	s.step()
	f.setStatus("/live.json", 0)
	f.set("/live.json", liveJSON(t0.Add(4*time.Second), "NW-12", t0))
	f.set("/cases/NW-12/live.json", caseJSON(t0.Add(4*time.Second), "needs_human", "accepted"))
	s.step()
	finalAt := s.clock.Now()
	tail := 0
	for s.step() {
		tail++
	}
	m, err := s.wait(t)
	if err != nil {
		t.Fatal(err)
	}
	if tail != 2 {
		t.Errorf("rounds that returned during the tail = %d, want 2 (the third one stops)", tail)
	}

	if got := readManifest(t, dir); !sameJSON(t, got, m) {
		t.Errorf("manifest.json = %+v, want the returned manifest %+v", got, m)
	}
	if m.Format != Format || m.Notice != notice || m.Mode != ModeCase || m.CaseID != "NW-12" || m.StopReason != StopFinal ||
		m.StopError != "" || m.IntervalMS != 1000 || m.TailMS != 3000 || m.MaxMS != 3600000 || m.PollErrors != 0 {
		t.Errorf("manifest = %+v", m)
	}
	if m.FinalAt == nil || !m.FinalAt.Equal(finalAt) || m.EndedAt.Sub(*m.FinalAt) != 3*time.Second ||
		!m.StartedAt.Equal(t0.Add(-time.Hour)) {
		t.Errorf("started %s, final %v, ended %s: want the end 3s after the final state", m.StartedAt, m.FinalAt, m.EndedAt)
	}
	wantFrames := []string{"/live.json 200", "/cases/NW-12/live.json 200", "/cases/NW-12/live.json 200", "/live.json 503",
		"/live.json 200", "/cases/NW-12/live.json 200"}
	if got := paths(m.Frames); !slices.Equal(got, wantFrames) || m.FrameCount != len(wantFrames) {
		t.Errorf("frames = %q (count %d), want %q", got, m.FrameCount, wantFrames)
	}
	start := []string{"/live", "/cases/NW-12", "/", "/cases", "/protection", "/protection.json", "/coverage"}
	var wantPages []string
	for _, p := range start {
		wantPages = append(wantPages, "start "+p)
	}
	wantPages = append(wantPages, "state /live needs_human/held", "state /cases/NW-12 needs_human/held",
		"state /live needs_human/accepted", "state /cases/NW-12 needs_human/accepted")
	for _, p := range start {
		wantPages = append(wantPages, "end "+p)
	}
	if got := reasons(m.Pages); !slices.Equal(got, wantPages) || m.PageCount != len(wantPages) {
		t.Errorf("pages = %q, want %q", got, wantPages)
	}
	wantViews := []string{"start /v1/incidents/NW-12", "state /v1/incidents/NW-12 needs_human/held",
		"state /v1/incidents/NW-12 needs_human/accepted", "end /v1/incidents/NW-12"}
	if got := reasons(m.Views); !slices.Equal(got, wantViews) || m.ViewCount != len(wantViews) {
		t.Errorf("case views = %q, want %q", got, wantViews)
	}
	if v := m.Views[0]; v.File != "views/000003-start-v1-incidents-NW-12.json" || v.Status != http.StatusOK {
		t.Errorf("first case view = %+v, want it right after the case page", v)
	}

	// Seq counts frames, pages and case views together, in the order of
	// the files.
	var all []Saved
	for _, p := range m.Pages {
		all = append(all, p.Saved)
	}
	for _, v := range m.Views {
		all = append(all, v.Saved)
	}
	all = append(all, m.Frames...)
	slices.SortFunc(all, func(a, b Saved) int { return a.Seq - b.Seq })
	for i, s := range all {
		if s.Seq != i+1 {
			t.Fatalf("seq %d at place %d", s.Seq, i+1)
		}
		b, err := os.ReadFile(filepath.Join(dir, s.File))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != s.SHA256 {
			t.Errorf("%s: sha256 does not match the file", s.File)
		}
	}
	if f0 := m.Frames[0]; f0.File != "frames/000009-live.json" || f0.UpdatedAt == nil || !f0.UpdatedAt.Equal(t0) ||
		!f0.CapturedAt.Equal(t0.Add(-time.Hour)) {
		t.Errorf("first frame = %+v, want the detector's updated_at beside the capture's time", f0)
	}
	if f3 := m.Frames[3]; f3.UpdatedAt != nil || !strings.HasSuffix(f3.File, "-live.json") {
		t.Errorf("503 frame = %+v, want no updated_at", f3)
	}
	if p := m.Pages[5]; p.Path != "/protection.json" || p.File != "pages/000007-start-protection.json" || p.UpdatedAt == nil {
		t.Errorf("protection JSON page = %+v", p)
	}
	if p := m.Pages[1]; p.File != "pages/000002-start-cases-NW-12.html" {
		t.Errorf("case page = %+v", p)
	}

	requireModes(t, dir)
	requireNoToken(t, dir, log.String())
	for _, r := range f.seen() {
		if !strings.HasPrefix(r, "GET ") {
			t.Errorf("request %q is not a GET", r)
		}
	}
	for _, want := range []string{"NW-12: case investigating, page held", "NW-12 reached a final state. The capture stops in 3s.",
		"GET /live.json answered 503", "stopped (final) with 6 frames, 18 pages and 4 case views", "Do not publish it."} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log does not say %q:\n%s", want, log.String())
		}
	}
}

// requireModes checks that the directories have mode 0700 and the files
// 0600, and that no temporary file is left.
func requireModes(t *testing.T, dir string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if info.Mode().Perm() != want {
			t.Errorf("%s has mode %v, want %v", path, info.Mode().Perm(), want)
		}
		if strings.HasPrefix(d.Name(), ".tmp-") {
			t.Errorf("temporary file %s is left", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return c
}

// A capture of the next case ignores the case of the first live view and
// a case that the detector opened before that view, even when the live view
// shows it later. It follows the first case that opened after. A cancel,
// as on Ctrl-C, still saves the end pages and a complete manifest.
func TestCaptureFollowsTheNextCase(t *testing.T) {
	f := newFakeDetector(t)
	// NW-11 opened at the time of the first live view, so only its ID
	// marks it as the case of the start.
	f.set("/live.json", liveJSON(t0, "NW-11", t0))
	dir := t.TempDir()
	c, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := startCapture(t, c, Options{BaseURL: f.srv.URL, Dir: dir, Tail: time.Second})

	f.set("/live.json", liveJSON(t0.Add(time.Second), "NW-10", t0.Add(-2*time.Minute)))
	s.step()
	f.set("/live.json", liveJSON(t0.Add(time.Second), "NW-11", t0))
	s.step()
	f.set("/live.json", liveJSON(t0.Add(2*time.Second), "NW-12", t0.Add(2*time.Second)))
	f.set("/cases/NW-12/live.json", caseJSON(t0.Add(2*time.Second), "investigating", "held"))
	s.step()
	f.set("/cases/NW-12/live.json", caseJSON(t0.Add(3*time.Second), "reported", "held"))
	s.step()
	cancel()
	m, err := s.wait(t)
	if err != nil {
		t.Fatal(err)
	}
	if got := readManifest(t, dir); !sameJSON(t, got, m) {
		t.Errorf("manifest.json = %+v, want %+v", got, m)
	}
	if m.Mode != ModeNext || m.CaseID != "NW-12" || m.StopReason != StopInterrupted || m.StopError != "" || m.FinalAt != nil {
		t.Errorf("manifest = %+v", m)
	}
	wantFrames := []string{"/live.json 200", "/live.json 200", "/live.json 200", "/live.json 200", "/cases/NW-12/live.json 200",
		"/cases/NW-12/live.json 200"}
	if got := paths(m.Frames); !slices.Equal(got, wantFrames) {
		t.Errorf("frames = %q, want %q", got, wantFrames)
	}
	got := reasons(m.Pages)
	want := []string{"start /live", "start /", "start /cases", "start /protection", "start /protection.json", "start /coverage",
		"case /cases/NW-12", "state /live reported/held", "state /cases/NW-12 reported/held",
		"end /live", "end /cases/NW-12", "end /", "end /cases", "end /protection", "end /protection.json", "end /coverage"}
	if !slices.Equal(got, want) {
		t.Errorf("pages = %q, want %q", got, want)
	}
	wantViews := []string{"case /v1/incidents/NW-12", "state /v1/incidents/NW-12 reported/held", "end /v1/incidents/NW-12"}
	if got := reasons(m.Views); !slices.Equal(got, wantViews) {
		t.Errorf("case views = %q, want %q", got, wantViews)
	}
	for _, r := range f.seen() {
		if strings.Contains(r, "NW-10") || strings.Contains(r, "NW-11") {
			t.Errorf("the capture read an earlier case: %s", r)
		}
	}
	requireModes(t, dir)
}

// The capture stops on a 401, on a redirect, and on an answer that holds
// the token. It names the path, writes the manifest with the files so far,
// and never writes the token. It saves no end pages after such a stop.
func TestCaptureStopsEarly(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the capture followed a redirect to %s", r.URL)
	}))
	defer other.Close()

	for _, tt := range []struct {
		name   string
		change func(f *fakeDetector)
		reason string
		want   string
	}{
		{"401", func(f *fakeDetector) { f.token = "rotated-operator-token" }, StopUnauthorized,
			"GET /live.json answered 401: the detector refused the operator token"},
		{"redirect", func(f *fakeDetector) {
			f.statuses["/live.json"] = http.StatusFound
			f.headers["/live.json"] = http.Header{"Location": {other.URL + "/collect"}}
		}, StopError, "GET /live.json answered HTTP 302, a redirect, and the capture follows no redirect"},
		{"token in the answer", func(f *fakeDetector) { f.echo = true }, StopError,
			"the answer to GET /live.json holds the operator token, so the capture does not save it"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeDetector(t)
			f.set("/live.json", liveJSON(t0, "", time.Time{}))
			dir := t.TempDir()
			var log bytes.Buffer
			s := startCapture(t, ctx(t), Options{BaseURL: f.srv.URL, Dir: dir, CaseID: "NW-12", Log: &log})
			f.do(func() { tt.change(f) })
			if s.step() {
				t.Fatal("the capture went on")
			}
			m, err := s.wait(t)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
			if got := readManifest(t, dir); got.StopReason != tt.reason || got.StopError != tt.want || got.FrameCount != 2 ||
				got.PageCount != 7 || !sameJSON(t, got, m) {
				t.Errorf("manifest = %+v, want stop %s after the start pages and the first round", got, tt.reason)
			}
			requireNoToken(t, dir, log.String()+err.Error())
		})
	}
}

// A case view of the end that fails is recorded in fixed words, also when
// the case reached a final state. An earlier case view then cannot stand
// in for the end without notice.
func TestCaptureRecordsAFailedEnd(t *testing.T) {
	for _, tt := range []struct {
		name  string
		fail  func(f *fakeDetector)
		views int
		want  string
	}{
		{"a 503", func(f *fakeDetector) { f.statuses["/v1/incidents/NW-12"] = http.StatusServiceUnavailable }, 2,
			"the case view of the end answered 503"},
		{"no answer", func(f *fakeDetector) { f.bodies["/v1/incidents/NW-12"] = strings.Repeat(" ", maxBody+1) }, 1,
			"the request for the case view of the end got no answer"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeDetector(t)
			f.set("/live.json", liveJSON(t0, "NW-12", t0))
			f.set("/cases/NW-12/live.json", caseJSON(t0, "needs_human", "accepted"))
			f.set("/v1/incidents/NW-12", `{"case_id":"NW-12"}`)
			dir := t.TempDir()
			s := startCapture(t, ctx(t), Options{BaseURL: f.srv.URL, Dir: dir, CaseID: "NW-12", Tail: time.Second})
			f.do(func() { tt.fail(f) })
			for s.step() {
			}
			m, err := s.wait(t)
			if err != nil {
				t.Fatal(err)
			}
			if m.StopReason != StopFinal || m.EndError != tt.want || len(m.Views) != tt.views {
				t.Errorf("manifest = stop %s, end error %q, %d case views; want stop final, %q and %d case views",
					m.StopReason, m.EndError, len(m.Views), tt.want, tt.views)
			}
			got, err := ReadManifest(dir)
			if err != nil || got.EndError != tt.want {
				t.Errorf("ReadManifest = end error %q, %v", got.EndError, err)
			}
		})
	}

	// A good end leaves the field out.
	f := newFakeDetector(t)
	f.set("/live.json", liveJSON(t0, "NW-12", t0))
	f.set("/cases/NW-12/live.json", caseJSON(t0, "needs_human", "accepted"))
	dir := t.TempDir()
	s := startCapture(t, ctx(t), Options{BaseURL: f.srv.URL, Dir: dir, CaseID: "NW-12"})
	for s.step() {
	}
	if m, err := s.wait(t); err != nil || m.EndError != "" {
		t.Errorf("a good end = end error %q, %v", m.EndError, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "manifest.json")); err != nil || bytes.Contains(b, []byte("end_error")) {
		t.Errorf("manifest.json of a good end holds end_error: %s, %v", b, err)
	}
}

// A request without an answer, or with an answer over the size bound, is
// counted. It saves no frame, and the capture goes on.
func TestCaptureCountsAnswersItCannotSave(t *testing.T) {
	f := newFakeDetector(t)
	f.set("/live.json", liveJSON(t0, "", time.Time{}))
	dir := t.TempDir()
	var log bytes.Buffer
	s := startCapture(t, ctx(t), Options{BaseURL: f.srv.URL, Dir: dir, Max: 3 * time.Second, Log: &log})
	f.set("/live.json", strings.Repeat(" ", maxBody+1))
	s.step()
	f.set("/live.json", liveJSON(t0.Add(time.Second), "", time.Time{}))
	for s.step() {
	}
	m, err := s.wait(t)
	if err != nil {
		t.Fatal(err)
	}
	if m.StopReason != StopMax || m.PollErrors != 1 || m.FrameCount != 1 {
		t.Errorf("manifest = %+v, want one frame, one poll error and a stop at max", m)
	}
	if !strings.Contains(log.String(), "GET /live.json: the answer exceeds 8388608 bytes") ||
		!strings.Contains(log.String(), "the capture reached its longest time, 3s") {
		t.Errorf("log:\n%s", log.String())
	}
}

func TestBaseURLRule(t *testing.T) {
	for _, tt := range []struct {
		url  string
		want string
	}{
		{"http://127.0.0.1:8081", ""},
		{"http://127.0.0.1:8081/", ""},
		{"http://localhost:18081", ""},
		{"http://[::1]:8081", ""},
		{"https://detector.test", ""},
		{"https://203.0.113.7:8443", ""},
		{"http://detector.test", "plain http goes only to a loopback address such as 127.0.0.1, and detector.test is not one; use https"},
		{"http://10.0.0.8:8081", "plain http goes only to a loopback address such as 127.0.0.1, and 10.0.0.8 is not one; use https"},
		{"http://user:" + testToken + "@127.0.0.1:8081", "the operator URL must not hold a user name or a password"},
		{"ftp://127.0.0.1", "the operator URL must be an absolute http or https URL"},
		{"127.0.0.1:8081", "the operator URL must be an absolute http or https URL"},
		{"http://127.0.0.1:8081/?x=1", "the operator URL must not have a query or a fragment"},
	} {
		_, err := checkBaseURL(tt.url)
		if got := fmt.Sprint(err); (tt.want == "" && err != nil) || (tt.want != "" && got != tt.want) {
			t.Errorf("checkBaseURL(%q) = %v, want %q", tt.url, err, tt.want)
		}
	}
	for _, tt := range []struct {
		address string
		ok      bool
	}{{"127.0.0.1:80", true}, {"127.0.0.2:80", true}, {"[::1]:80", true}, {"10.0.0.8:80", false}, {"[2001:db8::1]:80", false}} {
		if err := loopbackOnly("tcp", tt.address, nil); (err == nil) != tt.ok {
			t.Errorf("loopbackOnly(%s) = %v", tt.address, err)
		}
	}

	// Run refuses the URL before it creates the directory.
	dir := filepath.Join(t.TempDir(), "capture")
	if _, err := Run(context.Background(), Options{BaseURL: "http://detector.test", Token: testToken, Dir: dir,
		Interval: time.Second, Max: time.Minute}); err == nil {
		t.Fatal("Run took a plain http URL to another host")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("Run created %s for a refused URL", dir)
	}
}

// A directory that is not empty needs Force. With Force, an earlier file
// of the same name gets mode 0600, and the directory mode 0700.
func TestCaptureOutputDirectory(t *testing.T) {
	f := newFakeDetector(t)
	f.set("/live.json", liveJSON(t0, "", time.Time{}))
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "frames"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "frames", "000007-live.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	o := Options{BaseURL: f.srv.URL, Token: testToken, Dir: dir, Interval: time.Second, Max: time.Nanosecond}
	if _, err := Run(context.Background(), o); err == nil || !strings.Contains(err.Error(), "is not empty: choose a new directory, or pass -force") {
		t.Fatalf("Run into a directory that is not empty = %v", err)
	}
	o.Force = true
	s := startCapture(t, ctx(t), o)
	for s.step() {
	}
	if _, err := s.wait(t); err != nil {
		t.Fatal(err)
	}
	if m := readManifest(t, dir); m.Frames[0].File != "frames/000007-live.json" {
		t.Errorf("first frame = %+v, want it to replace the earlier file", m.Frames[0])
	}
	requireModes(t, dir)
}

func TestOptionsCheck(t *testing.T) {
	ok := Options{BaseURL: "http://127.0.0.1:1", Token: testToken, Dir: "x", Interval: time.Second, Max: time.Minute}
	for _, tt := range []struct {
		change func(*Options)
		want   string
	}{
		{func(o *Options) { o.Token = "" }, "the operator token is empty"},
		{func(o *Options) { o.Dir = "" }, "the output directory is empty"},
		{func(o *Options) { o.CaseID = "NW-012" }, `case ID "NW-012" must look like NW-42`},
		{func(o *Options) { o.CaseID = "../NW-1" }, `case ID "../NW-1" must look like NW-42`},
		{func(o *Options) { o.Interval = 0 }, "the interval must be more than 0"},
		{func(o *Options) { o.Tail = -time.Second }, "the tail must not be negative"},
		{func(o *Options) { o.Max = 0 }, "the longest capture must be more than 0"},
	} {
		o := ok
		tt.change(&o)
		if err := o.check(); fmt.Sprint(err) != tt.want {
			t.Errorf("check = %v, want %q", err, tt.want)
		}
	}
	if err := ok.check(); err != nil {
		t.Errorf("check of valid options = %v", err)
	}
}

func TestLogShowsOnlyPlainWords(t *testing.T) {
	if shownCase("NW-12") != "NW-12" || shownCase("NW-1\x1b]0;x\x07") != "a case" {
		t.Error("shownCase lets a case ID with control characters into the log")
	}
}

// A case frame with a state outside the fixed sets changes nothing: the
// log says so in fixed words, and neither the log nor the manifest holds
// the state.
func TestCaptureKeepsUnknownStatesOut(t *testing.T) {
	f := newFakeDetector(t)
	f.set("/live.json", liveJSON(t0, "NW-12", t0))
	f.set("/cases/NW-12/live.json", caseJSON(t0, "investigating", "held"))
	dir := filepath.Join(t.TempDir(), "capture")
	var log bytes.Buffer
	s := startCapture(t, ctx(t), Options{BaseURL: f.srv.URL, Dir: dir, CaseID: "NW-12", Max: 4 * time.Second, Log: &log})
	f.set("/cases/NW-12/live.json", caseJSON(t0.Add(time.Second), "zq_state\x1b[2J", "held"))
	s.step()
	f.set("/cases/NW-12/live.json", caseJSON(t0.Add(2*time.Second), "needs_human", "zq_page"))
	s.step()
	for s.step() {
	}
	m, err := s.wait(t)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), "zq") || bytes.Contains(b, []byte("zq")) {
		t.Errorf("an unknown state reached the log or the manifest:\n%s\n%s", log.String(), b)
	}
	if !strings.Contains(log.String(), "NW-12: the case frame holds a state that the capture does not know") {
		t.Errorf("log:\n%s", log.String())
	}
	for _, p := range append(slices.Clone(m.Pages), m.Views...) {
		if p.Reason == PageState {
			t.Errorf("an unknown state saved the page %s", p.File)
		}
	}
}

// A request that fails logs a fixed category with the path, never the
// error of the transport, which can quote the bytes of the answer.
func TestCaptureLogsFixedWordsForFailedRequests(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				buf := make([]byte, 4096)
				conn.Read(buf)
				conn.Write([]byte("HTTP/1.1 zqbad\x1b[2J zq\r\n\r\n"))
			}()
		}
	}()
	dir := t.TempDir()
	var log bytes.Buffer
	s := startCapture(t, ctx(t), Options{BaseURL: "http://" + ln.Addr().String(), Dir: dir, Max: 2 * time.Second, Log: &log})
	for s.step() {
	}
	m, err := s.wait(t)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), "zq") || bytes.Contains(b, []byte("zq")) || strings.Contains(log.String(), "\x1b") {
		t.Errorf("the log or the manifest repeats the answer:\n%s\n%s", log.String(), b)
	}
	if !strings.Contains(log.String(), "GET /live.json: the operator listener answered with a malformed response") || m.PollErrors == 0 {
		t.Errorf("poll errors %d, log:\n%s", m.PollErrors, log.String())
	}
	for _, tt := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "did not answer in time"},
		{fmt.Errorf("dial: %w", syscall.ECONNREFUSED), "refused the connection"},
		{&net.DNSError{Err: "no such host zq", Name: "zq.example"}, "did not resolve"},
		{fmt.Errorf("dial: %w", errNotLoopback), "not loopback"},
		{io.ErrUnexpectedEOF, "closed the connection"},
		{errors.New("zq anything zq"), "the request to the operator listener failed"},
	} {
		if got := requestProblem(tt.err); !strings.Contains(got, tt.want) || strings.Contains(got, "zq") {
			t.Errorf("requestProblem(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}

// lockedBuffer collects the lines of the standard logger, which Go's HTTP
// transport writes from its own goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The client keeps no idle connection. Go's transport logs the bytes that
// a server sends on an idle connection, with the standard logger, so such
// bytes could reach the terminal. Here the server sends bytes after a
// whole answer and waits until the client closes the connection.
func TestClientKeepsNoIdleConnection(t *testing.T) {
	var logged lockedBuffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		defer close(closed)
		buf := make([]byte, 4096)
		conn.Read(buf)
		conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}HTTP/1.1 200 OK\r\n\r\nzq unsolicited zq"))
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()
	base, err := checkBaseURL("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(base, testToken)
	defer c.close()
	a, err := c.get(context.Background(), "/live.json")
	if err != nil || a.status != http.StatusOK || string(a.body) != "{}" {
		t.Fatalf("get = %d %q, %v", a.status, a.body, err)
	}
	select {
	case <-closed:
	case <-time.After(15 * time.Second):
		t.Fatal("the server never saw the connection end")
	}
	if strings.Contains(logged.String(), "zq") {
		t.Errorf("the standard logger repeats bytes of the server:\n%s", logged.String())
	}
}

// The capture scans the manifest for the token before it writes it, as it
// scans each answer.
func TestManifestWithTheTokenIsNotWritten(t *testing.T) {
	dir := t.TempDir()
	base, err := checkBaseURL("http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	c := newCapture(Options{Token: testToken, Dir: dir}, base)
	for _, stop := range []string{"stopped near " + testToken, "stopped near " + c.client.basic} {
		if err := c.writeManifest(Manifest{Format: Format, StopError: stop}); err == nil ||
			strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), c.client.basic) {
			t.Errorf("writeManifest of a manifest with the token = %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "manifest.json")); !os.IsNotExist(err) {
			t.Error("the manifest with the token was written")
		}
	}
	if err := c.writeManifest(Manifest{Format: Format, StopError: "stopped"}); err != nil {
		t.Errorf("writeManifest = %v", err)
	}
}

func TestChangeKeyIgnoresOnlyDetectorsTime(t *testing.T) {
	a := answer{status: 200, body: []byte(`{"updated_at":"2026-12-30T03:41:00Z","updated_text":"Updated 03:41:00 UTC","n":1}`)}
	b := answer{status: 200, body: []byte(`{"n":1,"updated_at":"2026-12-30T03:41:05Z","updated_text":"Updated 03:41:05 UTC"}`)}
	if changeKey(a) != changeKey(b) {
		t.Error("an answer that changed only in the detector's time has a new key")
	}
	for _, other := range []answer{
		{status: 503, body: a.body},
		{status: 200, body: []byte(`{"updated_at":"2026-12-30T03:41:00Z","n":2}`)},
		{status: 200, body: []byte(`{"case":{"updated_at":"2026-12-30T03:41:09Z"},"n":1}`)},
		{status: 200, body: []byte(`<html></html>`)},
	} {
		if changeKey(other) == changeKey(a) {
			t.Errorf("%d %s has the same key as %s", other.status, other.body, a.body)
		}
	}
}

// ReadManifest reads all three formats. It refuses an unknown format, a file
// outside the directory of its kind, and a seq that repeats.
func TestReadManifest(t *testing.T) {
	write := func(t *testing.T, m map[string]any) string {
		t.Helper()
		dir := t.TempDir()
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	frame := map[string]any{"seq": 1, "path": "/live.json", "status": 200, "file": "frames/000001-live.json"}
	view := map[string]any{"seq": 2, "path": "/v1/incidents/NW-12", "status": 200, "file": "views/000002-end-v1-incidents-NW-12.json",
		"reason": "end"}

	m, err := ReadManifest(write(t, map[string]any{"format": FormatV1, "case_id": "NW-12", "frames": []any{frame}}))
	if err != nil || m.Format != FormatV1 || len(m.Frames) != 1 || m.Views == nil || len(m.Views) != 0 {
		t.Errorf("version 1 = %+v, %v, want its frame and no case views", m, err)
	}
	for _, format := range []string{FormatV2, Format} {
		m, err = ReadManifest(write(t, map[string]any{"format": format, "frames": []any{frame}, "views": []any{view}}))
		if err != nil || m.Format != format || len(m.Views) != 1 || m.Views[0].Reason != "end" {
			t.Errorf("%s = %+v, %v, want its case view", format, m, err)
		}
	}

	for _, tt := range []struct {
		name string
		m    map[string]any
		want string
	}{
		{"unknown format", map[string]any{"format": "nightwatch-capture-9"}, "unknown format"},
		{"bad case ID", map[string]any{"format": Format, "case_id": "../NW-1"}, "does not look like NW-42"},
		{"file outside", map[string]any{"format": Format, "frames": []any{map[string]any{"seq": 1, "file": "../secret.json"}}},
			"outside frames/"},
		{"view in frames", map[string]any{"format": Format, "views": []any{map[string]any{"seq": 1, "file": "frames/000001-live.json"}}},
			"outside views/"},
		{"repeated seq", map[string]any{"format": Format, "frames": []any{frame, frame}}, "seq 1 twice"},
		{"repeated file", map[string]any{"format": Format, "frames": []any{frame, map[string]any{"seq": 2,
			"file": "frames/000001-live.json"}}}, "lists the file of seq 2 twice"},
		{"unknown field", map[string]any{"format": Format, "zq_extra": "zq"}, "not a capture manifest"},
		{"unknown reason", map[string]any{"format": Format, "views": []any{map[string]any{"seq": 2,
			"file": "views/000002-end-v1-incidents-NW-12.json", "reason": "zq"}}}, "a reason that the capture does not know"},
		{"unknown state", map[string]any{"format": Format, "pages": []any{map[string]any{"seq": 2, "file": "pages/000002-state-live.html",
			"reason": "state", "case_state": "zq", "page_state": "held"}}}, "a state that the capture does not know"},
		{"unknown stop", map[string]any{"format": Format, "stop_reason": "zq"}, "a stop reason that the capture does not know"},
	} {
		_, err := ReadManifest(write(t, tt.m))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want %q", tt.name, err, tt.want)
		}
		if err != nil && strings.Contains(err.Error(), "zq") {
			t.Errorf("%s: the error repeats the manifest: %v", tt.name, err)
		}
	}

	// The manifest is read strictly and only as a regular file inside the
	// capture.
	dir := t.TempDir()
	for name, body := range map[string]string{
		"repeated key": `{"format": "` + Format + `", "format": "` + Format + `"}`,
		"trailing":     `{"format": "` + Format + `"}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadManifest(dir); err == nil {
			t.Errorf("%s: ReadManifest passed", name)
		}
	}
	real := write(t, map[string]any{"format": Format})
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(real, "manifest.json"), filepath.Join(linked, "manifest.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadManifest(linked); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("ReadManifest of a symlink = %v", err)
	}
}
