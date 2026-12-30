package site

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// startServer serves s with Serve on a loopback port until the test ends.
func startServer(t *testing.T, s *Site, opts Options) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, ln, s, opts) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return ln.Addr().String()
}

// rawRequest sends one HTTP/1.1 request with the target byte for byte, as
// a hostile client can, and reads the answer.
func rawRequest(t *testing.T, addr, method, target string, headers ...string) (*http.Response, []byte) {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: replay.test\r\nConnection: close\r\n", method, target)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("%s %q: %v", method, truncate(target, 60), err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %q: read the body: %v", method, truncate(target, 60), err)
	}
	return resp, body
}

func checkSecurityHeaders(t *testing.T, what string, h http.Header) {
	t.Helper()
	for _, kv := range securityHeaders {
		if got := h.Values(kv[0]); len(got) != 1 || got[0] != kv[1] {
			t.Errorf("%s: %s = %q, want %q", what, kv[0], got, kv[1])
		}
	}
}

// testTypes maps each path of the test site to its Content-Type.
func testTypes() map[string]string {
	out := map[string]string{}
	for _, e := range testEntries() {
		out[e.Path] = contentTypes[e.Type]
	}
	return out
}

func testBodies() map[string]string {
	out := map[string]string{}
	files := testFiles()
	for _, e := range testEntries() {
		out[e.Path] = files[e.File]
	}
	return out
}

func TestEveryManifestPathAnswers200(t *testing.T) {
	s := loadTestSite(t)
	addr := startServer(t, s, Options{})
	bodies, types := testBodies(), testTypes()
	for _, p := range s.Paths() {
		resp, body := rawRequest(t, addr, "GET", p)
		what := "GET " + p
		if resp.StatusCode != http.StatusOK || string(body) != bodies[p] {
			t.Errorf("%s = %d with %d bytes, want 200 with %d", what, resp.StatusCode, len(body), len(bodies[p]))
		}
		if got := resp.Header.Get("Content-Type"); got != types[p] {
			t.Errorf("%s: Content-Type %q, want %q", what, got, types[p])
		}
		checkSecurityHeaders(t, what, resp.Header)
	}
	if len(s.Paths()) != len(testEntries()) {
		t.Errorf("the site serves %d paths, want %d", len(s.Paths()), len(testEntries()))
	}
}

func TestAQueryDoesNotChangeTheAnswer(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{})
	for _, target := range []string{"/live?v=2", "/?", "/live?../../site.json"} {
		resp, body := rawRequest(t, addr, "GET", target)
		p, _, _ := strings.Cut(target, "?")
		if resp.StatusCode != http.StatusOK || string(body) != testBodies()[p] {
			t.Errorf("GET %s = %d, want 200 with the body of %s", target, resp.StatusCode, p)
		}
	}
}

// pathTricks are request targets that a server which decodes, cleans or
// redirects paths could map to a site file, or to a file outside the site.
var pathTricks = []string{
	"/live/", "//live", "///live", "/./live", "/live/.", "/live/..", "/cases/../live", "/cases/NW-51/../../live",
	"/%2e%2e/", "/%2e%2e/site.json", "/%2E%2E/%2E%2E/etc/passwd", "/..%2f", "/..%2fsite.json", "/..%5c..%5csite.json",
	"/live%00", "/live%2f", "/live%2F", "/%6Cive", "/%2Flive", "/live%20", "/live%3Fx", "/live%23top",
	"/LIVE", "/Live", "/live.html", "/index.html", "/live;x", "/live#top",
	`/\live`, `/cases\NW-51`, "/..\\..\\site.json",
	"/l\u0456ve", "/\u217cive", "/\uff4c\uff49\uff56\uff45", "/%E2%85%BCive", "/li\u200bve", "/live\u2215x",
	"/site.json", "/site.json.tmp", "/assets/", "/assets", "/frames/", "/cases", "/cases/", "/frames/000012.json/",
	"/v1/incidents", "/sign-in", "/healthz/", "/healthz/x",
	"*", "http://replay.test/live", "https://replay.test/live", "//replay.test/live",
	"/" + strings.Repeat("a", 8000),
	"/live/" + strings.Repeat("../", 2000) + "etc/passwd",
}

func TestOtherPathsAnswer404(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{})
	files := map[string]bool{}
	for _, b := range testBodies() {
		files[b] = true
	}
	for _, target := range pathTricks {
		resp, body := rawRequest(t, addr, "GET", target)
		what := fmt.Sprintf("GET %q", truncate(target, 60))
		if resp.StatusCode != http.StatusNotFound || string(body) != notFoundBody {
			t.Errorf("%s = %d %q, want 404 with the fixed body", what, resp.StatusCode, truncate(string(body), 60))
		}
		if files[string(body)] {
			t.Errorf("%s served a site file", what)
		}
		checkSecurityHeaders(t, what, resp.Header)
	}
}

// TestRequestsThatNetHTTPRefuses shows what never reaches the handler:
// net/http answers these itself, without the site's headers and without a
// site file.
func TestRequestsThatNetHTTPRefuses(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{})
	for _, tt := range []struct {
		name, target string
		want         int
	}{
		{"no leading slash", "live", http.StatusBadRequest},
		{"a leading backslash", `\live`, http.StatusBadRequest},
		{"a NUL byte", "/live\x00", http.StatusBadRequest},
		{"a tab", "/live\tx", http.StatusBadRequest},
		{"a DEL byte", "/live\x7f", http.StatusBadRequest},
		{"a path longer than the header bound", "/" + strings.Repeat("a", 40<<10), http.StatusRequestHeaderFieldsTooLarge},
	} {
		resp, body := rawRequest(t, addr, "GET", tt.target)
		if resp.StatusCode != tt.want {
			t.Errorf("%s: status %d, want %d", tt.name, resp.StatusCode, tt.want)
		}
		if bytes.Contains(body, []byte("live")) {
			t.Errorf("%s: body %q", tt.name, body)
		}
	}
}

func TestMethodsOtherThanGetAndHeadAnswer405(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{})
	for _, method := range []string{"POST", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "PROPFIND", "get"} {
		for _, target := range []string{"/live", "/nope", "/healthz"} {
			resp, body := rawRequest(t, addr, method, target, "Content-Length: 0")
			what := method + " " + target
			if resp.StatusCode != http.StatusMethodNotAllowed || string(body) != methodBody {
				t.Errorf("%s = %d %q, want 405", what, resp.StatusCode, body)
			}
			if got := resp.Header.Get("Allow"); got != "GET, HEAD" {
				t.Errorf("%s: Allow %q", what, got)
			}
			checkSecurityHeaders(t, what, resp.Header)
		}
	}
	resp, _ := rawRequest(t, addr, "OPTIONS", "*")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("OPTIONS * = %d, want 405", resp.StatusCode)
	}
}

func TestHealthz(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{})
	resp, body := rawRequest(t, addr, "GET", "/healthz")
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("GET /healthz = %d %q, Cache-Control %q", resp.StatusCode, body, resp.Header.Get("Cache-Control"))
	}
	checkSecurityHeaders(t, "GET /healthz", resp.Header)
}

func TestHeadSendsTheHeadersWithoutABody(t *testing.T) {
	addr := startServer(t, loadTestSite(t), Options{})
	resp, body := rawRequest(t, addr, "HEAD", "/live")
	want := fmt.Sprint(len(testBodies()["/live"]))
	if resp.StatusCode != http.StatusOK || len(body) != 0 || resp.Header.Get("Content-Length") != want {
		t.Errorf("HEAD /live = %d with %d bytes, Content-Length %q, want 200 with none and %s",
			resp.StatusCode, len(body), resp.Header.Get("Content-Length"), want)
	}
	checkSecurityHeaders(t, "HEAD /live", resp.Header)
	resp, body = rawRequest(t, addr, "HEAD", "/nope")
	if resp.StatusCode != http.StatusNotFound || len(body) != 0 {
		t.Errorf("HEAD /nope = %d with %d bytes", resp.StatusCode, len(body))
	}
}

func TestCachingETagsAndGzip(t *testing.T) {
	s := loadTestSite(t)
	addr := startServer(t, s, Options{})
	live := s.files["/live"]
	css := s.files[testEntries()[4].Path]
	icon := s.files["/favicon.ico"]
	if live.gzipBody == nil || css.gzipBody == nil {
		t.Fatal("the test pages should compress")
	}

	resp, body := rawRequest(t, addr, "GET", "/live")
	if got := resp.Header; got.Get("ETag") != `"`+live.sha256+`"` || got.Get("Content-Encoding") != "" ||
		got.Get("Cache-Control") != "no-cache" || got.Get("Vary") != "Accept-Encoding" {
		t.Errorf("GET /live: ETag %q, Content-Encoding %q, Cache-Control %q, Vary %q",
			got.Get("ETag"), got.Get("Content-Encoding"), got.Get("Cache-Control"), got.Get("Vary"))
	}
	if string(body) != testBodies()["/live"] {
		t.Error("GET /live: wrong body")
	}

	resp, body = rawRequest(t, addr, "GET", "/live", "Accept-Encoding: br, gzip;q=0.8")
	if resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("ETag") != `"`+live.sha256+`-gzip"` {
		t.Errorf("GET /live with gzip: Content-Encoding %q, ETag %q", resp.Header.Get("Content-Encoding"), resp.Header.Get("ETag"))
	}
	plain, err := gunzip(body, MaxFileBytes)
	if err != nil || string(plain) != testBodies()["/live"] {
		t.Errorf("GET /live with gzip: the body does not unpack to the page: %v", err)
	}
	if resp.Header.Get("Content-Length") != fmt.Sprint(len(live.gzipBody)) {
		t.Errorf("GET /live with gzip: Content-Length %q, want %d", resp.Header.Get("Content-Length"), len(live.gzipBody))
	}

	for _, tt := range []struct {
		name    string
		headers []string
		want    int
	}{
		{"the plain ETag", []string{`If-None-Match: "` + live.sha256 + `"`}, http.StatusNotModified},
		{"the gzip ETag", []string{`If-None-Match: "` + live.sha256 + `-gzip"`, "Accept-Encoding: gzip"}, http.StatusNotModified},
		{"a weak ETag in a list", []string{`If-None-Match: "other", W/"` + live.sha256 + `"`}, http.StatusNotModified},
		{"a weak gzip ETag", []string{`If-None-Match: W/"` + live.sha256 + `-gzip"`, "Accept-Encoding: gzip"}, http.StatusNotModified},
		{"a star", []string{`If-None-Match: *`}, http.StatusNotModified},
		{"a star with gzip", []string{`If-None-Match: *`, "Accept-Encoding: gzip"}, http.StatusNotModified},
		{"the gzip ETag without gzip", []string{`If-None-Match: "` + live.sha256 + `-gzip"`}, http.StatusOK},
		{"the plain ETag with gzip", []string{`If-None-Match: "` + live.sha256 + `"`, "Accept-Encoding: gzip"}, http.StatusOK},
		{"another ETag", []string{`If-None-Match: "` + css.sha256 + `"`}, http.StatusOK},
		{"an ETag without quotes", []string{`If-None-Match: ` + live.sha256}, http.StatusOK},
	} {
		resp, body := rawRequest(t, addr, "GET", "/live", tt.headers...)
		if resp.StatusCode != tt.want {
			t.Errorf("%s: status %d, want %d", tt.name, resp.StatusCode, tt.want)
		}
		if tt.want == http.StatusNotModified {
			if len(body) != 0 || resp.Header.Get("ETag") == "" || resp.Header.Get("Content-Encoding") != "" {
				t.Errorf("%s: 304 with %d bytes, ETag %q, Content-Encoding %q", tt.name, len(body), resp.Header.Get("ETag"), resp.Header.Get("Content-Encoding"))
			}
			checkSecurityHeaders(t, tt.name, resp.Header)
		}
	}

	for _, tt := range []struct {
		accept string
		gzip   bool
	}{
		{"gzip", true}, {"GZIP", true}, {"deflate, gzip", true}, {"*", true}, {"x-gzip", true},
		{"gzip;q=0", false}, {"gzip; q=0.0", false}, {"*, gzip;q=0", false}, {"identity", false},
		{"*;q=0", false}, {"br", false}, {"gzip;q=nope", false}, {"", false},
	} {
		var headers []string
		if tt.accept != "" {
			headers = []string{"Accept-Encoding: " + tt.accept}
		}
		resp, _ := rawRequest(t, addr, "GET", "/live", headers...)
		if got := resp.Header.Get("Content-Encoding") == "gzip"; got != tt.gzip {
			t.Errorf("Accept-Encoding %q: gzip %v, want %v", tt.accept, got, tt.gzip)
		}
	}

	resp, _ = rawRequest(t, addr, "GET", css.path, "Accept-Encoding: gzip")
	if resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" || resp.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("GET %s: Cache-Control %q, Content-Encoding %q", css.path, resp.Header.Get("Cache-Control"), resp.Header.Get("Content-Encoding"))
	}
	resp, body = rawRequest(t, addr, "GET", "/favicon.ico", "Accept-Encoding: gzip")
	if resp.Header.Get("Content-Encoding") != "" || resp.Header.Get("Vary") != "" || string(body) != string(icon.body) {
		t.Errorf("GET /favicon.ico: Content-Encoding %q, Vary %q; an icon is never compressed", resp.Header.Get("Content-Encoding"), resp.Header.Get("Vary"))
	}
}

func TestGzipIsTheSameOnEveryLoad(t *testing.T) {
	a, b := loadTestSite(t), loadTestSite(t)
	if !bytes.Equal(a.files["/live"].gzipBody, b.files["/live"].gzipBody) {
		t.Error("two loads of the same site give different gzip bytes")
	}
}

func TestTheConcurrencyCapAnswers503(t *testing.T) {
	s := loadTestSite(t)
	entered := make(chan struct{}, 16)
	release := make(chan struct{})
	var mu sync.Mutex
	waits := 0
	opts := Options{
		MaxConcurrent:  2,
		BytesPerSecond: 1,
		// Only the first two waits hold: the 503 waits for the cap too,
		// and must go out.
		sleep: func(ctx context.Context, _ time.Duration) error {
			mu.Lock()
			waits++
			first := waits <= 2
			mu.Unlock()
			if !first {
				return nil
			}
			entered <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
	addr := startServer(t, s, opts)

	var wg sync.WaitGroup
	statuses := make([]int, 2)
	bodies := make([][]byte, 2)
	for i := range 2 {
		wg.Go(func() {
			resp, body := rawRequest(t, addr, "GET", "/live")
			statuses[i], bodies[i] = resp.StatusCode, body
		})
	}
	// Both requests now hold a slot and wait for the bandwidth cap.
	for range 2 {
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("the requests did not reach the bandwidth cap")
		}
	}
	resp, body := rawRequest(t, addr, "GET", "/live")
	if resp.StatusCode != http.StatusServiceUnavailable || string(body) != busyBody || resp.Header.Get("Retry-After") != "5" {
		t.Errorf("a third request = %d %q, Retry-After %q; want 503", resp.StatusCode, body, resp.Header.Get("Retry-After"))
	}
	checkSecurityHeaders(t, "the 503", resp.Header)

	close(release)
	wg.Wait()
	for i := range 2 {
		if statuses[i] != http.StatusOK || string(bodies[i]) != testBodies()["/live"] {
			t.Errorf("request %d = %d with %d bytes, want 200 with the whole page", i+1, statuses[i], len(bodies[i]))
		}
	}
	if resp, _ := rawRequest(t, addr, "GET", "/live"); resp.StatusCode != http.StatusOK {
		t.Errorf("after the slots freed, GET /live = %d", resp.StatusCode)
	}
}

func TestTheByteLimiterWaitsForTheDebt(t *testing.T) {
	c := clock.NewFake(time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC))
	var waits []time.Duration
	l := &byteLimiter{rate: 100, burst: 100, tokens: 100, now: c.Now, sleep: func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}}
	ctx := context.Background()
	l.wait(ctx, 50)  // 50 left
	l.wait(ctx, 100) // 50 in debt: half a second
	c.Advance(time.Second)
	l.wait(ctx, 100) // 50 back after the debt, then 50 in debt again
	c.Advance(time.Hour)
	l.wait(ctx, 100) // the bucket refills only up to its burst
	c.Advance(-time.Minute)
	l.wait(ctx, 10) // a clock that goes back adds nothing
	want := []time.Duration{500 * time.Millisecond, 500 * time.Millisecond, 100 * time.Millisecond}
	if fmt.Sprint(waits) != fmt.Sprint(want) {
		t.Errorf("waits = %v, want %v", waits, want)
	}
}

func TestTheLogLineHoldsNoHeaderAddressOrQuery(t *testing.T) {
	var buf syncBuffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))
	addr := startServer(t, loadTestSite(t), Options{Log: log})
	rawRequest(t, addr, "GET", "/live?token=query-secret", "Authorization: Basic aGVhZGVyLXNlY3JldA==", "Cookie: session=cookie-secret",
		"X-Forwarded-For: 203.0.113.7", "User-Agent: agent-secret")
	rawRequest(t, addr, "POST", "/nope", "Content-Length: 0")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("log lines = %d, want 2:\n%s", len(lines), buf.String())
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first["msg"] != "request" || first["method"] != "GET" || first["path"] != "/live" || first["status"] != float64(200) {
		t.Errorf("first line = %v", first)
	}
	if _, ok := first["duration_ms"].(float64); !ok {
		t.Errorf("first line has no duration_ms: %v", first)
	}
	for _, leak := range []string{"secret", "aGVhZGVy", "203.0.113.7", "127.0.0.1", "replay.test"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("the log holds %q:\n%s", leak, buf.String())
		}
	}
	if !strings.Contains(lines[1], `"status":405`) || !strings.Contains(lines[1], `"path":"/nope"`) {
		t.Errorf("second line = %s", lines[1])
	}
}

func TestTheLogCutsALongPath(t *testing.T) {
	var buf syncBuffer
	h := newHandler(loadTestSite(t), Options{Log: slog.New(slog.NewJSONHandler(&buf, nil))})
	h.ServeHTTP(newMemWriter(), &http.Request{Method: "GET", RequestURI: "/" + strings.Repeat("a", 5000), Header: http.Header{}})
	if n := buf.Len(); n > 600 {
		t.Errorf("the log line has %d bytes:\n%s", n, buf.String())
	}
}

// memWriter keeps an answer in memory, for handler calls without a
// connection.
type memWriter struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func newMemWriter() *memWriter { return &memWriter{header: http.Header{}} }

func (w *memWriter) Header() http.Header { return w.header }

func (w *memWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

func (w *memWriter) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.body.Write(b)
}

// syncBuffer is a bytes.Buffer that the server's goroutines may share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

// FuzzRequestTarget checks that any request target gets a site file only
// when, without its query, it is a manifest path byte for byte.
func FuzzRequestTarget(f *testing.F) {
	for _, p := range pathTricks {
		f.Add(p)
	}
	f.Add("/live")
	f.Add("/live?x=1")
	f.Add("/healthz")
	f.Add("")
	f.Add("?")
	dir := f.TempDir()
	writeFiles(f, dir, testFiles())
	if _, err := WriteManifest(dir, testEntries()); err != nil {
		f.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		f.Fatal(err)
	}
	h := newHandler(s, Options{})
	f.Fuzz(func(t *testing.T, target string) {
		w := newMemWriter()
		h.ServeHTTP(w, &http.Request{Method: "GET", RequestURI: target, Header: http.Header{}})
		p, _, _ := strings.Cut(target, "?")
		want := http.StatusNotFound
		if s.files[p] != nil || p == healthPath {
			want = http.StatusOK
		}
		if w.code != want {
			t.Errorf("GET %q = %d, want %d", target, w.code, want)
		}
		if w.code == http.StatusNotFound && w.body.String() != notFoundBody {
			t.Errorf("GET %q: 404 body %q", target, w.body.String())
		}
		checkSecurityHeaders(t, "GET "+target, w.header)
	})
}
