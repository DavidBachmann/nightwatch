package site

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// serveTLS serves h over TLS on loopback. It returns the origin, a client
// that trusts the test certificate, and the request targets that arrived.
func serveTLS(t *testing.T, h http.Handler) (string, *http.Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var targets []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targets = append(targets, r.RequestURI)
		mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	// A test that ends early cuts TLS handshakes; their log lines are noise.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL, srv.Client(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(targets)
	}
}

func verify(t *testing.T, s *Site, h http.Handler) VerifyResult {
	t.Helper()
	origin, client, _ := serveTLS(t, h)
	r, err := Verify(context.Background(), s, VerifyOptions{URL: origin, Client: client})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return r
}

func problemLines(r VerifyResult) []string {
	var out []string
	for _, p := range r.Problems {
		out = append(out, p.String())
	}
	return out
}

func TestVerifyPassesAgainstTheRightSite(t *testing.T) {
	s := loadTestSite(t)
	origin, client, targets := serveTLS(t, Handler(s, Options{}))
	r, err := Verify(context.Background(), s, VerifyOptions{URL: origin + "/", Client: client})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(r.Problems) != 0 || r.Paths != len(testEntries()) || r.Probes != len(probePaths) {
		t.Fatalf("Verify = %d paths, %d probes, problems:\n%s", r.Paths, r.Probes, strings.Join(problemLines(r), "\n"))
	}

	got := targets()
	count := map[string]int{}
	for _, target := range got {
		count[target]++
	}
	for _, p := range s.Paths() {
		want := 1
		if s.files[p].gzipBody != nil {
			want = 2
		}
		if count[p] != want {
			t.Errorf("%s was fetched %d times, want %d", p, count[p], want)
		}
	}
	// The probes must arrive byte for byte, not decoded or cleaned.
	for _, p := range probePaths {
		if count[p] != 1 {
			t.Errorf("probe %s arrived %d times; the targets were %q", p, count[p], got)
		}
	}
}

// changedSite serves the test site with some files changed, under a
// manifest of its own, as a defaced or stale copy would.
func changedSite(t *testing.T, changes map[string]string) http.Handler {
	t.Helper()
	files := testFiles()
	for name, body := range changes {
		files[name] = body
	}
	dir := t.TempDir()
	writeFiles(t, dir, files)
	if _, err := WriteManifest(dir, testEntries()); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return Handler(s, Options{})
}

func TestVerifyListsEachChangedFile(t *testing.T) {
	s := loadTestSite(t)
	live := []byte(testFiles()["live.html"])
	live[4] = 'L'
	r := verify(t, s, changedSite(t, map[string]string{
		"live.html":  string(live),
		"robots.txt": "User-agent: *\nDisallow: /\n",
	}))

	want := []string{
		"/live: header ETag is \"\\\"" + hashOf(live) + "\\\"\", want \"\\\"" + s.files["/live"].sha256 + "\\\"\"",
		"/live: the body has SHA-256 " + hashOf(live)[:shortHash] + ", want " + s.files["/live"].sha256[:shortHash],
		"/live: gzip: header ETag is \"\\\"" + hashOf(live) + "-gzip\\\"\", want \"\\\"" + s.files["/live"].sha256 + "-gzip\\\"\"",
		"/live: gzip: the body has SHA-256 " + hashOf(live)[:shortHash] + ", want " + s.files["/live"].sha256[:shortHash],
		"/robots.txt: the body is longer than 24 bytes",
		"/robots.txt: header ETag is \"\\\"" + hashOf([]byte("User-agent: *\nDisallow: /\n")) + "\\\"\", want \"\\\"" + s.files["/robots.txt"].sha256 + "\\\"\"",
	}
	got := problemLines(r)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// dropHeader removes one response header on one path.
func dropHeader(h http.Handler, path, header string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == path {
			w = headerDropper{w, header}
		}
		h.ServeHTTP(w, r)
	})
}

type headerDropper struct {
	http.ResponseWriter
	header string
}

func (d headerDropper) WriteHeader(code int) {
	d.Header().Del(d.header)
	d.ResponseWriter.WriteHeader(code)
}

type headerSetter struct {
	http.ResponseWriter
	header, value string
}

func (s headerSetter) WriteHeader(code int) {
	s.Header().Set(s.header, s.value)
	s.ResponseWriter.WriteHeader(code)
}

func TestVerifyListsAMissingHeader(t *testing.T) {
	s := loadTestSite(t)
	r := verify(t, s, dropHeader(Handler(s, Options{}), "/live", "Content-Security-Policy"))
	want := []string{
		"/live: header Content-Security-Policy is missing",
		"/live: gzip: header Content-Security-Policy is missing",
	}
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	r = verify(t, s, dropHeader(Handler(s, Options{}), "/v1/incidents", "X-Content-Type-Options"))
	want = []string{"/v1/incidents: header X-Content-Type-Options is missing"}
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyListsAPrivateRouteThatAnswers(t *testing.T) {
	s := loadTestSite(t)
	site := Handler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI != "/sign-in" && r.RequestURI != "/%2e%2e/%2e%2e/etc/passwd" {
			site.ServeHTTP(w, r)
			return
		}
		for _, kv := range securityHeaders {
			w.Header().Set(kv[0], kv[1])
		}
		w.Write([]byte("root:x:0:0\n"))
	}))
	want := []string{
		"/sign-in: status 200, want 404",
		"/%2e%2e/%2e%2e/etc/passwd: status 200, want 404",
	}
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyListsAForeign404Body(t *testing.T) {
	s := loadTestSite(t)
	site := Handler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/assets/" {
			for _, kv := range securityHeaders {
				w.Header().Set(kv[0], kv[1])
			}
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("<h1>owned</h1>"))
			return
		}
		site.ServeHTTP(w, r)
	}))
	want := []string{"/assets/: the 404 body is not the server's fixed body"}
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyDoesNotFollowARedirect(t *testing.T) {
	s := loadTestSite(t)
	site := Handler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/live" {
			for _, kv := range securityHeaders {
				w.Header().Set(kv[0], kv[1])
			}
			http.Redirect(w, r, "https://replay.invalid/live", http.StatusFound)
			return
		}
		site.ServeHTTP(w, r)
	}))
	want := []string{
		`/live: status 302, a redirect to "https://replay.invalid/live"; want 200`,
		`/live: gzip: status 302, a redirect to "https://replay.invalid/live"; want 200`,
	}
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyAcceptsAProxyThatRefusesAPathTrick(t *testing.T) {
	s := loadTestSite(t)
	site := Handler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "%2") || strings.HasPrefix(r.RequestURI, "//") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		site.ServeHTTP(w, r)
	}))
	if len(r.Problems) != 0 {
		t.Errorf("problems:\n%s", strings.Join(problemLines(r), "\n"))
	}
}

func TestVerifyQuotesHostileValues(t *testing.T) {
	s := loadTestSite(t)
	site := Handler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.RequestURI {
		case "/robots.txt":
			// net/http refuses this header line, and its error quotes it.
			w = headerSetter{w, "Referrer-Policy", "unsafe-url\x1b[2J"}
		case "/favicon.ico":
			w = headerSetter{w, "Referrer-Policy", "unsafe-url\u202e"}
		}
		site.ServeHTTP(w, r)
	}))
	lines := problemLines(r)
	for _, line := range lines {
		if strings.ContainsAny(line, "\x1b\u202e") {
			t.Errorf("a problem holds a control character: %q", line)
		}
	}
	want := `/favicon.ico: header Referrer-Policy is "unsafe-url\u202e", want "no-referrer"`
	if !slices.Contains(lines, want) || len(lines) != 2 || !strings.HasPrefix(lines[1], "/robots.txt: request failed: ") {
		t.Errorf("problems:\n%s\nwant %s and a failed request for /robots.txt", strings.Join(lines, "\n"), want)
	}
}

func TestVerifyStopsAtTheDeadline(t *testing.T) {
	s := loadTestSite(t)
	origin, client, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := Verify(ctx, s, VerifyOptions{URL: origin, Client: client})
	if err == nil || !strings.Contains(err.Error(), "stopped before it finished") {
		t.Fatalf("Verify = %v, want the deadline", err)
	}
}

func TestVerifyNeedsAnHTTPSOrigin(t *testing.T) {
	s := loadTestSite(t)
	for _, u := range []string{
		"http://replay.sprites.app",
		"replay.sprites.app",
		"ftp://replay.sprites.app",
		"https://",
		"https://replay.sprites.app/live",
		"https://user@replay.sprites.app",
		"https://replay.sprites.app?x=1",
		"https://replay.sprites.app/?",
		"https://replay.sprites.app#top",
		"https:replay.sprites.app",
	} {
		if _, err := Verify(context.Background(), s, VerifyOptions{URL: u}); err == nil {
			t.Errorf("Verify accepted %q", u)
		}
	}
}
