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
// that trusts the test certificate, and the request targets that arrived,
// each with its user agent after a space.
func serveTLS(t *testing.T, h http.Handler) (string, *http.Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var targets []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targets = append(targets, r.RequestURI+" "+r.UserAgent())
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

// asBoth returns the problem lines of the check's own client, and after
// the lines of each path the same lines from the browser, in Verify's
// order.
func asBoth(lines ...string) []string {
	var out, browser []string
	last := ""
	for _, line := range lines {
		path, text, _ := strings.Cut(line, ": ")
		if path != last {
			out, browser = append(out, browser...), nil
			last = path
		}
		out = append(out, line)
		browser = append(browser, path+": browser: "+text)
	}
	return append(out, browser...)
}

func TestVerifyPassesAgainstTheRightSite(t *testing.T) {
	s := loadTestSite(t)
	origin, client, targets := serveTLS(t, newHandler(s, Options{}))
	r, err := Verify(context.Background(), s, VerifyOptions{URL: origin + "/", Client: client})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	probes := append(slices.Clone(privateProbes), malformedProbes...)
	if len(r.Problems) != 0 || r.Paths != len(testEntries()) || r.Probes != len(probes) {
		t.Fatalf("Verify = %d paths, %d probes, problems:\n%s", r.Paths, r.Probes, strings.Join(problemLines(r), "\n"))
	}

	got := targets()
	count := map[string]int{}
	for _, target := range got {
		count[target]++
	}
	for _, c := range verifyClients {
		for _, p := range s.Paths() {
			want := 1
			if s.files[p].gzipBody != nil {
				want = 2
			}
			if n := count[p+" "+c.userAgent]; n != want {
				t.Errorf("%s was fetched %d times as %q, want %d", p, n, c.userAgent, want)
			}
		}
		// The probes must arrive byte for byte, not decoded or cleaned.
		for _, p := range probes {
			if n := count[p+" "+c.userAgent]; n != 1 {
				t.Errorf("probe %s arrived %d times as %q; the targets were %q", p, n, c.userAgent, got)
			}
		}
	}
}

func TestVerifySkipsAProbeThatTheSiteServes(t *testing.T) {
	files := testFiles()
	files["case.json"] = `{"case":"NW-1"}`
	dir := t.TempDir()
	writeFiles(t, dir, files)
	if _, err := WriteManifest(dir, append(testEntries(), Entry{Path: "/cases/NW-1/live.json", File: "case.json", Type: "json"})); err != nil {
		t.Fatal(err)
	}
	s, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := verify(t, s, newHandler(s, Options{}))
	if len(r.Problems) != 0 || r.Probes != len(privateProbes)+len(malformedProbes)-1 {
		t.Errorf("Verify = %d probes, problems:\n%s", r.Probes, strings.Join(problemLines(r), "\n"))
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
	return newHandler(s, Options{})
}

func TestVerifyListsEachChangedFile(t *testing.T) {
	s := loadTestSite(t)
	live := []byte(testFiles()["live.html"])
	live[4] = 'L'
	r := verify(t, s, changedSite(t, map[string]string{
		"live.html":  string(live),
		"robots.txt": "User-agent: *\nDisallow: /\n",
	}))

	want := asBoth([]string{
		"/live: header ETag has another value, want \"\\\"" + s.files["/live"].sha256 + "\\\"\"",
		"/live: the body has SHA-256 " + hashOf(live)[:shortHash] + ", want " + s.files["/live"].sha256[:shortHash],
		"/live: gzip: header ETag has another value, want \"\\\"" + s.files["/live"].sha256 + "-gzip\\\"\"",
		"/live: gzip: the body has SHA-256 " + hashOf(live)[:shortHash] + ", want " + s.files["/live"].sha256[:shortHash],
		"/robots.txt: the body is longer than 24 bytes",
		"/robots.txt: header ETag has another value, want \"\\\"" + s.files["/robots.txt"].sha256 + "\\\"\"",
	}...)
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
	r := verify(t, s, dropHeader(newHandler(s, Options{}), "/live", "Content-Security-Policy"))
	want := asBoth(
		"/live: header Content-Security-Policy is missing",
		"/live: gzip: header Content-Security-Policy is missing",
	)
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	r = verify(t, s, dropHeader(newHandler(s, Options{}), "/v1/incidents", "X-Content-Type-Options"))
	want = asBoth("/v1/incidents: header X-Content-Type-Options is missing")
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyListsAPrivateRouteThatAnswers(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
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
	want := asBoth(
		"/sign-in: status 200, want 404",
		"/%2e%2e/%2e%2e/etc/passwd: status 200, want 404",
	)
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyListsAForeign404Body(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/assets/" {
			for _, kv := range securityHeaders {
				w.Header().Set(kv[0], kv[1])
			}
			w.Header().Set("Content-Type", fixedContentType)
			w.Header().Set("Cache-Control", fixedCacheControl)
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("<h1>owned</h1>"))
			return
		}
		site.ServeHTTP(w, r)
	}))
	want := asBoth("/assets/: the 404 body is not the server's fixed body")
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyChecksTheTypeAndCacheOfA404(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	for _, tt := range []struct {
		name, header, value string
		lines               []string
	}{
		{"an HTML 404", "Content-Type", "text/html; charset=utf-8",
			asBoth(`/sign-in: header Content-Type has another value, want "text/plain; charset=utf-8"`)},
		{"a cached 404", "Cache-Control", "public, max-age=86400",
			asBoth(`/sign-in: header Cache-Control has another value, want "no-store"`)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := verify(t, s, addHeader(site, onPath("/sign-in"), tt.header, tt.value))
			if got := problemLines(r); !slices.Equal(got, tt.lines) {
				t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.lines, "\n"))
			}
		})
	}
	t.Run("no cache policy", func(t *testing.T) {
		r := verify(t, s, dropHeader(site, "/sign-in", "Cache-Control"))
		want := asBoth("/sign-in: header Cache-Control is missing")
		if got := problemLines(r); !slices.Equal(got, want) {
			t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}

func TestVerifyDoesNotFollowARedirect(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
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
	want := asBoth(
		`/live: status 302, a redirect; want 200`,
		`/live: gzip: status 302, a redirect; want 200`,
	)
	if got := problemLines(r); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyAcceptsAProxyThatRefusesAPathTrick(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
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

func TestVerifyPrintsNoRemoteValue(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.RequestURI {
		case "/robots.txt":
			// net/http refuses this header line, and its error quotes it.
			w = headerSetter{w, "Referrer-Policy", "secret-1\x1b[2J"}
		case "/favicon.ico":
			w = headerSetter{w, "Referrer-Policy", "secret-2\u202e"}
		case "/live":
			http.Redirect(w, r, "https://replay.invalid/?token=secret-3", http.StatusFound)
			return
		case "/sign-in":
			w = headerSetter{w, "Set-Cookie", "session=secret-4"}
		case "/assets/":
			w = headerSetter{w, "Cache-Control", "max-age=1, secret-5"}
		case "/frames/":
			w.Header().Set("Link", "<https://replay.invalid/secret-6.js>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
		}
		site.ServeHTTP(w, r)
	}))
	lines := problemLines(r)
	for _, line := range lines {
		if strings.Contains(line, "secret-") || strings.ContainsAny(line, "\x1b\u202e") {
			t.Errorf("a problem holds a remote value: %q", line)
		}
	}
	for _, want := range []string{
		"/robots.txt: request failed: the answer is not valid HTTP, or the connection broke",
		`/favicon.ico: header Referrer-Policy has another value, want "no-referrer"`,
		"/live: status 302, a redirect; want 200",
		"/sign-in: header Set-Cookie is set, want none",
		`/assets/: header Cache-Control has another value, want "no-store"`,
		"/frames/: an informational answer 103 with the headers Link came before the final answer; want none",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("problems:\n%s\nwant the line %q", strings.Join(lines, "\n"), want)
		}
	}
}

func TestVerifyListsInformationalAnswers(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	early := func(n int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.RequestURI == "/robots.txt" || r.RequestURI == "/v1/incidents" {
				for range n {
					w.Header().Set("Link", "</assets/app.js>; rel=preload")
					w.WriteHeader(http.StatusEarlyHints)
				}
				w.Header().Del("Link")
			}
			site.ServeHTTP(w, r)
		})
	}
	hint := "an informational answer 103 with the headers Link came before the final answer; want none"
	if got, want := problemLines(verify(t, s, early(1))), asBoth("/robots.txt: "+hint, "/v1/incidents: "+hint); !slices.Equal(got, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	limit := "request failed: more than 4 informational answers, or more than 64 KiB of their headers"
	var got []string
	for _, line := range problemLines(verify(t, s, early(maxInformational+1))) {
		if !strings.HasSuffix(line, hint) {
			got = append(got, line)
		}
	}
	if want := asBoth("/robots.txt: "+limit, "/v1/incidents: "+limit); !slices.Equal(got, want) {
		t.Errorf("problems beside the hints:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyListsInformationalAnswersOverHTTP2(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	var mu sync.Mutex
	protos := map[int]int{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		protos[r.ProtoMajor]++
		mu.Unlock()
		if r.RequestURI == "/robots.txt" {
			for range maxInformational + 1 {
				w.Header().Set("Link", "</assets/app.js>; rel=preload")
				w.WriteHeader(http.StatusEarlyHints)
			}
			w.Header().Del("Link")
		}
		site.ServeHTTP(w, r)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	r, err := Verify(context.Background(), s, VerifyOptions{URL: srv.URL, Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	hint := "/robots.txt: an informational answer 103 with the headers Link came before the final answer; want none"
	limit := "/robots.txt: request failed: more than 4 informational answers, or more than 64 KiB of their headers"
	want := asBoth(hint, hint, hint, hint, limit)
	mu.Lock()
	defer mu.Unlock()
	if got := problemLines(r); !slices.Equal(got, want) || protos[1] != 0 || protos[2] == 0 {
		t.Errorf("requests by HTTP version %v; problems:\n%s\nwant:\n%s", protos, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyBoundsTheHeadersOfInformationalAnswers(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/robots.txt" {
			// Each answer stays under the bound for one answer.
			for range 3 {
				w.Header().Set("X-Padding", strings.Repeat("a", 30<<10))
				w.WriteHeader(http.StatusEarlyHints)
			}
			w.Header().Del("X-Padding")
		}
		site.ServeHTTP(w, r)
	}))
	lines := problemLines(r)
	want := asBoth(
		"/robots.txt: an informational answer 103 with the headers X-Padding came before the final answer; want none",
		"/robots.txt: an informational answer 103 with the headers X-Padding came before the final answer; want none",
		"/robots.txt: request failed: more than 4 informational answers, or more than 64 KiB of their headers",
	)
	if !slices.Equal(lines, want) {
		t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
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
