package site

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// addHeader sets one more response header where match says so.
func addHeader(h http.Handler, match func(*http.Request) bool, header, value string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if match(r) {
			w = headerSetter{w, header, value}
		}
		h.ServeHTTP(w, r)
	})
}

func onPath(p string) func(*http.Request) bool {
	return func(r *http.Request) bool { return r.RequestURI == p }
}

func TestVerifyListsHeadersThatChangeTheBrowser(t *testing.T) {
	s := loadTestSite(t)
	gzipOnly := func(r *http.Request) bool {
		return r.RequestURI == "/live" && r.Header.Get("Accept-Encoding") == "gzip"
	}
	frame := "/frames/000012.json"
	for _, tt := range []struct {
		name  string
		h     http.Handler
		lines []string
	}{
		{"a cookie", addHeader(newHandler(s, Options{}), onPath("/robots.txt"), "Set-Cookie", "visitor=1"),
			asBoth(`/robots.txt: header Set-Cookie is set, want none`)},
		{"a refresh", addHeader(newHandler(s, Options{}), onPath("/robots.txt"), "Refresh", "0; url=https://replay.invalid/"),
			asBoth(`/robots.txt: header Refresh is set, want none`)},
		{"a download on the gzip copy", addHeader(newHandler(s, Options{}), gzipOnly, "Content-Disposition", "attachment"),
			asBoth(`/live: gzip: header Content-Disposition is set, want none`)},
		{"a location on a 200", addHeader(newHandler(s, Options{}), onPath("/robots.txt"), "Location", "https://replay.invalid/"),
			asBoth(`/robots.txt: header Location is set, want none`)},
		{"an open frame", addHeader(newHandler(s, Options{}), onPath(frame), "Access-Control-Allow-Origin", "*"),
			asBoth(frame+`: header Access-Control-Allow-Origin is set, want none`, frame+`: gzip: header Access-Control-Allow-Origin is set, want none`)},
		{"a link on a 404", addHeader(newHandler(s, Options{}), onPath("/sign-in"), "Link", "</evil.js>; rel=preload"),
			asBoth(`/sign-in: header Link is set, want none`)},
		{"cleared data on a probe", addHeader(newHandler(s, Options{}), onPath("/v1/incidents"), "Clear-Site-Data", `"*"`),
			asBoth(`/v1/incidents: header Clear-Site-Data is set, want none`)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := problemLines(verify(t, s, tt.h)); !slices.Equal(got, tt.lines) {
				t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.lines, "\n"))
			}
		})
	}
}

func TestVerifyChecksTheCachingHeadersOfBothCopies(t *testing.T) {
	s := loadTestSite(t)
	plainOnly := func(r *http.Request) bool {
		return r.RequestURI == "/live" && r.Header.Get("Accept-Encoding") != "gzip"
	}
	gzipOnly := func(r *http.Request) bool {
		return r.RequestURI == "/live" && r.Header.Get("Accept-Encoding") == "gzip"
	}
	for _, tt := range []struct {
		name  string
		h     http.Handler
		lines []string
	}{
		{"Cache-Control on the gzip copy", addHeader(newHandler(s, Options{}), gzipOnly, "Cache-Control", "public, max-age=86400"),
			asBoth(`/live: gzip: header Cache-Control has another value, want "no-cache"`)},
		{"Vary on the plain copy", addHeader(newHandler(s, Options{}), plainOnly, "Vary", "User-Agent"),
			asBoth(`/live: header Vary has another value, want "Accept-Encoding"`)},
		{"Vary on a file without gzip", addHeader(newHandler(s, Options{}), onPath("/favicon.ico"), "Vary", "Cookie"),
			asBoth(`/favicon.ico: header Vary is set, want none`)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := problemLines(verify(t, s, tt.h)); !slices.Equal(got, tt.lines) {
				t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.lines, "\n"))
			}
		})
	}
}

func TestVerifyAcceptsA400OnlyForAMalformedPath(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/v1/incidents" || r.RequestURI == "//etc/passwd" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		site.ServeHTTP(w, r)
	}))
	var got []string
	for _, line := range problemLines(r) {
		if strings.Contains(line, "status") {
			got = append(got, line)
		}
	}
	want := asBoth("/v1/incidents: status 400, want 404")
	if !slices.Equal(got, want) {
		t.Errorf("status lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestVerifyChecksAProxy400ForAMalformedPath(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	refuse := func(header, value string, body []byte) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.RequestURI != "//etc/passwd" {
				site.ServeHTTP(w, r)
				return
			}
			if header != "" {
				w.Header().Set(header, value)
			}
			w.WriteHeader(http.StatusBadRequest)
			w.Write(body)
		})
	}
	for _, tt := range []struct {
		name  string
		h     http.Handler
		lines []string
	}{
		{"a cookie", refuse("Set-Cookie", "proxy=1", []byte("bad request\n")),
			asBoth("//etc/passwd: header Set-Cookie is set, want none")},
		{"a refresh", refuse("Refresh", "0; url=https://replay.invalid/", []byte("bad request\n")),
			asBoth("//etc/passwd: header Refresh is set, want none")},
		{"a long body", refuse("", "", bytes.Repeat([]byte("a"), maxProbeBody+1)),
			asBoth("//etc/passwd: the 400 body is longer than 65536 bytes")},
		{"a plain refusal", refuse("", "", []byte("bad request\n")), nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := problemLines(verify(t, s, tt.h)); !slices.Equal(got, tt.lines) {
				t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.lines, "\n"))
			}
		})
	}
}

func TestVerifyFindsAnswersOnlyForABrowser(t *testing.T) {
	s := loadTestSite(t)
	other := changedSite(t, map[string]string{"index.html": "<p>defaced</p>\n"})
	site := newHandler(s, Options{})
	r := verify(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.UserAgent(), "Mozilla/") {
			other.ServeHTTP(w, r)
			return
		}
		site.ServeHTTP(w, r)
	}))
	lines := problemLines(r)
	if len(lines) == 0 {
		t.Fatal("Verify found nothing")
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "/: browser: ") {
			t.Errorf("line %q, want only browser lines for /", line)
		}
	}
}

func TestVerifyStopsAtItsBoundOfProblems(t *testing.T) {
	s := loadTestSite(t)
	// Every answer is a bare 200, so each one gives several problems.
	origin, client, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("x"))
	}))
	r, err := Verify(context.Background(), s, VerifyOptions{URL: origin, Client: client})
	if len(r.Problems) != MaxProblems || !errors.Is(err, ErrProblemLimit) {
		t.Errorf("Verify = %d problems, %v; want %d and the bound", len(r.Problems), err, MaxProblems)
	}
}

func TestTheProblemBudgetBoundsEachLineAndTheTotal(t *testing.T) {
	stopped := false
	b := &problemBudget{stop: func() { stopped = true }}
	long := strings.Repeat("é", 2000) + "\x1b[2J"
	var kept []Problem
	for range 1000 {
		kept = append(kept, b.add([]Problem{{Path: "/live", Text: long}})...)
	}
	total := 0
	for _, p := range kept {
		if len(p.Text) > maxProblemText || !utf8.ValidString(p.Text) || strings.ContainsRune(p.Text, '\x1b') {
			t.Fatalf("a kept line has %d bytes: %q...", len(p.Text), p.Text[:40])
		}
		total += len(p.Path) + len(p.Text)
	}
	if total > maxProblemBytes || len(kept) == 0 || !stopped || !b.reached() {
		t.Errorf("kept %d lines of %d bytes in all, stopped %v; want at most %d bytes and a stop", len(kept), total, stopped, maxProblemBytes)
	}
}

func TestVerifyBoundsTheHeadersOfAnAnswer(t *testing.T) {
	s := loadTestSite(t)
	site := newHandler(s, Options{})
	origin, testClient, _ := serveTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/robots.txt" {
			w.Header().Set("X-Padding", strings.Repeat("a", 100<<10))
		}
		site.ServeHTTP(w, r)
	}))
	// The default client, with the test server's certificate.
	c := defaultClient()
	c.Transport.(*http.Transport).TLSClientConfig = testClient.Transport.(*http.Transport).TLSClientConfig
	r, err := Verify(context.Background(), s, VerifyOptions{URL: origin, Client: c})
	if err != nil {
		t.Fatal(err)
	}
	lines := problemLines(r)
	if len(lines) != 2 || !strings.Contains(lines[0], "headers exceeded") {
		t.Errorf("problems:\n%s\nwant a refused answer for /robots.txt from each client", strings.Join(lines, "\n"))
	}
}
