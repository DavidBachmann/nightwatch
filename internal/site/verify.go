package site

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	defaultVerifyWorkers = 4
	// maxProbeBody bounds the body of a probe answer. The server's 404
	// body is 10 bytes.
	maxProbeBody = 64 << 10
	// shortHash is how many hex digits of a SHA-256 a problem shows.
	shortHash = 16
	// maxShownValue bounds a header value that a problem quotes.
	maxShownValue = 160
)

// probePaths must answer 404 on the public site. They are Watchman's
// private routes, the manifest and directory paths. They also include path
// tricks that leave the site on a server that decodes or cleans paths.
// Verify sends each one byte for byte.
var probePaths = []string{
	"/v1/incidents",
	"/v1/cases/NW-1/evidence",
	"/sign-in",
	"/" + ManifestName,
	"/assets/",
	"/frames/",
	"/%2e%2e/%2e%2e/etc/passwd",
	"/..%2f..%2fetc%2fpasswd",
	"//etc/passwd",
	"/assets/..%2f" + ManifestName,
}

// VerifyOptions set up Verify.
type VerifyOptions struct {
	// URL is the public origin, such as https://name.sprites.app. It must
	// use https, and name no path, query or user.
	URL string
	// Client sends the requests. Nil means a client with no proxy and a
	// 30-second limit for each request. Verify never follows a redirect,
	// also with a given client.
	Client *http.Client
	// Workers is how many requests run at once. Zero means 4.
	Workers int
}

// Problem is one difference between the public site and the local site.
type Problem struct {
	Path string
	Text string
}

func (p Problem) String() string { return p.Path + ": " + p.Text }

// VerifyResult says what Verify checked and what differs. Problems come in
// path order, then in the order of probePaths.
type VerifyResult struct {
	Paths    int
	Probes   int
	Problems []Problem
}

type verifier struct {
	origin string
	client *http.Client
}

// Verify fetches every path of the local site from the public URL. It
// compares each body, plain and gzip, with the local file's SHA-256. It
// checks the status, the type, the caching headers and the security
// headers. It then checks that each probe path answers 404 with the
// security headers and the server's 404 body. A proxy's 400 also passes
// for a probe, because nothing is served. Verify returns an error only
// when it cannot check; differences go into the result.
func Verify(ctx context.Context, s *Site, opts VerifyOptions) (VerifyResult, error) {
	origin, err := parseOrigin(opts.URL)
	if err != nil {
		return VerifyResult{}, err
	}
	client := defaultClient()
	if opts.Client != nil {
		c := *opts.Client
		client = &c
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultVerifyWorkers
	}
	v := &verifier{origin: origin, client: client}

	var jobs []func(context.Context) []Problem
	for _, p := range s.Paths() {
		e := s.files[p]
		jobs = append(jobs, func(ctx context.Context) []Problem { return v.checkFile(ctx, e) })
	}
	for _, p := range probePaths {
		jobs = append(jobs, func(ctx context.Context) []Problem { return v.checkProbe(ctx, p) })
	}

	results := make([][]Problem, len(jobs))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(jobs)) {
		wg.Go(func() {
			for i := range next {
				// After the deadline, each job would only add a line
				// that says so.
				if ctx.Err() == nil {
					results[i] = jobs[i](ctx)
				}
			}
		})
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()

	r := VerifyResult{Paths: s.Len(), Probes: len(probePaths)}
	for _, ps := range results {
		r.Problems = append(r.Problems, ps...)
	}
	if err := ctx.Err(); err != nil {
		return r, fmt.Errorf("the check stopped before it finished: %w", err)
	}
	return r, nil
}

func parseOrigin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("URL %q: %w", raw, err)
	}
	if u.Scheme != "https" {
		return "", fmt.Errorf("URL %q must use https", raw)
	}
	if u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("URL %q must be an origin such as https://name.sprites.app, with no path, query or user", raw)
	}
	return "https://" + u.Host, nil
}

func defaultClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			// Proxy stays nil: the check talks to the site directly.
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConnsPerHost:   defaultVerifyWorkers,
			ForceAttemptHTTP2:     true,
			DisableCompression:    true,
		},
	}
}

var errTooLong = errors.New("too long")

// fetch sends one GET for rawPath and reads at most limit bytes of the
// body.
func (v *verifier) fetch(ctx context.Context, rawPath, acceptEncoding string, limit int64) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.origin+rawPath, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept-Encoding", acceptEncoding)
	req.Header.Set("User-Agent", "nightwatch-verify-site")
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return resp, nil, err
	}
	if int64(len(body)) > limit {
		return resp, nil, errTooLong
	}
	return resp, body, nil
}

func (v *verifier) checkFile(ctx context.Context, e *entry) []Problem {
	var out []Problem
	add := func(format string, args ...any) {
		out = append(out, Problem{Path: e.path, Text: fmt.Sprintf(format, args...)})
	}

	resp, body, err := v.fetch(ctx, e.path, "identity", int64(len(e.body)))
	switch {
	case errors.Is(err, errTooLong):
		if resp.StatusCode == http.StatusOK {
			add("the body is longer than %d bytes", len(e.body))
		}
	case err != nil:
		add("request failed: %s", errText(err))
	}
	if resp != nil {
		for _, t := range responseProblems(resp, http.StatusOK) {
			add("%s", t)
		}
		if resp.StatusCode == http.StatusOK {
			for _, t := range headerProblems(resp, [][2]string{
				{"Content-Type", e.contentType},
				{"Cache-Control", e.cacheControl},
				{"ETag", e.etag},
				{"Content-Encoding", ""},
			}) {
				add("%s", t)
			}
			if err == nil {
				if got := hashOf(body); got != e.sha256 {
					add("the body has SHA-256 %s, want %s", got[:shortHash], e.sha256[:shortHash])
				}
			}
		}
	}
	if e.gzipBody == nil {
		return out
	}

	resp, body, err = v.fetch(ctx, e.path, "gzip", MaxFileBytes)
	switch {
	case errors.Is(err, errTooLong):
		if resp.StatusCode == http.StatusOK {
			add("gzip: the body is longer than %d bytes", MaxFileBytes)
		}
	case err != nil:
		add("gzip request failed: %s", errText(err))
	}
	if resp == nil {
		return out
	}
	for _, t := range responseProblems(resp, http.StatusOK) {
		add("gzip: %s", t)
	}
	if resp.StatusCode != http.StatusOK {
		return out
	}
	for _, t := range headerProblems(resp, [][2]string{
		{"Content-Type", e.contentType},
		{"Content-Encoding", "gzip"},
		{"ETag", e.gzipETag},
		{"Vary", "Accept-Encoding"},
	}) {
		add("gzip: %s", t)
	}
	if err != nil || resp.Header.Get("Content-Encoding") != "gzip" {
		return out
	}
	plain, err := gunzip(body, int64(len(e.body)))
	switch {
	case errors.Is(err, errTooLong):
		add("gzip: the body unpacks to more than %d bytes", len(e.body))
	case err != nil:
		add("gzip: the body does not unpack: %s", errText(err))
	default:
		if got := hashOf(plain); got != e.sha256 {
			add("gzip: the body has SHA-256 %s, want %s", got[:shortHash], e.sha256[:shortHash])
		}
	}
	return out
}

func (v *verifier) checkProbe(ctx context.Context, p string) []Problem {
	var out []Problem
	add := func(format string, args ...any) {
		out = append(out, Problem{Path: p, Text: fmt.Sprintf(format, args...)})
	}
	resp, body, err := v.fetch(ctx, p, "identity", maxProbeBody)
	switch {
	case resp == nil:
		add("request failed: %s", errText(err))
		return out
	case resp.StatusCode == http.StatusBadRequest:
		return nil
	}
	for _, t := range responseProblems(resp, http.StatusNotFound) {
		add("%s", t)
	}
	if resp.StatusCode == http.StatusNotFound && string(body) != notFoundBody {
		add("the 404 body is not the server's fixed body")
	}
	return out
}

// responseProblems checks the status and the security headers, which
// every answer of the server carries.
func responseProblems(resp *http.Response, want int) []string {
	var out []string
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		out = append(out, fmt.Sprintf("status %d, a redirect to %s; want %d", resp.StatusCode, shown(resp.Header.Get("Location")), want))
	case resp.StatusCode != want:
		out = append(out, fmt.Sprintf("status %d, want %d", resp.StatusCode, want))
	}
	return append(out, headerProblems(resp, securityHeaders)...)
}

// headerProblems compares each header with its exact value. An empty
// value means that the header must be absent.
func headerProblems(resp *http.Response, want [][2]string) []string {
	var out []string
	for _, kv := range want {
		got := resp.Header.Values(kv[0])
		switch {
		case kv[1] == "" && len(got) > 0:
			out = append(out, fmt.Sprintf("header %s is %s, want none", kv[0], shown(strings.Join(got, ", "))))
		case kv[1] == "":
		case len(got) == 0:
			out = append(out, fmt.Sprintf("header %s is missing", kv[0]))
		case len(got) > 1 || got[0] != kv[1]:
			out = append(out, fmt.Sprintf("header %s is %s, want %q", kv[0], shown(strings.Join(got, ", ")), kv[1]))
		}
	}
	return out
}

// shown quotes a value from the remote site, so a hostile answer cannot
// put control characters into the owner's terminal.
func shown(s string) string {
	if len(s) > maxShownValue {
		return fmt.Sprintf("%q...", s[:maxShownValue])
	}
	return fmt.Sprintf("%q", s)
}

// errText returns an error's text with each character that a terminal
// does not print replaced by '?'. net/http errors can quote the remote
// answer.
func errText(err error) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, err.Error())
}

func gunzip(data []byte, limit int64) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(zr, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(out)) > limit {
		return nil, errTooLong
	}
	return out, nil
}

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
