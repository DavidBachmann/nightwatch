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
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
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
	// maxResponseHeaderBytes bounds the headers of one answer. The
	// server's own headers are about 1 KiB.
	maxResponseHeaderBytes = 64 << 10
	// maxProblemText bounds one problem line.
	maxProblemText = 512
	// MaxProblems and maxProblemBytes bound the problems that Verify
	// keeps. A public site with more differences is wrong anyway, and the
	// first ones show how.
	MaxProblems     = 500
	maxProblemBytes = 128 << 10
)

// ErrProblemLimit means that Verify stopped at its bound of problems. The
// result holds the problems that it found until then.
var ErrProblemLimit = errors.New("too many differences")

// client is one of the two clients that Verify plays. A server that
// answers a browser otherwise than the check shows itself in the
// browser's lines.
type client struct {
	label, userAgent, accept, language string
}

var verifyClients = []client{
	{userAgent: "nightwatch-verify-site", accept: "*/*"},
	{
		label:     "browser: ",
		userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		accept:    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		language:  "en-US,en;q=0.9",
	},
}

// privateProbes are valid paths that the public site must answer with
// 404: Watchman's operator routes and sign-in, its own scripts and
// stylesheets, the pages and JSON that a site leaves out, the manifest and
// directory paths. Verify skips a probe that the manifest lists, such as
// the case of the replay.
var privateProbes = []string{
	"/v1/incidents", "/v1/incidents/NW-1", "/v1/cases/NW-1/evidence", "/v1/coverage", "/v1/watches",
	"/sign-in", "/sign-out", "/" + ManifestName,
	"/live.js", "/live.json/", "/cases/NW-1/live.json", "/cases/NW-2/live.json", "/protection.json",
	"/protection", "/coverage", "/cases/NW-1/acknowledgement",
	"/assets/nightwatch.css", "/assets/nightwatch.js", "/assets/case.js", "/assets/sign-in.css",
	"/assets/", "/frames/", "/replay/", "/replay/frames/",
}

// malformedProbes are path tricks that leave the site on a server that
// decodes or cleans paths. A proxy may refuse them with 400 before the
// server sees them; any other answer must be the server's 404.
var malformedProbes = []string{
	"/%2e%2e/%2e%2e/etc/passwd",
	"/..%2f..%2fetc%2fpasswd",
	"//etc/passwd",
	"/assets/..%2f" + ManifestName,
}

// activeHeaders change what a browser does with an answer: they set a
// cookie, navigate, preload, start a download, clear data, widen a
// service worker or send reports to another site. No answer of the server
// carries one, and no Access-Control header either. Location shows in the
// line of a redirect instead.
var activeHeaders = func() map[string]bool {
	m := map[string]bool{}
	for _, h := range []string{"Refresh", "Set-Cookie", "Set-Cookie2", "Link", "Content-Disposition", "Clear-Site-Data",
		"Location", "Service-Worker-Allowed", "Content-Security-Policy-Report-Only", "Report-To", "Reporting-Endpoints", "NEL"} {
		m[http.CanonicalHeaderKey(h)] = true
	}
	return m
}()

// VerifyOptions set up Verify.
type VerifyOptions struct {
	// URL is the public origin, such as https://name.sprites.app. It must
	// use https, and name no path, query or user.
	URL string
	// Client sends the requests. Nil means a client with no proxy, a
	// 30-second limit for each request and a 64 KiB bound on the headers
	// of an answer. Verify never follows a redirect, also with a given
	// client.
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
// path order, then in the order of the probes. Probes counts the probe
// paths that Verify sent.
type VerifyResult struct {
	Paths    int
	Probes   int
	Problems []Problem
}

type verifier struct {
	origin string
	client *http.Client
}

// Verify fetches every path of the local site from the public URL, once as
// itself and once as a common browser. It compares each body, plain and
// gzip, with the local file's SHA-256. On each answer it checks the
// status, the type, the caching headers and the security headers, and that
// no header changes what a browser does, such as Set-Cookie or Refresh. It
// then checks that each probe path answers 404 with the security headers
// and the server's 404 body. Only a malformed probe may get a proxy's 400
// instead.
//
// Verify returns an error when it cannot check, and ErrProblemLimit when
// it stops at its bound of problems. Every other difference goes into the
// result. It holds at most MaxProblems problems of at most 512 bytes each,
// and 128 KiB of them in all.
func Verify(ctx context.Context, s *Site, opts VerifyOptions) (VerifyResult, error) {
	origin, err := parseOrigin(opts.URL)
	if err != nil {
		return VerifyResult{}, err
	}
	hc := defaultClient()
	if opts.Client != nil {
		c := *opts.Client
		hc = &c
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	workers := opts.Workers
	if workers <= 0 {
		workers = defaultVerifyWorkers
	}
	v := &verifier{origin: origin, client: hc}

	var jobs []func(context.Context) []Problem
	for _, p := range s.Paths() {
		e := s.files[p]
		jobs = append(jobs, func(ctx context.Context) []Problem { return v.checkFile(ctx, e) })
	}
	probes := 0
	for _, p := range privateProbes {
		if s.files[p] == nil {
			probes++
			jobs = append(jobs, func(ctx context.Context) []Problem { return v.checkProbe(ctx, p, false) })
		}
	}
	for _, p := range malformedProbes {
		probes++
		jobs = append(jobs, func(ctx context.Context) []Problem { return v.checkProbe(ctx, p, true) })
	}

	run, stop := context.WithCancel(ctx)
	defer stop()
	kept := &problemBudget{stop: stop}
	results := make([][]Problem, len(jobs))
	next := make(chan int)
	var wg sync.WaitGroup
	for range min(workers, len(jobs)) {
		wg.Go(func() {
			for i := range next {
				// After the deadline or the bound, each job would only
				// add a line that says so.
				if run.Err() == nil {
					results[i] = kept.add(jobs[i](run))
				}
			}
		})
	}
	for i := range jobs {
		next <- i
	}
	close(next)
	wg.Wait()

	r := VerifyResult{Paths: s.Len(), Probes: probes}
	for _, ps := range results {
		r.Problems = append(r.Problems, ps...)
	}
	if err := ctx.Err(); err != nil {
		return r, fmt.Errorf("the check stopped before it finished: %w", err)
	}
	if kept.reached() {
		return r, fmt.Errorf("%w: the check stopped after %d", ErrProblemLimit, len(r.Problems))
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
			DialContext:            (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  20 * time.Second,
			MaxResponseHeaderBytes: maxResponseHeaderBytes,
			MaxIdleConnsPerHost:    defaultVerifyWorkers,
			ForceAttemptHTTP2:      true,
			DisableCompression:     true,
		},
	}
}

// problemBudget keeps problems within MaxProblems and maxProblemBytes. It
// cuts each text to maxProblemText first, and stops the check when it
// reaches a bound.
type problemBudget struct {
	mu    sync.Mutex
	count int
	bytes int
	full  bool
	stop  context.CancelFunc
}

func (b *problemBudget) add(ps []Problem) []Problem {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Problem
	for _, p := range ps {
		p.Text = clip(p.Text)
		n := len(p.Path) + len(p.Text)
		if b.full || b.count >= MaxProblems || b.bytes+n > maxProblemBytes {
			b.full = true
			b.stop()
			break
		}
		b.count++
		b.bytes += n
		out = append(out, p)
	}
	return out
}

func (b *problemBudget) reached() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.full
}

var errTooLong = errors.New("too long")

// fetch sends one GET for rawPath as c and reads at most limit bytes of
// the body.
func (v *verifier) fetch(ctx context.Context, c client, rawPath, acceptEncoding string, limit int64) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.origin+rawPath, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept-Encoding", acceptEncoding)
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", c.accept)
	if c.language != "" {
		req.Header.Set("Accept-Language", c.language)
	}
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

// checkFile fetches one path as each client, plain and, when the server
// keeps a gzip copy, with gzip.
func (v *verifier) checkFile(ctx context.Context, e *entry) []Problem {
	var out []Problem
	for _, c := range verifyClients {
		for _, t := range v.checkCopy(ctx, c, e, false) {
			out = append(out, Problem{Path: e.path, Text: c.label + t})
		}
		if e.gzipBody == nil {
			continue
		}
		for _, t := range v.checkCopy(ctx, c, e, true) {
			out = append(out, Problem{Path: e.path, Text: c.label + "gzip: " + t})
		}
	}
	return out
}

// checkCopy fetches one representation of a file, plain or gzip, and
// compares its status, headers and body with the local file.
func (v *verifier) checkCopy(ctx context.Context, c client, e *entry, gz bool) []string {
	vary := ""
	if e.gzipBody != nil {
		vary = "Accept-Encoding"
	}
	accept, limit, etag, encoding := "identity", int64(len(e.body)), e.etag, ""
	if gz {
		accept, limit, etag, encoding = "gzip", gzipLimit(len(e.body)), e.gzipETag, "gzip"
	}
	var out []string
	resp, body, err := v.fetch(ctx, c, e.path, accept, limit)
	switch {
	case errors.Is(err, errTooLong):
		if resp.StatusCode == http.StatusOK {
			out = append(out, fmt.Sprintf("the body is longer than %d bytes", limit))
		}
	case err != nil:
		out = append(out, "request failed: "+err.Error())
	}
	if resp == nil {
		return out
	}
	out = append(out, responseProblems(resp, http.StatusOK)...)
	if resp.StatusCode != http.StatusOK {
		return out
	}
	out = append(out, headerProblems(resp, [][2]string{
		{"Content-Type", e.contentType},
		{"Cache-Control", e.cacheControl},
		{"ETag", etag},
		{"Content-Encoding", encoding},
		{"Vary", vary},
	})...)
	if err != nil || resp.Header.Get("Content-Encoding") != encoding {
		return out
	}
	if gz {
		plain, err := gunzip(body, int64(len(e.body)))
		switch {
		case errors.Is(err, errTooLong):
			return append(out, fmt.Sprintf("the body unpacks to more than %d bytes", len(e.body)))
		case err != nil:
			return append(out, "the body does not unpack: "+err.Error())
		}
		body = plain
	}
	if got := hashOf(body); got != e.sha256 {
		out = append(out, fmt.Sprintf("the body has SHA-256 %s, want %s", got[:shortHash], e.sha256[:shortHash]))
	}
	return out
}

// gzipLimit bounds the gzip body of a file of n bytes. An encoder that
// cannot compress the data stores it with a few bytes for each block, so
// any sane gzip copy fits.
func gzipLimit(n int) int64 { return int64(n) + int64(n)/8 + 1024 }

// checkProbe fetches a path that the site does not serve, as each client.
func (v *verifier) checkProbe(ctx context.Context, p string, malformed bool) []Problem {
	var out []Problem
	for _, c := range verifyClients {
		add := func(t string) { out = append(out, Problem{Path: p, Text: c.label + t}) }
		resp, body, err := v.fetch(ctx, c, p, "identity", maxProbeBody)
		switch {
		case resp == nil:
			add("request failed: " + err.Error())
			continue
		case malformed && resp.StatusCode == http.StatusBadRequest:
			continue
		}
		for _, t := range responseProblems(resp, http.StatusNotFound) {
			add(t)
		}
		if resp.StatusCode == http.StatusNotFound && (err != nil || string(body) != notFoundBody) {
			add("the 404 body is not the server's fixed body")
		}
	}
	return out
}

// responseProblems checks the status, the security headers, which every
// answer of the server carries, and the headers that no answer carries.
func responseProblems(resp *http.Response, want int) []string {
	var out []string
	redirect := resp.StatusCode >= 300 && resp.StatusCode < 400
	switch {
	case redirect:
		out = append(out, fmt.Sprintf("status %d, a redirect to %s; want %d", resp.StatusCode, shown(resp.Header.Get("Location")), want))
	case resp.StatusCode != want:
		out = append(out, fmt.Sprintf("status %d, want %d", resp.StatusCode, want))
	}
	out = append(out, headerProblems(resp, securityHeaders)...)
	var names []string
	for name := range resp.Header {
		if (activeHeaders[name] || strings.HasPrefix(name, "Access-Control-")) && !(redirect && name == "Location") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		out = append(out, fmt.Sprintf("header %s is %s, want none", name, shown(strings.Join(resp.Header.Values(name), ", "))))
	}
	return out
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

// clip replaces each character that a terminal does not print with '?',
// then cuts the text to maxProblemText bytes. net/http errors can quote
// the remote answer.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	if len(s) <= maxProblemText {
		return s
	}
	n := maxProblemText - len("...")
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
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
