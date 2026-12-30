package site

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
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
	// maxResponseHeaderBytes bounds the headers of one answer. The
	// server's own headers are about 1 KiB.
	maxResponseHeaderBytes = 64 << 10
	// maxInformational bounds the 1xx answers before one final answer,
	// and maxResponseHeaderBytes bounds their headers in all. With a
	// Got1xxResponse hook, net/http leaves both bounds to the caller.
	maxInformational = 4
	// maxProblemText bounds one problem line.
	maxProblemText = 512
	// MaxProblems and maxProblemBytes bound the problems that Verify
	// keeps. A public site with more differences is wrong anyway, and the
	// first ones show how.
	MaxProblems     = 500
	maxProblemBytes = 128 << 10
)

// The server's fixed answers, such as its 404, carry this type and this
// cache policy.
const (
	fixedContentType  = "text/plain; charset=utf-8"
	fixedCacheControl = "no-store"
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
// 404: the detector's operator routes and sign-in, its own scripts and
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
// no header changes what a browser does, such as Set-Cookie or Refresh. An
// informational 1xx answer before the final answer is a problem too. It
// then checks that each probe path answers 404 with the security headers,
// the server's type, cache policy and 404 body. Only a malformed probe may
// get a proxy's 400 instead, and that 400 must still set no such header
// and fit its bound.
//
// A problem names headers and kinds of failure, never a value from the
// remote site, so a hostile answer cannot put a cookie, a redirect
// destination or other text of its choice into the owner's output.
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

var (
	errTooLong       = errors.New("too long")
	errInformational = errors.New("too many informational answers")
)

// answer is what one GET got: the informational answers, then the final
// answer and its body.
type answer struct {
	early []string
	resp  *http.Response
	body  []byte
}

// fetch sends one GET for rawPath as c and reads at most limit bytes of
// the body.
func (v *verifier) fetch(ctx context.Context, c client, rawPath, acceptEncoding string, limit int64) (answer, error) {
	in := &informational{}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got1xxResponse: in.got})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.origin+rawPath, nil)
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Accept-Encoding", acceptEncoding)
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", c.accept)
	if c.language != "" {
		req.Header.Set("Accept-Language", c.language)
	}
	resp, err := v.client.Do(req)
	early, over := in.result()
	a := answer{early: early, resp: resp}
	if err != nil && over {
		// HTTP/2 turns the hook's error into a protocol error.
		return a, errInformational
	}
	if err != nil {
		return a, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return a, err
	}
	if int64(len(body)) > limit {
		return a, errTooLong
	}
	a.body = body
	return a, nil
}

// informational keeps a problem for each 1xx answer of one request. The
// server sends none, and a 103 Early Hints answer can make a browser
// preload what its Link header names.
type informational struct {
	mu    sync.Mutex
	count int
	bytes int
	lines []string
	over  bool
}

// got stops the request with errInformational beyond maxInformational
// answers or maxResponseHeaderBytes of their headers.
func (in *informational) got(code int, h textproto.MIMEHeader) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.count++
	for name, values := range h {
		for _, v := range values {
			in.bytes += len(name) + len(v)
		}
	}
	if in.count > maxInformational || in.bytes > maxResponseHeaderBytes {
		in.over = true
		return errInformational
	}
	names := slices.Sorted(maps.Keys(h))
	line := fmt.Sprintf("an informational answer %d came before the final answer; want none", code)
	if len(names) > 0 {
		line = fmt.Sprintf("an informational answer %d with the headers %s came before the final answer; want none", code, strings.Join(names, ", "))
	}
	in.lines = append(in.lines, line)
	return nil
}

// result returns a problem for each informational answer, and whether got
// stopped the request.
func (in *informational) result() ([]string, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	return slices.Clone(in.lines), in.over
}

// failure names the kind of a failed request. net/http errors can quote
// the remote answer, so the text comes from a fixed set.
func failure(err error) string {
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	var alert tls.AlertError
	var netErr net.Error
	var opErr *net.OpError
	// net/http has no error value for a header bound; both texts are
	// fixed and quote nothing of the answer.
	msg := err.Error()
	switch {
	case errors.Is(err, errInformational):
		return fmt.Sprintf("more than %d informational answers, or more than %d KiB of their headers", maxInformational, maxResponseHeaderBytes>>10)
	case errors.Is(err, context.Canceled):
		return "the check stopped the request"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "the request timed out"
	case errors.As(err, &dnsErr):
		return "the host name does not resolve"
	case errors.As(err, &certErr):
		return "the TLS certificate does not verify"
	case errors.As(err, &recordErr), errors.As(err, &alert):
		return "the TLS handshake failed"
	case strings.Contains(msg, "server response headers exceeded"), strings.Contains(msg, "header list too large"):
		return "the response headers exceeded the bound"
	case errors.As(err, &opErr) && opErr.Op == "dial":
		return "the connection failed"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the connection closed before the answer ended"
	}
	return "the answer is not valid HTTP, or the connection broke"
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
	a, err := v.fetch(ctx, c, e.path, accept, limit)
	out := a.early
	resp, body := a.resp, a.body
	switch {
	case resp == nil:
		return append(out, "request failed: "+failure(err))
	case errors.Is(err, errTooLong):
		if resp.StatusCode == http.StatusOK {
			out = append(out, fmt.Sprintf("the body is longer than %d bytes", limit))
		}
	case err != nil:
		out = append(out, "reading the body failed: "+failure(err))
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
			return append(out, "the body is not valid gzip")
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
		add := func(ts ...string) {
			for _, t := range ts {
				out = append(out, Problem{Path: p, Text: c.label + t})
			}
		}
		a, err := v.fetch(ctx, c, p, "identity", maxProbeBody)
		add(a.early...)
		resp := a.resp
		switch {
		case resp == nil:
			add("request failed: " + failure(err))
		case malformed && resp.StatusCode == http.StatusBadRequest:
			// A proxy's 400 carries none of the server's headers, but it
			// still must not change what a browser does.
			add(activeHeaderProblems(resp)...)
			add(bodyProblems(err, "400")...)
		default:
			add(responseProblems(resp, http.StatusNotFound)...)
			if resp.StatusCode != http.StatusNotFound {
				continue
			}
			add(headerProblems(resp, [][2]string{{"Content-Type", fixedContentType}, {"Cache-Control", fixedCacheControl}})...)
			if bp := bodyProblems(err, "404"); len(bp) > 0 {
				add(bp...)
			} else if string(a.body) != notFoundBody {
				add("the 404 body is not the server's fixed body")
			}
		}
	}
	return out
}

// bodyProblems names a probe body that did not fit maxProbeBody or did
// not arrive whole.
func bodyProblems(err error, status string) []string {
	switch {
	case errors.Is(err, errTooLong):
		return []string{fmt.Sprintf("the %s body is longer than %d bytes", status, maxProbeBody)}
	case err != nil:
		return []string{"reading the body failed: " + failure(err)}
	}
	return nil
}

// responseProblems checks the status, the security headers, which every
// answer of the server carries, and the headers that no answer carries.
func responseProblems(resp *http.Response, want int) []string {
	var out []string
	switch {
	case isRedirect(resp.StatusCode):
		out = append(out, fmt.Sprintf("status %d, a redirect; want %d", resp.StatusCode, want))
	case resp.StatusCode != want:
		out = append(out, fmt.Sprintf("status %d, want %d", resp.StatusCode, want))
	}
	out = append(out, headerProblems(resp, securityHeaders)...)
	return append(out, activeHeaderProblems(resp)...)
}

func isRedirect(status int) bool { return status >= 300 && status < 400 }

// activeHeaderProblems names each header that changes what a browser does.
// A redirect fails on its status, so its Location is no second problem.
func activeHeaderProblems(resp *http.Response) []string {
	var names []string
	for name := range resp.Header {
		if (activeHeaders[name] || strings.HasPrefix(name, "Access-Control-")) && !(isRedirect(resp.StatusCode) && name == "Location") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = fmt.Sprintf("header %s is set, want none", name)
	}
	return out
}

// headerProblems compares each header with its exact value. An empty
// value means that the header must be absent. A problem quotes only the
// expected value, which comes from the local site.
func headerProblems(resp *http.Response, want [][2]string) []string {
	var out []string
	for _, kv := range want {
		got := resp.Header.Values(kv[0])
		switch {
		case kv[1] == "" && len(got) > 0:
			out = append(out, fmt.Sprintf("header %s is set, want none", kv[0]))
		case kv[1] == "":
		case len(got) == 0:
			out = append(out, fmt.Sprintf("header %s is missing", kv[0]))
		case len(got) > 1:
			out = append(out, fmt.Sprintf("header %s appears %d times, want once with %q", kv[0], len(got), kv[1]))
		case got[0] != kv[1]:
			out = append(out, fmt.Sprintf("header %s has another value, want %q", kv[0], kv[1]))
		}
	}
	return out
}

// clip replaces each character that a terminal does not print with '?',
// then cuts the text to maxProblemText bytes. A problem can still name a
// header that the remote site chose.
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
