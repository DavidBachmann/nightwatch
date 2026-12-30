package site

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
)

// Defaults of the server's limits.
const (
	// DefaultMaxConcurrent caps the requests in progress. One visit loads
	// a few files at a time, so 64 serves many visitors at once. The cap
	// also bounds the goroutines and buffers that a flood can hold.
	DefaultMaxConcurrent = 64
	// DefaultBytesPerSecond caps the response bytes of all requests
	// together, about 67 Mbit/s. A flood then cannot use the Sprite's
	// whole network, and the bandwidth bill has a known peak.
	DefaultBytesPerSecond = 8 << 20
	// DefaultMaxConns caps the open connections. Each one holds a
	// goroutine and its buffers, also while it is idle or waits for the
	// bandwidth cap. A new connection waits in the kernel's queue until
	// an open one closes.
	DefaultMaxConns = 256
)

const (
	healthPath = "/healthz"

	readHeaderTimeout = 5 * time.Second
	// No route reads a request body, so the whole request must arrive
	// soon after its headers.
	readTimeout = 10 * time.Second
	// writeTimeout bounds how long a slow reader holds a slot. A 16 MiB
	// file then needs about 280 KiB/s; site files are far smaller.
	writeTimeout   = 60 * time.Second
	idleTimeout    = 60 * time.Second
	maxHeaderBytes = 16 << 10
	// shutdownTimeout stays below the Sprite's default stop grace of 10
	// seconds.
	shutdownTimeout = 5 * time.Second

	// writeChunk is the unit of the bandwidth cap. With every request
	// waiting for one chunk at most, no request waits for long.
	writeChunk    = 32 << 10
	maxLoggedPath = 256
	// maxLogLines caps the request lines of one second, so a flood cannot
	// fill the Sprite's log or slow every answer down with log writes.
	maxLogLines = 50

	notFoundBody   = "not found\n"
	methodBody     = "method not allowed\n"
	badRequestBody = "bad request\n"
	busyBody       = "busy, try again soon\n"
	healthBody     = "ok\n"
	allowedMethods = "GET, HEAD"
)

// securityHeaders go on every answer of the server, also 404, 405 and 503.
// Verify expects exactly these values. The site runs only its own scripts
// and styles, sends nothing to other sites and cannot sit in a frame.
var securityHeaders = [][2]string{
	{"Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"},
	{"X-Content-Type-Options", "nosniff"},
	{"Referrer-Policy", "no-referrer"},
	{"Cross-Origin-Opener-Policy", "same-origin"},
	{"Cross-Origin-Resource-Policy", "same-origin"},
	{"Permissions-Policy", "accelerometer=(), autoplay=(), camera=(), display-capture=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()"},
}

// headerCost is what the bandwidth cap counts for the headers of one
// answer: the security headers, and 256 bytes for the status line and the
// other headers.
var headerCost = func() int {
	n := 256
	for _, kv := range securityHeaders {
		n += len(kv[0]) + len(kv[1]) + len(": \r\n")
	}
	return n
}()

// Clock gives the server the time for its log lines and the bandwidth cap.
type Clock interface{ Now() time.Time }

// Options set up the server. The zero value uses the defaults.
type Options struct {
	// Log gets one line for each request, at most 50 lines a second. Nil
	// discards the lines.
	Log *slog.Logger
	// MaxConcurrent caps the requests in progress; a request beyond it
	// gets 503. Zero means DefaultMaxConcurrent.
	MaxConcurrent int
	// BytesPerSecond caps the response bytes of all requests together.
	// Zero means DefaultBytesPerSecond.
	BytesPerSecond int64
	// MaxConns caps the open connections of Serve. Zero means
	// DefaultMaxConns.
	MaxConns int
	// Clock defaults to the system clock.
	Clock Clock

	// sleep waits for the bandwidth cap. Tests replace it.
	sleep func(context.Context, time.Duration) error
}

type handler struct {
	site  *Site
	log   *slog.Logger
	now   func() time.Time
	slots chan struct{}
	limit *byteLimiter
	lines logBudget
}

// Handler returns the site's HTTP handler. It serves the exact paths of the
// site and /healthz, and nothing else.
func Handler(s *Site, opts Options) http.Handler { return newHandler(s, opts) }

func newHandler(s *Site, opts Options) *handler {
	if opts.Log == nil {
		opts.Log = slog.New(slog.DiscardHandler)
	}
	if opts.MaxConcurrent <= 0 {
		opts.MaxConcurrent = DefaultMaxConcurrent
	}
	if opts.BytesPerSecond <= 0 {
		opts.BytesPerSecond = DefaultBytesPerSecond
	}
	if opts.Clock == nil {
		opts.Clock = clock.System{}
	}
	if opts.sleep == nil {
		opts.sleep = sleep
	}
	rate := float64(opts.BytesPerSecond)
	return &handler{
		site:  s,
		log:   opts.Log,
		now:   opts.Clock.Now,
		slots: make(chan struct{}, opts.MaxConcurrent),
		limit: &byteLimiter{rate: rate, burst: rate, tokens: rate, now: opts.Clock.Now, sleep: opts.sleep},
	}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := h.now()
	p := requestPath(r)
	sw := &statusWriter{ResponseWriter: w}
	defer func() { h.logRequest(r.Method, p, sw.status, start) }()
	for _, kv := range securityHeaders {
		w.Header().Set(kv[0], kv[1])
	}
	if hasBody(r) {
		// Without this, net/http reads up to 256 KiB of the unread body
		// before it sends the answer, to keep the connection open.
		w.Header().Set("Connection", "close")
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
		h.serve(sw, r, p)
	default:
		w.Header().Set("Retry-After", "5")
		h.writeFixed(sw, r, http.StatusServiceUnavailable, busyBody)
	}
}

func (h *handler) serve(w *statusWriter, r *http.Request, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", allowedMethods)
		h.writeFixed(w, r, http.StatusMethodNotAllowed, methodBody)
		return
	}
	if hasBody(r) {
		h.writeFixed(w, r, http.StatusBadRequest, badRequestBody)
		return
	}
	if p == healthPath {
		h.writeFixed(w, r, http.StatusOK, healthBody)
		return
	}
	e := h.site.files[p]
	if e == nil {
		h.writeFixed(w, r, http.StatusNotFound, notFoundBody)
		return
	}

	hdr := w.Header()
	hdr.Set("Cache-Control", e.cacheControl)
	body, etag := e.body, e.etag
	if e.gzipBody != nil {
		hdr.Set("Vary", "Accept-Encoding")
		if acceptsGzip(r.Header.Values("Accept-Encoding")) {
			body, etag = e.gzipBody, e.gzipETag
			hdr.Set("Content-Encoding", "gzip")
		}
	}
	hdr.Set("ETag", etag)
	ctx := r.Context()
	if matchesETag(r.Header.Values("If-None-Match"), etag) {
		hdr.Del("Content-Encoding")
		if h.limit.wait(ctx, headerCost) == nil {
			w.WriteHeader(http.StatusNotModified)
		}
		return
	}
	hdr.Set("Content-Type", e.contentType)
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	if h.limit.wait(ctx, headerCost) != nil {
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	for len(body) > 0 {
		n := min(len(body), writeChunk)
		if h.limit.wait(ctx, n) != nil {
			return
		}
		if _, err := w.Write(body[:n]); err != nil {
			return
		}
		body = body[n:]
	}
}

// hasBody reports whether a request carries a body. No route reads one.
func hasBody(r *http.Request) bool {
	return r.ContentLength != 0 || len(r.TransferEncoding) > 0
}

// requestPath returns the path of the request target exactly as the client
// sent it, without the query. It is not decoded and not cleaned, so only a
// byte-exact manifest path matches.
func requestPath(r *http.Request) string {
	p, _, _ := strings.Cut(r.RequestURI, "?")
	return p
}

// writeFixed sends one of the server's fixed plain-text answers. Its bytes
// wait for the bandwidth cap as a site file's do.
func (h *handler) writeFixed(w http.ResponseWriter, r *http.Request, status int, body string) {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	hdr.Set("Cache-Control", "no-store")
	cost := headerCost
	if r.Method != http.MethodHead {
		cost += len(body)
	}
	if h.limit.wait(r.Context(), cost) != nil {
		return
	}
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		io.WriteString(w, body)
	}
}

// logRequest writes the line of one request, within the budget of lines.
// Status 0 means that the client left before the answer.
func (h *handler) logRequest(method, p string, status int, start time.Time) {
	now := h.now()
	ok, left := h.lines.allow(now)
	if left > 0 {
		h.log.Info("requests not logged", "count", left)
	}
	if ok {
		h.log.Info("request",
			"method", truncate(method, 16),
			"path", truncate(p, maxLoggedPath),
			"status", status,
			"duration_ms", now.Sub(start).Milliseconds())
	}
}

// logBudget allows maxLogLines request lines in each second of the clock,
// and counts the lines that it refuses.
type logBudget struct {
	mu     sync.Mutex
	second int64
	lines  int
	left   int
}

// allow reports whether a request line may go out at now. left counts the
// lines that earlier seconds left out and that no line reported yet; the
// caller reports it once.
func (b *logBudget) allow(now time.Time) (ok bool, left int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s := now.Unix(); s != b.second {
		b.second, b.lines = s, 0
	}
	if b.lines >= maxLogLines {
		b.left++
		return false, 0
	}
	b.lines++
	left, b.left = b.left, 0
	return true, left
}

// matchesETag reports whether an If-None-Match header names etag, the ETag
// of the representation that the server selected, or is *. The comparison
// is weak, as RFC 9110 asks for If-None-Match.
func matchesETag(values []string, etag string) bool {
	for _, v := range values {
		for tag := range strings.SplitSeq(v, ",") {
			tag = strings.TrimSpace(tag)
			if tag == "*" || strings.TrimPrefix(tag, "W/") == etag {
				return true
			}
		}
	}
	return false
}

// acceptsGzip reports whether Accept-Encoding allows gzip: gzip with a
// q-value above 0, or no gzip and * above 0.
func acceptsGzip(values []string) bool {
	gzipQ, starQ := -1.0, -1.0
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			coding, params, _ := strings.Cut(part, ";")
			q := 1.0
			for param := range strings.SplitSeq(params, ";") {
				k, val, ok := strings.Cut(param, "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
					var err error
					if q, err = strconv.ParseFloat(strings.TrimSpace(val), 64); err != nil {
						q = 0
					}
				}
			}
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "gzip", "x-gzip":
				gzipQ = q
			case "*":
				starQ = q
			}
		}
	}
	if gzipQ >= 0 {
		return gzipQ > 0
	}
	return starQ > 0
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// byteLimiter is a token bucket for response bytes, shared by all
// requests. A wait removes its bytes at once, so the bucket can go below
// zero. The waiter then sleeps until the debt is paid.
type byteLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
}

func (l *byteLimiter) wait(ctx context.Context, n int) error {
	l.mu.Lock()
	now := l.now()
	if l.last.IsZero() {
		l.last = now
	}
	if now.After(l.last) {
		l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
		l.last = now
	}
	l.tokens -= float64(n)
	debt := -l.tokens
	l.mu.Unlock()
	if debt <= 0 {
		return nil
	}
	if err := l.sleep(ctx, time.Duration(debt/l.rate*float64(time.Second))); err != nil {
		// The bytes never go out, so the next request may use them.
		l.mu.Lock()
		l.tokens = min(l.burst, l.tokens+float64(n))
		l.mu.Unlock()
		return err
	}
	return nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Serve serves the site on ln until ctx ends, then shuts down gracefully.
// It keeps at most opts.MaxConns connections open.
func Serve(ctx context.Context, ln net.Listener, s *Site, opts Options) error {
	maxConns := opts.MaxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxConns
	}
	srv := &http.Server{
		Handler:           newHandler(s, opts),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		// Without this, net/http answers OPTIONS * itself, with 200 and
		// none of the site's headers.
		DisableGeneralOptionsHandler: true,
		// net/http names the client's address in its own error lines,
		// and the public server logs no address.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(newLimitListener(ln, maxConns)) }()
	select {
	case <-ctx.Done():
	case err := <-served:
		return fmt.Errorf("serve: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		srv.Close()
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

// limitListener keeps at most cap(slots) accepted connections open.
// Accept waits while the cap is reached, so new connections wait in the
// kernel's queue.
type limitListener struct {
	net.Listener
	slots  chan struct{}
	closed chan struct{}
	once   sync.Once
}

func newLimitListener(ln net.Listener, n int) *limitListener {
	return &limitListener{Listener: ln, slots: make(chan struct{}, n), closed: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.closed:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.slots }}, nil
}

// Close also ends an Accept that waits for a free slot.
func (l *limitListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

// limitConn gives its slot back once, on the first Close.
type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// CloseWrite lets net/http close its sending side first, as it does on a
// plain TCP connection. A client that is still sending then gets the
// answer before the reset of the full close.
func (c *limitConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
