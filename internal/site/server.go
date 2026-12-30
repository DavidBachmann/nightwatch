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

	notFoundBody   = "not found\n"
	methodBody     = "method not allowed\n"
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

// Clock gives the server the time for its log lines and the bandwidth cap.
type Clock interface{ Now() time.Time }

// Options set up the server. The zero value uses the defaults.
type Options struct {
	// Log gets one line for each request. Nil discards the lines.
	Log *slog.Logger
	// MaxConcurrent caps the requests in progress; a request beyond it
	// gets 503 at once. Zero means DefaultMaxConcurrent.
	MaxConcurrent int
	// BytesPerSecond caps the response bytes of all requests together.
	// Zero means DefaultBytesPerSecond.
	BytesPerSecond int64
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
	defer func() {
		h.log.Info("request",
			"method", truncate(r.Method, 16),
			"path", truncate(p, maxLoggedPath),
			"status", sw.status,
			"duration_ms", h.now().Sub(start).Milliseconds())
	}()
	for _, kv := range securityHeaders {
		w.Header().Set(kv[0], kv[1])
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
		h.serve(sw, r, p)
	default:
		w.Header().Set("Retry-After", "5")
		writeFixed(sw, r, http.StatusServiceUnavailable, busyBody)
	}
}

func (h *handler) serve(w *statusWriter, r *http.Request, p string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", allowedMethods)
		writeFixed(w, r, http.StatusMethodNotAllowed, methodBody)
		return
	}
	if p == healthPath {
		writeFixed(w, r, http.StatusOK, healthBody)
		return
	}
	e := h.site.files[p]
	if e == nil {
		writeFixed(w, r, http.StatusNotFound, notFoundBody)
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
	if e.matches(r.Header.Values("If-None-Match")) {
		hdr.Del("Content-Encoding")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	hdr.Set("Content-Type", e.contentType)
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	for len(body) > 0 {
		n := min(len(body), writeChunk)
		if h.limit.wait(r.Context(), n) != nil {
			return
		}
		if _, err := w.Write(body[:n]); err != nil {
			return
		}
		body = body[n:]
	}
}

// requestPath returns the path of the request target exactly as the client
// sent it, without the query. It is not decoded and not cleaned, so only a
// byte-exact manifest path matches.
func requestPath(r *http.Request) string {
	p, _, _ := strings.Cut(r.RequestURI, "?")
	return p
}

// writeFixed sends one of the server's fixed plain-text answers.
func writeFixed(w http.ResponseWriter, r *http.Request, status int, body string) {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/plain; charset=utf-8")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	hdr.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		io.WriteString(w, body)
	}
}

// matches reports whether an If-None-Match header names the entry, in
// either representation. The comparison is weak, as RFC 9110 asks.
func (e *entry) matches(values []string) bool {
	for _, v := range values {
		for tag := range strings.SplitSeq(v, ",") {
			tag = strings.TrimPrefix(strings.TrimSpace(tag), "W/")
			if tag == "*" || tag == e.etag || (e.gzipETag != "" && tag == e.gzipETag) {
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
	return l.sleep(ctx, time.Duration(debt/l.rate*float64(time.Second)))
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
func Serve(ctx context.Context, ln net.Listener, s *Site, opts Options) error {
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
	go func() { served <- srv.Serve(ln) }()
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
