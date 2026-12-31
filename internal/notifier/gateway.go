package notifier

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

const (
	// lookupRetry is how long a failed connector lookup stands before a
	// request tries again, so a fixed access policy needs no restart.
	lookupRetry = 30 * time.Second
	// maxProviderResponse bounds what the notifier reads from a provider.
	maxProviderResponse = 64 << 10
)

// errNotConfigured means the config does not have a route.
var errNotConfigured = errors.New("route is not configured")

// gateway is the connector of one route and the result of its last lookup.
type gateway struct {
	route string
	query string
	// paths are the upstream paths, logged with the base URL.
	paths []string

	// lookup lets one request at a time run the lookup.
	lookup sync.Mutex

	mu      sync.Mutex
	base    string
	err     error
	checked time.Time
	// stale means the gateway refused a call, so the next request looks
	// the connector up again.
	stale bool
}

// state is what /healthz reports for one route.
func (g *gateway) state() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case g.checked.IsZero():
		return "pending"
	case g.err != nil:
		return "not_connected"
	default:
		return "connected"
	}
}

// gatewayBase returns the gateway base URL for a route. It looks the
// connector up when no lookup has run yet or when the last one failed more
// than lookupRetry ago.
func (s *service) gatewayBase(ctx context.Context, route string) (string, error) {
	g := s.gateways[route]
	if g == nil {
		return "", errNotConfigured
	}
	g.lookup.Lock()
	defer g.lookup.Unlock()
	g.mu.Lock()
	base, err, checked, stale := g.base, g.err, g.checked, g.stale
	g.mu.Unlock()
	if !checked.IsZero() && !stale && (err == nil || s.clock.Now().Sub(checked) < lookupRetry) {
		return base, err
	}
	return s.resolve(ctx, g)
}

// routeAttrs names a route in the log.
func routeAttrs(route string) []any {
	attrs := []any{"provider", providerOf(route)}
	if providerOf(route) == ProviderHTTP {
		attrs = append(attrs, "channel", route)
	}
	return attrs
}

// refusedByGateway reports whether a status from a gateway call may mean
// that the connector changed: its credential, its access policy or the
// connection itself.
func refusedByGateway(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound
}

// markStale makes the next request for route look its connector up
// again. That lookup logs the platform's next step if the connector is no
// longer connected.
func (s *service) markStale(route string, status int) {
	g := s.gateways[route]
	if g == nil {
		return
	}
	g.mu.Lock()
	g.stale = true
	g.mu.Unlock()
	s.log.Warn("gateway refused the call; the next request looks the connector up again",
		append(routeAttrs(route), "connector", g.query, "status", status)...)
}

// resolve looks the connector up, records the result and logs it. The
// caller holds g.lookup.
func (s *service) resolve(ctx context.Context, g *gateway) (string, error) {
	base, err := connector.RequireConnected(ctx, s.resolver, g.query)
	if err == nil {
		if checkErr := s.checkGateway(base); checkErr != nil {
			err = fmt.Errorf("connector %s: %w", g.query, checkErr)
		}
		base = strings.TrimSuffix(base, "/")
	}
	if err != nil && ctx.Err() != nil {
		// The caller gave up, which says nothing about the connector.
		return "", err
	}
	g.mu.Lock()
	g.base, g.err, g.checked, g.stale = base, err, s.clock.Now(), false
	g.mu.Unlock()

	attrs := append(routeAttrs(g.route), "connector", g.query)
	if err != nil {
		// The error carries the platform's next step for the operator.
		s.log.Error("connector unavailable; requests that need it answer 503", append(attrs, "err", err)...)
		return "", err
	}
	urls := make([]string, len(g.paths))
	for i, p := range g.paths {
		urls[i] = base + p
	}
	s.log.Info("connector connected", append(attrs, "urls", urls)...)
	return base, nil
}

// resolveAll looks up every configured connector at startup.
func (s *service) resolveAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, g := range s.gateways {
		wg.Go(func() {
			g.lookup.Lock()
			defer g.lookup.Unlock()
			if g.state() == "pending" {
				s.resolve(ctx, g)
			}
		})
	}
	wg.Wait()
}

// providerError is a failed provider call. code is a short identifier from a
// fixed set or from the provider's own error code. status is the HTTP status
// of the gateway's answer, or 0 when there was none.
type providerError struct {
	code      string
	retryable bool
	status    int
	// taken means that the provider answered with success but not in the
	// configured form. The message may be out, so nothing may repeat it.
	taken bool
}

func (e *providerError) Error() string {
	return fmt.Sprintf("provider error %s (retryable: %t)", e.code, e.retryable)
}

// providerResponse is a provider's HTTP answer, cut to the limit of the call.
type providerResponse struct {
	status int
	header http.Header
	body   []byte
}

// post sends one request through the gateway. It never sets an auth header:
// the gateway adds the credential. The call runs on its own deadline and
// ignores the cancellation of ctx, so a page that reaches the provider
// records its result even when the detector hangs up. When the body breaks
// off, the response with the error holds the status alone.
func (s *service) post(ctx context.Context, url, contentType string, body []byte, header http.Header) (providerResponse, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.providerTimeout)
	defer cancel()
	return s.call(ctx, http.MethodPost, url, contentType, body, header, maxProviderResponse)
}

// call sends one request within the deadline of ctx and reads at most limit
// bytes of the answer.
func (s *service) call(ctx context.Context, method, url, contentType string, body []byte, header http.Header, limit int64) (providerResponse, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return providerResponse{}, &providerError{code: "bad_gateway_url", retryable: false}
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return providerResponse{}, &providerError{code: "provider_timeout", retryable: true}
		}
		return providerResponse{}, &providerError{code: "provider_unreachable", retryable: true}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return providerResponse{status: resp.StatusCode}, &providerError{code: "provider_response_cut", retryable: true}
	}
	return providerResponse{status: resp.StatusCode, header: resp.Header, body: b}, nil
}

// httpFailure maps a status without a more specific provider code: 429 and
// 5xx are worth a retry, other statuses are not.
func httpFailure(status int, code string) *providerError {
	if code == "" {
		code = fmt.Sprintf("http_%d", status)
	}
	return &providerError{code: code, retryable: status == http.StatusTooManyRequests || status >= 500, status: status}
}

// errorCode keeps a provider's error code only when it is a short
// identifier, so the response and the log never carry provider text.
func errorCode(code string) string {
	if code == "" || len(code) > 64 {
		return ""
	}
	for _, c := range []byte(code) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return ""
		}
	}
	return code
}
