package notifier

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	shutdownTimeout = 15 * time.Second
	readTimeout     = 30 * time.Second
	// The files in Config.StateDir.
	receiptFile = "receipts.jsonl"
	nonceFile   = "wake-nonces.jsonl"
)

// Clock tells the notifier the time.
type Clock interface {
	Now() time.Time
}

// deps are the parts that tests replace.
type deps struct {
	resolver connector.Resolver
	client   *http.Client
	clock    Clock
	// checkGateway checks a resolved gateway base URL.
	checkGateway func(string) error
	log          *slog.Logger
}

type service struct {
	cfg             Config
	providerTimeout time.Duration
	verifier        *wakesig.Verifier
	nonces          *wakesig.FileStore
	idempotency     *idempotencyStore
	gateways        map[string]*gateway

	resolver     connector.Resolver
	client       *http.Client
	clock        Clock
	checkGateway func(string) error
	log          *slog.Logger
}

// Run serves the notifier with cfg until ctx is done. It listens before it
// looks up any connector, because the request that wakes the Sprite is
// already waiting.
func Run(ctx context.Context, cfg Config, logger *slog.Logger) error {
	return run(ctx, cfg, deps{
		resolver:     connector.SpriteEnv{},
		client:       gatewayClient(),
		clock:        clock.System{},
		checkGateway: connector.ValidateGatewayURL,
		log:          logger,
	})
}

// gatewayClient returns the HTTP client for gateway calls. Each call sets
// its own deadline.
func gatewayClient() *http.Client {
	return &http.Client{
		Transport: connector.WithoutProxy(nil),
		// The gateway never redirects. A redirect could lead the call away
		// from the gateway, so it counts as a failed call.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func run(ctx context.Context, cfg Config, d deps) error {
	s, err := newService(cfg, d)
	if err != nil {
		return err
	}
	defer s.close()
	logger := d.log

	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		// The write deadline runs from the end of the header, so it covers
		// the body read, one connector lookup and the two provider calls of
		// an export.
		WriteTimeout:   readTimeout + connector.DefaultLookupTimeout + 2*s.providerTimeout + 10*time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 64 << 10,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	logger.Info("notifier started", "addr", ln.Addr().String(), "primary", s.cfg.Primary)

	var lookups sync.WaitGroup
	lookups.Go(func() { s.resolveAll(ctx) })

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("notifier shutting down")
	case err := <-serveErr:
		runErr = fmt.Errorf("http server: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("http shutdown", "err", err)
	}
	lookups.Wait()
	logger.Info("notifier stopped")
	return runErr
}

// newService validates cfg and opens the state files. The caller must call
// close.
func newService(cfg Config, d deps) (_ *service, err error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	key, err := wakesig.ParsePublicKey(cfg.WakeSigning.PublicKey)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	nonces, err := wakesig.OpenFileStore(filepath.Join(cfg.StateDir, nonceFile), d.clock)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			nonces.Close()
		}
	}()
	verifier, err := wakesig.NewVerifier(wakesig.AudienceNotifier,
		map[string]ed25519.PublicKey{cfg.WakeSigning.KeyID: key}, d.clock, wakesig.WithReplayStore(nonces))
	if err != nil {
		return nil, err
	}
	idempotency, err := openIdempotencyStore(filepath.Join(cfg.StateDir, receiptFile), d.clock)
	if err != nil {
		return nil, err
	}

	gateways := map[string]*gateway{}
	if c := cfg.Slack; c != nil {
		gateways[ProviderSlack] = &gateway{provider: ProviderSlack, query: c.Connector, paths: []string{c.PostMessagePath}}
	}
	if c := cfg.Resend; c != nil {
		gateways[ProviderResend] = &gateway{provider: ProviderResend, query: c.Connector, paths: []string{c.EmailsPath}}
	}
	if c := cfg.Box; c != nil {
		gateways[ProviderBox] = &gateway{provider: ProviderBox, query: c.Connector, paths: []string{c.UploadPath, c.VersionPath}}
	}

	return &service{
		cfg:             cfg,
		providerTimeout: time.Duration(cfg.ProviderTimeout),
		verifier:        verifier,
		nonces:          nonces,
		idempotency:     idempotency,
		gateways:        gateways,
		resolver:        d.resolver,
		client:          d.client,
		clock:           d.clock,
		checkGateway:    d.checkGateway,
		log:             d.log,
	}, nil
}

// close closes the state files.
func (s *service) close() {
	s.nonces.Close()
	s.idempotency.close()
}

// handler returns the routes: POST /v1/deliver, POST /v1/export and
// GET /healthz.
func (s *service) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/deliver", s.handleDeliver)
	mux.HandleFunc("POST /v1/export", s.handleExport)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return mux
}

type healthResponse struct {
	Status     string            `json:"status"`
	Primary    string            `json:"primary"`
	Connectors map[string]string `json:"connectors"`
}

// handleHealth reports the lookup state of each configured connector. It
// never starts a lookup.
func (s *service) handleHealth(w http.ResponseWriter, _ *http.Request) {
	resp := healthResponse{Status: "ok", Primary: s.cfg.Primary, Connectors: map[string]string{}}
	for name, g := range s.gateways {
		resp.Connectors[name] = g.state()
	}
	writeJSON(w, http.StatusOK, resp)
}

// The response bodies. Status is "accepted", "failed", "rejected" or
// "unavailable".
type (
	acceptedResponse struct {
		Status      string `json:"status"`
		Provider    string `json:"provider"`
		ProviderRef string `json:"provider_ref"`
	}
	failedResponse struct {
		Status    string `json:"status"`
		Provider  string `json:"provider"`
		ErrorCode string `json:"error_code"`
		Retryable bool   `json:"retryable"`
	}
	rejectedResponse struct {
		Status    string `json:"status"`
		Provider  string `json:"provider,omitempty"`
		ErrorCode string `json:"error_code"`
	}
)

// valid reports whether r is an acceptance that the receipt file may hold.
func (r acceptedResponse) valid() bool {
	known := r.Provider == ProviderSlack || r.Provider == ProviderResend || r.Provider == ProviderBox
	return r.Status == "accepted" && known && validReceipt(r.ProviderRef)
}

// reject answers a request that the notifier refuses before any provider
// call. Only the fixed code reaches the log.
func (s *service) reject(w http.ResponseWriter, route string, status int, code string) {
	s.log.Info("request rejected", "route", route, "status", status, "error_code", code)
	writeJSON(w, status, rejectedResponse{Status: "rejected", ErrorCode: code})
}

// unavailable answers 503 for a provider that cannot be called. The log holds
// the reason and the next step, the response only a fixed code.
func (s *service) unavailable(w http.ResponseWriter, route, provider string, err error) {
	code := "connector_not_connected"
	if errors.Is(err, errNotConfigured) {
		code = "provider_not_configured"
	}
	s.log.Error("provider unavailable", "route", route, "provider", provider, "error_code", code, "err", err)
	writeJSON(w, http.StatusServiceUnavailable, rejectedResponse{Status: "unavailable", Provider: provider, ErrorCode: code})
}

// readBody reads a request body of at most limit bytes. It answers the
// request itself and returns false when the body is too large or unreadable.
func (s *service) readBody(w http.ResponseWriter, r *http.Request, route string, limit int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.reject(w, route, http.StatusRequestEntityTooLarge, "body_too_large")
		} else {
			s.reject(w, route, http.StatusBadRequest, "unreadable_body")
		}
		return nil, false
	}
	return body, true
}

// precheck checks the signature headers before the body is read. It answers
// 401 itself and returns false when the check fails.
func (s *service) precheck(w http.ResponseWriter, r *http.Request, route string) bool {
	if err := s.verifier.Precheck(r); err != nil {
		s.unauthenticated(w, route, err)
		return false
	}
	return true
}

// authenticate checks the request signature against body. It answers the
// request itself and returns false when the check fails.
func (s *service) authenticate(w http.ResponseWriter, r *http.Request, route string, body []byte) bool {
	err := s.verifier.Verify(r, body)
	switch {
	case err == nil:
		return true
	case errors.Is(err, wakesig.ErrReplayStore):
		s.log.Error("nonce file failed; refusing the request", "route", route, "err", err)
		writeJSON(w, http.StatusServiceUnavailable, rejectedResponse{Status: "unavailable", ErrorCode: "state_unavailable"})
	default:
		s.unauthenticated(w, route, err)
	}
	return false
}

func (s *service) unauthenticated(w http.ResponseWriter, route string, err error) {
	// The wakesig errors are fixed strings without request data.
	s.log.Warn("request signature rejected", "route", route, "err", err)
	writeJSON(w, http.StatusUnauthorized, rejectedResponse{Status: "rejected", ErrorCode: "unauthenticated"})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
