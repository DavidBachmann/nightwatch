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
	"slices"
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
	// listener, when set, replaces the listener on cfg.ListenAddr.
	listener net.Listener
}

type service struct {
	cfg             Config
	providerTimeout time.Duration
	verifier        *wakesig.Verifier
	nonces          *wakesig.FileStore
	idempotency     *idempotencyStore
	// senders and gateways hold one entry for each configured route.
	senders  map[string]sender
	gateways map[string]*gateway
	// versions holds the recipient version of each configured route.
	versions map[string]string
	// archive is the resolved archive section, or nil.
	archive *Archive
	// copies tracks the copies that run, and copying lets one run at a time.
	copies  sync.WaitGroup
	copying sync.Mutex
	// archiving holds the cases whose upload runs now.
	archiving sync.Map
	slack     slackReads
	// recipientKey also signs the handles of archive files.
	recipientKey []byte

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

	ln := d.listener
	if ln == nil {
		if ln, err = net.Listen("tcp", s.cfg.ListenAddr); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		// The write deadline runs from the end of the header, so it covers
		// the body read, one connector lookup and one provider call.
		WriteTimeout:   readTimeout + connector.DefaultLookupTimeout + s.providerTimeout + 10*time.Second,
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
	s.waitCopies(shutdownCtx)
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
	recipientKey, err := loadRecipientKey(cfg.StateDir)
	if err != nil {
		idempotency.close()
		return nil, err
	}

	s := &service{
		cfg:             cfg,
		providerTimeout: time.Duration(cfg.ProviderTimeout),
		verifier:        verifier,
		nonces:          nonces,
		idempotency:     idempotency,
		gateways:        map[string]*gateway{},
		versions:        recipientVersions(cfg, recipientKey),
		recipientKey:    recipientKey,
		resolver:        d.resolver,
		client:          d.client,
		clock:           d.clock,
		checkGateway:    d.checkGateway,
		log:             d.log,
	}
	s.senders = newSenders(cfg, s.post)
	for route, to := range s.senders {
		query, paths := to.connector()
		s.gateways[route] = &gateway{route: route, query: query, paths: paths}
	}
	if cfg.Archive != nil {
		a := cfg.Archive.Resolved()
		s.archive = &a
		s.gateways[ProviderArchive] = &gateway{route: ProviderArchive, query: a.Connector, paths: []string{a.Create.Path}}
	}
	return s, nil
}

// close closes the state files.
func (s *service) close() {
	s.nonces.Close()
	s.idempotency.close()
}

// handler returns the routes: POST /v1/deliver, POST /v1/export, POST
// /v1/archive, POST /v1/recipients/check and GET /healthz. With questions on,
// also POST /v1/questions and POST /v1/answers.
func (s *service) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/deliver", s.handleDeliver)
	mux.HandleFunc("POST /v1/export", s.handleExport)
	mux.HandleFunc("POST "+routeArchive, s.handleArchive)
	mux.HandleFunc("POST "+routeRecipientsCheck, s.handleRecipientsCheck)
	if s.cfg.Questions {
		mux.HandleFunc("POST "+routeQuestions, s.handleQuestions)
		mux.HandleFunc("POST "+routeAnswers, s.handleAnswer)
	}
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
	// acceptedResponse is a receipt. Route is the route that sent the
	// message, and RecipientVersion the version of its recipients at that
	// time. Receipts stored before versions existed have neither. The
	// receipt file also holds, with status "failed" and an ErrorCode, each
	// call that no retry may repeat.
	acceptedResponse struct {
		Status           string `json:"status"`
		Provider         string `json:"provider"`
		ProviderRef      string `json:"provider_ref"`
		Route            string `json:"route,omitempty"`
		RecipientVersion string `json:"recipient_version,omitempty"`
		ErrorCode        string `json:"error_code,omitempty"`
		// Handle and Link name and open the file of an archive receipt.
		Handle string `json:"handle,omitempty"`
		Link   string `json:"link,omitempty"`
	}
	failedResponse struct {
		Status    string `json:"status"`
		Provider  string `json:"provider"`
		ErrorCode string `json:"error_code"`
		Retryable bool   `json:"retryable"`
		// Taken means that the message may be out, so the detector must
		// not send it again. Only a channel sets it.
		Taken bool `json:"taken,omitempty"`
	}
	// rejectedResponse names Route only for a channel, whose provider does
	// not name it.
	rejectedResponse struct {
		Status    string `json:"status"`
		Provider  string `json:"provider,omitempty"`
		Route     string `json:"route,omitempty"`
		ErrorCode string `json:"error_code"`
	}
)

// valid reports whether the receipt file may hold r. The channel that r
// names may be gone from the config.
func (r acceptedResponse) valid() bool {
	known := slices.Contains([]string{ProviderSlack, ProviderResend, ProviderArchive, ProviderHTTP}, r.Provider)
	versioned := approval{Route: r.Route, RecipientVersion: r.RecipientVersion}
	if !known || approvalFormat(versioned) != "" {
		return false
	}
	if r.Status == "failed" {
		return errorCode(r.ErrorCode) != ""
	}
	return r.Status == "accepted" && validReceipt(r.ProviderRef)
}

// refusal is the answer when the notifier sends nothing through route.
func refusal(route, status, code string) rejectedResponse {
	resp := rejectedResponse{Status: status, Provider: providerOf(route), ErrorCode: code}
	if resp.Provider == ProviderHTTP {
		resp.Route = route
	}
	return resp
}

// reject answers a request that the notifier refuses before any provider
// call. Only the fixed code reaches the log.
func (s *service) reject(w http.ResponseWriter, route string, status int, code string) {
	s.log.Info("request rejected", "route", route, "status", status, "error_code", code)
	writeJSON(w, status, rejectedResponse{Status: "rejected", ErrorCode: code})
}

// unavailable answers 503 for a route whose provider cannot be called. The
// log holds the reason and the next step, the response only a fixed code.
func (s *service) unavailable(w http.ResponseWriter, route, to string, err error) {
	code := "connector_not_connected"
	if errors.Is(err, errNotConfigured) {
		code = "provider_not_configured"
	}
	s.log.Error("provider unavailable", append(routeAttrs(to), "route", route, "error_code", code, "err", err)...)
	writeJSON(w, http.StatusServiceUnavailable, refusal(to, "unavailable", code))
}

// sendRequest describes one provider call for sendOnce.
type sendRequest struct {
	route string
	// noun names the message in the log, such as "page".
	noun string
	key  string
	// to is the configured route that sends the message.
	to string
	// approved, when set, is the approval that the page names. The call
	// happens only while the approval matches the recipients of to.
	approved *approval
	// attrs go into every log line about the call.
	attrs []any
	// receipt, when set, adds to the receipt before it is stored.
	receipt func(*acceptedResponse)
}

// sendOnce makes one provider call per Idempotency-Key and answers with the
// provider's receipt. A repeated key gets the stored receipt, and a key that
// a running request holds gets 409. call sends the message through the
// gateway base URL and returns the provider reference.
//
// A stored receipt wins over the approval check: the message went out to
// the recipients that were approved at that time. A page whose approval no
// longer matches gets 409 with a fixed code, and nothing is sent.
//
// The detector retries every failure. So a failure after which the message
// may be out is stored too, and a repeated key gets it without a call.
//
// sent reports that the provider accepted the message in this call. The
// receipt is stored by then.
func (s *service) sendOnce(w http.ResponseWriter, r *http.Request, req sendRequest, call func(base string) (string, error)) (sent bool) {
	attrs := append(req.attrs, routeAttrs(req.to)...)
	if stored, found, busy := s.idempotency.begin(req.key); found && stored.Status == "failed" {
		s.log.Info(req.noun+" repeated; the provider may have it already, so nothing goes out", attrs...)
		writeJSON(w, http.StatusBadGateway, failedResponse{Status: "failed", Provider: stored.Provider, ErrorCode: stored.ErrorCode, Taken: true})
		return false
	} else if found {
		s.log.Info(req.noun+" repeated; returning the stored receipt", attrs...)
		writeJSON(w, http.StatusOK, stored)
		return false
	} else if busy {
		s.log.Info(req.noun+" is already being delivered", attrs...)
		writeJSON(w, http.StatusConflict, refusal(req.to, "rejected", "in_progress"))
		return false
	}
	var outcome *acceptedResponse
	defer func() {
		if err := s.idempotency.finish(req.key, outcome); err != nil {
			// The message went out. Only a retry after a restart can repeat it.
			s.log.Error("receipt file did not take the receipt", append(attrs, "err", err)...)
		}
	}()
	if a := req.approved; a != nil {
		if code := s.approvalProblem(*a); code != "" {
			s.log.Warn(req.noun+" refused: the approved recipients are not the route's recipients now", append(attrs, "error_code", code)...)
			writeJSON(w, http.StatusConflict, refusal(req.to, "rejected", code))
			return false
		}
	}

	base, err := s.gatewayBase(r.Context(), req.to)
	if err != nil {
		s.unavailable(w, req.route, req.to, err)
		return false
	}
	provider, route := providerOf(req.to), req.to
	if s.versions[route] == "" {
		// The archive has no recipients, and a receipt names a route only
		// with the version of its recipients.
		route = ""
	}
	ref, err := call(base)
	if err != nil {
		var pe *providerError
		if !errors.As(err, &pe) {
			pe = &providerError{code: "internal_error", retryable: true}
		}
		s.log.Warn(req.noun+" failed", append(attrs, "error_code", pe.code, "retryable", pe.retryable)...)
		if refusedByGateway(pe.status) {
			s.markStale(req.to, pe.status)
		}
		if pe.taken {
			outcome = &acceptedResponse{Status: "failed", Provider: provider, Route: route,
				RecipientVersion: s.versions[req.to], ErrorCode: pe.code}
		}
		writeJSON(w, http.StatusBadGateway, failedResponse{Status: "failed", Provider: provider, ErrorCode: pe.code, Retryable: pe.retryable, Taken: pe.taken})
		return false
	}
	outcome = &acceptedResponse{Status: "accepted", Provider: provider, ProviderRef: ref,
		Route: route, RecipientVersion: s.versions[req.to]}
	if req.receipt != nil {
		req.receipt(outcome)
	}
	s.log.Info(req.noun+" accepted by provider", attrs...)
	writeJSON(w, http.StatusOK, outcome)
	return true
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
