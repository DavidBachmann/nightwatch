package detector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/tracing"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const shutdownTimeout = 10 * time.Second

// Handler returns the HTTP routes: POST /v1/events and GET /healthz.
func (w *Detector) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/events", w.handleEvents)
	mux.HandleFunc("GET /healthz", w.handleHealth)
	return mux
}

type intakeResponse struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
}

// handleEvents answers 202 only after the batch is committed.
func (w *Detector) handleEvents(rw http.ResponseWriter, r *http.Request) {
	src, ok := w.auth.Authenticate(r.Header.Get("Authorization"))
	if !ok {
		w.log.Info("events rejected", "status", http.StatusUnauthorized, "code", "unauthenticated")
		rw.Header().Set("WWW-Authenticate", "Bearer")
		writeError(rw, http.StatusUnauthorized, "missing or invalid bearer token")
		return
	}

	now := w.clock.Now()
	events, err := ingest.Decode(r.Body, now)
	if err == nil {
		err = ingest.Authorize(src, events)
	}
	if err != nil {
		var rejection *ingest.Error
		if !errors.As(err, &rejection) {
			rejection = &ingest.Error{Status: http.StatusBadRequest, Code: "invalid_request", Reason: "invalid request"}
		}
		// The reason can name a field from the payload, so only the fixed
		// code reaches the log.
		w.log.Info("events rejected", "source", src.Name, "status", rejection.Status, "code", rejection.Code)
		writeError(rw, rejection.Status, rejection.Reason)
		return
	}

	res, err := w.store.IngestEvents(r.Context(), events, now)
	if err != nil {
		w.log.Error("store events", "source", src.Name, "events", len(events), "err", err)
		writeError(rw, http.StatusServiceUnavailable, "events were not stored")
		return
	}
	w.log.Info("events accepted", "source", src.Name, "accepted", res.Accepted, "duplicates", res.Duplicates)
	writeJSON(rw, http.StatusAccepted, intakeResponse{Accepted: res.Accepted, Duplicates: res.Duplicates})
}

type healthResponse struct {
	Status                          string     `json:"status"`
	LastEventAt                     *time.Time `json:"last_event_at"`
	OldestPendingDeliveryAgeSeconds *int64     `json:"oldest_pending_delivery_age_seconds"`
	FailedDeliveries                int        `json:"failed_deliveries"`
	OldestFailedDeliveryAt          *time.Time `json:"oldest_failed_delivery_at"`
	// HeldDeliveries counts the pages and case files that wait, private,
	// for an operator. The pending age leaves them out.
	HeldDeliveries   int `json:"held_deliveries"`
	CoverageWarnings int `json:"coverage_warnings"`
}

func (w *Detector) handleHealth(rw http.ResponseWriter, r *http.Request) {
	h, err := w.store.Health(r.Context())
	if err != nil {
		w.log.Error("read health", "err", err)
		writeJSON(rw, http.StatusServiceUnavailable, healthResponse{Status: "unavailable"})
		return
	}
	resp := healthResponse{
		Status:           "ok",
		FailedDeliveries: h.FailedDeliveries,
		HeldDeliveries:   h.HeldDeliveries,
		CoverageWarnings: h.CoverageWarnings,
	}
	if !h.LastEventAt.IsZero() {
		resp.LastEventAt = &h.LastEventAt
	}
	if !h.OldestFailedDeliveryAt.IsZero() {
		resp.OldestFailedDeliveryAt = &h.OldestFailedDeliveryAt
	}
	if !h.OldestPendingDeliveryAt.IsZero() {
		age := int64(w.clock.Now().Sub(h.OldestPendingDeliveryAt) / time.Second)
		resp.OldestPendingDeliveryAgeSeconds = &age
	}
	writeJSON(rw, http.StatusOK, resp)
}

func writeError(rw http.ResponseWriter, status int, reason string) {
	writeJSON(rw, status, map[string]string{"error": reason})
}

func writeJSON(rw http.ResponseWriter, status int, body any) {
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	json.NewEncoder(rw).Encode(body)
}

// newNotifierClient returns the client for the notifier Sprite. It signs
// every request for the notifier audience with the wake-signing key.
func newNotifierClient(cfg config.Config, clk Clock) (*notify.Client, error) {
	signer, err := wakesig.NewSigner(cfg.WakeSigning.KeyID, cfg.WakeSigning.PrivateKey, wakesig.AudienceNotifier, clk)
	if err != nil {
		return nil, err
	}
	return notify.NewClient(cfg.Notifier.URL, cfg.Notifier.Token, signer, time.Duration(cfg.Notifier.Timeout))
}

// newInvestigator returns the client for the investigator Sprite. It signs
// every request for the investigator audience, and each call may last the
// job deadline plus 30 seconds.
func newInvestigator(cfg config.Config, clk Clock) (*investigatorClient, error) {
	signer, err := wakesig.NewSigner(cfg.WakeSigning.KeyID, cfg.WakeSigning.PrivateKey, wakesig.AudienceInvestigator, clk)
	if err != nil {
		return nil, err
	}
	return newInvestigatorClient(cfg.Investigator.URL, cfg.Investigator.Token, signer,
		newDispatchPolicy(time.Duration(cfg.Investigator.Deadline)).timeout)
}

// newResponder returns the client for the responder Sprite. It signs every
// request for the responder audience.
func newResponder(cfg config.Config, clk Clock) (*responderClient, error) {
	signer, err := wakesig.NewSigner(cfg.WakeSigning.KeyID, cfg.WakeSigning.PrivateKey, wakesig.AudienceResponder, clk)
	if err != nil {
		return nil, err
	}
	r := cfg.Containment.Responder
	return newResponderClient(r.URL, r.Token, signer, time.Duration(r.Timeout))
}

// newEvidence returns the evidence client with the detector's token.
func newEvidence(cfg config.Config) (*client.Client, error) {
	c, err := client.New(client.Config{BaseURL: cfg.Evidence.URL})
	if err != nil {
		return nil, err
	}
	return c.WithToken(cfg.Evidence.Token), nil
}

// newCollectors builds one collector per paired feed. Each subscribes to
// its app's logs with the organization slug as the user and the read-only
// token as the password.
func newCollectors(cfg config.Config, store *cases.Store, log *slog.Logger) ([]*feed.Collector, error) {
	var out []*feed.Collector
	for _, f := range cfg.Feeds {
		c, err := feed.New(feed.Config{
			Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes, NewRoutes: f.DetectNewRoutes,
			Mapping: f.Mapping, NATS: feed.NATSOptions{Server: f.ServerURL, User: f.OrgSlug, Password: f.Token},
		}, store, clock.System{}, log)
		if err != nil {
			return nil, fmt.Errorf("feed %s: %w", f.Name, err)
		}
		out = append(out, c)
	}
	return out, nil
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

// Serve runs the detector with cfg until ctx is done, then shuts down: it stops
// both listeners, waits for the loops, the running jobs and the feed
// collectors and closes the database. version is the release that the
// pages show, or "" for the one that Go recorded in the binary.
func Serve(ctx context.Context, cfg config.Config, log *slog.Logger, version string) error {
	return serve(ctx, cfg, log, version, nil, nil)
}

// ServeListeners is Serve on listeners that the caller opened, such as the
// loopback listeners of nightwatch simulate. ln takes the intake routes and
// opLn the operator routes. It ignores both listen addresses in cfg and
// closes both listeners.
func ServeListeners(ctx context.Context, cfg config.Config, log *slog.Logger, ln, opLn net.Listener) error {
	defer ln.Close()
	defer opLn.Close()
	return serve(ctx, cfg, log, "", ln, opLn)
}

// serve listens on the addresses in cfg when ln and opLn are nil.
func serve(ctx context.Context, cfg config.Config, log *slog.Logger, version string, ln, opLn net.Listener) error {
	store, err := cases.Open(ctx, cfg.DatabasePath, cases.Options{
		CaseIDStart:    int64(cfg.CaseIDStart),
		Destination:    cfg.Notifier.Destination,
		CaseLinkBase:   cfg.Notifier.CaseLinkBase,
		TriageDeadline: time.Duration(cfg.Notifier.TriageDeadline),
		RulesOnly:      cfg.Notifier.TriageMode == config.TriageModeRulesOnly,
	})
	if err != nil {
		return err
	}
	defer store.Close()

	notifier, err := newNotifierClient(cfg, clock.System{})
	if err != nil {
		return err
	}
	inv, err := newInvestigator(cfg, clock.System{})
	if err != nil {
		return err
	}
	ev, err := newEvidence(cfg)
	if err != nil {
		return err
	}
	deps := Deps{Store: store, Notifier: notifier, Investigator: inv, Evidence: ev, Clock: clock.System{}, Log: log,
		Version: version}
	if cfg.Containment.Enabled() {
		if deps.Responder, err = newResponder(cfg, clock.System{}); err != nil {
			return err
		}
		log.Info("containment on", "apps", len(cfg.Containment.Apps), "responder", cfg.Containment.Responder.Sprite)
	}
	if cfg.Tracing.Enabled() {
		tp, err := tracing.New(cfg.Tracing, log)
		if err != nil {
			return err
		}
		// Deferred calls run after the loops and the running jobs have
		// stopped, so the last spans are queued before this export.
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), tracing.ShutdownTimeout)
			defer cancel()
			if err := tp.Shutdown(ctx); err != nil {
				log.Warn("tracing shutdown: queued spans dropped", "err", err)
			}
		}()
		deps.Tracer = tp
		log.Info("job tracing on", "service_name", cfg.Tracing.ServiceName)
	}
	w := New(cfg, deps)
	collectors, err := newCollectors(cfg, store, log)
	if err != nil {
		return err
	}

	if ln == nil {
		if ln, err = net.Listen("tcp", cfg.ListenAddr); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
		if opLn, err = net.Listen("tcp", cfg.Operator.ListenAddr); err != nil {
			ln.Close()
			return fmt.Errorf("listen for operators: %w", err)
		}
	}
	srv, opSrv := newServer(w.Handler()), newServer(w.OperatorHandler())

	loopCtx, stopLoops := context.WithCancel(ctx)
	defer stopLoops()
	loopsDone := make(chan struct{})
	go func() {
		w.Run(loopCtx)
		close(loopsDone)
	}()
	var feeds sync.WaitGroup
	for _, c := range collectors {
		feeds.Go(func() {
			if err := c.Run(loopCtx); err != nil {
				log.Error("feed collector stopped", "err", err)
			}
		})
	}

	serveErr := make(chan error, 2)
	go func() { serveErr <- fmt.Errorf("http server: %w", srv.Serve(ln)) }()
	go func() { serveErr <- fmt.Errorf("operator server: %w", opSrv.Serve(opLn)) }()
	log.Info("detector started", "addr", ln.Addr().String(), "operator_addr", opLn.Addr().String(),
		"database", cfg.DatabasePath)

	var runErr error
	select {
	case <-ctx.Done():
		log.Info("detector shutting down")
	case runErr = <-serveErr:
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, s := range []*http.Server{srv, opSrv} {
		if err := s.Shutdown(shutdownCtx); err != nil {
			log.Error("http shutdown", "err", err)
		}
	}
	stopLoops()
	<-loopsDone
	feeds.Wait()
	log.Info("detector stopped")
	return runErr
}
