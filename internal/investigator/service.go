package investigator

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
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/anthropic"
	"github.com/DavidBachmann/nightwatch/internal/model/openrouter"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	// maxJobBytes bounds a job request. A grant is at most 8 KiB.
	maxJobBytes = 64 << 10
	// fallbackReserve is the part of a job's deadline kept for the
	// deterministic report: three evidence calls of at most 10 seconds. The
	// first may have to start the evidence service, which is running for
	// the others.
	fallbackReserve = 35 * time.Second
	// evidenceTimeout bounds one evidence call: 10 seconds for the query,
	// and 10 for the start of an evidence Machine that stopped during a long
	// model turn.
	evidenceTimeout = client.DefaultTimeout + 10*time.Second
	// nonceFile in the state directory holds the accepted wake nonces.
	nonceFile = "wake-nonces.jsonl"
	// shutdownTimeout stays inside the 20 seconds a Sprite allows after
	// TERM. A job cut off by shutdown ends without a response, and the detector
	// retries it.
	shutdownTimeout = 15 * time.Second
)

// Clock tells the investigator the time.
type Clock interface {
	Now() time.Time
}

// deps are the parts that tests replace.
type deps struct {
	resolver connector.Resolver
	clock    Clock
	log      *slog.Logger
	// provider, when set, replaces the connector lookup.
	provider model.Provider
	// evidenceHTTP, when set, sends the evidence calls.
	evidenceHTTP *http.Client
	// listener, when set, replaces the listener on cfg.ListenAddr.
	listener net.Listener
	// sleep, when set, replaces the wait before a model call is retried.
	sleep func(context.Context, time.Duration) error
	// noModelRetry makes the first failure of a model call final.
	noModelRetry bool
}

type service struct {
	cfg      Config
	verifier *wakesig.Verifier
	nonces   *wakesig.FileStore
	evidence *client.Client
	// provider is nil in deterministic mode.
	provider model.Provider
	jobs     *jobStore
	clock    Clock
	log      *slog.Logger
	// modelRetries is how many times one model call may be retried, and
	// sleep waits before each retry.
	modelRetries int
	sleep        func(context.Context, time.Duration) error
}

// Run serves the investigator with cfg until ctx ends. It looks up the model
// connector first. When the connector is not connected, it still serves, and
// every job ends with the deterministic report.
func Run(ctx context.Context, cfg Config, logger *slog.Logger) error {
	return run(ctx, cfg, deps{resolver: connector.SpriteEnv{}, clock: clock.System{}, log: logger})
}

func run(ctx context.Context, cfg Config, d deps) error {
	s, err := newService(ctx, cfg, d)
	if err != nil {
		return err
	}
	ln := d.listener
	if ln == nil {
		if ln, err = net.Listen("tcp", s.cfg.ListenAddr); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// The response goes out when the job ends, at most MaxDeadline
		// after the request arrived.
		WriteTimeout:   MaxDeadline + 30*time.Second,
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 64 << 10,
		ErrorLog:       slog.NewLogLogger(d.log.Handler(), slog.LevelWarn),
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	d.log.Info("investigator listening", "addr", ln.Addr().String(), "model", s.modelState())

	var runErr error
	select {
	case <-ctx.Done():
		d.log.Info("investigator shutting down")
	case err := <-serveErr:
		runErr = fmt.Errorf("http server: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		d.log.Error("http shutdown", "err", err)
	}
	s.close()
	d.log.Info("investigator stopped")
	return runErr
}

// newService validates cfg, opens the state files and connects the model.
// The state directory must work: without the nonce file, a replayed wake
// request could run a job again after a restart. The caller must call close.
func newService(ctx context.Context, cfg Config, d deps) (_ *service, err error) {
	cfg = cfg.withDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	key, err := wakesig.ParsePublicKey(cfg.WakeSigning.PublicKey)
	if err != nil {
		return nil, err
	}
	ev, err := client.New(client.Config{BaseURL: cfg.EvidenceBaseURL, HTTPClient: d.evidenceHTTP, Timeout: evidenceTimeout})
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	nonces, err := wakesig.OpenFileStore(filepath.Join(cfg.StateDir, nonceFile), d.clock)
	if err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}
	defer func() {
		if err != nil {
			nonces.Close()
		}
	}()
	verifier, err := wakesig.NewVerifier(wakesig.AudienceInvestigator,
		map[string]ed25519.PublicKey{cfg.WakeSigning.KeyID: key}, d.clock, wakesig.WithReplayStore(nonces))
	if err != nil {
		return nil, err
	}
	jobs := newJobStore(d.clock)
	if err := jobs.persist(cfg.StateDir); err != nil {
		return nil, fmt.Errorf("state_dir: %w", err)
	}

	s := &service{
		cfg:      cfg,
		verifier: verifier,
		nonces:   nonces,
		evidence: ev,
		jobs:     jobs,
		clock:    d.clock,
		log:      d.log,
	}
	s.modelRetries, s.sleep = maxModelRetries, sleepContext
	if d.noModelRetry {
		s.modelRetries = 0
	}
	if d.sleep != nil {
		s.sleep = d.sleep
	}
	s.provider = d.provider
	if s.provider == nil {
		s.provider = s.connectModel(ctx, d.resolver)
	}
	return s, nil
}

// close closes the state files.
func (s *service) close() {
	s.jobs.close()
	if err := s.nonces.Close(); err != nil {
		s.log.Error("close nonce file", "err", err)
	}
}

// connectModel looks up the model connector and builds the provider. It
// returns nil when the model cannot be reached, which puts every job in
// deterministic mode.
func (s *service) connectModel(ctx context.Context, r connector.Resolver) model.Provider {
	m := s.cfg.Model
	base, err := connector.RequireConnected(ctx, r, m.Connector)
	if err != nil {
		// The error carries the platform's next step for the operator.
		s.log.Warn("model connector not connected; every job ends with the deterministic report",
			"provider", m.Provider, "connector", m.Connector, "err", err)
		return nil
	}
	base = strings.TrimSuffix(base, "/") + m.PathPrefix
	var p model.Provider
	switch m.Provider {
	case ProviderAnthropic:
		p, err = anthropic.New(anthropic.Config{BaseURL: base, Mode: connector.ModeGateway, Fallbacks: m.Fallbacks})
	default:
		p, err = openrouter.New(openrouter.Config{BaseURL: base, Mode: connector.ModeGateway})
	}
	if err != nil {
		s.log.Warn("model provider unusable; every job ends with the deterministic report",
			"provider", m.Provider, "connector", m.Connector, "err", err)
		return nil
	}
	s.log.Info("model connector connected", "provider", m.Provider, "connector", m.Connector,
		"gateway_base_url", base, "expert_model", m.ExpertModel, "guard_model", m.GuardModel)
	return p
}

func (s *service) modelState() string {
	if s.provider == nil {
		return "deterministic"
	}
	return "connected"
}

// handler returns the routes: POST /v1/jobs/run and GET /healthz.
func (s *service) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/jobs/run", s.handleRun)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return mux
}

type healthResponse struct {
	Status string `json:"status"`
	// Model is "connected", or "deterministic" when no model can be called.
	Model    string `json:"model"`
	Provider string `json:"provider"`
	// JobStore is "disk", or "memory" when results do not survive a
	// restart.
	JobStore string `json:"job_store"`
}

// handleHealth reports the model and job store state. It does not probe the
// evidence service.
func (s *service) handleHealth(w http.ResponseWriter, _ *http.Request) {
	store := "memory"
	if s.jobs.persistent() {
		store = "disk"
	}
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok", Model: s.modelState(), Provider: s.cfg.Model.Provider, JobStore: store})
}

type rejectedResponse struct {
	Status    string `json:"status"`
	ErrorCode string `json:"error_code"`
	Message   string `json:"message,omitempty"`
}

func (s *service) unauthenticated(w http.ResponseWriter, err error) {
	// The wakesig errors are fixed strings without request data.
	s.log.Warn("job request signature rejected", "err", err)
	writeJSON(w, http.StatusUnauthorized, rejectedResponse{Status: "rejected", ErrorCode: "unauthenticated"})
}

func (s *service) reject(w http.ResponseWriter, status int, code, message string) {
	s.log.Info("job request rejected", "status", status, "error_code", code)
	writeJSON(w, status, rejectedResponse{Status: "rejected", ErrorCode: code, Message: message})
}

// handleRun runs one job while the request stays open, which keeps the
// Sprite awake.
func (s *service) handleRun(w http.ResponseWriter, r *http.Request) {
	// The headers are checked before the body is read, so an unsigned
	// caller cannot make the service read 64 KiB.
	if err := s.verifier.Precheck(r); err != nil {
		s.unauthenticated(w, err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxJobBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			s.reject(w, http.StatusRequestEntityTooLarge, "body_too_large", "")
		} else {
			s.reject(w, http.StatusBadRequest, "unreadable_body", "")
		}
		return
	}
	switch err := s.verifier.Verify(r, body); {
	case errors.Is(err, wakesig.ErrReplayStore):
		// A nonce that is not on disk could pass again after a restart.
		s.log.Error("nonce file failed; refusing the job request", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, rejectedResponse{Status: "unavailable", ErrorCode: "state_unavailable"})
		return
	case err != nil:
		s.unauthenticated(w, err)
		return
	}
	var job Job
	if err := decodeStrict(body, &job); err != nil {
		// The decoder's message can quote request text, so it stays out.
		s.reject(w, http.StatusBadRequest, "malformed_job", "the body must be one JSON job object with no unknown fields")
		return
	}
	if err := job.validate(); err != nil {
		s.reject(w, http.StatusUnprocessableEntity, "invalid_job", err.Error())
		return
	}

	stored, found, err := s.jobs.begin(job.JobID, job.CaseID)
	switch {
	case errors.Is(err, errJobRunning):
		s.reject(w, http.StatusConflict, "job_running", "this job is still running")
		return
	case errors.Is(err, errJobConflict):
		s.reject(w, http.StatusConflict, "job_id_conflict", "this job ID belongs to another case")
		return
	case found:
		s.log.Info("job repeated; returning the stored result", "job_id", job.JobID, "case_id", job.CaseID)
		writeJSON(w, http.StatusOK, stored)
		return
	}

	// The job outlives a caller that hangs up, so a retry finds the result.
	stop := holdOpen(w, holdInterval)
	res := s.runJob(context.WithoutCancel(r.Context()), job)
	var keep *Result
	if res.Status != StatusFailed {
		keep = &res
	}
	if err := s.jobs.finish(job.JobID, job.CaseID, keep); err != nil {
		s.log.Error("store job result", "job_id", job.JobID, "err", err)
	}
	stop()
	json.NewEncoder(w).Encode(res)
}

// holdInterval is how often a running job sends a byte. A Sprite URL closes a
// request that has no first byte after 100 seconds, and a job may run longer.
const holdInterval = 20 * time.Second

// holdOpen answers 200 at once and then sends a space every interval, which
// JSON allows before a value. The caller writes the body after stop returns.
func holdOpen(w http.ResponseWriter, interval time.Duration) (stop func()) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	send := func() {
		io.WriteString(w, " ")
		rc.Flush()
	}
	send()
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				send()
			}
		}
	}()
	return func() {
		close(done)
		<-ended
	}
}

// runJob runs a job within its deadline. The model loop ends early enough to
// leave time for the deterministic fallback.
func (s *service) runJob(ctx context.Context, job Job) Result {
	start := s.clock.Now()
	j := s.newJobRun(job)
	s.log.Info("job started", "job_id", job.JobID, "case_id", job.CaseID, "role", job.Role,
		"recipe", job.Recipe, "model", s.modelState())

	deadline := job.deadline()
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	loopCtx, loopCancel := context.WithTimeout(ctx, deadline-min(fallbackReserve, deadline/2))
	defer loopCancel()

	modelDetail := "model=" + j.modelID
	if s.provider == nil {
		modelDetail = "model=none"
	}
	j.addTrace(TraceEntry{Kind: TraceRecipe, Name: j.recipe.name, Status: "started",
		Detail: "prompt_version=" + j.recipe.promptVersion + " " + modelDetail})

	var res Result
	reason := j.modelLoop(loopCtx)
	loopCancel()
	switch {
	case reason == "":
		res = j.result(StatusReported)
	case job.Role == RoleGuard:
		res = j.fallbackTriage(reason)
	case job.Recipe == RecipeAccess:
		res = j.fallbackAccessReport(ctx, reason)
	case job.Recipe == RecipeSignIn:
		res = j.fallbackSignInReport(ctx, reason)
	case job.Recipe == RecipeWatch:
		res = j.fallbackWatchReport(ctx, reason)
	case job.Recipe == RecipeAsk:
		res = j.noAnswer(reason)
	default:
		res = j.fallbackReport(ctx, reason)
	}
	s.log.Info("job finished", "job_id", job.JobID, "case_id", job.CaseID, "status", res.Status,
		"model_calls", res.Usage.ModelCalls, "tool_calls", res.Usage.ToolCalls, "cost_usd", res.Usage.CostUSD,
		"duration_ms", s.clock.Now().Sub(start).Milliseconds())
	return res
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
