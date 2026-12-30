package responder

import (
	"bytes"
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

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	shutdownTimeout = 15 * time.Second
	readTimeout     = 10 * time.Second
	// maxAttempts bounds the action requests of one run. A second one goes
	// out only after a state read showed that the first did not land.
	maxAttempts    = 2
	maxAnswerBytes = 16 << 10
	// The files in Config.StateDir.
	journalFile = "actions.jsonl"
	nonceFile   = "wake-nonces.jsonl"
)

// Clock tells the responder the time.
type Clock interface {
	Now() time.Time
}

// deps are the parts that tests replace.
type deps struct {
	client *http.Client
	clock  Clock
	log    *slog.Logger
	// listener, when set, replaces the listener on cfg.ListenAddr.
	listener net.Listener
}

type service struct {
	cfg      Config
	timeout  time.Duration
	keys     map[string]ed25519.PublicKey
	verifier *wakesig.Verifier
	nonces   *wakesig.FileStore
	journal  *journal
	apps     map[string]string
	client   *http.Client
	clock    Clock
	log      *slog.Logger
}

// Run serves the responder with cfg until ctx is done.
func Run(ctx context.Context, cfg Config, logger *slog.Logger) error {
	return run(ctx, cfg, deps{client: adminClient(), clock: clock.System{}, log: logger})
}

// adminClient returns the client for the admin ports. It never uses a
// proxy from the environment and never follows a redirect, which could
// lead the signed action to another host.
func adminClient() *http.Client {
	return &http.Client{
		Transport:     connector.WithoutProxy(nil),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func run(ctx context.Context, cfg Config, d deps) error {
	s, err := newService(cfg, d)
	if err != nil {
		return err
	}
	defer s.close()
	ln := d.listener
	if ln == nil {
		if ln, err = net.Listen("tcp", cfg.ListenAddr); err != nil {
			return fmt.Errorf("listen: %w", err)
		}
	}
	srv := &http.Server{
		Handler:           s.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       readTimeout,
		WriteTimeout:      readTimeout + MaxRunTime + 10*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	s.log.Info("responder started", "addr", ln.Addr().String(), "apps", len(s.apps))
	var runErr error
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		runErr = fmt.Errorf("http server: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		s.log.Error("http shutdown", "err", err)
	}
	s.log.Info("responder stopped")
	return runErr
}

func newService(cfg Config, d deps) (_ *service, err error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	key, err := wakesig.ParsePublicKey(cfg.WakeSigning.PublicKey)
	if err != nil {
		return nil, err
	}
	keys := map[string]ed25519.PublicKey{cfg.WakeSigning.KeyID: key}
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
	verifier, err := wakesig.NewVerifier(wakesig.AudienceResponder, keys, d.clock, wakesig.WithReplayStore(nonces))
	if err != nil {
		return nil, err
	}
	j, err := openJournal(filepath.Join(cfg.StateDir, journalFile), d.clock.Now())
	if err != nil {
		return nil, err
	}
	apps := map[string]string{}
	for _, a := range cfg.Apps {
		apps[a.App] = strings.TrimSuffix(a.AdminURL, "/")
	}
	return &service{cfg: cfg, timeout: time.Duration(cfg.RequestTimeout), keys: keys, verifier: verifier, nonces: nonces,
		journal: j, apps: apps, client: d.client, clock: d.clock, log: d.log}, nil
}

func (s *service) close() {
	s.nonces.Close()
	s.journal.close()
}

// handler returns the routes: POST /v1/actions/run and GET /healthz.
func (s *service) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/actions/run", s.handleRun)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return mux
}

func (s *service) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	apps := make([]string, 0, len(s.apps))
	for _, a := range s.cfg.Apps {
		apps = append(apps, a.App)
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "apps": apps})
}

// rejected answers a request that the responder refuses before it calls
// any application.
type rejected struct {
	Status    string `json:"status"`
	ErrorCode string `json:"error_code"`
}

func (s *service) reject(w http.ResponseWriter, status int, code string, err error) {
	s.log.Warn("request rejected", "status", status, "error_code", code, "err", err)
	writeJSON(w, status, rejected{Status: "rejected", ErrorCode: code})
}

func (s *service) handleRun(w http.ResponseWriter, r *http.Request) {
	if err := s.verifier.Precheck(r); err != nil {
		s.reject(w, http.StatusUnauthorized, "unauthenticated", err)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, actionsig.MaxEnvelopeBytes))
	if err != nil {
		s.reject(w, http.StatusRequestEntityTooLarge, "body_too_large", nil)
		return
	}
	switch err := s.verifier.Verify(r, body); {
	case errors.Is(err, wakesig.ErrReplayStore):
		s.reject(w, http.StatusServiceUnavailable, "state_unavailable", err)
		return
	case err != nil:
		s.reject(w, http.StatusUnauthorized, "unauthenticated", err)
		return
	}
	env, err := actionsig.DecodeEnvelope(body)
	if err != nil {
		s.reject(w, http.StatusBadRequest, "malformed", err)
		return
	}
	// The responder checks the action too, so it never forwards anything
	// that the detector did not sign, or an action that already expired.
	act, err := actionsig.Open(env, s.keys, s.clock.Now())
	switch {
	case errors.Is(err, actionsig.ErrExpired), errors.Is(err, actionsig.ErrNotYetValid):
		s.reject(w, http.StatusUnprocessableEntity, "expired", err)
		return
	case err != nil:
		s.reject(w, http.StatusUnprocessableEntity, "bad_action", err)
		return
	}
	// Open accepts only the known kinds. This check keeps a new kind from
	// reaching an admin route by default.
	path, ok := actionsig.ActionPath(act.Kind)
	if !ok {
		s.reject(w, http.StatusUnprocessableEntity, "bad_action", nil)
		return
	}
	base, ok := s.apps[act.App]
	if !ok {
		s.reject(w, http.StatusUnprocessableEntity, "unknown_app", nil)
		return
	}
	last, found, busy := s.journal.claim(act.ApprovalID)
	if busy {
		s.reject(w, http.StatusConflict, "in_progress", nil)
		return
	}
	defer s.journal.release(act.ApprovalID)
	attrs := []any{"app", act.App, "kind", act.Kind, "credential_ref", act.CredentialRef, "case_id", act.CaseID,
		"approval_id", act.ApprovalID}
	if found && last.Phase == phaseDone {
		s.log.Info("action repeated; returning the stored result", attrs...)
		writeJSON(w, http.StatusOK, last.Result)
		return
	}
	res, err := s.execute(r.Context(), base+path, base, env, act, found)
	if err != nil {
		s.reject(w, http.StatusServiceUnavailable, "state_unavailable", err)
		return
	}
	s.log.Info("action finished", append(attrs, "result", res.Result, "app_status", res.AppStatus, "outcome", res.Outcome,
		"error_code", res.ErrorCode, "state_read", res.StateRead, "attempts", res.Attempts)...)
	writeJSON(w, http.StatusOK, res)
}

// execute runs one approved action: it posts the envelope to actionURL,
// the admin route of the action's kind. started says that an earlier run
// sent the action and never recorded the answer, so the state comes first.
// An error means the journal failed before any request went out.
func (s *service) execute(ctx context.Context, actionURL, base string, env actionsig.Envelope, act actionsig.Action,
	started bool) (actionsig.Result, error) {
	var res actionsig.Result
	if !started {
		if err := s.journal.record(journalLine{ApprovalID: act.ApprovalID, Phase: phaseStarted, At: s.clock.Now().UTC()}); err != nil {
			return res, err
		}
	}
	settled := false
	if started {
		res, settled = s.readState(ctx, base, env, act.Kind, res)
	}
	applied := actionsig.AppliedState(act.Kind)
	for !settled && res.Attempts < maxAttempts {
		res.Attempts++
		status, ans, err := s.call(ctx, actionURL, env)
		res.AppStatus = status
		switch {
		case err == nil && status == http.StatusOK && ans.State == applied && ans.ApprovalUsed && actionsig.ValidOutcome(act.Kind, ans.Outcome):
			res.Result, res.Outcome, res.ErrorCode, settled = actionsig.ResultAccepted, ans.Outcome, "", true
			res.SetAppliedAt(act.Kind, ans.AppliedAt(act.Kind))
		case err == nil && status == http.StatusConflict && ans.ErrorCode == actionsig.CodeApprovalUsed && ans.State == applied:
			// An earlier request under this approval landed.
			res.Result, res.ErrorCode, settled = actionsig.ResultAccepted, ans.ErrorCode, true
			res.SetAppliedAt(act.Kind, ans.AppliedAt(act.Kind))
		case err == nil && status >= 400 && status < 500:
			res.Result, res.ErrorCode, settled = actionsig.ResultRefused, safeCode(ans.ErrorCode, status), true
		default:
			// A timeout, a broken connection, a 5xx or an answer that does
			// not read as one: the action may or may not have landed.
			res, settled = s.readState(ctx, base, env, act.Kind, res)
		}
	}
	if !settled {
		// The last state read showed that no action under this approval
		// landed, and the attempts are used up.
		res.Result, res.ErrorCode = actionsig.ResultRefused, "not_applied"
	}
	if err := s.journal.record(journalLine{ApprovalID: act.ApprovalID, Phase: phaseDone, At: s.clock.Now().UTC(), Result: &res}); err != nil {
		s.log.Error("the journal did not take the result", "approval_id", act.ApprovalID, "err", err)
	}
	return res, nil
}

// readState asks the admin port whether the approval landed, without
// using it. It settles the result when the answer shows the approval
// applied or refuses the action, and when no answer comes: then the result
// is unknown, and the caller sends nothing more. Only an answer that shows
// the approval not applied leaves the result open, so the caller may send
// the action again.
func (s *service) readState(ctx context.Context, base string, env actionsig.Envelope, kind string,
	res actionsig.Result) (actionsig.Result, bool) {
	res.StateRead = true
	status, ans, err := s.call(ctx, base+actionsig.PathState, env)
	switch {
	case err == nil && status == http.StatusOK && ans.ApprovalUsed && ans.State == actionsig.AppliedState(kind):
		res.Result, res.ErrorCode = actionsig.ResultAccepted, ""
		res.SetAppliedAt(kind, ans.AppliedAt(kind))
		return res, true
	case err == nil && status == http.StatusOK && !ans.ApprovalUsed:
		return res, false
	case err == nil && status >= 400 && status < 500:
		res.AppStatus, res.Result, res.ErrorCode = status, actionsig.ResultRefused, safeCode(ans.ErrorCode, status)
		return res, true
	}
	res.Result = actionsig.ResultUnknown
	return res, true
}

// call posts the envelope to one admin route and decodes the answer.
func (s *service) call(ctx context.Context, url string, env actionsig.Envelope) (int, actionsig.Answer, error) {
	body, err := json.Marshal(env)
	if err != nil {
		return 0, actionsig.Answer{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, actionsig.Answer{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, actionsig.Answer{}, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes))
	if err != nil {
		return resp.StatusCode, actionsig.Answer{}, err
	}
	var ans actionsig.Answer
	if err := json.Unmarshal(raw, &ans); err != nil {
		return resp.StatusCode, actionsig.Answer{}, fmt.Errorf("the admin port answered HTTP %d without an answer", resp.StatusCode)
	}
	return resp.StatusCode, ans, nil
}

// safeCode returns the application's error code when it is a plain word,
// or one made from the status.
func safeCode(code string, status int) string {
	if actionsig.ValidCode(code) {
		return code
	}
	return fmt.Sprintf("http_%d", status)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
