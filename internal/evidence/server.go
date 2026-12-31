package evidence

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// wallClock reads the current time. Tests pass a fake.
type wallClock interface {
	Now() time.Time
}

// Request limits.
const (
	maxBodyBytes = 1 << 20
	// maxRequestSetBody leaves room for the largest copy of requests.
	maxRequestSetBody = requestset.MaxQuestionBytes + 64<<10
	// maxFieldBytes bounds every short string field.
	maxFieldBytes = 256
	// maxClockSkew is how far a reported time may run ahead of the server
	// clock.
	maxClockSkew = 5 * time.Minute
	// writeTimeout bounds the transaction that records a decision. It runs
	// even when the caller has gone away.
	writeTimeout = 5 * time.Second
	// toolTimeout bounds the queries behind one tool call.
	toolTimeout = 10 * time.Second
)

var caseIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

type service struct {
	cfg          Config
	store        *store
	clock        wallClock
	log          *slog.Logger
	tokens       []tokenEntry
	grantKey     []byte
	schedulerKey ed25519.PublicKey
	// schedulerKey is nil without a scheduler, and changesKey without a
	// change source.
	changesKey ed25519.PublicKey
	fixtures   fixtures
	refusals   *refusalCounter
	// changed wakes the ownership_history calls that wait for a change
	// record. stopping closes when the service stops, and ends every wait.
	changed  changeNotice
	stopping <-chan struct{}
}

// newService validates cfg, loads fixtures and opens the database. Every
// held ownership_history call ends when ctx ends.
func newService(ctx context.Context, cfg Config, logger *slog.Logger, clk wallClock) (*service, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	var pub, changesKey ed25519.PublicKey
	var err error
	if cfg.Scheduler.configured() {
		if pub, err = receipt.ParsePublicKey(cfg.Scheduler.PublicKey); err != nil {
			return nil, err
		}
	}
	if cfg.Changes.configured() {
		if changesKey, err = receipt.ParsePublicKey(cfg.Changes.PublicKey); err != nil {
			return nil, err
		}
	}
	now := clk.Now()
	var fx fixtures
	if cfg.FixturesDir != "" {
		if fx, err = loadFixtures(cfg.FixturesDir, now); err != nil {
			return nil, err
		}
	}
	st, err := openStore(ctx, cfg.DatabasePath, now)
	if err != nil {
		return nil, err
	}

	s := &service{
		cfg:          cfg,
		store:        st,
		clock:        clk,
		log:          logger,
		grantKey:     []byte(cfg.GrantKey),
		schedulerKey: pub,
		changesKey:   changesKey,
		fixtures:     fx,
		refusals:     newRefusalCounter(now),
		stopping:     ctx.Done(),
	}
	for _, src := range cfg.ReceiptSources {
		s.tokens = append(s.tokens, newTokenEntry(src.Token, callerReceipts, src.Name))
	}
	s.tokens = append(s.tokens, newTokenEntry(cfg.DetectorToken, callerDetector, "detector"))
	if cfg.Scheduler.configured() {
		s.tokens = append(s.tokens, newTokenEntry(cfg.Scheduler.Token, callerScheduler, "scheduler"))
	}
	if cfg.Gateway.configured() {
		s.tokens = append(s.tokens, newTokenEntry(cfg.Gateway.Token, callerGateway, "gateway"))
	}
	if cfg.Changes.configured() {
		s.tokens = append(s.tokens, newTokenEntry(cfg.Changes.Token, callerChanges, "changes"))
	}
	return s, nil
}

func (s *service) Close() error { return s.store.Close() }

func (s *service) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleLiveness)
	mux.HandleFunc("GET /v1/health", s.requireToken(callerDetector, s.handleHealth))
	mux.HandleFunc("GET /v1/session-source", s.requireToken(callerDetector, s.handleSessionSource))
	mux.HandleFunc("POST /v1/receipts", s.requireToken(callerReceipts, s.handleReceipts))
	mux.HandleFunc("POST /v1/sessions", s.requireToken(callerReceipts, s.handleSessions))
	mux.HandleFunc("POST /v1/scheduler/receipts", s.schedulerRoute(s.handleJobReceipt))
	mux.HandleFunc("POST /v1/scheduler/jobs", s.schedulerRoute(s.handleJobRecord))
	mux.HandleFunc("POST /v1/gateway/records", s.requireToken(callerGateway, s.handleGatewayRecords))
	mux.HandleFunc("POST /v1/changes", s.requireToken(callerChanges, s.handleChangeRecord))
	mux.HandleFunc("POST /v1/cases/{case_id}/signals", s.requireToken(callerDetector, s.handleSignal))
	mux.HandleFunc("PUT /v1/cases/{case_id}/request-set", s.requireToken(callerDetector, s.handleRequestSet))
	mux.HandleFunc("POST /v1/cases/{case_id}/request-check", s.requireToken(callerDetector, s.handleRequestCheck))
	mux.HandleFunc("POST /v1/cases/{case_id}/link-check", s.requireToken(callerDetector, s.handleLinkCheck))
	mux.HandleFunc("POST /v1/advisories", s.requireToken(callerDetector, s.handleAdvisory))
	mux.HandleFunc("GET /v1/cases/{case_id}/evidence", s.requireToken(callerDetector, s.handleEvidenceList))
	mux.HandleFunc("GET /v1/cases/{case_id}/evidence/{evidence_id}", s.requireToken(callerDetector, s.handleEvidenceGet))
	mux.HandleFunc("POST /v1/tools/{tool}", s.handleTool)
	return s.logRequests(mux)
}

// callerKind is the role a bearer token grants on the ingest and operator
// routes. Tool routes take case grants instead.
type callerKind int

const (
	callerReceipts callerKind = iota + 1
	callerScheduler
	callerDetector
	callerGateway
	callerChanges
)

type tokenEntry struct {
	digest [sha256.Size]byte
	kind   callerKind
	name   string
}

func newTokenEntry(token string, kind callerKind, name string) tokenEntry {
	return tokenEntry{digest: sha256.Sum256([]byte(token)), kind: kind, name: name}
}

// bearer returns the token of an "Authorization: Bearer <token>" header.
func bearer(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// authenticate finds the caller for the request's bearer token. It compares
// fixed-size digests in constant time and checks every entry, so timing does
// not reveal which token matched.
func (s *service) authenticate(r *http.Request) (tokenEntry, bool) {
	token := bearer(r)
	if token == "" {
		return tokenEntry{}, false
	}
	digest := sha256.Sum256([]byte(token))
	var found tokenEntry
	matched := 0
	for _, e := range s.tokens {
		eq := subtle.ConstantTimeCompare(digest[:], e.digest[:])
		if eq == 1 {
			found = e
		}
		matched |= eq
	}
	return found, matched == 1
}

type tokenHandler func(w http.ResponseWriter, r *http.Request, caller string)

func (s *service) requireToken(kind callerKind, next tokenHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		e, ok := s.authenticate(r)
		if !ok {
			s.refusals.add(refusalKey{route: r.Pattern, code: "unauthenticated"})
			writeError(w, http.StatusUnauthorized, "unauthenticated", "missing or unknown bearer token")
			return
		}
		if e.kind != kind {
			s.refusals.add(refusalKey{route: r.Pattern, code: "wrong_caller", actor: e.name})
			writeError(w, http.StatusForbidden, "wrong_caller", "this token may not use this route")
			return
		}
		next(w, r, e.name)
	}
}

// schedulerRoute guards a route of the scheduler. Without a scheduler in
// the config, no token can be the scheduler's, so the route tells every
// caller that no job source is connected instead of a bare 401. The answer
// reveals only that the config has no scheduler.
func (s *service) schedulerRoute(next tokenHandler) http.HandlerFunc {
	if s.cfg.Scheduler.configured() {
		return s.requireToken(callerScheduler, next)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		s.refusals.add(refusalKey{route: r.Pattern, code: codeJobSourceNotConnected})
		writeError(w, http.StatusNotFound, codeJobSourceNotConnected,
			"no job source is connected: the evidence config has no scheduler block")
	}
}

// handleLiveness answers health checks from anyone. It reveals nothing but
// whether the database answers.
func (s *service) handleLiveness(w http.ResponseWriter, r *http.Request) {
	if err := s.store.read.PingContext(r.Context()); err != nil {
		s.log.Error("liveness check failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleHealth tells the detector how fresh the evidence is.
func (s *service) handleHealth(w http.ResponseWriter, r *http.Request, _ string) {
	var latestReceipt, coverage sql.NullString
	err := s.store.inRead(r.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(r.Context(), `SELECT
			(SELECT MAX(observed_at) FROM response_receipts),
			(`+coverageThroughSQL+`)`).Scan(&latestReceipt, &coverage)
	})
	if err != nil {
		s.log.Error("health check failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	lr, err1 := nullTime(latestReceipt)
	ct, err2 := nullTime(coverage)
	if err := errors.Join(err1, err2); err != nil {
		s.log.Error("health check failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Status          string     `json:"status"`
		LatestReceiptAt *time.Time `json:"latest_receipt_at"`
		CoverageThrough *time.Time `json:"coverage_through"`
	}{"ok", lr, ct})
}

// logRequests logs one line per request. It logs the route pattern, never
// headers or bodies.
func (s *service) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.clock.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		attrs := []any{
			"method", r.Method,
			"route", r.Pattern,
			"status", rec.status,
			"bytes", rec.bytes,
			"duration_ms", s.clock.Now().Sub(start).Milliseconds(),
		}
		if id := r.PathValue("case_id"); id != "" {
			attrs = append(attrs, "case_id", id)
		}
		s.log.Info("request", attrs...)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":"encode response","code":"internal"}`, http.StatusInternalServerError)
		return
	}
	writeBody(w, status, body)
}

func writeBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(body)
}

// writeError answers an ingest or operator route with a stable code and a
// message for the caller.
func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

// requestError is a rejected request body. Status is the HTTP status and
// Code a stable name for it. Reason may quote the caller's input, so it goes
// only into the response to that caller.
type requestError struct {
	Status int
	Code   string
	Reason string
}

func (e *requestError) Error() string { return e.Reason }

// Body rejection codes.
const (
	codeMalformedBody = "malformed_body"
	codeBodyTooLarge  = "body_too_large"
)

func badRequest(status int, format string, args ...any) *requestError {
	code := codeInvalidBody
	switch status {
	case http.StatusBadRequest:
		code = codeMalformedBody
	case http.StatusRequestEntityTooLarge:
		code = codeBodyTooLarge
	}
	return &requestError{Status: status, Code: code, Reason: fmt.Sprintf(format, args...)}
}

// rejectIngest answers a rejected ingest request and counts it for the
// refusal summary.
func (s *service) rejectIngest(w http.ResponseWriter, r *http.Request, caller string, status int, code, msg string) {
	s.refusals.add(refusalKey{route: r.Pattern, code: code, actor: caller})
	writeError(w, status, code, msg)
}

// decodeBody reads one JSON object from the request into dst. It rejects
// bodies over maxBodyBytes, unknown fields and trailing data.
func decodeBody(r *http.Request, dst any) *requestError {
	return decodeBodyWithin(r, maxBodyBytes, dst)
}

func decodeBodyWithin(r *http.Request, limit int64, dst any) *requestError {
	body, e := readBodyWithin(r, limit)
	if e != nil {
		return e
	}
	return decodeStrict(body, dst)
}

// readBody reads the request body and rejects one over maxBodyBytes.
func readBody(r *http.Request) ([]byte, *requestError) { return readBodyWithin(r, maxBodyBytes) }

func readBodyWithin(r *http.Request, limit int64) ([]byte, *requestError) {
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, badRequest(http.StatusBadRequest, "read body: %v", err)
	}
	if int64(len(body)) > limit {
		return nil, badRequest(http.StatusRequestEntityTooLarge, "body exceeds %d bytes", limit)
	}
	return body, nil
}

func decodeStrict(data []byte, dst any) *requestError {
	return decodeJSON(data, dst, true)
}

// decodeJSON reads one JSON object from data into dst and rejects trailing
// data. With strict set, it also rejects unknown fields.
func decodeJSON(data []byte, dst any, strict bool) *requestError {
	dec := json.NewDecoder(bytes.NewReader(data))
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return badRequest(http.StatusBadRequest, "body is not valid JSON")
		}
		// Unknown fields, wrong types and bad times are well-formed JSON
		// that breaks the schema.
		return badRequest(http.StatusUnprocessableEntity, "%v", err)
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return badRequest(http.StatusBadRequest, "body has data after the JSON object")
	}
	return nil
}
