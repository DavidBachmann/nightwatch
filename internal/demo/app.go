package demo

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

// Request outcomes in access events and response receipts.
const (
	outcomeSuccess = ingest.OutcomeSuccess
	outcomeDenied  = "denied"
	outcomeInvalid = "invalid"
)

// maxReceiptBatch caps a receipt batch. A full-page receipt is about 1.5 KB,
// so 250 of them stay under half of the evidence service's 1 MiB body limit.
const maxReceiptBatch = 250

// unknownRef stands in for the credential and integration of a request whose
// token matched no credential.
const unknownRef = "unknown"

// flyRegionPattern matches a Fly region code such as "iad".
var flyRegionPattern = regexp.MustCompile(`^[a-z0-9]{2,8}$`)

type clockReader interface {
	Now() time.Time
}

// eventJSON is one access event in the detector's event schema v1.
type eventJSON struct {
	Schema         int       `json:"schema"`
	Source         string    `json:"source"`
	EventID        string    `json:"event_id"`
	ObservedAt     time.Time `json:"observed_at"`
	Service        string    `json:"service"`
	Environment    string    `json:"environment"`
	Kind           string    `json:"kind"`
	IntegrationRef string    `json:"integration_ref"`
	CredentialRef  string    `json:"credential_ref"`
	RequestRef     string    `json:"request_ref"`
	RegionRef      string    `json:"region_ref"`
	Outcome        string    `json:"outcome"`
}

// responseReceipt is a queued response receipt. A page's records are
// contiguous, so the receipt keeps the range and lists the refs only when it
// is sent. That keeps a full queue small.
type responseReceipt struct {
	RequestRef     string
	CredentialRef  string
	IntegrationRef string
	RegionRef      string
	ObservedAt     time.Time
	Outcome        string
	FirstRecord    int
	RecordCount    int
}

// receiptJSON is the wire form of a response receipt.
type receiptJSON struct {
	RequestRef     string    `json:"request_ref"`
	CredentialRef  string    `json:"credential_ref"`
	IntegrationRef string    `json:"integration_ref"`
	RegionRef      string    `json:"region_ref"`
	ObservedAt     time.Time `json:"observed_at"`
	Outcome        string    `json:"outcome"`
	// RecordRefs is [] for a request that returned no records. null would
	// tell the evidence service that the app cannot list records.
	RecordRefs []string `json:"record_refs"`
}

func (r responseReceipt) wire() receiptJSON {
	refs := make([]string, r.RecordCount)
	for i := range refs {
		refs[i] = recordRef(r.FirstRecord + i)
	}
	return receiptJSON{
		RequestRef:     r.RequestRef,
		CredentialRef:  r.CredentialRef,
		IntegrationRef: r.IntegrationRef,
		RegionRef:      r.RegionRef,
		ObservedAt:     r.ObservedAt,
		Outcome:        r.Outcome,
		RecordRefs:     refs,
	}
}

type appOptions struct {
	Emitter         emitterOptions
	PostTimeout     time.Duration
	ShutdownTimeout time.Duration
}

func defaultAppOptions() appOptions {
	return appOptions{
		Emitter: emitterOptions{
			QueueSize:     100_000,
			BatchSize:     500,
			FlushInterval: time.Second,
			FlushTimeout:  5 * time.Second,
			Backoff:       backoff{Base: 500 * time.Millisecond, Cap: 15 * time.Second},
		},
		PostTimeout:     10 * time.Second,
		ShutdownTimeout: 5 * time.Second,
	}
}

type credentialEntry struct {
	digest         [sha256.Size]byte
	credentialRef  string
	integrationRef string
}

type app struct {
	cfg   AppConfig
	opts  appOptions
	clock clockReader
	log   *slog.Logger
	creds []credentialEntry
	// revoked holds the credentials that the admin port revoked, the
	// sessions that it invalidated and the accounts that it reset. It
	// lives in memory only, so a restart restores every credential and
	// every old password.
	revoked *revocations
	// events is nil when the app sends no access events.
	events   *emitter[eventJSON]
	receipts *emitter[responseReceipt]
	newID    func() string
	refs     *recentRefs
	// replacedIDs counts client request IDs that the app did not accept.
	replacedIDs atomic.Int64

	// accounts are the accounts that can sign in.
	accounts       []account
	sessions       *sessionStore
	sessionRecords *emitter[sessionRecord]
	delivery       *sessionDelivery
}

func newApp(cfg AppConfig, opts appOptions, clk clockReader, log *slog.Logger) *app {
	a := &app{cfg: cfg, opts: opts, clock: clk, log: log, newID: newRequestID, refs: newRecentRefs(maxRefsPerMinute),
		revoked: newRevocations(), accounts: newAccounts(cfg.Accounts), sessions: newSessionStore(maxSessions),
		delivery: newSessionDelivery(clk)}
	// The app keeps password digests only.
	a.cfg.Accounts = slices.Clone(cfg.Accounts)
	for i, acct := range a.cfg.Accounts {
		a.cfg.Accounts[i].Password = ""
		if acct.Password == "" {
			log.Warn("account cannot sign in", "account_ref", acct.AccountRef,
				"reason", "environment variable "+acct.PasswordEnv+" is unset or empty")
		}
	}
	for _, c := range cfg.Credentials {
		a.creds = append(a.creds, credentialEntry{
			digest:         sha256.Sum256([]byte(c.Token)),
			credentialRef:  c.CredentialRef,
			integrationRef: c.IntegrationRef,
		})
	}

	client := &http.Client{Timeout: opts.PostTimeout}
	if w := cfg.Detector; w != nil {
		eventsURL := strings.TrimSuffix(w.URL, "/") + "/v1/events"
		a.events = newEmitter("events", opts.Emitter, func(ctx context.Context, batch []eventJSON) error {
			body := struct {
				Events []eventJSON `json:"events"`
			}{batch}
			return postJSON(ctx, client, eventsURL, w.Token, body, nil)
		}, log)
	}

	receiptsURL := strings.TrimSuffix(cfg.Evidence.URL, "/") + "/v1/receipts"
	receiptOpts := opts.Emitter
	receiptOpts.BatchSize = min(receiptOpts.BatchSize, maxReceiptBatch)
	a.receipts = newEmitter("receipts", receiptOpts, func(ctx context.Context, batch []responseReceipt) error {
		body := struct {
			Receipts []receiptJSON `json:"receipts"`
		}{make([]receiptJSON, len(batch))}
		for i, r := range batch {
			body.Receipts[i] = r.wire()
		}
		return postJSON(ctx, client, receiptsURL, cfg.Evidence.Token, body, nil)
	}, log)

	sessionsURL := strings.TrimSuffix(cfg.Evidence.URL, "/") + "/v1/sessions"
	sessionOpts := opts.Emitter
	sessionOpts.BatchSize = min(sessionOpts.BatchSize, maxSessionBatch)
	a.sessionRecords = newEmitter("sessions", sessionOpts, func(ctx context.Context, batch []sessionRecord) error {
		body := sessionBatch(batch)
		from, through := a.delivery.mark(batch)
		body.DeliveredFrom, body.DeliveredThrough = &from, &through
		return postJSON(ctx, client, sessionsURL, cfg.Evidence.Token, body, nil)
	}, log)
	a.sessionRecords.heartbeatDue = a.delivery.heartbeatDue
	a.sessionRecords.rejected = a.delivery.rejected
	a.sessionRecords.final = func(ctx context.Context) error {
		from, through, ok := a.delivery.end()
		if !ok {
			return nil
		}
		body := sessionBatch(nil)
		body.DeliveredFrom, body.DeliveredThrough, body.CleanEnd = &from, &through, true
		return postJSON(ctx, client, sessionsURL, cfg.Evidence.Token, body, nil)
	}
	return a
}

// RunApp serves the analytics API on cfg.ListenAddr until ctx ends. Then it
// stops taking requests, waits for open ones and flushes the queued events,
// receipts and session records. After a stop without errors, the last
// session batch ends the delivery run cleanly. Each of the last two steps
// takes up to 5 seconds, so the Fly kill_timeout must be at least 15
// seconds.
func RunApp(ctx context.Context, cfg AppConfig, logger *slog.Logger) error {
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	var adminLn net.Listener
	if cfg.Admin != nil {
		if adminLn, err = net.Listen("tcp", cfg.Admin.ListenAddr); err != nil {
			ln.Close()
			return fmt.Errorf("listen for the admin port: %w", err)
		}
	}
	return newApp(cfg, defaultAppOptions(), clock.System{}, logger).serve(ctx, ln, adminLn)
}

// serve serves the API on ln and, when adminLn is not nil, the admin port
// on adminLn.
func (a *app) serve(ctx context.Context, ln, adminLn net.Listener) error {
	if adminLn != nil {
		admin := &http.Server{
			Handler:           a.adminHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
		}
		go admin.Serve(adminLn)
		defer admin.Close()
		a.log.Info("demo admin port listening", "addr", adminLn.Addr().String(), "app", a.cfg.Admin.App)
	}
	// The emitters stop after the server, so the last requests reach the
	// queues before the final flush.
	emitCtx, stopEmitters := context.WithCancel(context.WithoutCancel(ctx))
	defer stopEmitters()
	var wg sync.WaitGroup
	if a.events != nil {
		wg.Go(func() { a.events.Run(emitCtx) })
	}
	wg.Go(func() { a.receipts.Run(emitCtx) })
	wg.Go(func() { a.sessionRecords.Run(emitCtx) })

	srv := &http.Server{
		Handler:           a.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	a.log.Info("demo app listening", "addr", ln.Addr().String(), "records", DatasetSize)

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-served:
		runErr = fmt.Errorf("serve: %w", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.opts.ShutdownTimeout)
	defer cancel()
	switch err := srv.Shutdown(shutdownCtx); {
	case err != nil:
		a.log.Error("http shutdown", "err", err)
	case runErr == nil:
		// Every request has finished and no new one can start, so the
		// final session flush may end the run cleanly.
		a.delivery.stop()
	}
	stopEmitters()
	wg.Wait()
	_, eventsDropped := a.eventCounts()
	a.log.Info("demo app stopped", "events_dropped", eventsDropped, "receipts_dropped", a.receipts.Dropped())
	return runErr
}

// eventCounts returns the queued and dropped access events, or zeros when
// the app sends none.
func (a *app) eventCounts() (queued int, dropped int64) {
	if a.events == nil {
		return 0, 0
	}
	return a.events.Queued(), a.events.Dropped()
}

func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.handleHealth)
	mux.HandleFunc("GET /v1/records", a.handleRecords)
	mux.HandleFunc("POST /v1/bookings", a.handleBooking)
	mux.HandleFunc("POST /auth/login", a.handleLogin)
	mux.HandleFunc("GET /v1/account", a.handleAccount)
	mux.HandleFunc("GET /v1/customers/export", a.handleExport)
	return mux
}

type pageJSON struct {
	Page         int          `json:"page"`
	Limit        int          `json:"limit"`
	TotalRecords int          `json:"total_records"`
	TotalPages   int          `json:"total_pages"`
	NextPage     *int         `json:"next_page"`
	Records      []recordJSON `json:"records"`
}

func (a *app) handleRecords(w http.ResponseWriter, r *http.Request) {
	// The mux sends HEAD to GET routes. A HEAD request returns no records,
	// so it must not produce a receipt.
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	start := a.clock.Now()
	requestRef := a.requestRef(r.Header.Get("X-Request-Id"), start)
	w.Header().Set("X-Request-Id", requestRef)
	rc := responseReceipt{
		RequestRef: requestRef,
		RegionRef:  regionRef(r.Header.Get("Fly-Region")),
		ObservedAt: start,
	}

	cred, ok, revoked := a.authenticate(r)
	var status int
	switch {
	case !ok:
		status = http.StatusUnauthorized
		rc.CredentialRef, rc.IntegrationRef, rc.Outcome = unknownRef, unknownRef, outcomeDenied
		if revoked {
			rc.CredentialRef, rc.IntegrationRef = cred.credentialRef, cred.integrationRef
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, status, "missing or invalid bearer token")
	default:
		rc.CredentialRef, rc.IntegrationRef = cred.credentialRef, cred.integrationRef
		page, limit, err := parsePaging(r.URL.Query())
		if err != nil {
			status = http.StatusBadRequest
			rc.Outcome = outcomeInvalid
			writeError(w, status, err.Error())
			break
		}
		status = http.StatusOK
		rc.Outcome = outcomeSuccess
		resp := pageJSON{Page: page, Limit: limit, TotalRecords: DatasetSize, TotalPages: PageCount(limit)}
		// parsePaging has checked the bounds, so pageRecords cannot fail.
		resp.Records, _ = pageRecords(page, limit)
		if page <= resp.TotalPages {
			rc.FirstRecord, rc.RecordCount = pageRange(page, limit)
		}
		if page < resp.TotalPages {
			next := page + 1
			resp.NextPage = &next
		}
		writeJSON(w, status, resp)
	}

	a.record(rc)
	a.logCompleted(r, start, status, rc.Outcome, rc.CredentialRef, rc.RegionRef, rc.RequestRef, rc.RecordCount)
}

// logCompleted writes one line per completed request, with an explicit
// completion marker, so a log mapping can tell it from other lines. The
// method and the route template are separate fields, as in common request
// logs. r.Pattern holds both, such as "GET /v1/records".
func (a *app) logCompleted(r *http.Request, start time.Time, status int, outcome, credentialRef, region, requestRef string, records int) {
	a.logRequest(r, start, status, outcome, region, requestRef, records, "credential_ref", credentialRef)
}

// logAccountCompleted is logCompleted for the sign-in and session routes,
// whose lines also name account_ref: the account that the app
// authenticated for the request. That is the account of a session that the
// app knows, also an ended one, or of a sign-in with the right password.
// It is empty for every other request.
func (a *app) logAccountCompleted(r *http.Request, start time.Time, status int, outcome, credentialRef, accountRef, region,
	requestRef string, records int) {
	a.logRequest(r, start, status, outcome, region, requestRef, records, "credential_ref", credentialRef, "account_ref", accountRef)
}

// logRequest writes the completion line, with the ref attributes refs
// after the outcome.
func (a *app) logRequest(r *http.Request, start time.Time, status int, outcome, region, requestRef string, records int, refs ...any) {
	_, route, _ := strings.Cut(r.Pattern, " ")
	attrs := append([]any{"method", r.Method, "route", route, "status", status, "outcome", outcome}, refs...)
	attrs = append(attrs, "region_ref", region, "request_ref", requestRef, "records", records,
		"duration_ms", a.clock.Now().Sub(start).Milliseconds())
	a.log.Info("request.completed", attrs...)
}

// requestRef returns the ref for a request. It accepts a well-formed client
// ID once in two minutes. A repeated ID gets a fresh server ID, because the
// evidence service would keep only one receipt for it.
func (a *app) requestRef(clientID string, now time.Time) string {
	if requestIDPattern.MatchString(clientID) {
		if a.refs.claim(clientID, now) {
			return clientID
		}
		a.log.Warn("client request ID not accepted, using a server ID",
			"client_request_id", clientID, "replaced_total", a.replacedIDs.Add(1))
	}
	ref := a.newID()
	// A client must not reuse a server ID either.
	a.refs.claim(ref, now)
	return ref
}

// record queues the access event and the response receipt of one request.
func (a *app) record(rc responseReceipt) {
	if a.events != nil {
		a.events.Enqueue(eventJSON{
			Schema:         ingest.SchemaVersion,
			Source:         a.cfg.Source,
			EventID:        "evt-" + a.newID(),
			ObservedAt:     rc.ObservedAt,
			Service:        a.cfg.Service,
			Environment:    a.cfg.Environment,
			Kind:           ingest.KindReadCompleted,
			IntegrationRef: rc.IntegrationRef,
			CredentialRef:  rc.CredentialRef,
			RequestRef:     rc.RequestRef,
			RegionRef:      rc.RegionRef,
			Outcome:        rc.Outcome,
		})
	}
	a.receipts.Enqueue(rc)
}

// authenticate finds the credential for the request's bearer token. It
// compares fixed-size digests in constant time and checks every entry, so
// timing does not reveal which token matched. A revoked credential gets
// the answer of an unknown token, but authenticate still returns it with
// revoked set, so the log line and the receipt name the refused key.
func (a *app) authenticate(r *http.Request) (cred credentialEntry, ok, revoked bool) {
	scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return credentialEntry{}, false, false
	}
	digest := sha256.Sum256([]byte(token))
	matched := 0
	for _, c := range a.creds {
		eq := subtle.ConstantTimeCompare(digest[:], c.digest[:])
		if eq == 1 {
			cred = c
		}
		matched |= eq
	}
	switch {
	case matched != 1:
		return credentialEntry{}, false, false
	case a.revoked.has(cred.credentialRef):
		return cred, false, true
	}
	return cred, true, false
}

// regionRef maps the Fly-Region header, which Fly's proxy sets to the region
// that accepted the connection, to a region ref.
func regionRef(header string) string {
	if region := strings.ToLower(header); flyRegionPattern.MatchString(region) {
		return "fly-" + region
	}
	return "fly-local"
}

func parsePaging(q url.Values) (page, limit int, err error) {
	page, limit = 1, defaultPageLimit
	if v := q.Get("page"); v != "" {
		page, err = strconv.Atoi(v)
		if err != nil || page < 1 {
			return 0, 0, errors.New("page must be a positive integer")
		}
	}
	if v := q.Get("limit"); v != "" {
		limit, err = strconv.Atoi(v)
		if err != nil || limit < 1 || limit > MaxPageLimit {
			return 0, 0, fmt.Errorf("limit must be between 1 and %d", MaxPageLimit)
		}
	}
	return page, limit, nil
}

func (a *app) handleHealth(w http.ResponseWriter, r *http.Request) {
	eventsQueued, eventsDropped := a.eventCounts()
	sessions, evicted := a.sessions.counts()
	writeJSON(w, http.StatusOK, struct {
		Status                string `json:"status"`
		Records               int    `json:"records"`
		EventsQueued          int    `json:"events_queued"`
		EventsDropped         int64  `json:"events_dropped"`
		ReceiptsQueued        int    `json:"receipts_queued"`
		ReceiptsDropped       int64  `json:"receipts_dropped"`
		RequestIDsReplaced    int64  `json:"request_ids_replaced"`
		Sessions              int    `json:"sessions"`
		SessionsEvicted       int64  `json:"sessions_evicted"`
		SessionRecordsQueued  int    `json:"session_records_queued"`
		SessionRecordsDropped int64  `json:"session_records_dropped"`
	}{"ok", DatasetSize, eventsQueued, eventsDropped, a.receipts.Queued(), a.receipts.Dropped(), a.replacedIDs.Load(),
		sessions, evicted, a.sessionRecords.Queued(), a.sessionRecords.Dropped()})
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
