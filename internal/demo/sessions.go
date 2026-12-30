package demo

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// Session limits. The app forgets a session one memory span after it
// expires; until then, a request with its token still logs its ref.
const (
	sessionLifetime = 30 * time.Minute
	sessionMemory   = 30 * time.Minute
	// maxSessions bounds the sessions that the app knows. The sign-in
	// client starts about 13 sessions a minute, so about 800 at a time.
	maxSessions = 10_000
	// sessionCookie names the cookie that carries the session token.
	sessionCookie = "session"
)

// Sign-in limits.
const (
	maxLoginBody  = 4 << 10
	maxLoginField = 256
	// maxCustomerRecords bounds one account's export, so one session
	// request record stays near 13 KB.
	maxCustomerRecords = 1000
	// maxSessionBatch caps a batch of session records. With at most
	// maxCustomerRecords refs in each, a batch stays near 650 KB, under the
	// evidence service's 1 MiB body limit.
	maxSessionBatch = 50
)

// sessionRefPattern is the form of a session ref. The ref is opaque and
// not secret; the token is a different random value.
var sessionRefPattern = regexp.MustCompile(`^sess-[0-9a-f]{16}$`)

// account is an account that can sign in. The app keeps a digest of the
// password only, and it compares the username and the password through
// their digests in constant time.
type account struct {
	username       string
	usernameDigest [sha256.Size]byte
	passwordDigest [sha256.Size]byte
	ref            string
	// firstRecord and records are the account's slice of the dataset.
	firstRecord, records int
}

// newAccounts returns the accounts that can sign in, each with its slice of
// the dataset. An account without a password owns its slice anyway, so the
// slices of the others do not move when a password is missing.
func newAccounts(cfg []AppAccount) []account {
	var out []account
	next := 0
	for _, c := range cfg {
		first := next
		next += c.CustomerRecords
		if c.Password == "" {
			continue
		}
		out = append(out, account{
			username:       c.Username,
			usernameDigest: sha256.Sum256([]byte(c.Username)),
			passwordDigest: sha256.Sum256([]byte(c.Password)),
			ref:            c.AccountRef,
			firstRecord:    first,
			records:        c.CustomerRecords,
		})
	}
	return out
}

// signIn finds the account for a username and a password. It checks every
// account, so timing does not reveal whether the username exists.
func (a *app) signIn(username, password string) (account, bool) {
	user, pass := sha256.Sum256([]byte(username)), sha256.Sum256([]byte(password))
	var found account
	matched := 0
	for _, acct := range a.accounts {
		eq := subtle.ConstantTimeCompare(user[:], acct.usernameDigest[:]) & subtle.ConstantTimeCompare(pass[:], acct.passwordDigest[:])
		if eq == 1 {
			found = acct
		}
		matched |= eq
	}
	return found, matched == 1
}

// session is one signed-in session.
type session struct {
	ref       string
	account   account
	expiresAt time.Time
	digest    [sha256.Size]byte
}

// sessionStore holds the sessions in memory, safe for concurrent use. It
// keeps digests of the tokens only. A map lookup by digest reveals nothing
// useful about a token through its timing.
type sessionStore struct {
	mu      sync.Mutex
	limit   int
	byToken map[[sha256.Size]byte]*session
	byRef   map[string]*session
	// order holds the sessions in order of start, which is also the order
	// in which the store forgets them.
	order   []*session
	evicted int64
}

func newSessionStore(limit int) *sessionStore {
	return &sessionStore{limit: limit, byToken: map[[sha256.Size]byte]*session{}, byRef: map[string]*session{}}
}

// start begins a session for acct and returns its secret token. When the
// store is full, it forgets the oldest session, so a flood of sign-ins
// cannot exhaust memory.
func (s *sessionStore) start(acct account, now time.Time) (string, session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	for len(s.order) >= s.limit {
		s.dropOldestLocked()
		s.evicted++
	}
	var token string
	sess := &session{account: acct, expiresAt: now.Add(sessionLifetime)}
	for {
		token = newToken()
		sess.digest = sha256.Sum256([]byte(token))
		sess.ref = newSessionRef()
		_, tokenTaken := s.byToken[sess.digest]
		_, refTaken := s.byRef[sess.ref]
		if !tokenTaken && !refTaken {
			break
		}
	}
	s.byToken[sess.digest] = sess
	s.byRef[sess.ref] = sess
	s.order = append(s.order, sess)
	return token, *sess
}

// lookup returns the session of a token, also an expired one that the
// store still knows.
func (s *sessionStore) lookup(token string, now time.Time) (session, bool) {
	if token == "" {
		return session{}, false
	}
	digest := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	sess, ok := s.byToken[digest]
	if !ok {
		return session{}, false
	}
	return *sess, true
}

// known reports whether the store still knows a session ref.
func (s *sessionStore) known(ref string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	_, ok := s.byRef[ref]
	return ok
}

// liveOf counts the sessions of an account that have not expired.
func (s *sessionStore) liveOf(accountRef string, now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sess := range s.order {
		if sess.account.ref == accountRef && now.Before(sess.expiresAt) {
			n++
		}
	}
	return n
}

// counts returns the sessions that the store knows and the sessions that it
// forgot early because it was full.
func (s *sessionStore) counts() (known int, evicted int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.order), s.evicted
}

func (s *sessionStore) pruneLocked(now time.Time) {
	for len(s.order) > 0 && !now.Before(s.order[0].expiresAt.Add(sessionMemory)) {
		s.dropOldestLocked()
	}
}

func (s *sessionStore) dropOldestLocked() {
	old := s.order[0]
	delete(s.byToken, old.digest)
	delete(s.byRef, old.ref)
	s.order[0] = nil
	s.order = s.order[1:]
}

// newSessionRef returns "sess-" and 16 random lowercase hex characters.
func newSessionRef() string {
	var b [8]byte
	rand.Read(b[:])
	return "sess-" + hex.EncodeToString(b[:])
}

// sessionStartedJSON is the wire form of a started session.
type sessionStartedJSON struct {
	SessionRef string `json:"session_ref"`
	AccountRef string `json:"account_ref"`
	// RequestRef names the sign-in request.
	RequestRef string    `json:"request_ref"`
	RegionRef  string    `json:"region_ref"`
	StartedAt  time.Time `json:"started_at"`
}

// sessionRequest is a queued record of one request that named a session.
// Like a response receipt, it keeps the range of the records it returned.
type sessionRequest struct {
	SessionRef  string
	RequestRef  string
	Operation   string
	Status      int
	Outcome     string
	ObservedAt  time.Time
	FirstRecord int
	RecordCount int
}

// sessionRequestJSON is the wire form of a session request.
type sessionRequestJSON struct {
	SessionRef string    `json:"session_ref"`
	RequestRef string    `json:"request_ref"`
	Operation  string    `json:"operation"`
	Status     int       `json:"status"`
	Outcome    string    `json:"outcome"`
	ObservedAt time.Time `json:"observed_at"`
	RowCount   int       `json:"row_count"`
	// RecordRefs is [] for a request that returned no records.
	RecordRefs []string `json:"record_refs"`
}

func (q sessionRequest) wire() sessionRequestJSON {
	refs := make([]string, q.RecordCount)
	for i := range refs {
		refs[i] = recordRef(q.FirstRecord + i)
	}
	return sessionRequestJSON{
		SessionRef: q.SessionRef,
		RequestRef: q.RequestRef,
		Operation:  q.Operation,
		Status:     q.Status,
		Outcome:    q.Outcome,
		ObservedAt: q.ObservedAt,
		RowCount:   q.RecordCount,
		RecordRefs: refs,
	}
}

// sessionRecord is one queued session record: a started session or a
// request of a session. delivery is the ID that sessionDelivery.begin gave
// the request that made it.
type sessionRecord struct {
	started  *sessionStartedJSON
	request  *sessionRequest
	delivery uint64
}

// at is the time of the record.
func (r sessionRecord) at() time.Time {
	if r.started != nil {
		return r.started.StartedAt
	}
	return r.request.ObservedAt
}

// sessionBatchJSON is the body of POST /v1/sessions. The delivery mark
// says that the app has sent every session record from DeliveredFrom up
// to DeliveredThrough, in this batch or an earlier one. CleanEnd says that
// the run ended at DeliveredThrough and the app took no request after it.
// Only the last batch of a graceful stop sets it. Every other batch leaves
// the field out, so an evidence service without the field refuses only
// that last batch.
type sessionBatchJSON struct {
	Sessions         []sessionStartedJSON `json:"sessions"`
	Requests         []sessionRequestJSON `json:"requests"`
	DeliveredFrom    *time.Time           `json:"delivered_from"`
	DeliveredThrough *time.Time           `json:"delivered_through"`
	CleanEnd         bool                 `json:"clean_end,omitempty"`
}

// sessionHeartbeat is the longest time between two session batches. The
// emitter sends a batch without records when no record went out for that
// long, so the evidence service can tell a quiet app from a silent one.
const sessionHeartbeat = 30 * time.Second

// sessionDelivery keeps the delivery mark of the session records, safe for
// concurrent use. Each request that may make a session record holds its
// start time open from begin until the emitter takes its record, or until
// done when it makes none. A mark never reaches past an open time, so
// every record before the mark is in the batch that carries it or in an
// earlier one. When the app loses a record, the run starts again after the
// record's time, and later marks never cover it. After a graceful stop,
// the run ends cleanly.
type sessionDelivery struct {
	mu    sync.Mutex
	clock clockReader
	// from is the start of the current run.
	from time.Time
	next uint64
	open map[uint64]time.Time
	// lastMark is when the emitter last took a mark.
	lastMark time.Time
	// stopped is set when the app has stopped taking requests and every
	// request has finished.
	stopped bool
}

func newSessionDelivery(clk clockReader) *sessionDelivery {
	now := clk.Now()
	return &sessionDelivery{clock: clk, from: now, open: map[uint64]time.Time{}, lastMark: now}
}

// begin returns an ID and the start time of a request that may make a
// session record. It reads the clock under the lock, so no mark taken
// before it reaches past the time it returns.
func (d *sessionDelivery) begin() (uint64, time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.clock.Now()
	d.next++
	d.open[d.next] = now
	return d.next, now
}

// done releases the time of a request that made no session record.
func (d *sessionDelivery) done(id uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.open, id)
}

// lost releases the time of a record that the app could not queue, and
// starts a new run after it.
func (d *sessionDelivery) lost(id uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t, ok := d.open[id]; ok {
		delete(d.open, id)
		d.restartAfterLocked(t)
	}
}

// rejected starts a new run after the records of a batch that the
// evidence service refused for good.
func (d *sessionDelivery) rejected(batch []sessionRecord) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range batch {
		d.restartAfterLocked(r.at())
	}
}

func (d *sessionDelivery) restartAfterLocked(t time.Time) {
	from := d.clock.Now()
	if !from.After(t) {
		from = t.Add(time.Nanosecond)
	}
	if from.After(d.from) {
		d.from = from
	}
}

// mark releases the times of the records in batch and returns the
// delivery mark that goes with it: every record of the run from from up to
// through is in batch or in an earlier batch.
func (d *sessionDelivery) mark(batch []sessionRecord) (from, through time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, r := range batch {
		delete(d.open, r.delivery)
	}
	now := d.clock.Now()
	d.lastMark, through = now, now
	for _, t := range d.open {
		if !t.Before(d.from) && t.Before(through) {
			through = t
		}
	}
	if through.Before(d.from) {
		through = d.from
	}
	return d.from, through
}

// stop records that the app has stopped taking requests and that every
// request has finished.
func (d *sessionDelivery) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
}

// end returns the mark of the batch that ends the run cleanly: every record
// of the run from from up to through has gone out in an earlier batch, and
// the app takes no request after through. ok is false before stop, and
// while a request still holds its time open.
func (d *sessionDelivery) end() (from, through time.Time, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.stopped || len(d.open) > 0 {
		return time.Time{}, time.Time{}, false
	}
	through = d.clock.Now()
	if through.Before(d.from) {
		through = d.from
	}
	return d.from, through, true
}

// heartbeatDue reports whether no mark went out for sessionHeartbeat.
func (d *sessionDelivery) heartbeatDue() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.clock.Now().Before(d.lastMark.Add(sessionHeartbeat))
}

// queueSessionRecord queues r for the request with the delivery ID id. A
// full queue loses the record.
func (a *app) queueSessionRecord(id uint64, r sessionRecord) {
	r.delivery = id
	if !a.sessionRecords.Enqueue(r) {
		a.delivery.lost(id)
	}
}

func sessionBatch(batch []sessionRecord) sessionBatchJSON {
	body := sessionBatchJSON{Sessions: []sessionStartedJSON{}, Requests: []sessionRequestJSON{}}
	for _, r := range batch {
		if r.started != nil {
			body.Sessions = append(body.Sessions, *r.started)
		} else {
			body.Requests = append(body.Requests, r.request.wire())
		}
	}
	return body
}

type loginJSON struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// sessionJSON is the answer to a successful sign-in.
type sessionJSON struct {
	SessionToken string    `json:"session_token"`
	SessionRef   string    `json:"session_ref"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// resetRequired is the error code of a sign-in to an account that the
// admin port reset.
const resetRequired = "password_reset_required"

// handleLogin signs an account in. A wrong password and an unknown
// username get the same answer. The right password of a reset account gets
// 403 with the code password_reset_required, and no session. The log line
// names no credential, because a sign-in attempt has none. It names the
// account only when the password was right, so the log never ties a wrong
// password to an account.
func (a *app) handleLogin(w http.ResponseWriter, r *http.Request) {
	delivery, start := a.delivery.begin()
	queued := false
	defer func() {
		if !queued {
			a.delivery.done(delivery)
		}
	}()
	requestRef := a.requestRef(r.Header.Get("X-Request-Id"), start)
	w.Header().Set("X-Request-Id", requestRef)
	region := regionRef(r.Header.Get("Fly-Region"))
	status, outcome, accountRef := http.StatusOK, outcomeSuccess, ""
	login, err := readLogin(w, r)
	switch {
	case err != nil:
		status, outcome = http.StatusBadRequest, outcomeInvalid
		writeError(w, status, "the body must be a JSON object with a username and a password")
	default:
		acct, ok := a.signIn(login.Username, login.Password)
		if !ok {
			status, outcome = http.StatusUnauthorized, outcomeDenied
			writeError(w, status, "the username or the password is wrong")
			break
		}
		accountRef = acct.ref
		if a.revoked.accountReset(acct.ref) {
			status, outcome = http.StatusForbidden, resetRequired
			writeJSON(w, status, map[string]string{"error": "the account must set a new password before it can sign in",
				"error_code": resetRequired})
			break
		}
		token, sess := a.sessions.start(acct, start)
		a.queueSessionRecord(delivery, sessionRecord{started: &sessionStartedJSON{
			SessionRef: sess.ref, AccountRef: acct.ref, RequestRef: requestRef, RegionRef: region, StartedAt: start,
		}})
		queued = true
		http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: token, Path: "/", MaxAge: int(sessionLifetime / time.Second),
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		writeJSON(w, status, sessionJSON{SessionToken: token, SessionRef: sess.ref, ExpiresAt: sess.expiresAt.UTC()})
	}
	a.logAccountCompleted(r, start, status, outcome, "", accountRef, region, requestRef, 0)
}

// readLogin reads a sign-in body: one JSON object with a username and a
// password, each 1 to maxLoginField bytes, and nothing else.
func readLogin(w http.ResponseWriter, r *http.Request) (loginJSON, error) {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody))
	dec.DisallowUnknownFields()
	var in loginJSON
	if err := dec.Decode(&in); err != nil {
		return loginJSON{}, err
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return loginJSON{}, errors.New("data after the JSON object")
	}
	if in.Username == "" || in.Password == "" || len(in.Username) > maxLoginField || len(in.Password) > maxLoginField {
		return loginJSON{}, errors.New("username and password must each have 1 to 256 bytes")
	}
	return in, nil
}

// accountJSON is the profile that GET /v1/account returns. It holds no
// customer record.
type accountJSON struct {
	AccountRef       string    `json:"account_ref"`
	Username         string    `json:"username"`
	CustomerRecords  int       `json:"customer_records"`
	SessionRef       string    `json:"session_ref"`
	SessionExpiresAt time.Time `json:"session_expires_at"`
}

// exportJSON is the answer of GET /v1/customers/export: every customer
// record that the account owns.
type exportJSON struct {
	AccountRef   string               `json:"account_ref"`
	TotalRecords int                  `json:"total_records"`
	Records      []customerRecordJSON `json:"records"`
}

// customerRecordJSON is one record of the synthetic dataset, without the
// dataset's account field, which names another kind of account.
type customerRecordJSON struct {
	Ref        string    `json:"ref"`
	Event      string    `json:"event"`
	OccurredAt time.Time `json:"occurred_at"`
}

func (a *app) handleAccount(w http.ResponseWriter, r *http.Request) {
	a.serveSession(w, r, func(sess session) (int, int, int) {
		writeJSON(w, http.StatusOK, accountJSON{
			AccountRef: sess.account.ref, Username: sess.account.username, CustomerRecords: sess.account.records,
			SessionRef: sess.ref, SessionExpiresAt: sess.expiresAt.UTC(),
		})
		return http.StatusOK, 0, 0
	})
}

func (a *app) handleExport(w http.ResponseWriter, r *http.Request) {
	a.serveSession(w, r, func(sess session) (int, int, int) {
		first, n := sess.account.firstRecord, sess.account.records
		out := exportJSON{AccountRef: sess.account.ref, TotalRecords: n, Records: make([]customerRecordJSON, n)}
		for i := range out.Records {
			rec := recordAt(first + i)
			out.Records[i] = customerRecordJSON{Ref: rec.Ref, Event: rec.Event, OccurredAt: rec.OccurredAt}
		}
		writeJSON(w, http.StatusOK, out)
		return http.StatusOK, first, n
	})
}

// serveSession runs serve for a request with an active session. serve
// writes the answer and returns its status and the range of the records it
// returned. A request without a token or with an unknown one gets 401 and
// logs no credential. A session has ended when it expired, when the admin
// port invalidated it, or when the admin port reset its account. A request
// with an ended session gets 401 and logs the session's ref. A request
// with a known session logs its account too, and gets a session request
// record.
func (a *app) serveSession(w http.ResponseWriter, r *http.Request, serve func(session) (status, first, count int)) {
	// The mux sends HEAD to GET routes. A HEAD request returns no records,
	// so it must not produce a record.
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	delivery, start := a.delivery.begin()
	queued := false
	defer func() {
		if !queued {
			a.delivery.done(delivery)
		}
	}()
	requestRef := a.requestRef(r.Header.Get("X-Request-Id"), start)
	w.Header().Set("X-Request-Id", requestRef)
	var token string
	if c, err := r.Cookie(sessionCookie); err == nil {
		token = c.Value
	}
	sess, known := a.sessions.lookup(token, start)
	status, outcome, credentialRef, accountRef := http.StatusUnauthorized, outcomeDenied, "", ""
	first, count := 0, 0
	if known {
		accountRef = sess.account.ref
	}
	switch {
	case !known:
		writeError(w, status, "sign in first")
	case !start.Before(sess.expiresAt) || a.revoked.sessionInvalidated(sess.ref) || a.revoked.accountReset(sess.account.ref):
		credentialRef = sess.ref
		writeError(w, status, "the session has ended; sign in again")
	default:
		credentialRef, outcome = sess.ref, outcomeSuccess
		status, first, count = serve(sess)
	}
	if known {
		a.queueSessionRecord(delivery, sessionRecord{request: &sessionRequest{
			SessionRef: sess.ref, RequestRef: requestRef, Operation: r.Pattern, Status: status, Outcome: outcome,
			ObservedAt: start, FirstRecord: first, RecordCount: count,
		}})
		queued = true
	}
	a.logAccountCompleted(r, start, status, outcome, credentialRef, accountRef, regionRef(r.Header.Get("Fly-Region")), requestRef, count)
}
