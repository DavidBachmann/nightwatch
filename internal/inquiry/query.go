package inquiry

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// PriorDays is how many earlier windows a comparison looks at, one
// comparison period apart.
const PriorDays = 7

// MinPriorWindows is the fewest observed prior windows that allow a novelty
// claim. With fewer, a case gives descriptive counts only.
const MinPriorWindows = 3

// DefaultPeriod is the comparison period of a question that names none: the
// same clock interval on earlier dates.
const DefaultPeriod = 24 * time.Hour

// Interval is a half-open UTC interval: it holds From and excludes To.
type Interval struct {
	From time.Time
	To   time.Time
}

// Prior is the interval k comparison periods earlier. Times are UTC, so a
// period of 24 hours gives the same clock interval k dates earlier.
func (i Interval) Prior(k int, period time.Duration) Interval {
	d := time.Duration(k) * period
	return Interval{From: i.From.Add(-d), To: i.To.Add(-d)}
}

// priors are the comparison windows, one period back first.
func (i Interval) priors(period time.Duration) []Interval {
	out := make([]Interval, PriorDays)
	for k := range out {
		out[k] = i.Prior(k+1, period)
	}
	return out
}

// overlaps reports whether i and j share an instant.
func (i Interval) overlaps(j Interval) bool { return i.From.Before(j.To) && j.From.Before(i.To) }

func (i Interval) contains(t time.Time) bool { return !t.Before(i.From) && t.Before(i.To) }

func (i Interval) equal(j Interval) bool { return i.From.Equal(j.From) && i.To.Equal(j.To) }

func (i Interval) utc() Interval { return Interval{From: i.From.UTC(), To: i.To.UTC()} }

// Scope is the app that a case is about: one source, service and
// environment. Every query of a case stays inside its scope.
type Scope struct {
	Source      string
	Service     string
	Environment string
}

// Selector picks the observations of a scope in a window. Each non-empty
// filter must match exactly.
type Selector struct {
	Window     Interval
	Operation  string
	Credential string
	// NoCredential selects only the completions that name no credential.
	// It never goes with a Credential.
	NoCredential bool
	Tenant       string
	Region       string
}

// in returns the selector's filters applied to another window. A comparison
// uses it, so both sides select the same operation and credential.
func (s Selector) in(w Interval) Selector {
	s.Window = w
	return s
}

func (s Selector) equal(t Selector) bool {
	return s.Window.equal(t.Window) && s.Operation == t.Operation && s.Credential == t.Credential &&
		s.NoCredential == t.NoCredential && s.Tenant == t.Tenant && s.Region == t.Region
}

func (s Selector) matches(o storedObservation) bool {
	return s.Window.contains(o.time) &&
		(s.Operation == "" || o.operation == s.Operation) &&
		(s.Credential == "" || o.credential == s.Credential) &&
		(!s.NoCredential || o.credential == "") &&
		(s.Tenant == "" || o.tenant == s.Tenant) &&
		(s.Region == "" || o.region == s.Region)
}

// where returns the SQL condition and arguments that select the selector's
// observations in a snapshot.
func (s Selector) where(snapshot int64, scope Scope) (string, []any) {
	cond := []string{"snapshot_id = ?", "service = ?", "environment = ?", "time >= ?", "time < ?"}
	args := []any{snapshot, scope.Service, scope.Environment, dbTime(s.Window.From), dbTime(s.Window.To)}
	for _, f := range []struct{ column, value string }{
		{"operation", s.Operation}, {"credential_ref", s.Credential}, {"tenant_ref", s.Tenant}, {"region", s.Region},
	} {
		if f.value != "" {
			cond = append(cond, f.column+" = ?")
			args = append(args, f.value)
		}
	}
	if s.NoCredential {
		cond = append(cond, "credential_ref = ''")
	}
	return strings.Join(cond, " AND "), args
}

// notUniqueSQL is true for an observation that does not name one unique
// request: it has no request ID, or its ID holds only inside an ID scope.
const notUniqueSQL = `(request_id = '' OR id_scope <> '')`

// namesUniqueRequest is notUniqueSQL's opposite, in Go.
func (o storedObservation) namesUniqueRequest() bool { return o.requestID != "" && o.idScope == "" }

// stats summarizes a set of observations. Every count except observations
// and the outcome counts is over the successful members only.
type stats struct {
	observations, successes, denied, clientErrors, serverErrors int64
	// notUnique counts members of any outcome that do not name a unique
	// request.
	notUnique int64

	noCredential, credentials int64
	noTenant, tenants         int64
	noRows, rows              int64
	notListed, records        int64
	operations                int64
	exceptions                int64
	// unapproved counts members of any outcome on a route that the owner
	// has not approved.
	unapproved int64

	first, last time.Time // of the successful members; zero without any
}

// queryStats computes stats for the observations of a snapshot that cond
// selects. cond may refer to observation columns.
func queryStats(ctx context.Context, q querier, snapshot int64, cond string, args []any) (stats, error) {
	var (
		st          stats
		first, last sql.NullString
	)
	err := q.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(outcome = 'success'), 0),
		COALESCE(SUM(outcome = 'denied'), 0),
		COALESCE(SUM(outcome = 'client_error'), 0),
		COALESCE(SUM(outcome = 'server_error'), 0),
		COALESCE(SUM(`+notUniqueSQL+`), 0),
		COALESCE(SUM(outcome = 'success' AND credential_ref = ''), 0),
		COUNT(DISTINCT CASE WHEN outcome = 'success' AND credential_ref <> '' THEN credential_ref END),
		COALESCE(SUM(outcome = 'success' AND tenant_ref = ''), 0),
		COUNT(DISTINCT CASE WHEN outcome = 'success' AND tenant_ref <> '' THEN tenant_ref END),
		COALESCE(SUM(outcome = 'success' AND row_count IS NULL), 0),
		COALESCE(SUM(CASE WHEN outcome = 'success' THEN row_count END), 0),
		COALESCE(SUM(outcome = 'success' AND records_listed = 0), 0),
		COUNT(DISTINCT CASE WHEN outcome = 'success' THEN operation END),
		COALESCE(SUM(outcome = 'success' AND exception = 1), 0),
		COALESCE(SUM(unapproved), 0),
		MIN(CASE WHEN outcome = 'success' THEN time END),
		MAX(CASE WHEN outcome = 'success' THEN time END)
		FROM observations WHERE `+cond, args...).Scan(
		&st.observations, &st.successes, &st.denied, &st.clientErrors, &st.serverErrors, &st.notUnique,
		&st.noCredential, &st.credentials, &st.noTenant, &st.tenants,
		&st.noRows, &st.rows, &st.notListed, &st.operations, &st.exceptions, &st.unapproved, &first, &last)
	if err != nil {
		return stats{}, fmt.Errorf("query stats: %w", err)
	}
	if first.Valid {
		if st.first, err = parseDBTime(first.String); err != nil {
			return stats{}, err
		}
		if st.last, err = parseDBTime(last.String); err != nil {
			return stats{}, err
		}
	}
	if st.successes == st.notListed {
		return st, nil
	}
	err = q.QueryRowContext(ctx, `SELECT COUNT(DISTINCT r.record_ref) FROM observation_records r
		WHERE r.snapshot_id = ? AND r.seq IN (SELECT seq FROM observations WHERE outcome = 'success' AND `+cond+`)`,
		append([]any{snapshot}, args...)...).Scan(&st.records)
	if err != nil {
		return stats{}, fmt.Errorf("query records: %w", err)
	}
	return st, nil
}

func selectorStats(ctx context.Context, q querier, snapshot int64, scope Scope, sel Selector) (stats, error) {
	cond, args := sel.where(snapshot, scope)
	return queryStats(ctx, q, snapshot, cond, args)
}

func memberStats(ctx context.Context, q querier, snapshot int64, caseID, ref string) (stats, error) {
	return queryStats(ctx, q, snapshot,
		`snapshot_id = ? AND seq IN (SELECT seq FROM subset_members WHERE case_id = ? AND ref = ?)`,
		[]any{snapshot, caseID, ref})
}

// windowObserved reports whether the scope has any observation in w. A
// window without observations is not observed: it says nothing, and never
// counts as zero activity.
func windowObserved(ctx context.Context, q querier, snapshot int64, scope Scope, w Interval) (bool, error) {
	cond, args := Selector{Window: w}.where(snapshot, scope)
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM observations WHERE `+cond+` LIMIT 1`, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query window: %w", err)
	}
	return true, nil
}

// OutcomeCounts counts the observations of a window by outcome.
type OutcomeCounts struct {
	Observations int64
	Success      int64
	Denied       int64
	ClientError  int64
	ServerError  int64
}

// Outcomes counts the scope's observations in w by outcome.
func (s *Store) Outcomes(ctx context.Context, snapshot int64, scope Scope, w Interval) (OutcomeCounts, error) {
	if _, err := s.checkScope(ctx, snapshot, scope); err != nil {
		return OutcomeCounts{}, err
	}
	st, err := selectorStats(ctx, s.db, snapshot, scope, Selector{Window: w.utc()})
	if err != nil {
		return OutcomeCounts{}, err
	}
	return OutcomeCounts{st.observations, st.successes, st.denied, st.clientErrors, st.serverErrors}, nil
}

// OperationCount is one operation's successful count in a window.
// Credential is set when every successful completion carried that one
// credential. The caller headline does not use it: it compares each
// credential on the operation.
type OperationCount struct {
	Operation  string
	Successful int64
	Credential string
}

// Selector returns the operation and, when known, its one credential: the
// subset a case leads with.
func (c OperationCount) Selector(w Interval) Selector {
	return Selector{Window: w, Operation: c.Operation, Credential: c.Credential}
}

// Operations breaks the scope's successful completions in w down by
// operation, most first. The operation name breaks ties.
func (s *Store) Operations(ctx context.Context, snapshot int64, scope Scope, w Interval) ([]OperationCount, error) {
	if _, err := s.checkScope(ctx, snapshot, scope); err != nil {
		return nil, err
	}
	return operations(ctx, s.db, snapshot, scope, w.utc())
}

func operations(ctx context.Context, q querier, snapshot int64, scope Scope, w Interval) ([]OperationCount, error) {
	cond, args := Selector{Window: w}.where(snapshot, scope)
	rows, err := q.QueryContext(ctx, `SELECT operation, COUNT(*),
		COUNT(DISTINCT credential_ref), MIN(credential_ref)
		FROM observations WHERE outcome = 'success' AND `+cond+`
		GROUP BY operation ORDER BY COUNT(*) DESC, operation`, args...)
	if err != nil {
		return nil, fmt.Errorf("query operations: %w", err)
	}
	defer rows.Close()
	var out []OperationCount
	for rows.Next() {
		var (
			c        OperationCount
			distinct int
			minCred  string
		)
		if err := rows.Scan(&c.Operation, &c.Successful, &distinct, &minCred); err != nil {
			return nil, fmt.Errorf("query operations: %w", err)
		}
		// An empty credential sorts first, so one distinct non-empty
		// minimum means every completion carried that credential.
		if distinct == 1 && minCred != "" {
			c.Credential = minCred
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query operations: %w", err)
	}
	return out, nil
}

// callerCount is one credential's successful count on one operation in a
// window, how many of them are exceptions and how many carry no record
// refs, and the distinct record refs of those that carry them. An empty
// credential counts the completions that name none.
type callerCount struct {
	operation  string
	credential string
	successful int64
	exceptions int64
	noRefs     int64
	records    int64
}

func (c callerCount) selector(w Interval) Selector {
	return Selector{Window: w, Operation: c.operation, Credential: c.credential}
}

// callerCounts breaks the scope's successful completions in w down by
// operation and credential, most first. The operation, then the credential,
// breaks ties. One grouped query serves any number of credentials. With
// records, a second grouped query counts each pair's distinct record refs.
func callerCounts(ctx context.Context, q querier, snapshot int64, scope Scope, w Interval, records bool) ([]callerCount, error) {
	cond, args := Selector{Window: w}.where(snapshot, scope)
	rows, err := q.QueryContext(ctx, `SELECT operation, credential_ref, COUNT(*), SUM(exception), SUM(records_listed = 0)
		FROM observations WHERE outcome = 'success' AND `+cond+`
		GROUP BY operation, credential_ref ORDER BY COUNT(*) DESC, operation, credential_ref`, args...)
	if err != nil {
		return nil, fmt.Errorf("query callers: %w", err)
	}
	defer rows.Close()
	var out []callerCount
	for rows.Next() {
		var c callerCount
		if err := rows.Scan(&c.operation, &c.credential, &c.successful, &c.exceptions, &c.noRefs); err != nil {
			return nil, fmt.Errorf("query callers: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query callers: %w", err)
	}
	if !records {
		return out, nil
	}
	type pair struct{ operation, credential string }
	distinct := map[pair]int64{}
	recs, err := q.QueryContext(ctx, `SELECT o.operation, o.credential_ref, COUNT(DISTINCT r.record_ref)
		FROM (SELECT seq, operation, credential_ref FROM observations WHERE outcome = 'success' AND `+cond+`) o
		JOIN observation_records r ON r.snapshot_id = ? AND r.seq = o.seq
		GROUP BY o.operation, o.credential_ref`, append(args, snapshot)...)
	if err != nil {
		return nil, fmt.Errorf("query caller records: %w", err)
	}
	defer recs.Close()
	for recs.Next() {
		var (
			p pair
			n int64
		)
		if err := recs.Scan(&p.operation, &p.credential, &n); err != nil {
			return nil, fmt.Errorf("query caller records: %w", err)
		}
		distinct[p] = n
	}
	if err := recs.Err(); err != nil {
		return nil, fmt.Errorf("query caller records: %w", err)
	}
	for i := range out {
		out[i].records = distinct[pair{out[i].operation, out[i].credential}]
	}
	return out, nil
}

// PriorWindow is one comparison window. Successful is meaningful only when
// Observed is true. A partial window holds the snapshot's first or last
// observation time, or a gap of a feed snapshot overlaps it.
type PriorWindow struct {
	Window     Interval
	Observed   bool
	Partial    bool
	Successful int64
}

// Comparison applies one selector to each of the earlier windows, one
// comparison period apart.
type Comparison struct {
	Current  int64
	Windows  []PriorWindow
	Observed int
	// Partial counts the observed prior windows that are partial.
	Partial int
	// Successful sums the observed prior windows. It is nil when no prior
	// window is observed.
	Successful *int64
}

// Usable reports whether enough prior windows are fully observed for a
// novelty claim.
func (c Comparison) Usable() bool { return c.Observed-c.Partial >= MinPriorWindows }

// New reports whether the selector has successful completions now and none
// in every observed prior window, with enough history to say so.
func (c Comparison) New() bool {
	return c.Usable() && c.Current > 0 && c.Successful != nil && *c.Successful == 0
}

// Compare counts the selector's successful completions in its window and in
// each of the seven earlier windows, one period apart. A zero period is
// DefaultPeriod.
func (s *Store) Compare(ctx context.Context, snapshot int64, scope Scope, sel Selector, period time.Duration) (Comparison, error) {
	sn, err := s.checkScope(ctx, snapshot, scope)
	if err != nil {
		return Comparison{}, err
	}
	if period == 0 {
		period = DefaultPeriod
	}
	sel.Window = sel.Window.utc()
	return compare(ctx, s.db, snapshot, sn, scope, sel, period)
}

func compare(ctx context.Context, q querier, snapshot int64, sn snapshot, scope Scope, sel Selector, period time.Duration) (Comparison, error) {
	cur, err := selectorStats(ctx, q, snapshot, scope, sel)
	if err != nil {
		return Comparison{}, err
	}
	c := Comparison{Current: cur.successes}
	for _, w := range sel.Window.priors(period) {
		pw := PriorWindow{Window: w}
		if pw.Observed, err = windowObserved(ctx, q, snapshot, scope, w); err != nil {
			return Comparison{}, err
		}
		if pw.Observed {
			st, err := selectorStats(ctx, q, snapshot, scope, sel.in(w))
			if err != nil {
				return Comparison{}, err
			}
			pw.Successful = st.successes
			pw.Partial = sn.partial(w)
			c.Observed++
			if pw.Partial {
				c.Partial++
			}
			sum := pw.Successful
			if c.Successful != nil {
				sum += *c.Successful
			}
			c.Successful = &sum
		}
		c.Windows = append(c.Windows, pw)
	}
	return c, nil
}

// checkScope confirms that the snapshot is sealed and comes from the
// scope's source.
func (s *Store) checkScope(ctx context.Context, id int64, scope Scope) (snapshot, error) {
	sn, err := loadSnapshot(ctx, s.db, id)
	if err != nil {
		return sn, err
	}
	if sn.source != scope.Source {
		return sn, fmt.Errorf("snapshot %d does not come from the scope's source", id)
	}
	return sn, nil
}

// storedObservation is the part of an observation that facts depend on.
type storedObservation struct {
	seq        int64
	time       time.Time
	operation  string
	outcome    observe.Outcome
	credential string
	tenant     string
	region     string
	rows       *int64
	records    []string // nil when the source did not record them
	requestID  string
	idScope    string
	exception  bool
	unapproved bool
}
