package inquiry

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/observe"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Clock is the time source. The store stamps imports and cases with it.
type Clock interface {
	Now() time.Time
}

// Store is the private SQLite store of an investigation. It is safe for
// concurrent use.
type Store struct {
	db     *sql.DB
	clock  Clock
	path   string
	remove bool
}

// Open opens or creates the store at path and applies pending migrations.
// Close leaves the file in place.
func Open(ctx context.Context, path string, clk Clock) (*Store, error) {
	if strings.Contains(path, "?") {
		return nil, errors.New("open store: the path must not contain '?'")
	}
	dsn := path + "?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	// One connection serializes every transaction, so an import and a case
	// never interleave.
	db.SetMaxOpenConns(1)
	if err := migrate(ctx, db, clk.Now()); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db, clock: clk, path: path}, nil
}

// OpenTemp creates a store in a new private file in dir, or in the default
// temporary directory when dir is empty. Close removes the file.
func OpenTemp(ctx context.Context, dir string, clk Clock) (*Store, error) {
	f, err := os.CreateTemp(dir, "nightwatch-inquiry-*.db")
	if err != nil {
		return nil, fmt.Errorf("create store file: %w", err)
	}
	path := f.Name()
	if err := f.Close(); err != nil {
		os.Remove(path)
		return nil, fmt.Errorf("create store file: %w", err)
	}
	s, err := Open(ctx, path, clk)
	if err != nil {
		removeStoreFiles(path)
		return nil, err
	}
	s.remove = true
	return s, nil
}

// Close closes the store. A store from OpenTemp also removes its files.
func (s *Store) Close() error {
	err := s.db.Close()
	if s.remove {
		err = errors.Join(err, removeStoreFiles(s.path))
	}
	return err
}

func removeStoreFiles(path string) error {
	var errs []error
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// migrate applies each embedded migration that has not run yet, in order of
// its number, one transaction per file.
func migrate(ctx context.Context, db *sql.DB, now time.Time) error {
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	names, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	type migration struct {
		version int
		name    string
	}
	var list []migration
	for _, name := range names {
		base := strings.TrimPrefix(name, "migrations/")
		num, _, ok := strings.Cut(base, "_")
		version, err := strconv.Atoi(num)
		if !ok || err != nil || version < 1 {
			return fmt.Errorf("migrate: %s does not start with a number and an underscore", base)
		}
		list = append(list, migration{version, name})
	}
	slices.SortFunc(list, func(a, b migration) int { return a.version - b.version })
	for i, m := range list {
		if i > 0 && list[i-1].version == m.version {
			return fmt.Errorf("migrate: two migrations have version %d", m.version)
		}
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			var applied int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&applied); err != nil {
				return err
			}
			if applied > 0 {
				return nil
			}
			script, err := migrationFiles.ReadFile(m.name)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, string(script)); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, m.version, dbTime(now))
			return err
		})
		if err != nil {
			return fmt.Errorf("migrate %s: %w", m.name, err)
		}
	}
	return nil
}

func inTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// timeLayout is fixed width, so SQL text comparison orders times correctly.
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

func dbTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseDBTime(s string) (time.Time, error) {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("stored time %q: %w", s, err)
	}
	return t, nil
}

// ImportInfo describes how the reader built the observations: the identity
// rule and its line counts.
type ImportInfo struct {
	// OwnerConfirmedUnique says that the owner confirmed request IDs are
	// unique, in the mapping. An observation names one unique request when
	// it has a request ID and no ID scope. A count is in requests only when
	// the owner confirmed uniqueness and every observation in its scope
	// names a unique request; otherwise it is in completion lines, because
	// two lines may be one request.
	OwnerConfirmedUnique bool

	Lines       int
	Completions int
	Accepted    int
	Ignored     int
	Rejected    int
	Duplicates  int
	Conflicts   int
	// PossibleOverlaps counts request IDs seen on more than one line when the
	// IDs are not confirmed unique.
	PossibleOverlaps int

	// Feed is set when the observations come from a live feed's store
	// rather than an export. It replaces the export's edges: see
	// FeedCoverage.
	Feed *FeedCoverage
	// Exceptions holds the keys of the observations that an earlier case
	// already holds. A prior window with such a completion of a subset does
	// not set the subset's surge baseline.
	Exceptions map[string]bool
}

// FeedCoverage is what a live feed knows and an export does not: the feed
// observed every completion in Span except in its Gaps. A window that
// reaches outside the span, or that a gap overlaps, is only partly
// observed. The first and last observations then mark no edge.
type FeedCoverage struct {
	Span Interval
	Gaps []Interval
}

// Partial reports whether the feed may not have observed all of w.
func (f FeedCoverage) Partial(w Interval) bool {
	if w.From.Before(f.Span.From) || f.Span.To.Before(w.To) {
		return true
	}
	for _, g := range f.Gaps {
		if g.overlaps(w) {
			return true
		}
	}
	return false
}

func (info ImportInfo) validate(observations int) error {
	for _, n := range []int{info.Lines, info.Completions, info.Accepted, info.Ignored, info.Rejected,
		info.Duplicates, info.Conflicts, info.PossibleOverlaps} {
		if n < 0 {
			return errors.New("a line count is negative")
		}
	}
	switch {
	case info.Accepted != observations:
		return fmt.Errorf("the reader accepted %d lines, but %d observations arrived", info.Accepted, observations)
	case info.Completions > info.Lines || info.Accepted > info.Completions:
		return errors.New("the line counts do not add up")
	}
	if f := info.Feed; f != nil {
		if f.Span.From.IsZero() || !f.Span.From.Before(f.Span.To) {
			return errors.New("the feed's span must end after it starts")
		}
		for _, g := range f.Gaps {
			if g.From.IsZero() || !g.From.Before(g.To) {
				return errors.New("a feed gap must end after it starts")
			}
		}
	}
	return nil
}

// Import stores observations as a new, sealed snapshot with the reader's
// identity rule and line counts, and returns its ID. Every observation must
// come from one source and carry a unique Key. An observation's position in
// obs is its seq in the snapshot. The snapshot never changes after Import
// returns.
func (s *Store) Import(ctx context.Context, obs []observe.Observation, info ImportInfo) (int64, error) {
	if len(obs) == 0 {
		return 0, errors.New("import: no observations")
	}
	if err := info.validate(len(obs)); err != nil {
		return 0, fmt.Errorf("import: %w", err)
	}
	source := obs[0].Source
	seen := make(map[string]int, len(obs))
	for i, o := range obs {
		if err := validObservation(o); err != nil {
			return 0, fmt.Errorf("import: observation %d: %w", i, err)
		}
		if o.Source != source {
			return 0, fmt.Errorf("import: observation %d comes from a second source", i)
		}
		if prev, dup := seen[o.Key()]; dup {
			return 0, fmt.Errorf("import: observations %d and %d have the same key", prev, i)
		}
		seen[o.Key()] = i
	}
	for key := range info.Exceptions {
		if _, ok := seen[key]; !ok {
			return 0, errors.New("import: an exception names no observation")
		}
	}

	var id int64
	err := inTx(ctx, s.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO snapshots (source, imported_at, owner_confirmed_unique, lines,
			completions, accepted, ignored, rejected, duplicates, conflicts, possible_overlaps)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, source, dbTime(s.clock.Now()), info.OwnerConfirmedUnique,
			info.Lines, info.Completions, info.Accepted, info.Ignored, info.Rejected, info.Duplicates,
			info.Conflicts, info.PossibleOverlaps)
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		insert, err := tx.PrepareContext(ctx, `INSERT INTO observations (snapshot_id, seq, service, environment, time, arrived,
			request_id, id_scope, operation, status, outcome, region, instance, credential_ref, integration_ref, tenant_ref,
			row_count, records_listed, exception, unapproved) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer insert.Close()
		record, err := tx.PrepareContext(ctx, `INSERT INTO observation_records (snapshot_id, seq, record_ref) VALUES (?, ?, ?)`)
		if err != nil {
			return err
		}
		defer record.Close()
		for i, o := range obs {
			var arrived, rows any
			if !o.Arrived.IsZero() {
				arrived = dbTime(o.Arrived)
			}
			if o.Rows != nil {
				rows = *o.Rows
			}
			listed := 0
			if o.RecordRefs != nil {
				listed = 1
			}
			if _, err := insert.ExecContext(ctx, id, i, o.Service, o.Environment, dbTime(o.Time), arrived,
				o.RequestID, o.IDScope, o.Operation, o.Status, string(o.Outcome), o.Region, o.Instance,
				o.CredentialRef, o.IntegrationRef, o.TenantRef, rows, listed, info.Exceptions[o.Key()], o.UnapprovedRoute); err != nil {
				return fmt.Errorf("observation %d: %w", i, err)
			}
			for _, ref := range o.RecordRefs {
				if _, err := record.ExecContext(ctx, id, i, ref); err != nil {
					return fmt.Errorf("observation %d: %w", i, err)
				}
			}
		}
		if f := info.Feed; f != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO snapshot_feeds (snapshot_id, span_start, span_end) VALUES (?, ?, ?)`,
				id, dbTime(f.Span.From), dbTime(f.Span.To)); err != nil {
				return fmt.Errorf("feed coverage: %w", err)
			}
			for _, g := range f.Gaps {
				if _, err := tx.ExecContext(ctx, `INSERT INTO snapshot_gaps (snapshot_id, gap_start, gap_end) VALUES (?, ?, ?)`,
					id, dbTime(g.From), dbTime(g.To)); err != nil {
					return fmt.Errorf("feed gap: %w", err)
				}
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO snapshot_seals (snapshot_id, observations) VALUES (?, ?)`, id, len(obs))
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("import: %w", err)
	}
	return id, nil
}

// refPattern is the identifier rule the reader applies to every ref it
// keeps, so a stored ref is safe to show.
var refPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

const maxOperationBytes = 512

func validObservation(o observe.Observation) error {
	switch {
	case o.Source == "":
		return errors.New("no source")
	case o.Time.IsZero():
		return errors.New("no time")
	case o.Operation == "":
		return errors.New("no operation")
	case len(o.Operation) > maxOperationBytes || !utf8.ValidString(o.Operation) ||
		strings.ContainsFunc(o.Operation, unicode.IsControl):
		return errors.New("invalid operation")
	case o.RequestID == "" && o.IDScope == "":
		return errors.New("no request ID and no ID scope")
	case o.Rows != nil && *o.Rows < 0:
		return errors.New("negative rows")
	}
	for _, f := range []struct{ name, value string }{
		{"source", o.Source}, {"service", o.Service}, {"environment", o.Environment},
		{"request ID", o.RequestID}, {"region", o.Region}, {"instance", o.Instance},
		{"credential ref", o.CredentialRef}, {"integration ref", o.IntegrationRef}, {"tenant ref", o.TenantRef},
	} {
		if f.value != "" && !refPattern.MatchString(f.value) {
			return fmt.Errorf("invalid %s", f.name)
		}
	}
	for _, ref := range o.RecordRefs {
		if !refPattern.MatchString(ref) {
			return errors.New("invalid record ref")
		}
	}
	switch o.Outcome {
	case observe.OutcomeSuccess, observe.OutcomeDenied, observe.OutcomeClientError, observe.OutcomeServerError:
		return nil
	}
	return fmt.Errorf("unknown outcome %q", o.Outcome)
}

// snapshot is a sealed snapshot's source, identity rule, line counts and
// the times of its first and last observations.
type snapshot struct {
	source      string
	info        ImportInfo
	first, last time.Time
	// notUnique counts observations that do not name a unique request.
	notUnique int64
}

func loadSnapshot(ctx context.Context, q querier, id int64) (snapshot, error) {
	var (
		sn          snapshot
		first, last string
	)
	err := q.QueryRowContext(ctx, `SELECT s.source, s.owner_confirmed_unique, s.lines, s.completions, s.accepted,
		s.ignored, s.rejected, s.duplicates, s.conflicts, s.possible_overlaps,
		(SELECT MIN(time) FROM observations o WHERE o.snapshot_id = s.snapshot_id),
		(SELECT MAX(time) FROM observations o WHERE o.snapshot_id = s.snapshot_id),
		(SELECT COUNT(*) FROM observations o WHERE o.snapshot_id = s.snapshot_id AND `+notUniqueSQL+`)
		FROM snapshots s JOIN snapshot_seals x USING (snapshot_id) WHERE s.snapshot_id = ?`, id).Scan(
		&sn.source, &sn.info.OwnerConfirmedUnique, &sn.info.Lines, &sn.info.Completions, &sn.info.Accepted,
		&sn.info.Ignored, &sn.info.Rejected, &sn.info.Duplicates, &sn.info.Conflicts, &sn.info.PossibleOverlaps,
		&first, &last, &sn.notUnique)
	if errors.Is(err, sql.ErrNoRows) {
		return snapshot{}, fmt.Errorf("snapshot %d does not exist", id)
	}
	if err != nil {
		return snapshot{}, fmt.Errorf("read snapshot: %w", err)
	}
	if sn.first, err = parseDBTime(first); err != nil {
		return snapshot{}, err
	}
	if sn.last, err = parseDBTime(last); err != nil {
		return snapshot{}, err
	}
	if sn.info.Feed, err = loadFeedCoverage(ctx, q, id); err != nil {
		return snapshot{}, err
	}
	return sn, nil
}

// loadFeedCoverage reads the coverage of a feed snapshot, or returns nil
// for a snapshot of an export.
func loadFeedCoverage(ctx context.Context, q querier, id int64) (*FeedCoverage, error) {
	var start, end string
	err := q.QueryRowContext(ctx, `SELECT span_start, span_end FROM snapshot_feeds WHERE snapshot_id = ?`, id).Scan(&start, &end)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read feed coverage: %w", err)
	}
	f := &FeedCoverage{}
	if f.Span.From, err = parseDBTime(start); err != nil {
		return nil, err
	}
	if f.Span.To, err = parseDBTime(end); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, `SELECT gap_start, gap_end FROM snapshot_gaps WHERE snapshot_id = ? ORDER BY gap_start`, id)
	if err != nil {
		return nil, fmt.Errorf("read feed gaps: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var g Interval
		if err := rows.Scan(&start, &end); err != nil {
			return nil, fmt.Errorf("read feed gaps: %w", err)
		}
		if g.From, err = parseDBTime(start); err != nil {
			return nil, err
		}
		if g.To, err = parseDBTime(end); err != nil {
			return nil, err
		}
		f.Gaps = append(f.Gaps, g)
	}
	return f, rows.Err()
}

// partial reports whether the source may not have observed all of w. An
// export may begin or end inside a window that holds its first or last
// observation time. A feed snapshot says what it observed instead.
func (sn snapshot) partial(w Interval) bool {
	f := sn.info.Feed
	if f == nil {
		return w.contains(sn.first) || w.contains(sn.last)
	}
	return f.Partial(w)
}

// value is a snapshot fact's value.
func (sn snapshot) value(m Metric) (int64, error) {
	i := sn.info
	switch m {
	case MetricOwnerConfirmedUnique:
		if i.OwnerConfirmedUnique {
			return 1, nil
		}
		return 0, nil
	case MetricLines:
		return int64(i.Lines), nil
	case MetricCompletions:
		return int64(i.Completions), nil
	case MetricAccepted:
		return int64(i.Accepted), nil
	case MetricIgnored:
		return int64(i.Ignored), nil
	case MetricRejected:
		return int64(i.Rejected), nil
	case MetricDuplicates:
		return int64(i.Duplicates), nil
	case MetricConflicts:
		return int64(i.Conflicts), nil
	case MetricPossibleOverlaps:
		return int64(i.PossibleOverlaps), nil
	case MetricSnapshotFirst:
		return sn.first.UnixMilli(), nil
	case MetricSnapshotLast:
		return sn.last.UnixMilli(), nil
	case MetricNotUniqueRequests:
		return sn.notUnique, nil
	}
	return 0, fmt.Errorf("metric %s is not a snapshot metric", m)
}
