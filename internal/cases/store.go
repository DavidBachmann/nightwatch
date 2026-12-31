package cases

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// timeLayout is fixed-width, so stored times sort as text.
const timeLayout = "2006-01-02T15:04:05.000Z"

func formatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTime(s string) (time.Time, error) {
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse stored time %q: %w", s, err)
	}
	return t, nil
}

// Options are the incident and outbox settings that the store applies when a
// rule fires.
type Options struct {
	// CaseIDStart is the lowest incident number. Later incidents count up
	// from the highest existing number.
	CaseIDStart int64
	// Destination names the delivery route in each logical delivery key.
	Destination string
	// CaseLinkBase is the private case page URL without the case ID.
	CaseLinkBase string
	// TriageDeadline is how long the first page of a critical case waits
	// for the detector's check of the investigator's answer. Zero sends the
	// page at once.
	TriageDeadline time.Duration
	// RulesOnly means the fixed rule decides a page under the triage hold,
	// and no investigator runs for it. The job claims of such cases leave
	// no audit row; the rule's checks record what happened.
	RulesOnly bool
	// Lateness is how long after a minute ends its late events may still
	// arrive. The investigation of a watch match waits that long.
	Lateness time.Duration
	// Archive is the label of the storage that keeps a file of each case. It
	// turns on the record of what changed since the last upload.
	Archive string
	// WeeklyReport names the place of the archive. Another value makes one
	// weekly report due at once, and "" means no report.
	WeeklyReport string
}

// Store is the SQLite store. It is safe for concurrent use.
type Store struct {
	db             *sql.DB
	opts           Options
	installationID string
	edges          liveEdges
}

// Open opens or creates the database at path and applies pending migrations.
// It refuses a database whose schema is newer than this binary knows, or
// older than the first migration.
func Open(ctx context.Context, path string, opts Options) (*Store, error) {
	dsn := path + "?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// One connection makes this process the single writer and serializes
	// transactions, so intake and rule evaluation never interleave.
	db.SetMaxOpenConns(1)

	s := &Store{db: db, opts: opts}
	if err := s.migrate(ctx, migrationFiles); err != nil {
		db.Close()
		return nil, err
	}
	if err := db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'installation_id'`).Scan(&s.installationID); err != nil {
		db.Close()
		return nil, fmt.Errorf("read installation ID: %w", err)
	}
	if err := s.setArchive(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

type migration struct {
	version int
	name    string
}

func (s *Store) migrate(ctx context.Context, files fs.FS) error {
	entries, err := fs.ReadDir(files, "migrations")
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	var migrations []migration
	for _, e := range entries {
		number, _, _ := strings.Cut(e.Name(), "_")
		version, err := strconv.Atoi(number)
		if err != nil {
			return fmt.Errorf("migration %s: name must start with a number: %w", e.Name(), err)
		}
		migrations = append(migrations, migration{version: version, name: e.Name()})
	}
	oldest, latest := migrations[0].version, migrations[len(migrations)-1].version

	var current int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if current > latest {
		return fmt.Errorf("database schema version %d is newer than this binary supports (%d)", current, latest)
	}
	// A new database has version 0. The first migration creates every table,
	// so it cannot run on an older schema.
	if current > 0 && current < oldest {
		return fmt.Errorf("database schema version %d is too old: this release cannot upgrade a database from before version %d; start with a new, empty database",
			current, oldest)
	}

	for _, m := range migrations {
		if m.version <= current {
			continue
		}
		script, err := fs.ReadFile(files, "migrations/"+m.name)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", m.name, err)
		}
		if err := s.inTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(script)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.version))
			return err
		}); err != nil {
			// A database that another build stamped can lack a table that
			// this migration changes. The missing tables say more then.
			if terr := s.checkTables(ctx, latest); terr != nil {
				return terr
			}
			return fmt.Errorf("apply migration %s: %w", m.name, err)
		}
	}
	return s.checkTables(ctx, latest)
}

// schemaTables lists every table of the latest schema. A migration that
// adds or drops a table updates it; TestSchemaTables compares it with a new
// database.
var schemaTables = []string{
	"meta", "events", "collectors", "windows", "coverage_warnings", "window_regions", "incidents",
	"incident_windows", "jobs", "job_results", "deliveries", "audit", "observations",
	"observation_conflicts", "watches", "watch_cursor", "incident_observations", "feeds", "feed_gaps",
	"scheduler_checks",
	"history_imports", "history_spans", "baseline_cursor", "baseline_findings", "baseline_pairings",
	"watch_health", "containment", "watch_questions", "job_request_sets", "case_archive", "delivery_archive",
	"case_questions",
}

// checkTables refuses a database that carries the latest version number but
// lacks a table, such as one that another build stamped with a number that
// this build uses for other tables. Migrations skip every version at or
// below user_version, so nothing else would notice.
func (s *Store) checkTables(ctx context.Context, version int) error {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		return fmt.Errorf("list tables: %w", err)
	}
	defer rows.Close()
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return fmt.Errorf("list tables: %w", err)
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("list tables: %w", err)
	}
	var missing []string
	for _, t := range schemaTables {
		if !have[t] {
			missing = append(missing, t)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the database says schema version %d but is missing tables: %s; another build of Nightwatch wrote that version number",
			version, strings.Join(missing, ", "))
	}
	return nil
}

// inTx runs fn in a transaction. It commits when fn returns nil and rolls back
// otherwise.
func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// Audit actions.
const (
	AuditIncidentOpened       = "incident.opened"
	AuditIncidentUpdated      = "incident.updated"
	AuditIncidentState        = "incident.state"
	AuditIncidentAcknowledged = "incident.acknowledged"
	AuditIncidentResolved     = "incident.resolved"
	AuditJobQueued            = "job.queued"
	AuditJobClaimed           = "job.claimed"
	AuditJobResult            = "job.result"
	AuditJobCancelled         = "job.cancelled"
	AuditJobSkipped           = "job.skipped"
	AuditReportRejected       = "report.rejected"
	AuditPageQueued           = "page.queued"
	AuditPageTriage           = "page.triage"
	AuditSchedulerCheck       = "scheduler.check"
	AuditRuleRecheck          = "rule.recheck"
	AuditRuleDecision         = "rule.decision"
	AuditExportQueued         = "export.queued"
	AuditTestPageQueued       = "test_page.queued"
	AuditDeliveryTry          = "delivery.attempt"
	AuditDeliveryResult       = "delivery.result"
	AuditWatchAdded           = "watch.added"
	AuditWatchTestPage        = "watch.test_page"
	AuditWatchMode            = "watch.mode"
	AuditWatchDisconnected    = "watch.disconnected"
	AuditWatchApprovalRefused = "watch.approval_refused"
	AuditWatchCaseFiles       = "watch.case_files"
	AuditWatchQuestion        = "watch.question"
	AuditDeliveryReleased     = "delivery.released"
	AuditNoticeQueued         = "notice.queued"
	AuditHistoryImported      = "history.imported"
)

// actorDetector is the audit actor for everything the detector does on its own.
// Pages show an actor as it is stored, so it is the label "Detector".
const actorDetector = "Detector"

func appendAudit(ctx context.Context, db execer, at time.Time, action, target, result string) error {
	return appendAuditAs(ctx, db, at, actorDetector, action, target, result)
}

func appendAuditAs(ctx context.Context, db execer, at time.Time, actor, action, target, result string) error {
	_, err := db.ExecContext(ctx,
		`INSERT INTO audit (at, actor, action, target, result) VALUES (?, ?, ?, ?, ?)`,
		formatTime(at), actor, action, target, result)
	if err != nil {
		return fmt.Errorf("append audit %s: %w", action, err)
	}
	return nil
}

// Health is the store's view of the detector's liveness. A zero time means none.
type Health struct {
	LastEventAt             time.Time
	OldestPendingDeliveryAt time.Time
	FailedDeliveries        int
	OldestFailedDeliveryAt  time.Time
	// HeldDeliveries counts the pages and case files that wait for an
	// operator to release them, and the notices that wait with them.
	// OldestPendingDeliveryAt leaves them out.
	HeldDeliveries int
	// CoverageWarnings counts credentials that have windows but no baseline.
	CoverageWarnings int
}

// Health returns the latest accepted event time, the outbox backlog,
// failures and held deliveries, and the number of credentials without a
// baseline.
func (s *Store) Health(ctx context.Context) (Health, error) {
	var (
		h                                    Health
		lastEvent, oldestPending, oldestFail sql.NullString
	)
	// A test page is no case, a disconnect cancelled a held delivery on
	// purpose, and a triage drop ended a page that was never needed, so no
	// such failure must mark the detector unhealthy for good. A page under the
	// triage hold counts as pending: it has not gone out.
	err := s.db.QueryRowContext(ctx, `
		SELECT
			(SELECT MAX(received_at) FROM events),
			(SELECT MIN(created_at) FROM deliveries WHERE status = 'pending' AND kind != 'test' AND NOT `+heldDeliverySQL+`),
			(SELECT COUNT(*) FROM deliveries WHERE status = 'failed' AND kind != 'test' AND last_error <> ?
				AND triage_hold <> 'dropped'),
			(SELECT MIN(created_at) FROM deliveries WHERE status = 'failed' AND kind != 'test' AND last_error <> ?
				AND triage_hold <> 'dropped'),
			(SELECT COUNT(*) FROM deliveries WHERE status = 'pending' AND `+heldDeliverySQL+`),
			(SELECT COUNT(*) FROM coverage_warnings)`, CancelledHeldDelivery, CancelledHeldDelivery,
	).Scan(&lastEvent, &oldestPending, &h.FailedDeliveries, &oldestFail, &h.HeldDeliveries, &h.CoverageWarnings)
	if err != nil {
		return Health{}, fmt.Errorf("read health: %w", err)
	}
	for _, f := range []struct {
		from sql.NullString
		to   *time.Time
	}{
		{lastEvent, &h.LastEventAt},
		{oldestPending, &h.OldestPendingDeliveryAt},
		{oldestFail, &h.OldestFailedDeliveryAt},
	} {
		if !f.from.Valid {
			continue
		}
		if *f.to, err = parseTime(f.from.String); err != nil {
			return Health{}, err
		}
	}
	return h, nil
}
