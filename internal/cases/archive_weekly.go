package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	// WeeklySubject stands for a case ID in the names of the weekly report.
	WeeklySubject = "weekly-report"
	// weeklyRow is the incident_id of the report in case_archive. No case
	// has it. The report then shares the claims and retries of the cases.
	weeklyRow = 0
	// metaWeekly holds the last report that was due: the place of the
	// archive, the Monday, and whether it was the first one for the place.
	metaWeekly = "weekly_report"
)

// WeeklyDue is the report that was due last. First marks the one that goes
// out at once for a new place. Any other one covers the week before Monday.
type WeeklyDue struct {
	Place  string
	Monday time.Time
	First  bool
}

const weeklyDueForm = "%s %s %t"

func weeklyDue(ctx context.Context, q querier) (WeeklyDue, error) {
	var (
		d           WeeklyDue
		value, date string
	)
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, metaWeekly).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return WeeklyDue{}, nil
	}
	if err == nil {
		_, err = fmt.Sscanf(value, weeklyDueForm, &d.Place, &date, &d.First)
	}
	if err == nil {
		d.Monday, err = time.Parse(time.DateOnly, date)
	}
	if err != nil {
		return WeeklyDue{}, fmt.Errorf("read the last weekly report: %w", err)
	}
	return d, nil
}

// WeeklyReportDue returns the report that was due last.
func (s *Store) WeeklyReportDue(ctx context.Context) (WeeklyDue, error) { return weeklyDue(ctx, s.db) }

// PlanWeeklyReport makes the report of the week before monday due, unless
// it was due before. For a new place of the archive, one is due at once, and
// none follows for the same Monday.
func (s *Store) PlanWeeklyReport(ctx context.Context, monday, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		last, err := weeklyDue(ctx, tx)
		if err != nil {
			return err
		}
		first := last.Place != s.opts.WeeklyReport
		// A clock that jumped ahead and back must not stop the reports, so any
		// other Monday counts, not only a later one.
		if !first && monday.Equal(last.Monday) {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO case_archive (incident_id, not_before, due_at) VALUES (?1, ?2, ?2)
			ON CONFLICT (incident_id) DO UPDATE SET revision = revision + 1, attempts = 0, not_before = ?2, due_at = ?2`,
			weeklyRow, formatTime(now)); err != nil {
			return fmt.Errorf("plan the weekly report: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
			metaWeekly, fmt.Sprintf(weeklyDueForm, s.opts.WeeklyReport, monday.UTC().Format(time.DateOnly), first)); err != nil {
			return fmt.Errorf("plan the weekly report: %w", err)
		}
		return nil
	})
}

// dropWeeklyReport takes back a report that waits when reports are off. The
// next one then goes out at once when they are on again.
func (s *Store) dropWeeklyReport(ctx context.Context, tx *sql.Tx) error {
	if s.opts.Archive == "" || s.opts.WeeklyReport != "" {
		return nil
	}
	r, err := tx.ExecContext(ctx, `UPDATE case_archive SET revision = stored_revision WHERE incident_id = ? AND revision > stored_revision`, weeklyRow)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaWeekly)
	return err
}

// WeeklyReportCopy returns the state of the report in the archive, or nil
// before the first one.
func (s *Store) WeeklyReportCopy(ctx context.Context) (*ArchiveCopy, error) {
	return s.archiveCopy(ctx, s.db, weeklyRow)
}
