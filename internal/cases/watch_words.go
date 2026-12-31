package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const (
	// MaxWatchName bounds the name of a watch, in characters.
	MaxWatchName = 60
	// MaxWatchInvestigations is how many investigations one watch may start
	// in one UTC day.
	MaxWatchInvestigations = 10
	// MaxDailyInvestigations is how many investigations all watches together
	// may start in one UTC day.
	MaxDailyInvestigations = 20
)

// WatchWords are what an operator wrote about a watch beside its rule.
// Each text is optional. They approve nothing.
type WatchWords struct {
	Name string
	// Question is what the investigator answers when the watch opens a
	// case. Without one, no investigation runs.
	Question string
	// Route is the notifier route of a test page when the operator names
	// none, or "" for the primary route.
	Route     string
	UpdatedBy string
	UpdatedAt time.Time
}

func (ww WatchWords) empty() bool { return ww.Name == "" && ww.Question == "" && ww.Route == "" }

func (ww WatchWords) check() error {
	if err := CheckWatchName(ww.Name); err != nil {
		return err
	}
	if ww.Question == "" {
		return nil
	}
	return requestset.CheckQuestion(ww.Question)
}

// CheckWatchName reports why name cannot be the name of a watch. An empty
// name is valid. The error never quotes the name.
func CheckWatchName(name string) error {
	switch {
	case name == "":
	case strings.TrimSpace(name) == "":
		return errors.New("the name is blank")
	case !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return errors.New("the name must be printable text on one line")
	case utf8.RuneCountInString(name) > MaxWatchName:
		return fmt.Errorf("the name is longer than %d characters", MaxWatchName)
	}
	return nil
}

// watchWordsColumns reads the words of a watch. The query must select FROM
// watches without an alias.
const watchWordsColumns = `COALESCE((SELECT q.name FROM watch_questions q WHERE q.watch_id = watches.id), ''),
	COALESCE((SELECT q.question FROM watch_questions q WHERE q.watch_id = watches.id), ''),
	COALESCE((SELECT q.route FROM watch_questions q WHERE q.watch_id = watches.id), ''),
	COALESCE((SELECT q.updated_by FROM watch_questions q WHERE q.watch_id = watches.id), ''),
	COALESCE((SELECT q.updated_at FROM watch_questions q WHERE q.watch_id = watches.id), '')`

func saveWatchWords(ctx context.Context, tx *sql.Tx, id int64, words WatchWords, actor string, now time.Time) error {
	if words.empty() {
		if _, err := tx.ExecContext(ctx, `DELETE FROM watch_questions WHERE watch_id = ?`, id); err != nil {
			return fmt.Errorf("remove the words of %s: %w", WatchID(id), err)
		}
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO watch_questions (watch_id, name, question, route, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (watch_id) DO UPDATE SET name = excluded.name, question = excluded.question,
			route = excluded.route, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		id, words.Name, words.Question, words.Route, actor, formatTime(now)); err != nil {
		return fmt.Errorf("store the words of %s: %w", WatchID(id), err)
	}
	return nil
}

// SetWatchQuestion sets or replaces the question of a connected watch, or
// removes it when question is "". The name and the route stay. A case that
// is already open keeps the question that it opened with.
func (s *Store) SetWatchQuestion(ctx context.Context, id int64, question, actor string, now time.Time) (Watch, error) {
	var w Watch
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if w, err = watchByID(ctx, tx, id); err != nil {
			return err
		}
		if !w.Connected() {
			return ErrWatchDisconnected
		}
		if w.Words.Question == question {
			return nil
		}
		result := "question set"
		switch {
		case question == "":
			result = "question removed"
		case w.Words.Question != "":
			result = "question replaced"
		}
		words := w.Words
		words.Question = question
		if err := words.check(); err != nil {
			return err
		}
		if err := saveWatchWords(ctx, tx, id, words, actor, now); err != nil {
			return err
		}
		if w, err = watchByID(ctx, tx, id); err != nil {
			return err
		}
		return appendAuditAs(ctx, tx, now, actor, AuditWatchQuestion, w.WatchID(), result)
	})
	if err != nil {
		return Watch{}, err
	}
	return w, nil
}

// The audit results of a case whose investigation a daily limit stopped.
var (
	WatchLimitReached = fmt.Sprintf("no investigation: the watch reached its limit of %d investigations in one UTC day", MaxWatchInvestigations)
	DailyLimitReached = fmt.Sprintf("no investigation: all watches together reached the limit of %d investigations in one UTC day",
		MaxDailyInvestigations)
)

// queueWatchInvestigation queues the investigation of a new case of w,
// whose rule was met by the match that completed at reached. It does nothing
// for a watch without a question and in rules-only mode. The job is about
// the minute of that match. A count takes at most 60 minutes, so the hour
// before the minute holds the other matches. The job waits until the minute
// is over and its late events had time to arrive.
func (s *Store) queueWatchInvestigation(ctx context.Context, tx *sql.Tx, w Watch, incidentID int64, reached, now time.Time) (bool, error) {
	if w.Words.Question == "" || s.opts.RulesOnly {
		return false, nil
	}
	day := now.UTC().Truncate(24 * time.Hour)
	var own, all int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE i.watch_id = ?), COUNT(*)
		FROM jobs j JOIN incidents i ON i.id = j.incident_id
		WHERE j.question <> '' AND j.created_at >= ? AND j.created_at < ?`,
		w.ID, formatTime(day), formatTime(day.AddDate(0, 0, 1))).Scan(&own, &all); err != nil {
		return false, fmt.Errorf("count the investigations of the day: %w", err)
	}
	switch {
	case own >= MaxWatchInvestigations:
		return false, appendAudit(ctx, tx, now, AuditJobSkipped, CaseID(incidentID), WatchLimitReached)
	case all >= MaxDailyInvestigations:
		return false, appendAudit(ctx, tx, now, AuditJobSkipped, CaseID(incidentID), DailyLimitReached)
	}
	minute := reached.UTC().Truncate(time.Minute)
	if _, err := tx.ExecContext(ctx, `INSERT INTO jobs (incident_id, step, created_at, updated_at, lease_until,
		signal_window_start, signal_window_seconds, signal_operation, question) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		incidentID, StepInvestigate, formatTime(now), formatTime(now), formatTime(minute.Add(time.Minute+s.opts.Lateness)),
		formatTime(minute), int64(time.Minute/time.Second), w.Rule.Operation, w.Words.Question); err != nil {
		return false, fmt.Errorf("insert the job of %s: %w", CaseID(incidentID), err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE incidents SET state = ? WHERE id = ?`, StateInvestigating, incidentID); err != nil {
		return false, fmt.Errorf("start the investigation of %s: %w", CaseID(incidentID), err)
	}
	return true, appendAudit(ctx, tx, now, AuditJobQueued, CaseID(incidentID), string(StepInvestigate))
}

// watchUpdate returns the delivery that tells the recipients of a watch
// about the result of its investigation, or false when no message goes
// out. The update follows the case's latest page and carries the same
// approval. So the outbox sends it, holds it and releases it as it would
// that page, and a case that paged nobody sends nothing.
func watchUpdate(ctx context.Context, tx *sql.Tx, inc Incident, symptom string) (queuedDelivery, bool, error) {
	w, err := watchByID(ctx, tx, inc.Fingerprint.WatchID)
	if err != nil {
		return queuedDelivery{}, false, err
	}
	if !w.Connected() || w.Mode != WatchEnabled {
		return queuedDelivery{}, false, nil
	}
	q := queuedDelivery{kind: KindPage, severity: inc.Severity, symptom: symptom}
	err = tx.QueryRowContext(ctx, `SELECT approved_route, approved_version FROM deliveries
		WHERE incident_id = ? AND kind = 'page' ORDER BY id DESC LIMIT 1`, inc.ID).Scan(&q.approvedRoute, &q.approvedVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return queuedDelivery{}, false, nil
	}
	if err != nil {
		return queuedDelivery{}, false, fmt.Errorf("find the page of %s: %w", inc.CaseID(), err)
	}
	return q, true, nil
}
