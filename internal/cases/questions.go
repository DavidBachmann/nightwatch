package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// The audit actions of the questions. Their rows never hold the text of a
// question or of an answer.
const (
	AuditQuestionAsked    = "question.asked"
	AuditQuestionAnswered = "question.answered"
)

// QuestionState is how far a question has come.
type QuestionState string

// The states of a question.
const (
	QuestionAsked    QuestionState = "asked"
	QuestionAnswered QuestionState = "answered"
	QuestionPosted   QuestionState = "posted"
	QuestionDropped  QuestionState = "dropped"
)

// Question is one question of a person about a case, and its reply. Text is
// untrusted, and "" for a question that was too long.
type Question struct {
	InstallationID string
	IncidentID     int64
	ID             string
	Text           string
	State          QuestionState
	Answer         string
	// Attempts counts the investigations, and Posts the failed tries to post
	// the reply.
	Attempts, Posts int
	AskedAt         time.Time
	AnsweredAt      time.Time
}

// CaseID returns the public case ID.
func (q Question) CaseID() string { return CaseID(q.IncidentID) }

// Key is the idempotency key of one of the two messages about a question.
func (q Question) Key(message string) string {
	return fmt.Sprintf("%s/%s/question/%s/%s", q.InstallationID, q.CaseID(), q.ID, message)
}

// QuestionCase is a case whose chat thread can hold new questions.
type QuestionCase struct {
	InstallationID string
	IncidentID     int64
	Signal         detect.Signal
	// After is the ID of the last known question, and Asked how many are
	// known.
	After string
	Asked int
}

// QuestionCases returns the open cases with an accepted page or an answer
// since the given time.
func (s *Store) QuestionCases(ctx context.Context, since time.Time) ([]QuestionCase, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT i.id, i.signal, COALESCE(MAX(q.question_id), ''), COUNT(q.question_id)
		FROM incidents i LEFT JOIN case_questions q ON q.incident_id = i.id
		WHERE i.state <> ? AND (EXISTS (SELECT 1 FROM deliveries d WHERE d.incident_id = i.id AND d.kind = ? AND d.status = 'accepted' AND d.updated_at >= ?)
			OR EXISTS (SELECT 1 FROM case_questions a WHERE a.incident_id = i.id AND a.answered_at >= ?))
		GROUP BY i.id ORDER BY i.id`, StateResolved, KindPage, formatTime(since), formatTime(since))
	if err != nil {
		return nil, fmt.Errorf("find the cases with open questions: %w", err)
	}
	defer rows.Close()
	var out []QuestionCase
	for rows.Next() {
		c := QuestionCase{InstallationID: s.installationID}
		if err := rows.Scan(&c.IncidentID, &c.Signal, &c.After, &c.Asked); err != nil {
			return nil, fmt.Errorf("find the cases with open questions: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountedQuestions counts the questions since the given time that did not
// get a fixed reply at once.
func (s *Store) CountedQuestions(ctx context.Context, since time.Time) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM case_questions WHERE counted = 1 AND asked_at >= ?`, formatTime(since)).Scan(&n); err != nil {
		return 0, fmt.Errorf("count the questions: %w", err)
	}
	return n, nil
}

// AddQuestion stores a new question. reply, when set, is its fixed reply,
// and then no investigation runs. A known question stays as it is.
func (s *Store) AddQuestion(ctx context.Context, incidentID int64, id, text, reply string, now time.Time) error {
	state, answeredAt := QuestionAsked, ""
	if reply != "" {
		state, answeredAt = QuestionAnswered, formatTime(now)
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `INSERT INTO case_questions (incident_id, question_id, text, state, counted, answer, next_try, asked_at, answered_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
			incidentID, id, text, state, reply == "", reply, formatTime(now), formatTime(now), answeredAt)
		if err != nil {
			return fmt.Errorf("store a question about %s: %w", CaseID(incidentID), err)
		}
		if n, err := r.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return appendAudit(ctx, tx, now, AuditQuestionAsked, CaseID(incidentID), "a person asked in the chat thread")
	})
}

const questionColumns = `incident_id, question_id, text, state, answer, attempts, posts, asked_at, answered_at`

// DueQuestion returns the oldest question that needs an investigation or
// whose reply is due.
func (s *Store) DueQuestion(ctx context.Context, now time.Time) (Question, bool, error) {
	qs, err := s.questions(ctx, s.db, `state IN ('asked', 'answered') AND next_try <= ? ORDER BY next_try, question_id LIMIT 1`, formatTime(now))
	if err != nil || len(qs) == 0 {
		return Question{}, false, err
	}
	return qs[0], true, nil
}

func (s *Store) questions(ctx context.Context, q querier, where string, args ...any) ([]Question, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+questionColumns+` FROM case_questions WHERE `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("read questions: %w", err)
	}
	defer rows.Close()
	var out []Question
	for rows.Next() {
		q := Question{InstallationID: s.installationID}
		var asked, answered string
		err := rows.Scan(&q.IncidentID, &q.ID, &q.Text, &q.State, &q.Answer, &q.Attempts, &q.Posts, &asked, &answered)
		if err == nil {
			q.AskedAt, err = parseTime(asked)
		}
		if err == nil && answered != "" {
			q.AnsweredAt, err = parseTime(answered)
		}
		if err != nil {
			return nil, fmt.Errorf("read questions: %w", err)
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// StartQuestion counts an investigation of q before it runs. The question
// is due again at retry, in case this process dies.
func (s *Store) StartQuestion(ctx context.Context, q Question, retry time.Time) error {
	return s.updateQuestion(ctx, q, `attempts = attempts + 1, next_try = ?`, formatTime(retry))
}

// DeferQuestion makes q due again after a failed investigation.
func (s *Store) DeferQuestion(ctx context.Context, q Question, next time.Time) error {
	return s.updateQuestion(ctx, q, `next_try = ?`, formatTime(next))
}

// ReleaseQuestion gives back an investigation that a shutdown interrupted.
func (s *Store) ReleaseQuestion(ctx context.Context, q Question, now time.Time) error {
	return s.updateQuestion(ctx, q, `attempts = attempts - 1, next_try = ?`, formatTime(now))
}

// AnswerQuestion stores the reply to q before it is posted. answered is
// false for the fixed text of a failure. Nothing else of the case changes.
func (s *Store) AnswerQuestion(ctx context.Context, q Question, reply string, answered bool, now time.Time) error {
	result := "no answer"
	if answered {
		result = "the answer holds only numbers from the logs"
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE case_questions SET state = 'answered', answer = ?1, answered_at = ?2, next_try = ?2
			WHERE incident_id = ?3 AND question_id = ?4 AND state = 'asked'`, reply, formatTime(now), q.IncidentID, q.ID)
		if err != nil {
			return fmt.Errorf("store an answer about %s: %w", q.CaseID(), err)
		}
		if n, err := r.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return appendAudit(ctx, tx, now, AuditQuestionAnswered, q.CaseID(), result)
	})
}

// FinishQuestion records that the chat has the reply, or never gets it.
func (s *Store) FinishQuestion(ctx context.Context, q Question, state QuestionState) error {
	return s.updateQuestion(ctx, q, `state = ?`, state)
}

// RetryAnswer records a failed try to post the reply.
func (s *Store) RetryAnswer(ctx context.Context, q Question, next time.Time) error {
	return s.updateQuestion(ctx, q, `posts = posts + 1, next_try = ?`, formatTime(next))
}

func (s *Store) updateQuestion(ctx context.Context, q Question, set string, arg any) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE case_questions SET `+set+` WHERE incident_id = ? AND question_id = ? AND state = ?`,
		arg, q.IncidentID, q.ID, q.State); err != nil {
		return fmt.Errorf("update a question about %s: %w", q.CaseID(), err)
	}
	return nil
}

// SurgeRequests finds the feed that logged the requests of a surge, and the
// operation that most of them called. found is false when no feed logged
// one, as for an app that only sends events.
func (s *Store) SurgeRequests(ctx context.Context, sig JobSignal) (feed string, rule detect.Watch, found bool, err error) {
	rule = detect.Watch{Environment: sig.Key.Environment, CredentialRef: sig.Key.CredentialRef,
		Trigger: requestset.Trigger{Outcome: requestset.Any, Count: 1}}
	err = s.db.QueryRowContext(ctx, `SELECT feed, source, service, operation FROM observations
		WHERE completed_at >= ?1 AND completed_at < ?2 AND credential_ref = ?3 AND environment = ?4 AND conflict = 0
			AND history_id IS NULL AND unapproved = 0 AND ?5 IN ('', operation)
			AND (?6 <> '`+string(detect.BaselineVolumeSurge)+`' OR feed = ?7)
		GROUP BY feed, source, service, operation ORDER BY service = ?8 DESC, COUNT(*) DESC, feed, operation LIMIT 1`,
		formatTime(sig.WindowStart), formatTime(sig.WindowEnd()), sig.Key.CredentialRef, sig.Key.Environment, sig.Operation,
		sig.Signal, sig.Key.IntegrationRef, sig.Key.Service).Scan(&feed, &rule.Source, &rule.Service, &rule.Operation)
	if errors.Is(err, sql.ErrNoRows) {
		return "", rule, false, nil
	}
	if err != nil {
		return "", rule, false, fmt.Errorf("find the requests of a surge: %w", err)
	}
	return feed, rule, true, nil
}

const (
	// surgeLead is how far before the window of a case its surge can start,
	// and surgeUsual the time before that, which shows the usual requests.
	surgeLead  = 10 * time.Minute
	surgeUsual = time.Hour
	// surgeShare makes a region or a row count one of the surge when at
	// least one in so many requests of the window has it.
	surgeShare = 10
)

// SurgeStart is the minute in which the surge began. It can begin in the
// minutes before the window of the alert, with too few requests for an
// alert. These minutes belong to the surge: in the history, they would make
// its region or its row count look like an earlier one. Without any usual
// request to compare with, the surge starts with the window.
func (s *Store) SurgeStart(ctx context.Context, feed string, rule detect.Watch, from, to time.Time) (time.Time, error) {
	start := from.UTC().Truncate(time.Minute)
	lead := start.Add(-surgeLead)
	cond, args := matchSQL(rule)
	rows, err := s.db.QueryContext(ctx, `SELECT CASE WHEN completed_at >= ? THEN 'window' WHEN completed_at >= ? THEN 'lead' ELSE 'usual' END AS part,
			region, COALESCE(rows, -1), COUNT(*), MIN(completed_at) FROM observations
		WHERE `+cond+` AND feed = ? AND completed_at >= ? AND completed_at < ? GROUP BY 1, 2, 3`,
		append(append([]any{formatTime(start), formatTime(lead)}, args...), feed, formatTime(lead.Add(-surgeUsual)), formatTime(to))...)
	if err != nil {
		return time.Time{}, fmt.Errorf("find the start of a surge: %w", err)
	}
	defer rows.Close()
	usual, window, total := map[any]bool{}, map[any]int{}, 0
	early := map[any]time.Time{}
	for rows.Next() {
		var (
			part, region, at string
			returned, n      int
		)
		if err := rows.Scan(&part, &region, &returned, &n, &at); err != nil {
			return time.Time{}, fmt.Errorf("find the start of a surge: %w", err)
		}
		first, err := parseTime(at)
		if err != nil {
			return time.Time{}, err
		}
		if part == "window" {
			total += n
		}
		for _, trait := range []any{region, returned} {
			switch part {
			case "usual":
				usual[trait] = true
			case "window":
				window[trait] += n
			default:
				if t, ok := early[trait]; !ok || first.Before(t) {
					early[trait] = first
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return time.Time{}, fmt.Errorf("find the start of a surge: %w", err)
	}
	for trait, at := range early {
		if len(usual) > 0 && !usual[trait] && window[trait]*surgeShare >= max(total, 1) && at.Before(start) {
			start = at.Truncate(time.Minute)
		}
	}
	return start, nil
}
