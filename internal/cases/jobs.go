package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// ErrStaleFence means a job result arrived from a claim that no longer holds
// the job: the job finished, or a later claim took it. The store records
// nothing for such a result.
var ErrStaleFence = errors.New("job is not pending at this fence")

// JobStatus is the state of a job.
type JobStatus string

const (
	JobPending JobStatus = "pending"
	JobDone    JobStatus = "done"
	JobFailed  JobStatus = "failed"
	// JobCancelled means the incident was resolved before the job ran.
	JobCancelled JobStatus = "cancelled"
)

// Verification is Watchman's own check of an investigator report against
// the evidence it fetched itself.
type Verification string

const (
	// Verified means the report passed the check.
	Verified Verification = "verified"
	// Rejected means the report failed the check. Operators see the
	// deterministic report instead.
	Rejected Verification = "rejected"
	// Unverified means Watchman could not fetch the evidence to check the
	// report.
	Unverified Verification = "unverified"
)

// Job is a unit of investigator work.
type Job struct {
	ID         int64
	IncidentID int64
	Step       Step
	CreatedAt  time.Time
}

// JobSignal is the window that opened a job's incident, with the counts it
// had and the counts its baseline expected when the job was queued.
type JobSignal struct {
	Signal           detect.Signal
	Key              detect.CredentialKey
	WindowStart      time.Time
	Reads            int
	Regions          int
	ExpectedRequests int
	ExpectedRegions  int
}

// WindowEnd returns the end of the signal window.
func (s JobSignal) WindowEnd() time.Time { return s.WindowStart.Add(time.Minute) }

// JobClaim is one claimed attempt of a job. Only the claim with the job's
// current fence can record a result.
type JobClaim struct {
	Job
	InstallationID string
	Severity       detect.Severity
	Signal         JobSignal
	// Attempt counts claims that did not end in a shutdown, this one
	// included.
	Attempt int
	Fence   int64
	// LastSentAt is when an earlier attempt last sent the job to the
	// investigator. It is zero when no attempt has sent it.
	LastSentAt time.Time
}

// CaseID returns the case ID of the job's incident.
func (c JobClaim) CaseID() string { return CaseID(c.IncidentID) }

// Key returns the job ID that the investigator sees, such as
// <installation>.7. It stays the same across attempts, so the investigator
// can return a result it already has.
func (c JobClaim) Key() string { return fmt.Sprintf("%s.%d", c.InstallationID, c.ID) }

// JobOutcome is what Watchman records when the investigator answers a job.
type JobOutcome struct {
	// Status is the investigator's status: reported or needs_human.
	Status string
	// Report, Triage, Trace and Usage are the answer as received, in JSON.
	// Report and Triage are nil when absent.
	Report json.RawMessage
	Triage json.RawMessage
	Trace  json.RawMessage
	Usage  json.RawMessage
	// DisplayedReport is the report that operators see.
	DisplayedReport json.RawMessage
	Verification    Verification
	// Problems names the fields that failed Watchman's check.
	Problems []string
	// State is the incident's new state: reported or needs_human.
	State      State
	Assessment string
	// Confidence is the level that Watchman computed for the displayed
	// report, with its reasons. It is empty when there is no checked report.
	Confidence        string
	ConfidenceReasons []string
	// Symptom is the text of the next page. Empty means no page.
	Symptom string
}

// PendingJobs returns up to limit unfinished jobs, oldest first.
func (s *Store) PendingJobs(ctx context.Context, limit int) ([]Job, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, incident_id, step, created_at FROM jobs
		WHERE status = 'pending'
		ORDER BY created_at, id
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query pending jobs: %w", err)
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var (
			j       Job
			step    string
			created string
		)
		if err := rows.Scan(&j.ID, &j.IncidentID, &step, &created); err != nil {
			return nil, fmt.Errorf("scan job: %w", err)
		}
		j.Step = Step(step)
		if j.CreatedAt, err = parseTime(created); err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query pending jobs: %w", err)
	}
	return out, nil
}

// ClaimJob takes the oldest pending job that is due at now. It counts the
// attempt, increments the fence and moves lease_until to now plus lease, so
// the job becomes due again if this process dies before it records a
// result. A due job of a resolved incident never runs: ClaimJob cancels it.
//
// A job waits while the first page of its incident has no outcome, so a
// person hears about the case before any model runs. The first page has an
// outcome when the provider accepted it, when it used up its attempts, or
// when a counted attempt ended uncertain, which sets last_error. An attempt
// in flight has no outcome. The notifier timeout bounds it, and after a
// crash the delivery lease, which is twice that timeout. So a notifier
// outage delays a job but never stops it.
func (s *Store) ClaimJob(ctx context.Context, now time.Time, lease time.Duration) (JobClaim, bool, error) {
	var (
		c     JobClaim
		found bool
	)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := cancelResolvedJobs(ctx, tx, now); err != nil {
			return err
		}
		var step, signal, severity, created, minute, lastSent string
		err := tx.QueryRowContext(ctx, `
			SELECT j.id, j.incident_id, j.step, j.created_at, j.attempts, j.fence, j.last_sent_at,
				j.signal_reads, j.signal_regions, j.signal_expected_requests, j.signal_expected_regions,
				i.signal, i.severity, w.service, w.environment, w.integration_ref, w.credential_ref, w.minute_start
			FROM jobs j
			JOIN incidents i ON i.id = j.incident_id
			JOIN windows w ON w.id = j.window_id
			WHERE j.status = 'pending' AND j.lease_until <= ?
				AND NOT EXISTS (
					SELECT 1 FROM deliveries d
					WHERE d.incident_id = j.incident_id AND d.kind = 'page'
						AND d.status = 'pending' AND d.last_error = ''
						AND d.update_no = (SELECT MIN(update_no) FROM deliveries
							WHERE incident_id = j.incident_id AND kind = 'page'))
			ORDER BY j.lease_until, j.id
			LIMIT 1`, formatTime(now)).Scan(&c.ID, &c.IncidentID, &step, &created, &c.Attempt, &c.Fence, &lastSent,
			&c.Signal.Reads, &c.Signal.Regions, &c.Signal.ExpectedRequests, &c.Signal.ExpectedRegions,
			&signal, &severity, &c.Signal.Key.Service, &c.Signal.Key.Environment,
			&c.Signal.Key.IntegrationRef, &c.Signal.Key.CredentialRef, &minute)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("find due job: %w", err)
		}
		found = true
		c.InstallationID = s.installationID
		c.Step, c.Signal.Signal, c.Severity = Step(step), detect.Signal(signal), detect.Severity(severity)
		if c.CreatedAt, err = parseTime(created); err != nil {
			return err
		}
		if c.Signal.WindowStart, err = parseTime(minute); err != nil {
			return err
		}
		if lastSent != "" {
			if c.LastSentAt, err = parseTime(lastSent); err != nil {
				return err
			}
		}
		c.Attempt++
		c.Fence++
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET attempts = ?, fence = ?, leased = 1, lease_until = ?,
			updated_at = ? WHERE id = ?`,
			c.Attempt, c.Fence, formatTime(now.Add(lease)), formatTime(now), c.ID); err != nil {
			return fmt.Errorf("claim job: %w", err)
		}
		return appendAudit(ctx, tx, now, AuditJobClaimed, c.CaseID(), fmt.Sprintf("attempt %d of the %s job", c.Attempt, c.Step))
	})
	if err != nil {
		return JobClaim{}, false, err
	}
	return c, found, nil
}

// cancelResolvedJobs cancels the due jobs of resolved incidents and audits
// each one.
func cancelResolvedJobs(ctx context.Context, tx *sql.Tx, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `
		UPDATE jobs SET status = 'cancelled', leased = 0, updated_at = ?
		WHERE status = 'pending' AND lease_until <= ?
			AND incident_id IN (SELECT id FROM incidents WHERE state = 'resolved')
		RETURNING incident_id, step`, formatTime(now), formatTime(now))
	if err != nil {
		return fmt.Errorf("cancel jobs of resolved incidents: %w", err)
	}
	type cancelled struct {
		incidentID int64
		step       string
	}
	var list []cancelled
	for rows.Next() {
		var c cancelled
		if err := rows.Scan(&c.incidentID, &c.step); err != nil {
			rows.Close()
			return fmt.Errorf("scan cancelled job: %w", err)
		}
		list = append(list, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("cancel jobs of resolved incidents: %w", err)
	}
	for _, c := range list {
		if err := appendAudit(ctx, tx, now, AuditJobCancelled, CaseID(c.incidentID),
			fmt.Sprintf("the %s job will not run, because the incident is resolved", c.step)); err != nil {
			return err
		}
	}
	return nil
}

// ReleaseLeases returns every claim that a previous process held. Watchman
// is the only writer, so at startup no claim can still be running. The
// attempts do not count, and the jobs are due at now. It returns how many
// claims it released.
func (s *Store) ReleaseLeases(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			UPDATE jobs SET attempts = attempts - 1, leased = 0, lease_until = ?, updated_at = ?
			WHERE status = 'pending' AND leased = 1
			RETURNING incident_id, attempts + 1`, formatTime(now), formatTime(now))
		if err != nil {
			return fmt.Errorf("release leases: %w", err)
		}
		var released [][2]int64
		for rows.Next() {
			var r [2]int64
			if err := rows.Scan(&r[0], &r[1]); err != nil {
				rows.Close()
				return fmt.Errorf("scan released job: %w", err)
			}
			released = append(released, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("release leases: %w", err)
		}
		for _, r := range released {
			if err := appendAudit(ctx, tx, now, AuditJobResult, CaseID(r[0]),
				fmt.Sprintf("attempt %d released at startup, not counted", r[1])); err != nil {
				return err
			}
		}
		n = len(released)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// RecordJobResult stores the investigator's answer in one transaction: the
// fenced job update, the result, the incident's new state and assessment,
// the audit rows and the next page. A resolved incident keeps its state and
// gets no page.
func (s *Store) RecordJobResult(ctx context.Context, c JobClaim, o JobOutcome, now time.Time) error {
	problems, err := json.Marshal(append([]string{}, o.Problems...))
	if err != nil {
		return fmt.Errorf("encode problems: %w", err)
	}
	reasons, err := json.Marshal(append([]string{}, o.ConfidenceReasons...))
	if err != nil {
		return fmt.Errorf("encode confidence reasons: %w", err)
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := finishJob(ctx, tx, c, JobDone, "", now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO job_results (job_id, attempt, status, report, triage, trace, usage, verification, problems,
				displayed_report, confidence, confidence_reasons, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.Attempt, o.Status, string(o.Report), string(o.Triage), string(o.Trace), string(o.Usage),
			o.Verification, string(problems), string(o.DisplayedReport), o.Confidence, string(reasons),
			formatTime(now)); err != nil {
			return fmt.Errorf("insert job result: %w", err)
		}
		if err := appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(),
			fmt.Sprintf("attempt %d answered %s; Watchman's check: %s", c.Attempt, o.Status, o.Verification)); err != nil {
			return err
		}
		if o.Verification == Rejected {
			if err := appendAudit(ctx, tx, now, AuditReportRejected, c.CaseID(),
				"problems: "+strings.Join(o.Problems, ", ")); err != nil {
				return err
			}
		}
		return s.reportIncident(ctx, tx, c, o.State, o.Assessment, o.Symptom, now)
	})
	if err != nil {
		return fmt.Errorf("record result of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// ScheduleJobRetry records a failed attempt and makes the job due again at
// nextTry.
func (s *Store) ScheduleJobRetry(ctx context.Context, c JobClaim, reason string, nextTry, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET leased = 0, lease_until = ?, last_error = ?, updated_at = ?
			WHERE id = ? AND status = 'pending' AND fence = ?`,
			formatTime(nextTry), reason, formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		return appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(),
			fmt.Sprintf("attempt %d failed, retry at %s: %s", c.Attempt, formatTime(nextTry), reason))
	})
	if err != nil {
		return fmt.Errorf("record failure of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// FailJob records that the job used up its attempts. The incident goes to
// needs_human and the next page says so, in the same transaction.
func (s *Store) FailJob(ctx context.Context, c JobClaim, reason, symptom string, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := finishJob(ctx, tx, c, JobFailed, reason, now); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(),
			fmt.Sprintf("attempt %d failed, no attempts left: %s", c.Attempt, reason)); err != nil {
			return err
		}
		return s.reportIncident(ctx, tx, c, StateNeedsHuman, "", symptom, now)
	})
	if err != nil {
		return fmt.Errorf("record failure of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// MarkJobSent records that this claim sends the job to the investigator
// now. A later attempt that hears the job is still running waits for this
// run to end.
func (s *Store) MarkJobSent(ctx context.Context, c JobClaim, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		return updateFenced(ctx, tx, c, `UPDATE jobs SET last_sent_at = ?, updated_at = ?
			WHERE id = ? AND status = 'pending' AND fence = ?`,
			formatTime(now), formatTime(now), c.ID, c.Fence)
	})
	if err != nil {
		return fmt.Errorf("mark job %d attempt %d sent: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// DeferJob returns a claim whose send found the job still running on the
// investigator. The attempt does not count, and the job is due again at
// dueAt. last_sent_at goes back to the send that started the run, so
// repeated answers cannot move the wait forward forever.
func (s *Store) DeferJob(ctx context.Context, c JobClaim, reason string, dueAt, now time.Time) error {
	lastSent := ""
	if !c.LastSentAt.IsZero() {
		lastSent = formatTime(c.LastSentAt)
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET attempts = attempts - 1, leased = 0, lease_until = ?,
			last_sent_at = ?, last_error = ?, updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
			formatTime(dueAt), lastSent, reason, formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		return appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(),
			fmt.Sprintf("attempt %d not counted, the investigator still runs the job; due again at %s", c.Attempt, formatTime(dueAt)))
	})
	if err != nil {
		return fmt.Errorf("defer job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// ReleaseJob returns a claim that a shutdown cut short, without counting its
// attempt. The job is due again at dueAt. The fence stays, so the next claim
// gets a higher one.
func (s *Store) ReleaseJob(ctx context.Context, c JobClaim, reason string, dueAt, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET attempts = attempts - 1, leased = 0, lease_until = ?,
			last_error = ?, updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
			formatTime(dueAt), reason, formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		return appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(),
			fmt.Sprintf("attempt %d not counted, due again at %s: %s", c.Attempt, formatTime(dueAt), reason))
	})
	if err != nil {
		return fmt.Errorf("release job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

func finishJob(ctx context.Context, tx *sql.Tx, c JobClaim, status JobStatus, reason string, now time.Time) error {
	return updateFenced(ctx, tx, c, `UPDATE jobs SET status = ?, leased = 0, last_error = ?, updated_at = ?
		WHERE id = ? AND status = 'pending' AND fence = ?`,
		status, reason, formatTime(now), c.ID, c.Fence)
}

func updateFenced(ctx context.Context, tx *sql.Tx, c JobClaim, update string, args ...any) error {
	r, err := tx.ExecContext(ctx, update, args...)
	if err != nil {
		return fmt.Errorf("update job: %w", err)
	}
	if n, err := r.RowsAffected(); err != nil {
		return fmt.Errorf("update job: %w", err)
	} else if n == 0 {
		return ErrStaleFence
	}
	return nil
}

// reportIncident moves the job's incident to state, stores the assessment
// when there is one and queues the page. A resolved incident keeps its
// state and gets no page.
func (s *Store) reportIncident(ctx context.Context, tx *sql.Tx, c JobClaim, state State, assessment, symptom string, now time.Time) error {
	inc, err := incidentByID(ctx, tx, c.IncidentID)
	if err != nil {
		return err
	}
	if inc.State == StateResolved {
		if assessment != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE incidents SET assessment = ?, version = version + 1, updated_at = ?
				WHERE id = ?`, assessment, formatTime(now), inc.ID); err != nil {
				return fmt.Errorf("update incident %s: %w", inc.CaseID(), err)
			}
		}
		return appendAudit(ctx, tx, now, AuditIncidentState, inc.CaseID(),
			"resolved; the result is stored and no page goes out")
	}
	if assessment == "" {
		assessment = inc.Assessment
	}
	if _, err := tx.ExecContext(ctx, `UPDATE incidents SET state = ?, assessment = ?, version = version + 1, updated_at = ?
		WHERE id = ?`, state, assessment, formatTime(now), inc.ID); err != nil {
		return fmt.Errorf("update incident %s: %w", inc.CaseID(), err)
	}
	result := string(state)
	if assessment != "" {
		result += ", assessment " + assessment
	}
	if err := appendAudit(ctx, tx, now, AuditIncidentState, inc.CaseID(), result); err != nil {
		return err
	}
	if symptom == "" {
		return nil
	}
	return s.queueDelivery(ctx, tx, inc, queuedDelivery{
		kind:        KindPage,
		destination: s.opts.Destination,
		severity:    inc.Severity,
		symptom:     symptom,
		observedAt:  c.Signal.WindowEnd(),
	}, now)
}
