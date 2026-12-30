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

// Verification is the detector's own check of an investigator report against
// the evidence it fetched itself.
type Verification string

const (
	// Verified means the report passed the check.
	Verified Verification = "verified"
	// Rejected means the report failed the check. Operators see the
	// deterministic report instead.
	Rejected Verification = "rejected"
	// Unverified means the detector could not fetch the evidence to check the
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
// had and the counts its baseline expected when the job was queued. The
// window of a built-in rule is one minute. A baseline case's window has the
// length of the baseline window, and Operation names the operation of its
// break.
type JobSignal struct {
	Signal           detect.Signal
	Key              detect.CredentialKey
	WindowStart      time.Time
	Window           time.Duration
	Operation        string
	Reads            int
	Regions          int
	ExpectedRequests int
	ExpectedRegions  int
}

// WindowEnd returns the end of the signal window.
func (s JobSignal) WindowEnd() time.Time {
	if s.Window > 0 {
		return s.WindowStart.Add(s.Window)
	}
	return s.WindowStart.Add(time.Minute)
}

// jobSignalSQL selects the key and the window of a job's signal, from the
// job j, its incident i and its window row w. A job of a baseline case has
// no window row: its key comes from the incident, with the feed as its
// integration, and its window from the job. A sign-in failure case names
// no integration, because the evidence service refuses its signal with
// one.
const jobSignalSQL = `COALESCE(w.service, i.service), COALESCE(w.environment, i.environment),
	CASE WHEN i.signal = '` + string(detect.BaselineSignInFailures) + `' THEN ''
		ELSE COALESCE(w.integration_ref, i.baseline_feed, i.integration_ref) END,
	COALESCE(w.credential_ref, i.credential_ref),
	COALESCE(w.minute_start, NULLIF(j.signal_window_start, '')), j.signal_window_seconds, j.signal_operation`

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
	// HeldUntil is the triage deadline of the incident's page that waited
	// under the triage hold when the job was claimed, or zero. The two
	// Checked flags report the stages of the detector's own scheduler check that
	// the incident already had.
	HeldUntil          time.Time
	CheckedAtDetection bool
	CheckedAtDecision  bool
	// NoJobSource reports that the check at detection found no job source
	// connected, so an attempt after a crash can still page at once.
	NoJobSource bool
	// Recipe is the recipe that the job's first attempt chose, and Subject
	// the request that its signal names, if any. Recipe is "" until an
	// attempt chose: that attempt freezes both with FreezeJobRecipe.
	Recipe  string
	Subject CaseSubject
	// RuleClaim reports that the claim runs only the detector's fixed rule: in
	// rules-only mode, or after the investigator's attempt for the held
	// page ended (jobs.rule_decides). Such a claim does not count as an
	// attempt. Answered reports that the job has a recorded answer.
	RuleClaim bool
	Answered  bool
	// WatchID is the watch of a watch case's job, and 0 for any other.
	// Question is what its watch asked when the case opened.
	WatchID  int64
	Question string
}

// PageHeld reports that a page of the incident waited under the triage hold
// when the job was claimed.
func (c JobClaim) PageHeld() bool { return !c.HeldUntil.IsZero() }

// CaseID returns the case ID of the job's incident.
func (c JobClaim) CaseID() string { return CaseID(c.IncidentID) }

// Key returns the job ID that the investigator sees, such as
// <installation>.7. It stays the same across attempts, so the investigator
// can return a result it already has.
func (c JobClaim) Key() string { return fmt.Sprintf("%s.%d", c.InstallationID, c.ID) }

// JobOutcome is what the detector records when the investigator answers a job.
type JobOutcome struct {
	// Status is the investigator's status: reported or needs_human.
	Status string
	// Report, Triage, Trace and Usage are the answer as received, in JSON.
	// Report and Triage are nil when absent.
	Report json.RawMessage
	Triage json.RawMessage
	Trace  json.RawMessage
	Usage  json.RawMessage
	// ResponseModel is the model that the provider named for the accepted
	// answer, after the detector's check of the name, or empty.
	ResponseModel string
	// DisplayedReport is the report that operators see.
	DisplayedReport json.RawMessage
	Verification    Verification
	// Problems names the fields that failed the detector's check.
	Problems []string
	// State is the incident's new state: reported or needs_human.
	State      State
	Assessment string
	// Confidence is the level that the detector computed for the displayed
	// report, with its reasons. It is empty when there is no checked report.
	Confidence        string
	ConfidenceReasons []string
	// Symptom is the text of the next page. Empty means no page.
	Symptom string
	// Check is the detector's own scheduler check of this attempt, or nil.
	Check *SchedulerCheck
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
// A job never waits for a page. The first page of a critical case waits for
// the job under the triage hold instead.
func (s *Store) ClaimJob(ctx context.Context, now time.Time, lease time.Duration) (JobClaim, bool, error) {
	return s.claimJob(ctx, now, lease, false)
}

// ClaimOtherJob is ClaimJob for the jobs of every case except the watch
// cases.
func (s *Store) ClaimOtherJob(ctx context.Context, now time.Time, lease time.Duration) (JobClaim, bool, error) {
	return s.claimJob(ctx, now, lease, true)
}

func (s *Store) claimJob(ctx context.Context, now time.Time, lease time.Duration, skipWatches bool) (JobClaim, bool, error) {
	var (
		c     JobClaim
		found bool
	)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := cancelResolvedJobs(ctx, tx, now); err != nil {
			return err
		}
		var (
			step, signal, severity, created, lastSent string
			minute, heldUntil                         sql.NullString
			windowSeconds                             int64
		)
		err := tx.QueryRowContext(ctx, `
			SELECT j.id, j.incident_id, j.step, j.created_at, j.attempts, j.fence, j.last_sent_at,
				j.signal_reads, j.signal_regions, j.signal_expected_requests, j.signal_expected_regions,
				i.signal, i.severity, `+jobSignalSQL+`,
				(SELECT MIN(d.triage_until) FROM deliveries d WHERE d.incident_id = j.incident_id AND d.status = 'pending'
					AND d.triage_hold = 'held'),
				EXISTS (SELECT 1 FROM scheduler_checks k WHERE k.incident_id = j.incident_id AND k.stage = 'detection'),
				EXISTS (SELECT 1 FROM scheduler_checks k WHERE k.incident_id = j.incident_id AND k.stage = 'decision'),
				EXISTS (SELECT 1 FROM scheduler_checks k WHERE k.incident_id = j.incident_id AND k.stage = 'detection'
					AND k.status = ?),
				j.recipe, j.subject_request_ref, j.subject_operation, j.rule_decides,
				EXISTS (SELECT 1 FROM job_results r WHERE r.job_id = j.id), COALESCE(i.watch_id, 0), j.question
			FROM jobs j
			JOIN incidents i ON i.id = j.incident_id
			LEFT JOIN windows w ON w.id = j.window_id
			WHERE j.status = 'pending' AND j.lease_until <= ? AND NOT (? AND i.watch_id IS NOT NULL)
			ORDER BY j.lease_until, j.id
			LIMIT 1`, CheckNotConnected, formatTime(now), skipWatches).Scan(&c.ID, &c.IncidentID, &step, &created, &c.Attempt, &c.Fence, &lastSent,
			&c.Signal.Reads, &c.Signal.Regions, &c.Signal.ExpectedRequests, &c.Signal.ExpectedRegions,
			&signal, &severity, &c.Signal.Key.Service, &c.Signal.Key.Environment,
			&c.Signal.Key.IntegrationRef, &c.Signal.Key.CredentialRef, &minute, &windowSeconds, &c.Signal.Operation,
			&heldUntil, &c.CheckedAtDetection, &c.CheckedAtDecision, &c.NoJobSource, &c.Recipe, &c.Subject.RequestRef, &c.Subject.Operation, &c.RuleClaim, &c.Answered,
			&c.WatchID, &c.Question)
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
		if !minute.Valid {
			return fmt.Errorf("job %d has no signal window", c.ID)
		}
		if c.Signal.WindowStart, err = parseTime(minute.String); err != nil {
			return err
		}
		c.Signal.Window = time.Duration(windowSeconds) * time.Second
		if lastSent != "" {
			if c.LastSentAt, err = parseTime(lastSent); err != nil {
				return err
			}
		}
		if heldUntil.Valid {
			if c.HeldUntil, err = parseTime(heldUntil.String); err != nil {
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
		c.RuleClaim = c.RuleClaim || s.opts.RulesOnly && c.Step == StepInvestigate
		if c.RuleClaim {
			return nil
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

// ReleaseLeases returns every claim that a previous process held. The detector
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
// fenced job update, the result, the detector's scheduler check, the incident's
// new state and assessment, the audit rows and the next page. A page that
// still waits under the triage hold goes out at once with that text, and
// then no separate update goes out. A resolved incident keeps its state and
// gets no update. The detector uses it for a job whose claim saw no held page,
// and for a follow-up step.
func (s *Store) RecordJobResult(ctx context.Context, c JobClaim, o JobOutcome, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := finishJob(ctx, tx, c, JobDone, "", now); err != nil {
			return err
		}
		if err := insertResult(ctx, tx, c, o, now); err != nil {
			return err
		}
		symptom := o.Symptom
		st, err := s.settleHeldPage(ctx, tx, c.IncidentID, c.Signal.Signal, PageDecision{}, symptom, now)
		if err != nil {
			return err
		}
		if st.held {
			symptom = ""
		}
		return s.reportIncident(ctx, tx, c, o.State, o.Assessment, symptom, now)
	})
	if err != nil {
		return fmt.Errorf("record result of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// RecordInvestigation stores the investigator's answer to a job whose first
// page waited under the triage hold when the job was claimed. The answer
// decides nothing about the page. The job stays pending at the claim's
// fence, marked so that every later claim runs only the detector's fixed rule,
// which decides the page. A page that still waits carries Symptom from now
// on, after the fixed sentence of the signal, so the page says what
// the detector found when it goes out. When the deadline released the page
// already, Symptom goes out as the next page.
func (s *Store) RecordInvestigation(ctx context.Context, c JobClaim, o JobOutcome, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET rule_decides = 1, last_error = '', updated_at = ?
			WHERE id = ? AND status = 'pending' AND fence = ?`, formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		if err := insertResult(ctx, tx, c, o, now); err != nil {
			return err
		}
		symptom := o.Symptom
		held, err := s.setHeldText(ctx, tx, c.IncidentID, c.Signal.Signal, symptom, now)
		if err != nil {
			return err
		}
		if held {
			symptom = ""
		}
		return s.reportIncident(ctx, tx, c, o.State, o.Assessment, symptom, now)
	})
	if err != nil {
		return fmt.Errorf("record investigation of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// HandJobToRule leaves the held page of a job to the detector's fixed rule
// without an answer: after a failed attempt, which counts, or when the
// attempt cannot run during the hold, which does not count. The page stays
// held. Every later claim runs only the fixed rule until the rule decides
// the page, and then the investigation runs again.
func (s *Store) HandJobToRule(ctx context.Context, c JobClaim, reason string, counted bool, now time.Time) error {
	takeBack, result := 1, fmt.Sprintf("attempt %d not counted", c.Attempt)
	if counted {
		takeBack, result = 0, fmt.Sprintf("attempt %d failed", c.Attempt)
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET rule_decides = 1, attempts = attempts - ?, last_error = ?,
			updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
			takeBack, reason, formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		return appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(), result+
			"; the fixed rule decides the held page, and the investigation runs again after that: "+reason)
	})
	if err != nil {
		return fmt.Errorf("record failure of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// insertResult stores the answer of the claim's attempt, its audit rows and
// the detector's scheduler check of the attempt, if there is one.
func insertResult(ctx context.Context, tx *sql.Tx, c JobClaim, o JobOutcome, now time.Time) error {
	problems, err := json.Marshal(append([]string{}, o.Problems...))
	if err != nil {
		return fmt.Errorf("encode problems: %w", err)
	}
	reasons, err := json.Marshal(append([]string{}, o.ConfidenceReasons...))
	if err != nil {
		return fmt.Errorf("encode confidence reasons: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO job_results (job_id, attempt, status, report, triage, trace, usage, verification, problems,
			displayed_report, confidence, confidence_reasons, received_at, response_model)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.Attempt, o.Status, string(o.Report), string(o.Triage), string(o.Trace), string(o.Usage),
		o.Verification, string(problems), string(o.DisplayedReport), o.Confidence, string(reasons),
		formatTime(now), o.ResponseModel); err != nil {
		return fmt.Errorf("insert job result: %w", err)
	}
	if err := appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(),
		fmt.Sprintf("attempt %d answered %s; the detector's check: %s", c.Attempt, o.Status, o.Verification)); err != nil {
		return err
	}
	if o.Verification == Rejected {
		if err := appendAudit(ctx, tx, now, AuditReportRejected, c.CaseID(),
			"problems: "+strings.Join(o.Problems, ", ")); err != nil {
			return err
		}
	}
	if o.Check != nil {
		return recordSchedulerCheck(ctx, tx, c.IncidentID, *o.Check, now)
	}
	return nil
}

// ScheduleJobRetry records a failed attempt and makes the job due again at
// nextTry. A page under the triage hold goes out at once with its first
// text.
func (s *Store) ScheduleJobRetry(ctx context.Context, c JobClaim, reason string, nextTry, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET leased = 0, lease_until = ?, last_error = ?, updated_at = ?
			WHERE id = ? AND status = 'pending' AND fence = ?`,
			formatTime(nextTry), reason, formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(),
			fmt.Sprintf("attempt %d failed, retry at %s: %s", c.Attempt, formatTime(nextTry), reason)); err != nil {
			return err
		}
		_, err := s.settleHeldPage(ctx, tx, c.IncidentID, c.Signal.Signal, PageDecision{Reason: s.failureReason()}, "", now)
		return err
	})
	if err != nil {
		return fmt.Errorf("record failure of job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// FailJob records that the job used up its attempts. The incident goes to
// needs_human and the next page says so, in the same transaction. A page
// under the triage hold goes out at once with that text.
func (s *Store) FailJob(ctx context.Context, c JobClaim, reason, symptom string, now time.Time) error {
	return s.endJob(ctx, c, fmt.Sprintf("attempt %d failed, no attempts left: %s", c.Attempt, reason), reason, symptom, now)
}

// EndJob is FailJob for a job that another attempt could not help. The
// audit gives the reason alone.
func (s *Store) EndJob(ctx context.Context, c JobClaim, reason, symptom string, now time.Time) error {
	return s.endJob(ctx, c, "ended: "+reason, reason, symptom, now)
}

func (s *Store) endJob(ctx context.Context, c JobClaim, result, reason, symptom string, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := finishJob(ctx, tx, c, JobFailed, reason, now); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, now, AuditJobResult, c.CaseID(), result); err != nil {
			return err
		}
		st, err := s.settleHeldPage(ctx, tx, c.IncidentID, c.Signal.Signal,
			PageDecision{Reason: s.failureReason()}, symptom, now)
		if err != nil {
			return err
		}
		if st.held {
			symptom = ""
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

// FreezeJobRecipe records the recipe and the subject that the claim's
// attempt chose for a job that has none yet. Later claims return them, so
// every attempt registers the same signal and runs the same recipe.
func (s *Store) FreezeJobRecipe(ctx context.Context, c JobClaim, recipe string, subject CaseSubject, now time.Time) error {
	if recipe == "" {
		return fmt.Errorf("freeze the recipe of job %d: the recipe is empty", c.ID)
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		return updateFenced(ctx, tx, c, `UPDATE jobs SET recipe = ?, subject_request_ref = ?, subject_operation = ?, updated_at = ?
			WHERE id = ? AND status = 'pending' AND fence = ? AND recipe = ''`,
			recipe, subject.RequestRef, subject.Operation, formatTime(now), c.ID, c.Fence)
	})
	if err != nil {
		return fmt.Errorf("freeze the recipe of job %d attempt %d: %w", c.ID, c.Attempt, err)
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
// state and gets no page. The page of a watch case goes through the
// approval of its watch; see watchUpdate.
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
	q := queuedDelivery{kind: KindPage, severity: inc.Severity, symptom: symptom}
	if inc.Fingerprint.WatchID != 0 {
		var ok bool
		if q, ok, err = watchUpdate(ctx, tx, inc, symptom); err != nil || !ok {
			return err
		}
	}
	q.destination, q.observedAt = s.opts.Destination, c.Signal.WindowEnd()
	return s.queueDelivery(ctx, tx, inc, q, now)
}

// failureReason is the triage reason of a failed attempt: in rules-only
// mode no investigator runs, so only the rule check can fail.
func (s *Store) failureReason() string {
	if s.opts.RulesOnly {
		return TriageCheckFailed
	}
	return TriageJobFailed
}
