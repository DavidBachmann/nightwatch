package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// Errors of the operator actions.
var (
	ErrNotFound = errors.New("no such incident")
	ErrResolved = errors.New("incident is already resolved")
)

// AuditEntry is one row of the audit log.
type AuditEntry struct {
	Sequence int64
	At       time.Time
	Actor    string
	Action   string
	// Target is a case ID or a delivery key.
	Target string
	Result string
}

// JobRecord is a job with its latest state and the result the detector accepted.
type JobRecord struct {
	Job
	Status    JobStatus
	Attempts  int
	LastError string
	// Signal is nil when the job has no signal window.
	Signal *JobSignal
	// Question is what the watch of a watch case asked when the case
	// opened, and "" for any other job.
	Question string
	// Result is nil until the investigator answered.
	Result *JobResult
}

// JobResult is the investigator's answer as the detector stored it.
type JobResult struct {
	Attempt         int
	Status          string
	Report          json.RawMessage
	Triage          json.RawMessage
	Trace           json.RawMessage
	Usage           json.RawMessage
	DisplayedReport json.RawMessage
	Verification    Verification
	Problems        []string
	// Confidence is the level that the detector computed for DisplayedReport
	// when it checked the answer. It is empty without a checked report.
	Confidence        string
	ConfidenceReasons []string
	ReceivedAt        time.Time
	// ResponseModel is the model that the provider named for the accepted
	// answer, after the detector's check of the name, or empty.
	ResponseModel string
}

// LastAnswer is the investigator's newest answer on any case: the case,
// the answer's status and the detector's check of it.
type LastAnswer struct {
	CaseID       string
	Status       string
	Verification Verification
	ReceivedAt   time.Time
}

// LastAnswer returns the investigator's newest stored answer. found is
// false before the first answer.
func (s *Store) LastAnswer(ctx context.Context) (a LastAnswer, found bool, err error) {
	var (
		incident int64
		at       string
	)
	err = s.db.QueryRowContext(ctx, `SELECT j.incident_id, r.status, r.verification, r.received_at
		FROM job_results r JOIN jobs j ON j.id = r.job_id ORDER BY r.received_at DESC, r.id DESC LIMIT 1`).Scan(&incident,
		&a.Status, &a.Verification, &at)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return LastAnswer{}, false, nil
	case err != nil:
		return LastAnswer{}, false, fmt.Errorf("read the last answer: %w", err)
	}
	if a.ReceivedAt, err = parseTime(at); err != nil {
		return LastAnswer{}, false, err
	}
	a.CaseID = CaseID(incident)
	return a, true, nil
}

// CaseRecord is everything the detector holds about one incident.
type CaseRecord struct {
	Incident Incident
	// Watch is the watch of a watch case, and nil for any other case.
	Watch *Watch
	// RequestSet is the frozen copy of requests of a watch case's
	// investigation, or nil before its job stored one.
	RequestSet *requestset.Set
	// Findings are the windows of a baseline case, oldest first, and nil
	// for any other case.
	Findings   []BaselineFinding
	Jobs       []JobRecord
	Deliveries []Delivery
	// DetectionCheck and DecisionCheck are the detector's own scheduler checks
	// of the case at detection and at the decision about its page. Each is
	// nil before it ran.
	DetectionCheck *SchedulerCheck
	DecisionCheck  *SchedulerCheck
	// Audit holds the rows whose target is the case or one of its
	// deliveries, in order.
	Audit []AuditEntry
	// Containment is the case's containment action, or nil before
	// the detector evaluated the case.
	Containment *Containment
	// Archive is the case's copy in the archive. It is nil while archiving
	// is off, and for a case that has not changed since it is on.
	Archive *ArchiveCopy
	// Questions are what people asked about the case in its chat thread,
	// oldest first.
	Questions []Question
}

// Incident returns the incident with the given number.
func (s *Store) Incident(ctx context.Context, id int64) (Incident, error) {
	return incidentByID(ctx, s.db, id)
}

func incidentByID(ctx context.Context, q querier, id int64) (Incident, error) {
	inc, err := scanIncident(q.QueryRowContext(ctx, `SELECT `+incidentColumns+` FROM incidents WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Incident{}, ErrNotFound
	}
	if err != nil {
		return Incident{}, fmt.Errorf("load incident %s: %w", CaseID(id), err)
	}
	return inc, nil
}

// Acknowledge records that actor has seen the incident. Only the first
// acknowledgement counts: a repeat returns the stored one and created is
// false. Acknowledging changes neither the state nor any job.
func (s *Store) Acknowledge(ctx context.Context, id int64, actor string, now time.Time) (inc Incident, created bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if inc, err = incidentByID(ctx, tx, id); err != nil {
			return err
		}
		if !inc.AcknowledgedAt.IsZero() {
			return nil
		}
		if inc.State == StateResolved {
			return ErrResolved
		}
		if _, err := tx.ExecContext(ctx, `UPDATE incidents SET acknowledged_at = ?, acknowledged_by = ?, updated_at = ?
			WHERE id = ?`, formatTime(now), actor, formatTime(now), id); err != nil {
			return fmt.Errorf("acknowledge %s: %w", inc.CaseID(), err)
		}
		created = true
		inc.AcknowledgedAt, inc.AcknowledgedBy = now.UTC().Truncate(time.Millisecond), actor
		return appendAuditAs(ctx, tx, now, actor, AuditIncidentAcknowledged, inc.CaseID(), "acknowledged")
	})
	if err != nil {
		return Incident{}, false, err
	}
	return inc, created, nil
}

// Resolve closes the incident. Its fingerprint is free again, so the next
// firing opens a new incident. When exportDestination is not empty, the
// same transaction queues the case file export. The case file of a watch
// case carries the watch's case-file approval, and without one it stays
// private. Resolving leaves jobs alone: a running investigation still
// records its result.
func (s *Store) Resolve(ctx context.Context, id int64, actor, reason, exportDestination string, now time.Time) (Incident, error) {
	var inc Incident
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if inc, err = incidentByID(ctx, tx, id); err != nil {
			return err
		}
		if inc.State == StateResolved {
			return ErrResolved
		}
		if _, err := tx.ExecContext(ctx, `UPDATE incidents SET state = 'resolved', resolved_at = ?, resolved_by = ?,
			resolution = ?, version = version + 1, updated_at = ? WHERE id = ?`,
			formatTime(now), actor, reason, formatTime(now), id); err != nil {
			return fmt.Errorf("resolve %s: %w", inc.CaseID(), err)
		}
		inc.State, inc.ResolvedAt, inc.ResolvedBy, inc.Resolution = StateResolved, now.UTC().Truncate(time.Millisecond), actor, reason
		if err := appendAuditAs(ctx, tx, now, actor, AuditIncidentResolved, inc.CaseID(), reason); err != nil {
			return err
		}
		// The person who resolved the case needs no page about it.
		if err := s.dropOperatorHeld(ctx, tx, inc.ID, now); err != nil {
			return err
		}
		if exportDestination == "" {
			return nil
		}
		q := queuedDelivery{
			kind:        KindExport,
			destination: exportDestination,
			severity:    inc.Severity,
			symptom:     "Case file of " + inc.CaseID(),
			observedAt:  now,
		}
		if watchID := inc.Fingerprint.WatchID; watchID != 0 {
			w, err := watchByID(ctx, tx, watchID)
			if err != nil {
				return err
			}
			if w.FilesVersion != "" {
				q.approvedRoute, q.approvedVersion = ExportRoute, w.FilesVersion
			}
		}
		return s.queueDelivery(ctx, tx, inc, q, now)
	})
	if err != nil {
		return Incident{}, err
	}
	return inc, nil
}

// CaseRecord returns the incident with its jobs, deliveries and audit rows,
// read in one transaction.
func (s *Store) CaseRecord(ctx context.Context, id int64) (CaseRecord, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return CaseRecord{}, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()

	var rec CaseRecord
	if rec.Incident, err = incidentByID(ctx, tx, id); err != nil {
		return CaseRecord{}, err
	}
	if watchID := rec.Incident.Fingerprint.WatchID; watchID != 0 {
		w, err := watchByID(ctx, tx, watchID)
		if err != nil {
			return CaseRecord{}, err
		}
		rec.Watch = &w
	}
	if rec.Incident.Baseline() {
		if rec.Findings, err = baselineFindings(ctx, tx, id); err != nil {
			return CaseRecord{}, err
		}
	}
	if rec.Jobs, err = jobRecords(ctx, tx, id); err != nil {
		return CaseRecord{}, err
	}
	if rec.Watch != nil && len(rec.Jobs) > 0 {
		set, found, err := frozenRequestSet(ctx, tx, rec.Jobs[0].ID)
		if err != nil {
			return CaseRecord{}, err
		}
		if found {
			rec.RequestSet = &set
		}
	}
	if rec.Deliveries, err = s.queryDeliveries(ctx, tx,
		`SELECT `+deliveryColumns+` FROM deliveries WHERE incident_id = ? ORDER BY id`, id); err != nil {
		return CaseRecord{}, err
	}
	checks, err := schedulerChecks(ctx, tx, id)
	if err != nil {
		return CaseRecord{}, err
	}
	rec.DetectionCheck, rec.DecisionCheck = checks[StageDetection], checks[StageDecision]
	if rec.Audit, err = caseAudit(ctx, tx, CaseID(id)); err != nil {
		return CaseRecord{}, err
	}
	if rec.Containment, err = containmentOf(ctx, tx, id); err != nil {
		return CaseRecord{}, err
	}
	if rec.Questions, err = s.questions(ctx, tx, `incident_id = ? ORDER BY question_id`, id); err != nil {
		return CaseRecord{}, err
	}
	if s.opts.Archive != "" {
		if rec.Archive, err = s.archiveCopy(ctx, tx, id); err != nil {
			return CaseRecord{}, err
		}
	}
	return rec, nil
}

func jobRecords(ctx context.Context, q querier, incidentID int64) ([]JobRecord, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT j.id, j.incident_id, j.step, j.status, j.created_at, j.attempts, j.last_error,
			j.signal_reads, j.signal_regions, j.signal_expected_requests, j.signal_expected_regions, i.signal,
			`+jobSignalSQL+`,
			r.attempt, r.status, r.report, r.triage, r.trace, r.usage, r.displayed_report, r.verification, r.problems,
			r.confidence, r.confidence_reasons, r.received_at, r.response_model, j.question
		FROM jobs j
		JOIN incidents i ON i.id = j.incident_id
		LEFT JOIN windows w ON w.id = j.window_id
		LEFT JOIN job_results r ON r.job_id = j.id
		WHERE j.incident_id = ?
		ORDER BY j.id`, incidentID)
	if err != nil {
		return nil, fmt.Errorf("query jobs: %w", err)
	}
	defer rows.Close()
	var out []JobRecord
	for rows.Next() {
		var (
			j                                       JobRecord
			step, status, created, signal           string
			service, env, integration, credential   sql.NullString
			minute                                  sql.NullString
			windowSeconds                           int64
			operation                               string
			attempt                                 sql.NullInt64
			resStatus, rep, tri, trace, usage, disp sql.NullString
			verification, problems, received        sql.NullString
			confidence, reasons, responseModel      sql.NullString
			reads, regions, expReqs, expRegions     int
		)
		if err := rows.Scan(&j.ID, &j.IncidentID, &step, &status, &created, &j.Attempts, &j.LastError,
			&reads, &regions, &expReqs, &expRegions, &signal, &service, &env, &integration, &credential, &minute,
			&windowSeconds, &operation, &attempt, &resStatus, &rep, &tri, &trace, &usage, &disp, &verification, &problems,
			&confidence, &reasons, &received, &responseModel, &j.Question); err != nil {
			return nil, fmt.Errorf("scan job: %w", err)
		}
		j.Step, j.Status = Step(step), JobStatus(status)
		if j.CreatedAt, err = parseTime(created); err != nil {
			return nil, err
		}
		if minute.Valid {
			start, err := parseTime(minute.String)
			if err != nil {
				return nil, err
			}
			j.Signal = &JobSignal{
				Signal: detect.Signal(signal),
				Key: detect.CredentialKey{Service: service.String, Environment: env.String,
					IntegrationRef: integration.String, CredentialRef: credential.String},
				WindowStart:      start,
				Window:           time.Duration(windowSeconds) * time.Second,
				Operation:        operation,
				Reads:            reads,
				Regions:          regions,
				ExpectedRequests: expReqs,
				ExpectedRegions:  expRegions,
			}
		}
		if attempt.Valid {
			r := &JobResult{
				Attempt:         int(attempt.Int64),
				Status:          resStatus.String,
				Report:          rawOrNil(rep.String),
				Triage:          rawOrNil(tri.String),
				Trace:           rawOrNil(trace.String),
				Usage:           rawOrNil(usage.String),
				DisplayedReport: rawOrNil(disp.String),
				Verification:    Verification(verification.String),
				Confidence:      confidence.String,
				ResponseModel:   responseModel.String,
			}
			if err := json.Unmarshal([]byte(problems.String), &r.Problems); err != nil {
				return nil, fmt.Errorf("decode stored problems: %w", err)
			}
			if err := json.Unmarshal([]byte(reasons.String), &r.ConfidenceReasons); err != nil {
				return nil, fmt.Errorf("decode stored confidence reasons: %w", err)
			}
			if r.ReceivedAt, err = parseTime(received.String); err != nil {
				return nil, err
			}
			j.Result = r
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query jobs: %w", err)
	}
	return out, nil
}

func rawOrNil(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return json.RawMessage(s)
}

// caseAudit returns the audit rows of a case and of its deliveries, whose
// keys hold the case ID between slashes.
func caseAudit(ctx context.Context, q querier, caseID string) ([]AuditEntry, error) {
	rows, err := q.QueryContext(ctx, `
		SELECT sequence, at, actor, action, target, result FROM audit
		WHERE target = ? OR target LIKE ?
		ORDER BY sequence`, caseID, "%/"+caseID+"/%")
	if err != nil {
		return nil, fmt.Errorf("query audit: %w", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var (
			e  AuditEntry
			at string
		)
		if err := rows.Scan(&e.Sequence, &at, &e.Actor, &e.Action, &e.Target, &e.Result); err != nil {
			return nil, fmt.Errorf("scan audit: %w", err)
		}
		if e.At, err = parseTime(at); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query audit: %w", err)
	}
	return out, nil
}
