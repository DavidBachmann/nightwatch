package cases

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

// CheckStage says when the detector checked the scheduler: at detection, before
// the investigator wakes, or at the decision about the page.
type CheckStage string

const (
	StageDetection CheckStage = "detection"
	StageDecision  CheckStage = "decision"
)

// CheckNoAnswer is the status of a scheduler check that got no usable
// answer from the evidence service. CheckNotConnected is the status of a
// check whose definite answer was that no job source is connected: the
// evidence service has no scheduler, so no signed job receipt can ever
// account for a request.
const (
	CheckNoAnswer     = "no_answer"
	CheckNotConnected = "not_connected"
)

// SchedulerCheck is the detector's own check of a case: it sent the request refs
// of the case's reads, as its own events list them, and the evidence
// service counted those with a response receipt and those that a signed
// job receipt covers.
type SchedulerCheck struct {
	Stage      CheckStage
	CheckedAt  time.Time
	EvidenceID string
	// Status is ok, CheckNoAnswer or CheckNotConnected.
	Status   string
	Coverage string
	// Requests counts the case's distinct request refs, and Reads the reads
	// of the case's windows. WithReceipt and Signed count the requests with
	// a response receipt and with a signed job receipt.
	Requests    int
	Reads       int
	WithReceipt int
	Signed      int
	// Version is the incident version that the check saw.
	Version int
}

// Accounted reports whether every request of the case has a response
// receipt and a signed job receipt, with complete scheduler coverage. It
// compares request refs, never totals over the window, and a case with
// fewer distinct refs than reads accounts for nothing.
func (c SchedulerCheck) Accounted() bool {
	return c.Status == "ok" && c.Coverage == "complete" && c.Requests > 0 && c.Requests >= c.Reads &&
		c.WithReceipt == c.Requests && c.Signed == c.Requests
}

// RuleWouldPage reports what a fixed rule would do with the check: page
// unless every request of the case is accounted for.
func (c SchedulerCheck) RuleWouldPage() bool { return !c.Accounted() }

// CaseMembership is the case's requests as the detector's own records list
// them, with the span of the case's windows, their read count and the
// incident version. For a case of a built-in rule, Refs are the distinct
// request refs of the successful reads in every window linked to the
// incident, as its events list them. For a baseline case, Refs are the
// distinct request IDs of the case's members, the observations that its
// windows linked to it, and Reads counts those members. A member without a
// request ID leaves fewer refs than reads, so the case accounts for nothing.
type CaseMembership struct {
	Refs        []string
	Reads       int
	WindowStart time.Time
	WindowEnd   time.Time
	Version     int
}

// CaseRequests returns the membership of an incident, read in one
// transaction.
func (s *Store) CaseRequests(ctx context.Context, incidentID int64) (CaseMembership, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return CaseMembership{}, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()
	return caseRequests(ctx, tx, incidentID)
}

// caseReads counts the reads of an incident without reading its refs, and
// says whether it is a baseline case.
func caseReads(ctx context.Context, q querier, incidentID int64) (reads int, baseline bool, err error) {
	if err := q.QueryRowContext(ctx, `SELECT baseline_feed IS NOT NULL FROM incidents WHERE id = ?`, incidentID).
		Scan(&baseline); err != nil {
		return 0, false, fmt.Errorf("read %s: %w", CaseID(incidentID), err)
	}
	query := `SELECT COALESCE(SUM(w.reads), 0) FROM incident_windows iw JOIN windows w ON w.id = iw.window_id
		WHERE iw.incident_id = ?`
	if baseline {
		query = `SELECT COUNT(*) FROM incident_observations WHERE incident_id = ?`
	}
	if err := q.QueryRowContext(ctx, query, incidentID).Scan(&reads); err != nil {
		return 0, false, fmt.Errorf("count the reads of %s: %w", CaseID(incidentID), err)
	}
	return reads, baseline, nil
}

func caseRequests(ctx context.Context, q querier, incidentID int64) (CaseMembership, error) {
	var (
		m        CaseMembership
		baseline bool
	)
	if err := q.QueryRowContext(ctx, `SELECT version, baseline_feed IS NOT NULL FROM incidents WHERE id = ?`, incidentID).
		Scan(&m.Version, &baseline); err != nil {
		return m, fmt.Errorf("read the version of %s: %w", CaseID(incidentID), err)
	}
	if baseline {
		return baselineRequests(ctx, q, incidentID, m)
	}
	type win struct {
		service, environment, integration, credential, minute string
	}
	rows, err := q.QueryContext(ctx, `SELECT w.service, w.environment, w.integration_ref, w.credential_ref, w.minute_start, w.reads
		FROM incident_windows iw JOIN windows w ON w.id = iw.window_id WHERE iw.incident_id = ? ORDER BY w.minute_start`, incidentID)
	if err != nil {
		return m, fmt.Errorf("query the windows of %s: %w", CaseID(incidentID), err)
	}
	var wins []win
	for rows.Next() {
		var (
			w     win
			reads int
		)
		if err := rows.Scan(&w.service, &w.environment, &w.integration, &w.credential, &w.minute, &reads); err != nil {
			rows.Close()
			return m, fmt.Errorf("scan window: %w", err)
		}
		m.Reads += reads
		wins = append(wins, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return m, fmt.Errorf("query the windows of %s: %w", CaseID(incidentID), err)
	}
	seen := map[string]bool{}
	for _, w := range wins {
		start, err := parseTime(w.minute)
		if err != nil {
			return m, err
		}
		if m.WindowStart.IsZero() || start.Before(m.WindowStart) {
			m.WindowStart = start
		}
		if end := start.Add(time.Minute); end.After(m.WindowEnd) {
			m.WindowEnd = end
		}
		refs, err := q.QueryContext(ctx, `SELECT DISTINCT request_ref FROM events
			WHERE credential_ref = ? AND observed_at >= ? AND observed_at < ? AND service = ? AND environment = ?
				AND integration_ref = ? AND kind = ? AND outcome = ?`,
			w.credential, formatTime(start), formatTime(start.Add(time.Minute)), w.service, w.environment, w.integration,
			ingest.KindReadCompleted, ingest.OutcomeSuccess)
		if err != nil {
			return m, fmt.Errorf("query case requests: %w", err)
		}
		for refs.Next() {
			var ref string
			if err := refs.Scan(&ref); err != nil {
				refs.Close()
				return m, fmt.Errorf("scan case request: %w", err)
			}
			if !seen[ref] {
				seen[ref] = true
				m.Refs = append(m.Refs, ref)
			}
		}
		refs.Close()
		if err := refs.Err(); err != nil {
			return m, fmt.Errorf("query case requests: %w", err)
		}
	}
	slices.Sort(m.Refs)
	return m, nil
}

// baselineRequests fills m with the members of a baseline case: their
// distinct request IDs, their count and the span of the case's windows.
func baselineRequests(ctx context.Context, q querier, incidentID int64, m CaseMembership) (CaseMembership, error) {
	var start, end sql.NullString
	if err := q.QueryRowContext(ctx, `SELECT MIN(window_start), MAX(window_end), (SELECT COUNT(*) FROM incident_observations
		WHERE incident_id = ?1) FROM baseline_findings WHERE incident_id = ?1`, incidentID).Scan(&start, &end, &m.Reads); err != nil {
		return m, fmt.Errorf("read the windows of %s: %w", CaseID(incidentID), err)
	}
	if start.Valid && end.Valid {
		var err error
		if m.WindowStart, err = parseTime(start.String); err != nil {
			return m, err
		}
		if m.WindowEnd, err = parseTime(end.String); err != nil {
			return m, err
		}
	}
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT o.request_id FROM incident_observations io
		JOIN observations o ON o.id = io.observation_id WHERE io.incident_id = ? AND o.request_id <> ''`, incidentID)
	if err != nil {
		return m, fmt.Errorf("query the members of %s: %w", CaseID(incidentID), err)
	}
	defer rows.Close()
	for rows.Next() {
		var ref string
		if err := rows.Scan(&ref); err != nil {
			return m, fmt.Errorf("scan case member: %w", err)
		}
		m.Refs = append(m.Refs, ref)
	}
	if err := rows.Err(); err != nil {
		return m, fmt.Errorf("query the members of %s: %w", CaseID(incidentID), err)
	}
	slices.Sort(m.Refs)
	return m, nil
}

// RecordSchedulerCheck stores a scheduler check of an incident, unless the
// incident has one for the stage already: the first check of a stage stays.
func (s *Store) RecordSchedulerCheck(ctx context.Context, incidentID int64, c SchedulerCheck, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error { return recordSchedulerCheck(ctx, tx, incidentID, c, now) })
	if err != nil {
		return fmt.Errorf("record the scheduler check of %s: %w", CaseID(incidentID), err)
	}
	return nil
}

func recordSchedulerCheck(ctx context.Context, tx *sql.Tx, incidentID int64, c SchedulerCheck, now time.Time) error {
	r, err := tx.ExecContext(ctx, `INSERT INTO scheduler_checks (incident_id, stage, checked_at, evidence_id, status, coverage,
			requests, reads, with_receipt, signed, version)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (incident_id, stage) DO NOTHING`,
		incidentID, c.Stage, formatTime(c.CheckedAt), c.EvidenceID, c.Status, c.Coverage, c.Requests, c.Reads, c.WithReceipt,
		c.Signed, c.Version)
	if err != nil {
		return fmt.Errorf("insert scheduler check: %w", err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return fmt.Errorf("insert scheduler check: %w", err)
	}
	if n == 0 {
		return nil
	}
	return appendAudit(ctx, tx, now, AuditSchedulerCheck, CaseID(incidentID), checkSummary(c))
}

// checkSummary says what a scheduler check found and what a fixed rule
// would do with it.
func checkSummary(c SchedulerCheck) string {
	rule := "a fixed rule would page"
	if !c.RuleWouldPage() {
		rule = "a fixed rule would not page"
	}
	switch c.Status {
	case "ok":
	case CheckNotConnected:
		return fmt.Sprintf("at %s, %s: no job history is connected, so approval of the %d case requests is unknown; %s",
			c.Stage, c.EvidenceID, c.Requests, rule)
	default:
		return fmt.Sprintf("at %s, the check got no answer; %s", c.Stage, rule)
	}
	return fmt.Sprintf("at %s, %s: of %d case requests, %d have a response receipt and %d a signed job receipt, coverage %s; %s",
		c.Stage, c.EvidenceID, c.Requests, c.WithReceipt, c.Signed, c.Coverage, rule)
}

// schedulerChecks returns the checks of an incident by stage.
func schedulerChecks(ctx context.Context, q querier, incidentID int64) (map[CheckStage]*SchedulerCheck, error) {
	rows, err := q.QueryContext(ctx, `SELECT stage, checked_at, evidence_id, status, coverage, requests, reads, with_receipt,
		signed, version FROM scheduler_checks WHERE incident_id = ?`, incidentID)
	if err != nil {
		return nil, fmt.Errorf("read the scheduler checks of %s: %w", CaseID(incidentID), err)
	}
	defer rows.Close()
	out := map[CheckStage]*SchedulerCheck{}
	for rows.Next() {
		var (
			c         SchedulerCheck
			stage, at string
		)
		if err := rows.Scan(&stage, &at, &c.EvidenceID, &c.Status, &c.Coverage, &c.Requests, &c.Reads, &c.WithReceipt,
			&c.Signed, &c.Version); err != nil {
			return nil, fmt.Errorf("scan scheduler check: %w", err)
		}
		c.Stage = CheckStage(stage)
		if c.CheckedAt, err = parseTime(at); err != nil {
			return nil, err
		}
		out[c.Stage] = &c
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the scheduler checks of %s: %w", CaseID(incidentID), err)
	}
	return out, nil
}
