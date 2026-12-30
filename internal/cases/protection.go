package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// LastCheck is the newest scheduler check of any case, with the case it
// belongs to.
type LastCheck struct {
	CaseID string
	SchedulerCheck
}

// LastSchedulerCheck returns the newest scheduler check that got a definite
// answer: ok or CheckNotConnected. A check without an answer says nothing
// about the evidence service's sources, so it never counts. found is false
// before the first such check.
func (s *Store) LastSchedulerCheck(ctx context.Context) (c LastCheck, found bool, err error) {
	var (
		incident  int64
		stage, at string
	)
	err = s.db.QueryRowContext(ctx, `SELECT incident_id, stage, checked_at, evidence_id, status, coverage, requests, reads,
			with_receipt, signed, version
		FROM scheduler_checks WHERE status IN ('ok', ?)
		ORDER BY checked_at DESC, incident_id DESC, stage DESC LIMIT 1`, CheckNotConnected).Scan(&incident, &stage, &at,
		&c.EvidenceID, &c.Status, &c.Coverage, &c.Requests, &c.Reads, &c.WithReceipt, &c.Signed, &c.Version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return LastCheck{}, false, nil
	case err != nil:
		return LastCheck{}, false, fmt.Errorf("read the last scheduler check: %w", err)
	}
	if c.CheckedAt, err = parseTime(at); err != nil {
		return LastCheck{}, false, err
	}
	c.Stage, c.CaseID = CheckStage(stage), CaseID(incident)
	return c, true, nil
}

// ToolCall is one evidence call of an investigation, as the investigator's
// trace records it: the tool's status and error code from the evidence
// service, and the evidence ID of its row.
type ToolCall struct {
	IncidentID int64
	Tool       string
	Status     string
	ErrorCode  string
	EvidenceID string
	// ReceivedAt is when the detector stored the answer that holds the call.
	ReceivedAt time.Time
}

// CaseID returns the case ID of the call's incident.
func (c ToolCall) CaseID() string { return CaseID(c.IncidentID) }

// LastToolCall returns the newest call of tool in any stored answer, by
// the time the detector stored the answer and then by the call's place in the
// trace. found is false when no answer holds such a call.
func (s *Store) LastToolCall(ctx context.Context, tool string) (c ToolCall, found bool, err error) {
	var at string
	err = s.db.QueryRowContext(ctx, `SELECT j.incident_id, r.received_at,
			COALESCE(json_extract(t.value, '$.status'), ''), COALESCE(json_extract(t.value, '$.detail'), ''),
			COALESCE(json_extract(t.value, '$.evidence_id'), '')
		FROM job_results r JOIN jobs j ON j.id = r.job_id, json_each(r.trace) t
		WHERE json_valid(r.trace) AND json_type(r.trace) = 'array'
			AND json_extract(t.value, '$.kind') = 'tool' AND json_extract(t.value, '$.name') = ?
		ORDER BY r.received_at DESC, r.id DESC, t.key DESC LIMIT 1`, tool).Scan(&c.IncidentID, &at, &c.Status, &c.ErrorCode,
		&c.EvidenceID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ToolCall{}, false, nil
	case err != nil:
		return ToolCall{}, false, fmt.Errorf("read the last %s call: %w", tool, err)
	}
	if c.ReceivedAt, err = parseTime(at); err != nil {
		return ToolCall{}, false, err
	}
	c.Tool = tool
	return c, true, nil
}

// LastContainment returns the newest containment action of kind that
// ended: done, or failed. found is false before the first one.
func (s *Store) LastContainment(ctx context.Context, kind string) (c Containment, found bool, err error) {
	c, err = scanContainment(s.db.QueryRowContext(ctx, `SELECT `+containmentColumns+` FROM containment
		WHERE kind = ? AND state IN (?, ?) AND finished_at IS NOT NULL
		ORDER BY finished_at DESC, incident_id DESC LIMIT 1`, kind, ContainmentDone, ContainmentFailed))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return Containment{}, false, nil
	case err != nil:
		return Containment{}, false, fmt.Errorf("read the last %s action: %w", kind, err)
	}
	return c, true, nil
}

// LastEvaluatedWindow returns the end of the newest one-minute window that
// the built-in rules evaluated, or the zero time before the first one.
func (s *Store) LastEvaluatedWindow(ctx context.Context) (time.Time, error) {
	var start sql.NullString
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(minute_start) FROM windows WHERE pending = 0`).Scan(&start); err != nil {
		return time.Time{}, fmt.Errorf("read the last evaluated window: %w", err)
	}
	if !start.Valid {
		return time.Time{}, nil
	}
	t, err := parseTime(start.String)
	if err != nil {
		return time.Time{}, err
	}
	return t.Add(time.Minute), nil
}
