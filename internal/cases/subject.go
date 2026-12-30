package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

// CaseSubject is the one request that a case names: the request ref and
// the operation of its only read, as the detector's own records hold them.
type CaseSubject struct {
	RequestRef string
	Operation  string
}

// CaseSubject returns the subject of a case. ok is false unless the case
// counts exactly one read with a request ref and an operation. For a case
// of a built-in rule that is its windows' only successful read, and exactly
// one event with an operation must hold it. For a baseline case it is its
// only member. Only such a case gets the access investigation. It counts
// the reads first, so a large case costs one count.
func (s *Store) CaseSubject(ctx context.Context, incidentID int64) (CaseSubject, bool, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return CaseSubject{}, false, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()
	reads, baseline, err := caseReads(ctx, tx, incidentID)
	if err != nil || reads != 1 {
		return CaseSubject{}, false, err
	}
	if baseline {
		return baselineSubject(ctx, tx, incidentID)
	}
	m, err := caseRequests(ctx, tx, incidentID)
	if err != nil || m.Reads != 1 || len(m.Refs) != 1 {
		return CaseSubject{}, false, err
	}
	var key struct{ service, environment, integration, credential string }
	if err := tx.QueryRowContext(ctx, `SELECT service, environment, integration_ref, credential_ref FROM incidents WHERE id = ?`,
		incidentID).Scan(&key.service, &key.environment, &key.integration, &key.credential); err != nil {
		return CaseSubject{}, false, fmt.Errorf("read the key of %s: %w", CaseID(incidentID), err)
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT operation FROM events
		WHERE request_ref = ? AND credential_ref = ? AND service = ? AND environment = ? AND integration_ref = ?
		  AND kind = ? AND outcome = ? AND observed_at >= ? AND observed_at < ?
		LIMIT 2`,
		m.Refs[0], key.credential, key.service, key.environment, key.integration,
		ingest.KindReadCompleted, ingest.OutcomeSuccess, formatTime(m.WindowStart), formatTime(m.WindowEnd))
	if err != nil {
		return CaseSubject{}, false, fmt.Errorf("read the operation of %s: %w", CaseID(incidentID), err)
	}
	defer rows.Close()
	var ops []string
	for rows.Next() {
		var op string
		if err := rows.Scan(&op); err != nil {
			return CaseSubject{}, false, fmt.Errorf("read the operation of %s: %w", CaseID(incidentID), err)
		}
		ops = append(ops, op)
	}
	if err := rows.Err(); err != nil {
		return CaseSubject{}, false, fmt.Errorf("read the operation of %s: %w", CaseID(incidentID), err)
	}
	if len(ops) != 1 || ops[0] == "" {
		return CaseSubject{}, false, nil
	}
	return CaseSubject{RequestRef: m.Refs[0], Operation: ops[0]}, true, nil
}

// baselineSubject returns the request ID and the operation of the only
// member of a baseline case.
func baselineSubject(ctx context.Context, q querier, incidentID int64) (CaseSubject, bool, error) {
	var sub CaseSubject
	err := q.QueryRowContext(ctx, `SELECT o.request_id, o.operation FROM incident_observations io
		JOIN observations o ON o.id = io.observation_id WHERE io.incident_id = ?`, incidentID).Scan(&sub.RequestRef, &sub.Operation)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return CaseSubject{}, false, nil
	case err != nil:
		return CaseSubject{}, false, fmt.Errorf("read the member of %s: %w", CaseID(incidentID), err)
	case sub.RequestRef == "" || sub.Operation == "":
		return CaseSubject{}, false, nil
	}
	return sub, true, nil
}
