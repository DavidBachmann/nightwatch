package cases

import (
	"context"
	"fmt"

	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

// CaseSubject is the one request that a case names: the request ref and
// the operation of its only successful read, as Watchman's own events hold
// them.
type CaseSubject struct {
	RequestRef string
	Operation  string
}

// CaseSubject returns the subject of a case. ok is false unless the case's
// windows count exactly one successful read, and exactly one event with an
// operation holds it. Only such a case gets the access investigation.
func (s *Store) CaseSubject(ctx context.Context, incidentID int64) (CaseSubject, bool, error) {
	m, err := s.CaseRequests(ctx, incidentID)
	if err != nil || m.Reads != 1 || len(m.Refs) != 1 {
		return CaseSubject{}, false, err
	}
	var key struct{ service, environment, integration, credential string }
	if err := s.db.QueryRowContext(ctx, `SELECT service, environment, integration_ref, credential_ref FROM incidents WHERE id = ?`,
		incidentID).Scan(&key.service, &key.environment, &key.integration, &key.credential); err != nil {
		return CaseSubject{}, false, fmt.Errorf("read the key of %s: %w", CaseID(incidentID), err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT operation FROM events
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
