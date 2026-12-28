package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
)

// Opaque ref kinds. Each kind has its own prefix and counter per case.
const (
	refRegion   = "region"
	refJob      = "job"
	refAdvisory = "advisory"
	refRelease  = "release"
	refRequest  = "request"
	// refWorkerJob is a job that one signal's link reached, through the
	// gateway and the scheduler's job records; see linkRefValue. refJob is
	// an approved job from a job receipt.
	refWorkerJob = "worker_job"
	refUpload    = "upload"
	refOperation = "operation"
	// refHandover is a signed handover, by the issuer's change ref, and
	// refOwner one of its owners.
	refHandover = "handover"
	refOwner    = "owner"
)

func refPrefix(kind string) string {
	switch kind {
	case refRegion:
		return "R"
	case refJob:
		return "J"
	case refAdvisory:
		return "A"
	case refRelease:
		return "D"
	case refRequest:
		return "Q"
	case refWorkerJob:
		return "W"
	case refUpload:
		return "U"
	case refOperation:
		return "O"
	case refHandover:
		return "H"
	case refOwner:
		return "P"
	}
	panic("evidence: unknown ref kind " + kind)
}

// refMinter maps real values to opaque refs such as R1 or J2. A value keeps
// its ref for the life of the case. The mapping lives only in this service.
// Callers mint refs only for values that enter a strict projection, so the
// work per call is bounded.
type refMinter struct {
	tx     *sql.Tx
	caseID string
}

func (m *refMinter) ref(ctx context.Context, kind, value string) (string, error) {
	var ref string
	err := m.tx.QueryRowContext(ctx, `SELECT ref FROM opaque_refs WHERE case_id = ? AND kind = ? AND value = ?`,
		m.caseID, kind, value).Scan(&ref)
	if err == nil {
		return ref, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("look up %s ref: %w", kind, err)
	}
	var n int
	if err := m.tx.QueryRowContext(ctx, `INSERT INTO opaque_ref_counters (case_id, kind, last) VALUES (?, ?, 1)
		ON CONFLICT (case_id, kind) DO UPDATE SET last = last + 1
		RETURNING last`, m.caseID, kind).Scan(&n); err != nil {
		return "", fmt.Errorf("next %s ref: %w", kind, err)
	}
	ref = refPrefix(kind) + strconv.Itoa(n)
	if _, err := m.tx.ExecContext(ctx, `INSERT INTO opaque_refs (case_id, kind, value, ref) VALUES (?, ?, ?, ?)`,
		m.caseID, kind, value, ref); err != nil {
		return "", fmt.Errorf("mint %s ref: %w", kind, err)
	}
	return ref, nil
}

// lookupRef returns the value behind an opaque ref of a case. ok is false
// when the case has no such ref of that kind.
func lookupRef(ctx context.Context, q rowQuerier, caseID, kind, ref string) (value string, ok bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT value FROM opaque_refs WHERE case_id = ? AND kind = ? AND ref = ?`,
		caseID, kind, ref).Scan(&value)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, fmt.Errorf("look up %s ref: %w", kind, err)
	}
	return value, true, nil
}
