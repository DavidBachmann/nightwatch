package evidence

import (
	"context"
	"database/sql"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

type historyArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// historyStrict is the investigator's allowlist for ownership_history.
type historyStrict struct {
	Handovers int                  `json:"handovers"`
	Entries   []historyStrictEntry `json:"entries"`
}

type historyStrictEntry struct {
	HandoverRef  string    `json:"handover_ref"`
	At           time.Time `json:"at"`
	FromOwnerRef string    `json:"from_owner_ref"`
	ToOwnerRef   string    `json:"to_owner_ref"`
}

type historyOperator struct {
	CredentialRef   string     `json:"credential_ref"`
	Window          window     `json:"window"`
	Coverage        string     `json:"coverage"`
	CoverageThrough *time.Time `json:"coverage_through"`
	// SequenceThrough is the last sequence number up to which every
	// record has arrived, and SequenceMax the highest one received.
	SequenceThrough int64           `json:"sequence_through"`
	SequenceMax     int64           `json:"sequence_max"`
	Handovers       int             `json:"handovers"`
	Entries         []handoverEntry `json:"entries"`
}

// handoverEntry is one handover as the operator projection holds it. The
// refs are set only for the entries that the strict projection lists.
type handoverEntry struct {
	HandoverRef  string    `json:"handover_ref,omitempty"`
	ChangeRef    string    `json:"change_ref"`
	Sequence     int64     `json:"sequence"`
	EffectiveAt  time.Time `json:"effective_at"`
	FromOwner    string    `json:"from_owner"`
	FromOwnerRef string    `json:"from_owner_ref,omitempty"`
	ToOwner      string    `json:"to_owner"`
	ToOwnerRef   string    `json:"to_owner_ref,omitempty"`
	SignedAt     time.Time `json:"signed_at"`
}

// changeCoverage is how far the change source covers one credential, as
// this service trusts it.
type changeCoverage struct {
	through         *time.Time
	sequenceThrough int64
	sequenceMax     int64
}

// runOwnershipHistory lists the approved handovers of the case credential
// in the window, and how far the change source covers the window.
func runOwnershipHistory(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a historyArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	sw, r := c.scopeWindow(a.WindowStart, a.WindowEnd)
	if r != nil {
		return *r
	}
	if !s.cfg.Changes.configured() {
		return missing(codeSourceNotConfigured)
	}
	total, entries, cov, err := s.handovers(ctx, cs, sw.Window)
	if err != nil {
		return s.unavailable(c, err)
	}

	coverage := schedulerCoverage(cov.through, sw.Window)
	gaps := sw.gaps()
	switch coverage {
	case coveragePartial:
		gaps = append(gaps, gapFor(codeHistoryCoveragePartial))
	case coverageNone:
		gaps = append(gaps, gapFor(codeHistoryCoverageNone))
	}
	listed := min(len(entries), maxStrictRefs)

	res := answered(coverage, gaps, sw, nil)
	res.truncated = total > listed
	res.project = func(ctx context.Context, refs *refMinter) (any, any, error) {
		strict := historyStrict{Handovers: total, Entries: make([]historyStrictEntry, 0, listed)}
		for i := range listed {
			e := &entries[i]
			var err error
			if e.HandoverRef, err = refs.ref(ctx, refHandover, e.ChangeRef); err != nil {
				return nil, nil, err
			}
			if e.FromOwnerRef, err = refs.ref(ctx, refOwner, e.FromOwner); err != nil {
				return nil, nil, err
			}
			if e.ToOwnerRef, err = refs.ref(ctx, refOwner, e.ToOwner); err != nil {
				return nil, nil, err
			}
			strict.Entries = append(strict.Entries, historyStrictEntry{
				HandoverRef: e.HandoverRef, At: e.EffectiveAt, FromOwnerRef: e.FromOwnerRef, ToOwnerRef: e.ToOwnerRef,
			})
		}
		operator := historyOperator{
			CredentialRef:   cs.CredentialRef,
			Window:          sw.Window,
			Coverage:        coverage,
			CoverageThrough: cov.through,
			SequenceThrough: cov.sequenceThrough,
			SequenceMax:     cov.sequenceMax,
			Handovers:       total,
			Entries:         entries,
		}
		return strict, operator, nil
	}
	return res
}

// handovers counts the case credential's handovers in the window and
// returns the first maxOperatorRows of them in time order, with the trusted
// coverage. Only records for this installation and the case's environment
// count. Ties break on the row id, never on the change ref.
func (s *service) handovers(ctx context.Context, cs caseScope, w window) (int, []handoverEntry, changeCoverage, error) {
	entries := []handoverEntry{}
	var total int
	var cov changeCoverage
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		scope := []any{s.cfg.Installation, cs.Environment, cs.CredentialRef}
		const where = `FROM change_records
			WHERE installation = ? AND environment = ? AND credential_ref = ? AND kind = ?
			  AND effective_at >= ? AND effective_at < ?`
		args := append(scope, receipt.ChangeHandover, dbTime(w.Start), dbTime(w.End))
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) `+where, args...).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT change_ref, sequence, effective_at, from_owner, to_owner, signed_at `+where+`
			ORDER BY effective_at, id LIMIT ?`, append(args, maxOperatorRows)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e handoverEntry
			var effective, signed string
			if err := rows.Scan(&e.ChangeRef, &e.Sequence, &effective, &e.FromOwner, &e.ToOwner, &signed); err != nil {
				return err
			}
			if e.EffectiveAt, err = parseDBTime(effective); err != nil {
				return err
			}
			if e.SignedAt, err = parseDBTime(signed); err != nil {
				return err
			}
			entries = append(entries, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		cov, err = changeCoverageOf(ctx, tx, scope)
		return err
	})
	return total, entries, cov, err
}

// changeCoverageOf decides how far the change source covers a credential.
// A record vouches for its coverage_through only when records 1 to its
// sequence number have all arrived, so a checkpoint that arrives before a
// handover it covers vouches for nothing until the handover arrives. Two
// different records with one sequence number contradict each other, so
// coverage ends before them. A record vouches for no time after the service
// received it. scope is the installation, the environment and the
// credential.
func changeCoverageOf(ctx context.Context, tx *sql.Tx, scope []any) (changeCoverage, error) {
	var cov changeCoverage
	rows, err := tx.QueryContext(ctx, `SELECT sequence, COUNT(*), MAX(MIN(coverage_through, received_at)) FROM change_records
		WHERE installation = ? AND environment = ? AND credential_ref = ?
		GROUP BY sequence ORDER BY sequence`, scope...)
	if err != nil {
		return cov, err
	}
	defer rows.Close()
	contiguous := true
	for rows.Next() {
		var seq int64
		var n int
		var trusted string
		if err := rows.Scan(&seq, &n, &trusted); err != nil {
			return cov, err
		}
		cov.sequenceMax = seq
		if !contiguous || seq != cov.sequenceThrough+1 || n != 1 {
			contiguous = false
			continue
		}
		cov.sequenceThrough = seq
		t, err := parseDBTime(trusted)
		if err != nil {
			return cov, err
		}
		if cov.through == nil || t.After(*cov.through) {
			cov.through = &t
		}
	}
	return cov, rows.Err()
}
