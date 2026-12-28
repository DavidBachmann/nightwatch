package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// toolOwnershipHistory is the one tool whose call may wait.
const toolOwnershipHistory = "ownership_history"

type historyArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// historyStrict is the investigator's allowlist for ownership_history.
type historyStrict struct {
	Handovers int                  `json:"handovers"`
	Entries   []historyStrictEntry `json:"entries"`
	historyWait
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
	historyWait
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
// in the window, and how far the change source covers the window. The first
// call for a window never waits. A later call waits for the missing records
// when the case already got a partial answer for that window and the history
// is still incomplete, so a caller that cannot sleep still gets the records
// that arrive within the history wait.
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
	// Taken before the query, so a record stored after the query always
	// wakes the wait.
	changed := s.changed.next()
	h, err := s.handovers(ctx, cs, sw.Window)
	if err != nil {
		return s.unavailable(c, err)
	}
	var wait historyWait
	if s.cfg.HistoryWait > 0 && !h.complete(sw.Window) {
		again, err := s.partialHistoryAnswered(ctx, c.caseID, sw.Window)
		if err != nil {
			return s.unavailable(c, err)
		}
		if again {
			if h, wait, err = s.waitForHistory(ctx, cs, sw.Window, h, changed); err != nil {
				return s.unavailable(c, err)
			}
		}
	}
	total, entries, cov := h.total, h.entries, h.cov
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
		strict := historyStrict{Handovers: total, Entries: make([]historyStrictEntry, 0, listed), historyWait: wait}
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
			historyWait:     wait,
		}
		return strict, operator, nil
	}
	return res
}

// historyAnswer is what the change records say about one window.
type historyAnswer struct {
	total   int
	entries []handoverEntry
	cov     changeCoverage
}

func (h historyAnswer) complete(w window) bool {
	return schedulerCoverage(h.cov.through, w) == coverageComplete
}

// historyWait says whether a call waited for the change source, and for
// how many milliseconds. Both projections repeat it.
type historyWait struct {
	Waited   bool  `json:"waited"`
	WaitedMS int64 `json:"waited_ms"`
}

// partialHistoryAnswered reports whether the case already holds an
// ownership_history answer with partial coverage for the window.
func (s *service) partialHistoryAnswered(ctx context.Context, caseID string, w window) (bool, error) {
	rows, err := s.store.read.QueryContext(ctx, `SELECT operator FROM evidence
		WHERE case_id = ? AND kind = ? AND tool = ? AND status = ? AND coverage = ?`,
		caseID, kindTool, toolOwnershipHistory, statusOK, coveragePartial)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return false, err
		}
		var o struct {
			Window window `json:"window"`
		}
		if json.Unmarshal(raw, &o) == nil && o.Window.Start.Equal(w.Start) && o.Window.End.Equal(w.End) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// waitForHistory holds a repeated call until the window's history is
// complete, the history wait passes, the call ends or the service stops.
// It asks the store again after each stored change record, and returns
// the last answer. changed must be taken before the query that gave h.
func (s *service) waitForHistory(ctx context.Context, cs caseScope, w window, h historyAnswer,
	changed <-chan struct{}) (historyAnswer, historyWait, error) {
	start := s.clock.Now()
	waited := func() historyWait {
		return historyWait{Waited: true, WaitedMS: s.clock.Now().Sub(start).Milliseconds()}
	}
	timer := time.NewTimer(time.Duration(s.cfg.HistoryWait))
	defer timer.Stop()
	s.log.Info("ownership_history waits for change records", "case_id", cs.CaseID,
		"history_wait", time.Duration(s.cfg.HistoryWait).String())
	for !h.complete(w) {
		select {
		case <-changed:
		case <-timer.C:
			return h, waited(), nil
		case <-ctx.Done():
			return h, waited(), nil
		case <-s.stopping:
			return h, waited(), nil
		}
		changed = s.changed.next()
		var err error
		if h, err = s.handovers(ctx, cs, w); err != nil {
			return h, historyWait{}, err
		}
	}
	return h, waited(), nil
}

// handovers counts the case credential's handovers in the window and
// returns the first maxOperatorRows of them in time order, with the trusted
// coverage. Only records for this installation and the case's environment
// count. Ties break on the row id, never on the change ref.
func (s *service) handovers(ctx context.Context, cs caseScope, w window) (historyAnswer, error) {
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
	return historyAnswer{total, entries, cov}, err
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

// changeNotice wakes every waiting call when a change record is stored.
// The zero value is ready to use.
type changeNotice struct {
	mu sync.Mutex
	ch chan struct{}
}

// next returns a channel that closes when the next change record is
// stored.
func (n *changeNotice) next() <-chan struct{} {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ch == nil {
		n.ch = make(chan struct{})
	}
	return n.ch
}

// broadcast closes the channel that next returned.
func (n *changeNotice) broadcast() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.ch != nil {
		close(n.ch)
		n.ch = nil
	}
}
