package evidence

import (
	"context"
	"database/sql"
	"time"
)

// Counting methods for summarize_exposure.
const (
	countingDistinct = "distinct_record_refs"
	countingRowsOnly = "rows_only"
)

// maxSampleRecordRefs bounds the record refs in the operator projection.
const maxSampleRecordRefs = 5

type exposureArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// exposureStrict is the investigator's allowlist for summarize_exposure.
type exposureStrict struct {
	DistinctRecords *int   `json:"distinct_records"`
	RowsReturned    int    `json:"rows_returned"`
	DuplicateRows   *int   `json:"duplicate_rows"`
	CountingMethod  string `json:"counting_method"`
}

type exposureOperator struct {
	CredentialRef       string   `json:"credential_ref"`
	Window              window   `json:"window"`
	SuccessfulResponses int      `json:"successful_responses"`
	UnlistedResponses   int      `json:"responses_without_record_refs"`
	UncountedResponses  int      `json:"responses_without_row_count"`
	DistinctRecords     *int     `json:"distinct_records"`
	RowsReturned        int      `json:"rows_returned"`
	DuplicateRows       *int     `json:"duplicate_rows"`
	CountingMethod      string   `json:"counting_method"`
	SampleRecordRefs    []string `json:"sample_record_refs"`
}

type exposureCounts struct {
	responses int
	// unlisted responses had null record_refs; uncounted ones also lacked
	// row_count.
	unlisted   int
	uncounted  int
	listedRows int
	otherRows  int
	distinct   int
	samples    []string
}

// runSummarizeExposure counts the records that successful responses for the
// case credential returned in the window.
func runSummarizeExposure(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a exposureArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	sw, r := c.scopeWindow(a.WindowStart, a.WindowEnd)
	if r != nil {
		return *r
	}
	n, err := s.exposureCounts(ctx, cs.CredentialRef, sw.Window)
	if err != nil {
		return s.unavailable(c, err)
	}

	rows := n.listedRows + n.otherRows
	method, coverage := countingDistinct, coverageComplete
	var distinct, duplicates *int
	gaps := sw.gaps()
	if n.unlisted == 0 {
		d, dup := n.distinct, rows-n.distinct
		distinct, duplicates = &d, &dup
	} else {
		method, coverage = countingRowsOnly, coveragePartial
		gaps = append(gaps, gapFor(codeRecordRefsMissing))
		if n.uncounted > 0 {
			gaps = append(gaps, gapFor(codeRowCountMissing))
		}
	}

	return answered(coverage, gaps, sw, func(context.Context, *refMinter) (any, any, error) {
		strict := exposureStrict{
			DistinctRecords: distinct,
			RowsReturned:    rows,
			DuplicateRows:   duplicates,
			CountingMethod:  method,
		}
		operator := exposureOperator{
			CredentialRef:       cs.CredentialRef,
			Window:              sw.Window,
			SuccessfulResponses: n.responses,
			UnlistedResponses:   n.unlisted,
			UncountedResponses:  n.uncounted,
			DistinctRecords:     distinct,
			RowsReturned:        rows,
			DuplicateRows:       duplicates,
			CountingMethod:      method,
			SampleRecordRefs:    n.samples,
		}
		return strict, operator, nil
	})
}

// exposureCounts counts one successful receipt per request_ref, so a
// request that two sources report counts once.
func (s *service) exposureCounts(ctx context.Context, credentialRef string, w window) (exposureCounts, error) {
	n := exposureCounts{samples: []string{}}
	args := []any{credentialRef, outcomeSuccess, dbTime(w.Start), dbTime(w.End)}
	const counted = `SELECT MIN(id) FROM response_receipts
		WHERE credential_ref = ? AND outcome = ? AND observed_at >= ? AND observed_at < ?
		GROUP BY request_ref`
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
				COALESCE(SUM(records_listed = 0), 0),
				COALESCE(SUM(records_listed = 0 AND row_count IS NULL), 0),
				COALESCE(SUM(CASE WHEN records_listed = 0 THEN row_count END), 0)
			FROM response_receipts WHERE id IN (`+counted+`)`,
			args...).Scan(&n.responses, &n.unlisted, &n.uncounted, &n.otherRows); err != nil {
			return err
		}

		const listed = `FROM response_records WHERE receipt_id IN (` + counted + `)`
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT record_ref) `+listed,
			args...).Scan(&n.listedRows, &n.distinct); err != nil {
			return err
		}

		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT record_ref `+listed+` ORDER BY record_ref LIMIT ?`,
			append(args, maxSampleRecordRefs)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref string
			if err := rows.Scan(&ref); err != nil {
				return err
			}
			n.samples = append(n.samples, ref)
		}
		return rows.Err()
	})
	return n, err
}
