package evidence

import (
	"context"
	"database/sql"
	"time"
)

type matchJobsArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// matchJobsStrict is the investigator's allowlist for match_jobs.
type matchJobsStrict struct {
	MatchedRequests   int      `json:"matched_requests"`
	UnmatchedRequests int      `json:"unmatched_requests"`
	Coverage          string   `json:"coverage"`
	JobRefs           []string `json:"job_refs"`
}

type matchJobsOperator struct {
	CredentialRef     string       `json:"credential_ref"`
	DatasetScope      string       `json:"dataset_scope"`
	Window            window       `json:"window"`
	ObservedRequests  int          `json:"observed_requests"`
	MatchedRequests   int          `json:"matched_requests"`
	UnmatchedRequests int          `json:"unmatched_requests"`
	Coverage          string       `json:"coverage"`
	CoverageThrough   *time.Time   `json:"coverage_through"`
	JobsTotal         int          `json:"jobs_total"`
	Jobs              []matchedJob `json:"jobs"`
}

type matchedJob struct {
	// Ref is set only for jobs that the strict projection lists.
	Ref             string    `json:"ref,omitempty"`
	JobID           string    `json:"job_id"`
	JobKind         string    `json:"job_kind"`
	ApprovedBy      string    `json:"approved_by"`
	DatasetScope    string    `json:"dataset_scope"`
	WindowStart     time.Time `json:"window_start"`
	WindowEnd       time.Time `json:"window_end"`
	SignedAt        time.Time `json:"signed_at"`
	MatchedRequests int       `json:"matched_requests"`
}

type jobMatch struct {
	observed        int
	matched         int
	jobsTotal       int
	jobs            []matchedJob // the first maxOperatorRows jobs
	coverageThrough *time.Time
}

// coverageThroughSQL is the scheduler's coverage as this service trusts it:
// a receipt vouches for no time after the service received it.
const coverageThroughSQL = `SELECT MAX(MIN(coverage_through, received_at)) FROM job_receipts`

// runMatchJobs checks how many of the case credential's requests in the
// window a verified scheduler receipt accounts for.
func runMatchJobs(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a matchJobsArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	sw, r := c.scopeWindow(a.WindowStart, a.WindowEnd)
	if r != nil {
		return *r
	}
	if !s.cfg.Scheduler.configured() {
		return missing(codeJobSourceNotConnected)
	}
	cred, found := s.cfg.credential(cs.CredentialRef)
	if !found {
		return missing(codeCredentialNotConfig)
	}
	m, err := s.matchJobs(ctx, cs.CredentialRef, cred.DatasetScope, sw.Window)
	if err != nil {
		return s.unavailable(c, err)
	}

	coverage := schedulerCoverage(m.coverageThrough, sw.Window)
	gaps := sw.gaps()
	switch coverage {
	case coveragePartial:
		gaps = append(gaps, gapFor(codeCoveragePartial))
	case coverageNone:
		gaps = append(gaps, gapFor(codeCoverageNone))
	}
	unmatched := m.observed - m.matched
	listed := min(len(m.jobs), maxStrictRefs)

	res := answered(coverage, gaps, sw, nil)
	res.truncated = m.jobsTotal > listed
	res.project = func(ctx context.Context, refs *refMinter) (any, any, error) {
		jobRefs := make([]string, 0, listed)
		for i := range listed {
			ref, err := refs.ref(ctx, refJob, m.jobs[i].JobID)
			if err != nil {
				return nil, nil, err
			}
			m.jobs[i].Ref = ref
			jobRefs = append(jobRefs, ref)
		}
		strict := matchJobsStrict{
			MatchedRequests:   m.matched,
			UnmatchedRequests: unmatched,
			Coverage:          coverage,
			JobRefs:           jobRefs,
		}
		operator := matchJobsOperator{
			CredentialRef:     cs.CredentialRef,
			DatasetScope:      cred.DatasetScope,
			Window:            sw.Window,
			ObservedRequests:  m.observed,
			MatchedRequests:   m.matched,
			UnmatchedRequests: unmatched,
			Coverage:          coverage,
			CoverageThrough:   m.coverageThrough,
			JobsTotal:         m.jobsTotal,
			Jobs:              m.jobs,
		}
		return strict, operator, nil
	}
	return res
}

// schedulerCoverage compares the trusted coverage time with the window.
func schedulerCoverage(through *time.Time, w window) string {
	switch {
	case through == nil || !through.After(w.Start):
		return coverageNone
	case through.Before(w.End):
		return coveragePartial
	default:
		return coverageComplete
	}
}

// matchJobs counts the credential's distinct requests in the window and
// those that a verified job receipt accounts for. A receipt accounts for a
// request when it lists the request_ref, names the same credential and the
// approved dataset scope, and its window contains the request's observed_at.
func (s *service) matchJobs(ctx context.Context, credentialRef, scope string, w window) (jobMatch, error) {
	var m jobMatch
	m.jobs = []matchedJob{}
	start, end := dbTime(w.Start), dbTime(w.End)
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT request_ref) FROM response_receipts
			WHERE credential_ref = ? AND observed_at >= ? AND observed_at < ?`,
			credentialRef, start, end).Scan(&m.observed); err != nil {
			return err
		}

		const matches = `FROM response_receipts r
			JOIN job_receipt_requests q ON q.request_ref = r.request_ref
			JOIN job_receipts j ON j.id = q.job_receipt_id
			WHERE r.credential_ref = ?1 AND r.observed_at >= ?2 AND r.observed_at < ?3
			  AND j.credential_ref = ?1 AND j.dataset_scope = ?4
			  AND j.window_start <= r.observed_at AND r.observed_at < j.window_end`
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT r.request_ref), COUNT(DISTINCT j.id) `+matches,
			credentialRef, start, end, scope).Scan(&m.matched, &m.jobsTotal); err != nil {
			return err
		}

		// Ties break on the receipt's row id, never on the job ID.
		rows, err := tx.QueryContext(ctx, `SELECT j.job_id, j.job_kind, j.approved_by, j.dataset_scope,
				j.window_start, j.window_end, j.signed_at, COUNT(DISTINCT r.request_ref) `+matches+`
			GROUP BY j.id ORDER BY j.window_start, j.id LIMIT ?5`,
			credentialRef, start, end, scope, maxOperatorRows)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var job matchedJob
			var ws, we, signed string
			if err := rows.Scan(&job.JobID, &job.JobKind, &job.ApprovedBy, &job.DatasetScope,
				&ws, &we, &signed, &job.MatchedRequests); err != nil {
				return err
			}
			if job.WindowStart, err = parseDBTime(ws); err != nil {
				return err
			}
			if job.WindowEnd, err = parseDBTime(we); err != nil {
				return err
			}
			if job.SignedAt, err = parseDBTime(signed); err != nil {
				return err
			}
			m.jobs = append(m.jobs, job)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		var through sql.NullString
		if err := tx.QueryRowContext(ctx, coverageThroughSQL).Scan(&through); err != nil {
			return err
		}
		m.coverageThrough, err = nullTime(through)
		return err
	})
	return m, err
}
