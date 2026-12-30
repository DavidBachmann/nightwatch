package evidence

import (
	"context"
	"database/sql"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// linkLinked is the status of a request that has a verified link. The other
// statuses are the gap codes link_missing, link_conflicting,
// principal_mismatch, operation_mismatch and time_mismatch.
const linkLinked = "linked"

// Time limits of the link rule. Times only refuse a link; they never make
// one. The detector applies the same limits.
const (
	// maxGatewayTimeGap is how far the gateway's time of a request may be
	// from the time in its response receipt.
	maxGatewayTimeGap = 60 * time.Second
	// maxJobClockSkew is how far after a request the scheduler may say that
	// the request's job was created, for clocks that differ.
	maxJobClockSkew = 5 * time.Second
)

type linkRequestArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// linkRequestStrict is the investigator's allowlist for link_request.
// Requests is 1 when a response receipt holds the case's request, and Links
// then holds that one request.
type linkRequestStrict struct {
	Requests int           `json:"requests"`
	Linked   int           `json:"linked"`
	Links    []requestLink `json:"links"`
}

// requestLink is the case's request and its link. JobRef and UploadRef are
// set only when Status is linked. OperationRef is set when exactly one
// gateway record names the request.
type requestLink struct {
	RequestRef   string    `json:"request_ref"`
	ObservedAt   time.Time `json:"observed_at"`
	Status       string    `json:"status"`
	JobRef       string    `json:"job_ref"`
	UploadRef    string    `json:"upload_ref"`
	OperationRef string    `json:"operation_ref"`
}

type linkRequestOperator struct {
	CredentialRef string `json:"credential_ref"`
	Installation  string `json:"installation"`
	Environment   string `json:"environment"`
	Service       string `json:"service"`
	Window        window `json:"window"`
	// CaseRequest and CaseOperation are the request and operation that the
	// case signal names.
	CaseRequest   string                `json:"case_request"`
	CaseOperation string                `json:"case_operation"`
	Requests      int                   `json:"requests"`
	Linked        int                   `json:"linked"`
	Links         []requestLinkOperator `json:"links"`
}

// requestLinkOperator is a strict link with the real values behind its refs
// and the record counts that decided its status. Operation is the
// operation that the gateway recorded.
type requestLinkOperator struct {
	requestLink
	Request           string `json:"request"`
	GatewayRecords    int    `json:"gateway_records"`
	GatewayCredential string `json:"gateway_credential,omitempty"`
	GatewayPrincipal  string `json:"gateway_principal,omitempty"`
	Operation         string `json:"operation,omitempty"`
	Job               string `json:"job,omitempty"`
	JobRecords        int    `json:"job_records"`
	JobPrincipal      string `json:"job_principal,omitempty"`
	Upload            string `json:"upload,omitempty"`
	// GatewayObservedAt and JobCreatedAt are set when exactly one gateway
	// record or job record exists.
	GatewayObservedAt *time.Time `json:"gateway_observed_at,omitempty"`
	JobCreatedAt      *time.Time `json:"job_created_at,omitempty"`
}

// linkScope is where gateway and job records must come from to link a
// request of the case: this service's installation and the case's
// environment and service.
type linkScope struct {
	installation, environment, service string
}

func (s *service) linkScope(cs caseScope) linkScope {
	return linkScope{installation: s.cfg.Installation, environment: cs.Environment, service: cs.Service}
}

// caseSubject is the request that a case signal names, with the evidence
// number and the window of that signal.
type caseSubject struct {
	signalSubject
	seq    int
	window window
}

// loadSubject reads the subject of one case signal that the condition
// selects. found is false when that signal names no request.
func loadSubject(ctx context.Context, tx *sql.Tx, condition string, args ...any) (cs caseSubject, found bool, err error) {
	var start, end string
	err = tx.QueryRowContext(ctx, `SELECT seq, request_ref, operation, window_start, window_end FROM signals
		WHERE request_ref != '' AND `+condition, args...).Scan(&cs.seq, &cs.RequestRef, &cs.Operation, &start, &end)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return cs, false, nil
	case err != nil:
		return cs, false, err
	}
	if cs.window.Start, err = parseDBTime(start); err != nil {
		return cs, false, err
	}
	if cs.window.End, err = parseDBTime(end); err != nil {
		return cs, false, err
	}
	return cs, true, nil
}

// linkRefValue is the value behind a W ref: the evidence number of the
// signal whose link minted it, and the job. So a W ref never leads to the
// job through another signal.
func linkRefValue(seq int, job string) string { return strconv.Itoa(seq) + ":" + job }

func parseLinkRefValue(v string) (seq int, job string, ok bool) {
	n, job, found := strings.Cut(v, ":")
	seq, err := strconv.Atoi(n)
	return seq, job, found && err == nil
}

// runLinkRequest links the request that the case signal for the window
// names, and no other: it asks the gateway for the job of that request ID,
// then the scheduler for the upload that created the job. Only records in
// the case's scope count. Names and times never link a request.
func runLinkRequest(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a linkRequestArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	sw, r := c.scopeWindow(a.WindowStart, a.WindowEnd)
	if r != nil {
		return *r
	}
	if !s.cfg.Gateway.configured() {
		return missing(codeSourceNotConfigured)
	}
	scope := s.linkScope(cs)
	var subject caseSubject
	var named, held bool
	var link requestLinkOperator
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		var err error
		subject, named, err = loadSubject(ctx, tx, `case_id = ? AND window_start = ? AND window_end = ?`,
			c.caseID, dbTime(sw.Window.Start), dbTime(sw.Window.End))
		if err != nil || !named {
			return err
		}
		held, link, err = linkSubject(ctx, tx, scope, cs.CredentialRef, subject)
		return err
	})
	if err != nil {
		return s.unavailable(c, err)
	}
	if !named {
		return missing(codeCaseRequestUnknown)
	}

	strict := linkRequestStrict{Links: []requestLink{}}
	links := []requestLinkOperator{}
	gaps := sw.gaps()
	switch {
	case !held:
		gaps = append(gaps, gapFor(codeRequestNotFound))
	case link.Status != linkLinked:
		gaps = append(gaps, gapFor(link.Status))
	}
	res := answered(coverageComplete, gaps, sw, nil)
	res.project = func(ctx context.Context, refs *refMinter) (any, any, error) {
		if held {
			var err error
			l := &link
			if l.RequestRef, err = refs.ref(ctx, refRequest, l.Request); err != nil {
				return nil, nil, err
			}
			if l.Operation != "" {
				if l.OperationRef, err = refs.ref(ctx, refOperation, l.Operation); err != nil {
					return nil, nil, err
				}
			}
			strict.Requests = 1
			if l.Status == linkLinked {
				strict.Linked = 1
				if l.JobRef, err = refs.ref(ctx, refWorkerJob, linkRefValue(subject.seq, l.Job)); err != nil {
					return nil, nil, err
				}
				if l.UploadRef, err = refs.ref(ctx, refUpload, l.Upload); err != nil {
					return nil, nil, err
				}
			}
			strict.Links = append(strict.Links, l.requestLink)
			links = append(links, *l)
		}
		operator := linkRequestOperator{
			CredentialRef: cs.CredentialRef,
			Installation:  scope.installation,
			Environment:   scope.environment,
			Service:       scope.service,
			Window:        sw.Window,
			CaseRequest:   subject.RequestRef,
			CaseOperation: subject.Operation,
			Requests:      strict.Requests,
			Linked:        strict.Linked,
			Links:         links,
		}
		return strict, operator, nil
	}
	return res
}

// linkSubject decides the link of a case's request. held is false when no
// response receipt in the subject's window names the request for the case
// credential; then the request has no link.
func linkSubject(ctx context.Context, tx *sql.Tx, scope linkScope, credentialRef string, subject caseSubject) (held bool, l requestLinkOperator, err error) {
	var n int
	var first sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), MIN(observed_at) FROM response_receipts
		WHERE request_ref = ? AND credential_ref = ? AND observed_at >= ? AND observed_at < ?`,
		subject.RequestRef, credentialRef, dbTime(subject.window.Start), dbTime(subject.window.End)).Scan(&n, &first); err != nil {
		return false, l, err
	}
	if n == 0 {
		return false, l, nil
	}
	l.Request = subject.RequestRef
	if l.ObservedAt, err = parseDBTime(first.String); err != nil {
		return false, l, err
	}
	return true, l, decideLink(ctx, tx, scope, credentialRef, subject.Operation, &l)
}

// decideLink sets the status of one request. It needs exactly one gateway
// record in scope, naming the case credential, the case operation and a
// job, near the time of the response receipt, and exactly one job record in
// scope for that job, naming the same principal as the gateway and created
// before the request.
func decideLink(ctx context.Context, tx *sql.Tx, scope linkScope, credentialRef, operation string, l *requestLinkOperator) error {
	const inScope = `installation = ? AND environment = ? AND service = ?`
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM gateway_records WHERE `+inScope+` AND request_ref = ?`,
		scope.installation, scope.environment, scope.service, l.Request).Scan(&l.GatewayRecords); err != nil {
		return err
	}
	if l.GatewayRecords == 1 {
		var observed string
		if err := tx.QueryRowContext(ctx, `SELECT credential_ref, principal_ref, job_ref, operation, observed_at FROM gateway_records
			WHERE `+inScope+` AND request_ref = ?`,
			scope.installation, scope.environment, scope.service, l.Request).
			Scan(&l.GatewayCredential, &l.GatewayPrincipal, &l.Job, &l.Operation, &observed); err != nil {
			return err
		}
		t, err := parseDBTime(observed)
		if err != nil {
			return err
		}
		l.GatewayObservedAt = &t
	}
	if l.GatewayRecords == 1 && l.Job != "" {
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM job_records WHERE `+inScope+` AND job_ref = ?`,
			scope.installation, scope.environment, scope.service, l.Job).Scan(&l.JobRecords); err != nil {
			return err
		}
	}
	if l.JobRecords == 1 {
		var created string
		if err := tx.QueryRowContext(ctx, `SELECT principal_ref, upload_ref, created_at FROM job_records WHERE `+inScope+` AND job_ref = ?`,
			scope.installation, scope.environment, scope.service, l.Job).Scan(&l.JobPrincipal, &l.Upload, &created); err != nil {
			return err
		}
		t, err := parseDBTime(created)
		if err != nil {
			return err
		}
		l.JobCreatedAt = &t
	}
	l.Status = linkStatus(l, credentialRef, operation)
	return nil
}

// linkStatus is the link rule. The detector applies the same rule to the
// operator projection, so a change here needs the same change there.
func linkStatus(l *requestLinkOperator, credentialRef, operation string) string {
	switch {
	case l.GatewayRecords == 0:
		return codeLinkMissing
	case l.GatewayRecords > 1:
		return codeLinkConflicting
	case l.GatewayCredential != credentialRef:
		return codePrincipalMismatch
	case l.Operation != operation:
		return codeOperationMismatch
	case l.GatewayObservedAt == nil || absDuration(l.GatewayObservedAt.Sub(l.ObservedAt)) > maxGatewayTimeGap:
		return codeTimeMismatch
	case l.Job == "" || l.JobRecords == 0:
		return codeLinkMissing
	case l.JobRecords > 1:
		return codeLinkConflicting
	case l.JobPrincipal != l.GatewayPrincipal:
		return codePrincipalMismatch
	case l.JobCreatedAt == nil || l.JobCreatedAt.After(l.ObservedAt.Add(maxJobClockSkew)):
		return codeTimeMismatch
	}
	return linkLinked
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// recheckLink decides again, at call time, whether the request of the
// signal with evidence number seq still links to job. It returns "" when it
// does, and otherwise the gap code. No other signal of the case counts.
func recheckLink(ctx context.Context, tx *sql.Tx, caseID string, scope linkScope, credentialRef string, seq int, job string) (string, error) {
	subject, found, err := loadSubject(ctx, tx, `case_id = ? AND seq = ?`, caseID, seq)
	if err != nil || !found {
		return codeJobNotLinked, err
	}
	held, l, err := linkSubject(ctx, tx, scope, credentialRef, subject)
	switch {
	case err != nil:
		return "", err
	case !held:
		return codeRequestNotFound, nil
	case l.Status != linkLinked:
		return l.Status, nil
	case l.Job != job:
		return codeJobNotLinked, nil
	}
	return "", nil
}

type jobActivityArgs struct {
	JobRef string `json:"job_ref"`
}

var workerJobRefPattern = regexp.MustCompile(`^W[1-9][0-9]{0,8}$`)

// jobActivityStrict is the investigator's allowlist for job_activity.
// DistinctRecords is nil unless every request of the job has a response
// receipt and every successful one listed its records.
type jobActivityStrict struct {
	JobRef          string              `json:"job_ref"`
	UploadRef       string              `json:"upload_ref"`
	Requests        int                 `json:"requests"`
	Operations      int                 `json:"operations"`
	DistinctRecords *int                `json:"distinct_records"`
	FirstAt         *time.Time          `json:"first_at"`
	LastAt          *time.Time          `json:"last_at"`
	ByOperation     []operationActivity `json:"by_operation"`
}

type operationActivity struct {
	OperationRef    string `json:"operation_ref"`
	Requests        int    `json:"requests"`
	DistinctRecords *int   `json:"distinct_records"`
}

type jobActivityOperator struct {
	JobRef          string              `json:"job_ref"`
	Job             string              `json:"job"`
	Principal       string              `json:"principal"`
	Upload          string              `json:"upload"`
	Installation    string              `json:"installation"`
	Environment     string              `json:"environment"`
	Service         string              `json:"service"`
	Window          window              `json:"window"`
	Requests        int                 `json:"requests"`
	DistinctRecords *int                `json:"distinct_records"`
	FirstAt         *time.Time          `json:"first_at"`
	LastAt          *time.Time          `json:"last_at"`
	Unanswered      int                 `json:"requests_without_response"`
	Unlisted        int                 `json:"responses_without_records"`
	OtherPrincipal  int                 `json:"requests_by_other_principals"`
	OperationsTotal int                 `json:"operations_total"`
	Operations      []operationOperator `json:"operations"`
}

type operationOperator struct {
	operationActivity
	Operation string `json:"operation"`
	complete  bool
}

// runJobActivity counts what a linked job accessed in the grant window. The
// job ref must be one that link_request minted in this case. At call time
// the tool decides again the link of the request of the signal that minted
// the ref, from the current gateway and job records, and it withholds the
// activity with the gap code when that request no longer links to the job. Only gateway records that
// name the job's principal count.
func runJobActivity(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a jobActivityArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	if !workerJobRefPattern.MatchString(a.JobRef) {
		return invalid(codeInvalidArgs)
	}
	if !s.cfg.Gateway.configured() {
		return missing(codeSourceNotConfigured)
	}
	value, found, err := lookupRef(ctx, s.store.read, c.caseID, refWorkerJob, a.JobRef)
	if err != nil {
		return s.unavailable(c, err)
	}
	seq, job, valid := parseLinkRefValue(value)
	if !found || !valid {
		return invalid(codeJobNotLinked)
	}
	scope := s.linkScope(cs)
	w := c.grantWindow()
	act, err := s.jobActivity(ctx, c.caseID, scope, cs.CredentialRef, seq, job, w)
	if err != nil {
		return s.unavailable(c, err)
	}
	if act.withheld != "" {
		return missing(act.withheld)
	}

	complete := act.Unanswered == 0 && act.Unlisted == 0
	coverage := coverageComplete
	var gaps []gap
	if !complete {
		coverage = coveragePartial
		gaps = append(gaps, gapFor(codeRecordRefsMissing))
	}
	if act.OtherPrincipal > 0 {
		gaps = append(gaps, gapFor(codePrincipalMismatch))
	}
	listed := min(len(act.Operations), maxStrictRefs)
	effective := struct {
		JobRef string `json:"job_ref"`
		Window window `json:"window"`
	}{a.JobRef, w}
	res := answered(coverage, gaps, effective, nil)
	res.truncated = act.OperationsTotal > listed
	res.project = func(ctx context.Context, refs *refMinter) (any, any, error) {
		upload, err := refs.ref(ctx, refUpload, act.Upload)
		if err != nil {
			return nil, nil, err
		}
		strict := jobActivityStrict{
			JobRef:      a.JobRef,
			UploadRef:   upload,
			Requests:    act.Requests,
			Operations:  act.OperationsTotal,
			FirstAt:     act.FirstAt,
			LastAt:      act.LastAt,
			ByOperation: make([]operationActivity, 0, listed),
		}
		if complete {
			strict.DistinctRecords = act.DistinctRecords
		}
		for i := range listed {
			op := &act.Operations[i]
			if op.OperationRef, err = refs.ref(ctx, refOperation, op.Operation); err != nil {
				return nil, nil, err
			}
			if !op.complete {
				op.DistinctRecords = nil
			}
			strict.ByOperation = append(strict.ByOperation, op.operationActivity)
		}
		act.JobRef = a.JobRef
		if !complete {
			act.DistinctRecords = nil
		}
		return strict, act.jobActivityOperator, nil
	}
	return res
}

type jobActivity struct {
	jobActivityOperator
	// withheld is the gap code when the request of the signal that minted
	// the job ref no longer links to the job.
	withheld string
}

// jobActivityRequests selects the job's requests in scope and in the window
// that name the job's principal: one row per request, credential and
// operation. It takes the installation, environment, service, job, principal,
// window start and window end, in that order.
const jobActivityRequests = `WITH reqs AS (
	SELECT request_ref, credential_ref, operation, MIN(observed_at) AS first_seen, MIN(id) AS first_id
	FROM gateway_records
	WHERE installation = ?1 AND environment = ?2 AND service = ?3 AND job_ref = ?4 AND principal_ref = ?5
	  AND observed_at >= ?6 AND observed_at < ?7
	GROUP BY request_ref, credential_ref, operation)`

// jobActivity rechecks the link and reads the job's accesses in the window,
// in one snapshot.
func (s *service) jobActivity(ctx context.Context, caseID string, scope linkScope, credentialRef string, seq int, job string, w window) (jobActivity, error) {
	act := jobActivity{jobActivityOperator: jobActivityOperator{
		Job: job, Installation: scope.installation, Environment: scope.environment, Service: scope.service,
		Window: w, Operations: []operationOperator{},
	}}
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		var err error
		if act.withheld, err = recheckLink(ctx, tx, caseID, scope, credentialRef, seq, job); err != nil || act.withheld != "" {
			return err
		}
		const inScope = `installation = ? AND environment = ? AND service = ?`
		if err := tx.QueryRowContext(ctx, `SELECT principal_ref, upload_ref FROM job_records WHERE `+inScope+` AND job_ref = ?`,
			scope.installation, scope.environment, scope.service, job).Scan(&act.Principal, &act.Upload); err != nil {
			return err
		}
		args := []any{scope.installation, scope.environment, scope.service, job, act.Principal, dbTime(w.Start), dbTime(w.End)}

		var first, last sql.NullString
		var records int
		if err := tx.QueryRowContext(ctx, jobActivityRequests+`
			SELECT COUNT(DISTINCT request_ref), MIN(first_seen), MAX(first_seen), COUNT(DISTINCT operation),
				COALESCE(SUM(NOT EXISTS (SELECT 1 FROM response_receipts r
					WHERE r.request_ref = reqs.request_ref AND r.credential_ref = reqs.credential_ref)), 0),
				(SELECT COUNT(*) FROM reqs q JOIN response_receipts r
					ON r.request_ref = q.request_ref AND r.credential_ref = q.credential_ref
					WHERE r.outcome = 'success' AND r.records_listed = 0),
				(SELECT COUNT(DISTINCT rec.record_ref) FROM reqs q JOIN response_receipts r
					ON r.request_ref = q.request_ref AND r.credential_ref = q.credential_ref
					JOIN response_records rec ON rec.receipt_id = r.id WHERE r.outcome = 'success')
			FROM reqs`, args...).Scan(&act.Requests, &first, &last, &act.OperationsTotal,
			&act.Unanswered, &act.Unlisted, &records); err != nil {
			return err
		}
		act.DistinctRecords = &records
		if act.FirstAt, err = nullTime(first); err != nil {
			return err
		}
		if act.LastAt, err = nullTime(last); err != nil {
			return err
		}

		if err := tx.QueryRowContext(ctx, `SELECT COUNT(DISTINCT request_ref) FROM gateway_records
			WHERE `+inScope+` AND job_ref = ? AND principal_ref != ? AND observed_at >= ? AND observed_at < ?`,
			args...).Scan(&act.OtherPrincipal); err != nil {
			return err
		}

		// Ties break on the first record's row id, never on the operation
		// name.
		rows, err := tx.QueryContext(ctx, jobActivityRequests+`
			SELECT operation, COUNT(DISTINCT request_ref), MIN(first_seen) AS op_first, MIN(first_id) AS op_first_id,
				SUM(NOT EXISTS (SELECT 1 FROM response_receipts r
					WHERE r.request_ref = reqs.request_ref AND r.credential_ref = reqs.credential_ref)),
				SUM((SELECT COUNT(*) FROM response_receipts r
					WHERE r.request_ref = reqs.request_ref AND r.credential_ref = reqs.credential_ref
					  AND r.outcome = 'success' AND r.records_listed = 0)),
				(SELECT COUNT(DISTINCT rec.record_ref) FROM reqs q JOIN response_receipts r
					ON r.request_ref = q.request_ref AND r.credential_ref = q.credential_ref
					JOIN response_records rec ON rec.receipt_id = r.id
					WHERE r.outcome = 'success' AND q.operation = reqs.operation)
			FROM reqs GROUP BY operation ORDER BY op_first, op_first_id LIMIT ?8`,
			append(args, maxOperatorRows)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var op operationOperator
			var opFirst string
			var opFirstID int64
			var unanswered, unlisted, opRecords int
			if err := rows.Scan(&op.Operation, &op.Requests, &opFirst, &opFirstID, &unanswered, &unlisted, &opRecords); err != nil {
				return err
			}
			op.DistinctRecords, op.complete = &opRecords, unanswered == 0 && unlisted == 0
			act.Operations = append(act.Operations, op)
		}
		return rows.Err()
	})
	return act, err
}
