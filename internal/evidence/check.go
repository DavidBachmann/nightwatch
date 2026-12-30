package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// The detector's request check: before the detector drops a page, it sends the
// request refs of the case's reads, as its own events list them, and the
// service tells how many of exactly those requests have a response receipt
// and a signed job receipt. A count over the window could let a missing
// case request and an unrelated signed request cancel out. A check by
// request ref cannot.
const (
	kindCheck          = "check"
	checkTool          = "match_requests"
	actionRequestCheck = "request_check"
	// maxCheckRefs bounds one check. A larger case cannot be checked, and
	// the detector then pages.
	maxCheckRefs = 20000
	// maxCheckWindow bounds the window of one check.
	maxCheckWindow   = time.Hour
	codeInvalidCheck = "invalid_check"
)

type requestCheckJSON struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	RequestRefs []string  `json:"request_refs"`
}

// requestCheckStrict holds only counts, so no request ref reaches a grant
// holder or a model.
type requestCheckStrict struct {
	Requests    int    `json:"requests"`
	WithReceipt int    `json:"with_receipt"`
	Signed      int    `json:"signed"`
	Coverage    string `json:"coverage"`
}

// requestCheckOperator adds the first refs that lack a response receipt or a
// signed job receipt, for the operator.
type requestCheckOperator struct {
	requestCheckStrict
	CredentialRef   string     `json:"credential_ref"`
	DatasetScope    string     `json:"dataset_scope"`
	Window          window     `json:"window"`
	WithoutReceipt  []string   `json:"without_receipt"`
	Unsigned        []string   `json:"unsigned"`
	CoverageThrough *time.Time `json:"coverage_through"`
}

func (c requestCheckJSON) validate() error {
	switch {
	case c.WindowStart.IsZero() || c.WindowEnd.IsZero():
		return errors.New("window_start and window_end are required")
	case !c.WindowEnd.After(c.WindowStart) || c.WindowEnd.Sub(c.WindowStart) > maxCheckWindow:
		return fmt.Errorf("the window must end after it starts and span at most %s", maxCheckWindow)
	case len(c.RequestRefs) == 0 || len(c.RequestRefs) > maxCheckRefs:
		return fmt.Errorf("request_refs must have 1 to %d entries", maxCheckRefs)
	}
	for i, ref := range c.RequestRefs {
		if err := checkField(fmt.Sprintf("request_refs[%d]", i), ref, true); err != nil {
			return err
		}
	}
	return nil
}

// handleRequestCheck answers POST /v1/cases/{case_id}/request-check for
// the detector. It stores the answer as an evidence row of kind check, so the
// case keeps it, and the strict projection of that row holds counts only.
func (s *service) handleRequestCheck(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	caseID := r.PathValue("case_id")
	if !caseIDPattern.MatchString(caseID) {
		writeError(w, http.StatusNotFound, "not_found", "no such case")
		return
	}
	var req requestCheckJSON
	if e := decodeBody(r, &req); e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	if err := req.validate(); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidCheck, err.Error())
		return
	}
	cs, found, err := s.loadCase(r.Context(), caseID)
	if err != nil {
		s.log.Error("load case", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, codeCaseNotFound, "no such case")
		return
	}
	if cs.Watch {
		writeError(w, http.StatusUnprocessableEntity, codeCaseIsWatch, "a watch opened the case, so the request check does not apply")
		return
	}
	if cs.CredentialRef == "" {
		writeError(w, http.StatusUnprocessableEntity, codeCaseWithoutCredential,
			"the case is about failed sign-ins and names no credential, so the request check does not apply")
		return
	}
	cred, ok := s.cfg.credential(cs.CredentialRef)
	if !ok {
		writeError(w, http.StatusUnprocessableEntity, codeCredentialNotConfig, "credential_ref is not configured on the evidence service")
		return
	}
	win := window{Start: req.WindowStart.UTC(), End: req.WindowEnd.UTC()}
	if !s.cfg.Scheduler.configured() {
		s.answerNotConnected(w, r, caller, caseID, win, now)
		return
	}
	op, err := s.checkRequests(r.Context(), cs.CredentialRef, cred.DatasetScope, win, req.RequestRefs)
	if err != nil {
		s.log.Error("check requests", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	strictJSON, err := json.Marshal(op.requestCheckStrict)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode check")
		return
	}
	operatorJSON, err := json.Marshal(op)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode check")
		return
	}
	requestJSON, err := json.Marshal(map[string]any{"window": win, "requests": op.Requests})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode check")
		return
	}
	var seq int
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		if seq, err = nextSeq(r.Context(), tx, caseID); err != nil {
			return err
		}
		if err := insertEvidence(r.Context(), tx, evidenceRow{
			CaseID: caseID, Seq: seq, Kind: kindCheck, Tool: checkTool, Status: statusOK, Coverage: op.Coverage,
			Request: requestJSON, Strict: strictJSON, Operator: operatorJSON, CollectedAt: now,
		}); err != nil {
			return err
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionRequestCheck, Actor: caller, CaseID: caseID, Tool: checkTool, Role: "operator",
			Status: statusOK, EvidenceID: evidenceID(seq), Fields: fieldNames(strictJSON),
			Detail: map[string]any{"requests": op.Requests, "with_receipt": op.WithReceipt, "signed": op.Signed},
		})
	})
	if err != nil {
		s.log.Error("store request check", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"evidence_id": evidenceID(seq), "status": statusOK, "coverage": op.Coverage, "data": json.RawMessage(strictJSON),
	})
}

// answerNotConnected answers a request check when the config has no
// scheduler. The answer is definite: status missing with the code
// job_source_not_connected, coverage none and empty data. The detector can tell
// it from no answer, and it can only make a page go out sooner, never drop
// one. The case keeps the answer as an evidence row of kind check.
func (s *service) answerNotConnected(w http.ResponseWriter, r *http.Request, caller, caseID string, win window, now time.Time) {
	requestJSON, err := json.Marshal(map[string]any{"window": win})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode check")
		return
	}
	operatorJSON, err := json.Marshal(map[string]string{"reason": gapDetail(codeJobSourceNotConnected)})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode check")
		return
	}
	var seq int
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		if seq, err = nextSeq(r.Context(), tx, caseID); err != nil {
			return err
		}
		if err := insertEvidence(r.Context(), tx, evidenceRow{
			CaseID: caseID, Seq: seq, Kind: kindCheck, Tool: checkTool, Status: statusMissing, Coverage: coverageNone,
			ErrorCode: codeJobSourceNotConnected, Gaps: []gap{gapFor(codeJobSourceNotConnected)},
			Request: requestJSON, Strict: json.RawMessage(`{}`), Operator: operatorJSON, CollectedAt: now,
		}); err != nil {
			return err
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionRequestCheck, Actor: caller, CaseID: caseID, Tool: checkTool, Role: "operator",
			Status: statusMissing, EvidenceID: evidenceID(seq), Fields: []string{},
			Detail: map[string]any{"error_code": codeJobSourceNotConnected},
		})
	})
	if err != nil {
		s.log.Error("store request check", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"evidence_id": evidenceID(seq), "status": statusMissing, "error_code": codeJobSourceNotConnected,
		"coverage": coverageNone, "data": json.RawMessage(`{}`),
	})
}

// checkRequests counts, for the distinct refs given, those with a response
// receipt of the credential in the window, and those that a verified job
// receipt accounts for under the same rule as match_jobs.
func (s *service) checkRequests(ctx context.Context, credentialRef, scope string, w window, refs []string) (requestCheckOperator, error) {
	op := requestCheckOperator{CredentialRef: credentialRef, DatasetScope: scope, Window: w,
		WithoutReceipt: []string{}, Unsigned: []string{}}
	refsJSON, err := json.Marshal(refs)
	if err != nil {
		return op, err
	}
	start, end := dbTime(w.Start), dbTime(w.End)
	err = s.store.inRead(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `
			WITH refs(ref) AS (SELECT DISTINCT value FROM json_each(?1))
			SELECT ref,
				EXISTS (SELECT 1 FROM response_receipts r
					WHERE r.request_ref = refs.ref AND r.credential_ref = ?2 AND r.observed_at >= ?3 AND r.observed_at < ?4),
				EXISTS (SELECT 1 FROM response_receipts r
					JOIN job_receipt_requests q ON q.request_ref = r.request_ref
					JOIN job_receipts j ON j.id = q.job_receipt_id
					WHERE r.request_ref = refs.ref AND r.credential_ref = ?2 AND r.observed_at >= ?3 AND r.observed_at < ?4
					  AND j.credential_ref = ?2 AND j.dataset_scope = ?5
					  AND j.window_start <= r.observed_at AND r.observed_at < j.window_end)
			FROM refs ORDER BY ref`, string(refsJSON), credentialRef, start, end, scope)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				ref               string
				hasReceipt, signs bool
			)
			if err := rows.Scan(&ref, &hasReceipt, &signs); err != nil {
				return err
			}
			op.Requests++
			if hasReceipt {
				op.WithReceipt++
			} else if len(op.WithoutReceipt) < maxOperatorRows {
				op.WithoutReceipt = append(op.WithoutReceipt, ref)
			}
			if signs {
				op.Signed++
			} else if len(op.Unsigned) < maxOperatorRows {
				op.Unsigned = append(op.Unsigned, ref)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		var through sql.NullString
		if err := tx.QueryRowContext(ctx, coverageThroughSQL).Scan(&through); err != nil {
			return err
		}
		op.CoverageThrough, err = nullTime(through)
		return err
	})
	op.Coverage = schedulerCoverage(op.CoverageThrough, w)
	return op, err
}
