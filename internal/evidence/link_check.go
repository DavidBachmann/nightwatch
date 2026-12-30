package evidence

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

// The detector's link check: when the detector checks a report that links the
// case's request to a job, it asks this service to decide the link again
// at that moment. The request and its operation come from the stored
// signal of the window, never from the caller.
const (
	linkCheckTool   = "link_check"
	actionLinkCheck = "link_check"
)

type linkCheckJSON struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// linkCheckStrict holds the link status and the opaque job ref only, so the
// row adds no private value to a strict projection.
type linkCheckStrict struct {
	LinkStatus string `json:"link_status"`
	JobRef     string `json:"job_ref"`
}

type linkCheckOperator struct {
	linkCheckStrict
	Window        window               `json:"window"`
	CaseRequest   string               `json:"case_request"`
	CaseOperation string               `json:"case_operation"`
	Link          *requestLinkOperator `json:"link"`
}

// linkCheckAnswer is the response to the detector. The detector holds the operator
// token, so it gets the real job, request and operation.
type linkCheckAnswer struct {
	EvidenceID string          `json:"evidence_id"`
	Status     string          `json:"status"`
	ErrorCode  string          `json:"error_code"`
	Data       linkCheckStrict `json:"data"`
	Request    string          `json:"request"`
	Operation  string          `json:"operation"`
	Job        string          `json:"job"`
}

// handleLinkCheck answers POST /v1/cases/{case_id}/link-check for the detector.
// It decides the link of the request that the case signal for the window
// names, with the rule of link_request, and stores the answer as an
// evidence row of kind check with its own evidence ID and an audit row. It
// uses no grant, so it spends no grant budget.
func (s *service) handleLinkCheck(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	caseID := r.PathValue("case_id")
	if !caseIDPattern.MatchString(caseID) {
		writeError(w, http.StatusNotFound, "not_found", "no such case")
		return
	}
	var req linkCheckJSON
	if e := decodeBody(r, &req); e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	if req.WindowStart.IsZero() || !req.WindowEnd.After(req.WindowStart) || req.WindowEnd.Sub(req.WindowStart) > maxCheckWindow {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidCheck, "the window must end after it starts and span at most "+maxCheckWindow.String())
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
	win := window{Start: req.WindowStart.UTC(), End: req.WindowEnd.UTC()}
	op := linkCheckOperator{Window: win}
	status, code := statusOK, ""
	var subject caseSubject
	switch {
	case !s.cfg.Gateway.configured():
		status, code = statusMissing, codeSourceNotConfigured
	default:
		err = s.store.inRead(r.Context(), func(tx *sql.Tx) error {
			found, named, e := loadSubject(r.Context(), tx, `case_id = ? AND window_start = ? AND window_end = ?`,
				caseID, dbTime(win.Start), dbTime(win.End))
			if e != nil || !named {
				status, code = statusMissing, codeCaseRequestUnknown
				return e
			}
			subject = found
			op.CaseRequest, op.CaseOperation = subject.RequestRef, subject.Operation
			held, l, e := linkSubject(r.Context(), tx, s.linkScope(cs), cs.CredentialRef, subject)
			if e != nil {
				return e
			}
			if !held {
				op.LinkStatus = codeRequestNotFound
				return nil
			}
			op.Link, op.LinkStatus = &l, l.Status
			return nil
		})
	}
	if err != nil {
		s.log.Error("check link", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}

	var seq int
	var answer linkCheckAnswer
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		if op.Link != nil && op.Link.Status == linkLinked {
			// The job ref is the one that link_request gave this signal's
			// link to the same job, so a changed job gets another ref.
			ref, err := (&refMinter{tx: tx, caseID: caseID}).ref(r.Context(), refWorkerJob, linkRefValue(subject.seq, op.Link.Job))
			if err != nil {
				return err
			}
			op.JobRef = ref
		}
		strictJSON, err := json.Marshal(op.linkCheckStrict)
		if err != nil {
			return err
		}
		operatorJSON, err := json.Marshal(op)
		if err != nil {
			return err
		}
		requestJSON, err := json.Marshal(map[string]any{"window": win})
		if err != nil {
			return err
		}
		if seq, err = nextSeq(r.Context(), tx, caseID); err != nil {
			return err
		}
		var gaps []gap
		if code != "" {
			gaps = []gap{gapFor(code)}
		}
		if err := insertEvidence(r.Context(), tx, evidenceRow{
			CaseID: caseID, Seq: seq, Kind: kindCheck, Tool: linkCheckTool, Status: status, Coverage: coverageNotApplicable,
			ErrorCode: code, Gaps: gaps, Request: requestJSON, Strict: strictJSON, Operator: operatorJSON, CollectedAt: now,
		}); err != nil {
			return err
		}
		answer = linkCheckAnswer{EvidenceID: evidenceID(seq), Status: status, ErrorCode: code, Data: op.linkCheckStrict,
			Request: op.CaseRequest, Operation: op.CaseOperation}
		if op.Link != nil && op.Link.Status == linkLinked {
			answer.Job = op.Link.Job
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionLinkCheck, Actor: caller, CaseID: caseID, Tool: linkCheckTool, Role: "operator",
			Status: status, EvidenceID: evidenceID(seq), Fields: fieldNames(strictJSON),
			Detail: map[string]any{"link_status": op.LinkStatus, "error_code": code},
		})
	})
	if err != nil {
		s.log.Error("store link check", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, answer)
}
