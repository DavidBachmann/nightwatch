package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// The rejection codes of a request copy.
const (
	codeInvalidRequestSet  = "invalid_request_set"
	codeRequestSetMismatch = "request_set_mismatch"
	codeRequestSetConflict = "request_set_conflict"
)

var (
	errCaseNotFound       = errors.New("no such case")
	errCaseNotWatch       = errors.New("case is not a watch case")
	errRequestSetMismatch = errors.New("request set does not fit the case")
	errRequestSetConflict = errors.New("request set conflict")
)

// handleRequestSet stores the frozen copy of requests of a watch case. A
// case keeps its first copy.
func (s *service) handleRequestSet(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	caseID := r.PathValue("case_id")
	if !caseIDPattern.MatchString(caseID) {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidCaseID, "case_id must be 1 to 64 letters, digits, '-' or '_'")
		return
	}
	var set requestset.Set
	if e := decodeBody(r, &set); e != nil {
		// The decoder's reason can quote a caller or a record ref.
		s.rejectIngest(w, r, caller, e.Status, e.Code, "the body is not one encoded request set within the size limit")
		return
	}
	if err := set.Validate(); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidRequestSet, err.Error())
		return
	}
	body, err := json.Marshal(set)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode request set")
		return
	}
	if len(body) > requestset.MaxBytes {
		s.rejectIngest(w, r, caller, http.StatusRequestEntityTooLarge, codeBodyTooLarge,
			fmt.Sprintf("the request set exceeds %d bytes", requestset.MaxBytes))
		return
	}
	digest, err := set.Digest()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode request set")
		return
	}

	duplicate := false
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		if err := checkSetCase(r.Context(), tx, caseID, set); err != nil {
			return err
		}
		var stored string
		err := tx.QueryRowContext(r.Context(), `SELECT digest FROM request_sets WHERE case_id = ?`, caseID).Scan(&stored)
		switch {
		case err == nil && stored == digest:
			duplicate = true
		case err == nil:
			return errRequestSetConflict
		case !errors.Is(err, sql.ErrNoRows):
			return err
		default:
			if _, err := tx.ExecContext(r.Context(), `INSERT INTO request_sets (case_id, digest, body, received_at) VALUES (?, ?, ?, ?)`,
				caseID, digest, string(body), dbTime(now)); err != nil {
				return err
			}
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestRequestSet, Actor: caller, CaseID: caseID, Status: statusOK,
			Detail: map[string]any{"periods": len(set.Periods), "rows": len(set.Rows), "bytes": len(body), "duplicate": duplicate},
		})
	})
	switch {
	case errors.Is(err, errCaseNotFound):
		s.rejectIngest(w, r, caller, http.StatusNotFound, codeCaseNotFound, "no such case")
		return
	case errors.Is(err, errCaseNotWatch):
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeCaseNotWatch, "only a case that a watch opened takes a request set")
		return
	case errors.Is(err, errRequestSetMismatch):
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeRequestSetMismatch,
			"the service, environment, operation, caller and first period must equal those of the case's signal")
		return
	case errors.Is(err, errRequestSetConflict):
		s.rejectIngest(w, r, caller, http.StatusConflict, codeRequestSetConflict, "the case already has a different request set")
		return
	case err != nil:
		s.log.Error("store request set", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	s.log.Info("request set stored", "case_id", caseID, "rows", len(set.Rows), "duplicate", duplicate)
	w.WriteHeader(http.StatusNoContent)
}

// checkSetCase checks that the case is a watch case and that the set is
// about the match that opened it.
func checkSetCase(ctx context.Context, tx *sql.Tx, caseID string, set requestset.Set) error {
	var service, environment, caller, code, operation, start, end string
	err := tx.QueryRowContext(ctx, `SELECT c.service, c.environment, c.credential_ref,
		json_extract(s.payload, '$.code'), s.operation, s.window_start, s.window_end
		FROM cases c JOIN signals s ON s.case_id = c.case_id
		WHERE c.case_id = ? ORDER BY s.seq LIMIT 1`, caseID).
		Scan(&service, &environment, &caller, &code, &operation, &start, &end)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return errCaseNotFound
	case err != nil:
		return err
	case code != signalWatchMatch:
		return errCaseNotWatch
	}
	minute := set.Periods[0]
	if set.Service != service || set.Environment != environment || set.Caller != caller || set.Operation != operation ||
		dbTime(minute.Start) != start || dbTime(minute.End) != end {
		return errRequestSetMismatch
	}
	return nil
}

// loadRequestSet returns the stored copy of a case, and false when it has
// none.
func (s *service) loadRequestSet(ctx context.Context, caseID string) (requestset.Set, bool, error) {
	var body string
	err := s.store.read.QueryRowContext(ctx, `SELECT body FROM request_sets WHERE case_id = ?`, caseID).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return requestset.Set{}, false, nil
	}
	if err != nil {
		return requestset.Set{}, false, fmt.Errorf("load request set: %w", err)
	}
	var set requestset.Set
	if err := json.Unmarshal([]byte(body), &set); err != nil {
		return requestset.Set{}, false, fmt.Errorf("stored request set: %w", err)
	}
	return set, true, nil
}

// span is the time range from the earliest period of a set to the end of
// its first period, which is the latest one.
func span(set requestset.Set) window {
	w := window{Start: set.Periods[0].Start, End: set.Periods[0].End}
	for _, p := range set.Periods {
		if p.Start.Before(w.Start) {
			w.Start = p.Start
		}
	}
	return w
}

func (w window) within(o window) bool { return !w.Start.Before(o.Start) && !w.End.After(o.End) }
