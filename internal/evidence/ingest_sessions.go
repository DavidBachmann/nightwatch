package evidence

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

// sessionRefPattern is the form of a session ref: opaque, and not the
// session's secret token.
var sessionRefPattern = regexp.MustCompile(`^sess-[0-9a-f]{16}$`)

// sessionBatchJSON is one POST /v1/sessions. A batch holds started
// sessions, requests of sessions, or both.
type sessionBatchJSON struct {
	Sessions []sessionStartedJSON `json:"sessions"`
	Requests []sessionRequestJSON `json:"requests"`
}

// sessionStartedJSON is the application's record of a session that a
// sign-in started.
type sessionStartedJSON struct {
	SessionRef string `json:"session_ref"`
	AccountRef string `json:"account_ref"`
	// RequestRef names the sign-in request.
	RequestRef string    `json:"request_ref"`
	RegionRef  string    `json:"region_ref"`
	StartedAt  time.Time `json:"started_at"`
}

// sessionRequestJSON is the application's record of one request that named
// a session. Operation is the method and the route template, such as
// "GET /v1/account".
type sessionRequestJSON struct {
	SessionRef string    `json:"session_ref"`
	RequestRef string    `json:"request_ref"`
	Operation  string    `json:"operation"`
	Status     int       `json:"status"`
	Outcome    string    `json:"outcome"`
	ObservedAt time.Time `json:"observed_at"`
	RowCount   *int      `json:"row_count"`
	// RecordRefs is [] for a request that returned no records, and null
	// when the application cannot list them.
	RecordRefs []string `json:"record_refs"`
}

func checkSessionRef(ref string) error {
	if !sessionRefPattern.MatchString(ref) {
		return errors.New(`field "session_ref" must be "sess-" and 16 lowercase hex characters`)
	}
	return nil
}

func (s sessionStartedJSON) validate(now time.Time) error {
	if err := checkSessionRef(s.SessionRef); err != nil {
		return err
	}
	for _, f := range []struct{ name, value string }{
		{"account_ref", s.AccountRef},
		{"request_ref", s.RequestRef},
		{"region_ref", s.RegionRef},
	} {
		if err := checkField(f.name, f.value, true); err != nil {
			return err
		}
	}
	return checkPast("started_at", s.StartedAt, now)
}

func (q sessionRequestJSON) validate(now time.Time) error {
	if err := checkSessionRef(q.SessionRef); err != nil {
		return err
	}
	for _, f := range []struct{ name, value string }{
		{"request_ref", q.RequestRef},
		{"operation", q.Operation},
		{"outcome", q.Outcome},
	} {
		if err := checkField(f.name, f.value, true); err != nil {
			return err
		}
	}
	if q.Status < 100 || q.Status > 599 {
		return errors.New(`field "status" must be an HTTP status from 100 to 599`)
	}
	if err := checkPast("observed_at", q.ObservedAt, now); err != nil {
		return err
	}
	switch {
	case q.RowCount == nil:
		return errors.New(`missing field "row_count"`)
	case *q.RowCount < 0:
		return errors.New(`field "row_count" must not be negative`)
	case q.RecordRefs != nil && *q.RowCount != len(q.RecordRefs):
		return errors.New(`field "row_count" does not match the length of record_refs`)
	case len(q.RecordRefs) > maxRecordRefsPerReceipt:
		return fmt.Errorf("record_refs has %d entries, the limit is %d", len(q.RecordRefs), maxRecordRefsPerReceipt)
	}
	for i, ref := range q.RecordRefs {
		if err := checkField(fmt.Sprintf("record_refs[%d]", i), ref, true); err != nil {
			return err
		}
	}
	return nil
}

// handleSessions stores an application's session records. A record whose
// source already sent the same request ref is a duplicate, and so is a
// started session whose ref is already stored.
func (s *service) handleSessions(w http.ResponseWriter, r *http.Request, source string) {
	now := s.clock.Now()
	var batch sessionBatchJSON
	if e := decodeBody(r, &batch); e != nil {
		s.rejectIngest(w, r, source, e.Status, e.Code, e.Reason)
		return
	}
	switch n := len(batch.Sessions) + len(batch.Requests); {
	case n == 0:
		s.rejectIngest(w, r, source, http.StatusUnprocessableEntity, codeInvalidRecord, "sessions and requests must not both be empty")
		return
	case n > maxReceiptsPerBatch:
		s.rejectIngest(w, r, source, http.StatusRequestEntityTooLarge, codeBodyTooLarge,
			fmt.Sprintf("batch has %d records, the limit is %d", n, maxReceiptsPerBatch))
		return
	}
	for i, sess := range batch.Sessions {
		if err := sess.validate(now); err != nil {
			s.rejectIngest(w, r, source, http.StatusUnprocessableEntity, codeInvalidRecord, fmt.Sprintf("sessions[%d]: %v", i, err))
			return
		}
	}
	for i, q := range batch.Requests {
		if err := q.validate(now); err != nil {
			s.rejectIngest(w, r, source, http.StatusUnprocessableEntity, codeInvalidRecord, fmt.Sprintf("requests[%d]: %v", i, err))
			return
		}
	}

	var started, requests ingestCounts
	err := s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		insSession, err := tx.PrepareContext(r.Context(), `INSERT INTO sessions
			(source, session_ref, account_ref, request_ref, region_ref, started_at, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`)
		if err != nil {
			return err
		}
		defer insSession.Close()
		for _, sess := range batch.Sessions {
			res, err := insSession.ExecContext(r.Context(), source, sess.SessionRef, sess.AccountRef, sess.RequestRef,
				sess.RegionRef, dbTime(sess.StartedAt), dbTime(now))
			if err != nil {
				return err
			}
			if err := started.add(res); err != nil {
				return err
			}
		}

		insRequest, err := tx.PrepareContext(r.Context(), `INSERT INTO session_requests
			(source, session_ref, request_ref, operation, status, outcome, observed_at, row_count, records_listed, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (source, request_ref) DO NOTHING`)
		if err != nil {
			return err
		}
		defer insRequest.Close()
		insRecord, err := tx.PrepareContext(r.Context(), `INSERT INTO session_request_records (session_request_id, record_ref) VALUES (?, ?)`)
		if err != nil {
			return err
		}
		defer insRecord.Close()
		for _, q := range batch.Requests {
			res, err := insRequest.ExecContext(r.Context(), source, q.SessionRef, q.RequestRef, q.Operation, q.Status,
				q.Outcome, dbTime(q.ObservedAt), *q.RowCount, q.RecordRefs != nil, dbTime(now))
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				requests.duplicates++
				continue
			}
			requests.accepted++
			id, err := res.LastInsertId()
			if err != nil {
				return err
			}
			for _, ref := range q.RecordRefs {
				if _, err := insRecord.ExecContext(r.Context(), id, ref); err != nil {
					return err
				}
			}
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestSessions, Actor: source, Status: "accepted",
			Detail: map[string]any{
				"sessions_received": len(batch.Sessions), "sessions_accepted": started.accepted, "sessions_duplicates": started.duplicates,
				"requests_received": len(batch.Requests), "requests_accepted": requests.accepted, "requests_duplicates": requests.duplicates,
			},
		})
	})
	if err != nil {
		s.log.Error("store session records", "source", source, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	accepted, duplicates := started.accepted+requests.accepted, started.duplicates+requests.duplicates
	s.log.Info("session records stored", "source", source, "accepted", accepted, "duplicates", duplicates)
	writeJSON(w, http.StatusOK, map[string]int{"accepted": accepted, "duplicates": duplicates})
}

// ingestCounts counts the inserted and the ignored rows of one kind.
type ingestCounts struct {
	accepted, duplicates int
}

func (c *ingestCounts) add(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		c.duplicates++
	} else {
		c.accepted++
	}
	return nil
}
