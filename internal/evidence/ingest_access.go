package evidence

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// maxGatewayRecordsPerBatch bounds one POST /v1/gateway/records.
const maxGatewayRecordsPerBatch = 1000

// codeInvalidRecord rejects a gateway, job or session record that breaks
// the schema.
const codeInvalidRecord = "invalid_record"

type gatewayBatchJSON struct {
	Records []gatewayRecordJSON `json:"records"`
}

// gatewayRecordJSON is the gateway's record of one request.
type gatewayRecordJSON struct {
	Installation string `json:"installation"`
	Environment  string `json:"environment"`
	Service      string `json:"service"`
	// RequestRef is the server's request ID, the one that the response
	// receipt names. A client-supplied trace ID must never go here.
	RequestRef    string `json:"request_ref"`
	CredentialRef string `json:"credential_ref"`
	PrincipalRef  string `json:"principal_ref"`
	// JobRef is the job reference that the gateway attached from its own
	// state, never from the request. It is empty when the request ran
	// outside a job.
	JobRef     string    `json:"job_ref"`
	Operation  string    `json:"operation"`
	ObservedAt time.Time `json:"observed_at"`
}

func (g gatewayRecordJSON) validate(now time.Time) error {
	for _, f := range []struct {
		name, value string
		required    bool
	}{
		{"installation", g.Installation, true},
		{"environment", g.Environment, true},
		{"service", g.Service, true},
		{"request_ref", g.RequestRef, true},
		{"credential_ref", g.CredentialRef, true},
		{"principal_ref", g.PrincipalRef, true},
		{"job_ref", g.JobRef, false},
		{"operation", g.Operation, true},
	} {
		if err := checkField(f.name, f.value, f.required); err != nil {
			return err
		}
	}
	return checkPast("observed_at", g.ObservedAt, now)
}

func (s *service) handleGatewayRecords(w http.ResponseWriter, r *http.Request, source string) {
	now := s.clock.Now()
	var batch gatewayBatchJSON
	if e := decodeBody(r, &batch); e != nil {
		s.rejectIngest(w, r, source, e.Status, e.Code, e.Reason)
		return
	}
	switch n := len(batch.Records); {
	case n == 0:
		s.rejectIngest(w, r, source, http.StatusUnprocessableEntity, codeInvalidRecord, "records must not be empty")
		return
	case n > maxGatewayRecordsPerBatch:
		s.rejectIngest(w, r, source, http.StatusRequestEntityTooLarge, codeBodyTooLarge,
			fmt.Sprintf("batch has %d records, the limit is %d", n, maxGatewayRecordsPerBatch))
		return
	}
	for i, g := range batch.Records {
		if err := g.validate(now); err != nil {
			s.rejectIngest(w, r, source, http.StatusUnprocessableEntity, codeInvalidRecord, fmt.Sprintf("records[%d]: %v", i, err))
			return
		}
	}

	accepted, duplicates := 0, 0
	err := s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		ins, err := tx.PrepareContext(r.Context(), `INSERT INTO gateway_records
			(installation, environment, service, request_ref, credential_ref, principal_ref, job_ref, operation, observed_at, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`)
		if err != nil {
			return err
		}
		defer ins.Close()
		for _, g := range batch.Records {
			res, err := ins.ExecContext(r.Context(), g.Installation, g.Environment, g.Service, g.RequestRef,
				g.CredentialRef, g.PrincipalRef, g.JobRef, g.Operation, dbTime(g.ObservedAt), dbTime(now))
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				duplicates++
			} else {
				accepted++
			}
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestGatewayRecords, Actor: source, Status: "accepted",
			Detail: map[string]any{"received": len(batch.Records), "accepted": accepted, "duplicates": duplicates},
		})
	})
	if err != nil {
		s.log.Error("store gateway records", "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	s.log.Info("gateway records stored", "accepted", accepted, "duplicates", duplicates)
	writeJSON(w, http.StatusOK, map[string]int{"accepted": accepted, "duplicates": duplicates})
}

// handleJobRecord stores one scheduler job record. The record must arrive
// in a DSSE envelope that the scheduler key signed.
func (s *service) handleJobRecord(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	body, e := readBody(r)
	if e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	// DSSE requires consumers to ignore unknown envelope fields, so only the
	// signed payload is decoded strictly.
	var env receipt.Envelope
	if e := decodeJSON(body, &env, false); e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	if env.PayloadType == "" {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeBadSignature,
			"a job record must arrive in a signed DSSE envelope")
		return
	}
	if err := checkEnvelopeKeys(body); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidBody, err.Error())
		return
	}
	rec, sig, err := receipt.VerifyJobRecord(s.schedulerKey, env)
	if err != nil {
		code := codeInvalidRecord
		if errors.Is(err, receipt.ErrBadSignature) {
			code = codeBadSignature
		}
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, code, err.Error())
		return
	}
	// Verification has checked created_at <= signed_at, so this bounds both.
	if err := checkPast("signed_at", rec.SignedAt, now); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeFutureTime, err.Error())
		return
	}
	canonical, err := rec.Canonical()
	if err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidRecord, err.Error())
		return
	}

	outcome := "accepted"
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		res, err := tx.ExecContext(r.Context(), `INSERT INTO job_records
			(installation, environment, service, job_ref, principal_ref, upload_ref, created_at, signed_at, canonical, signature, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`,
			rec.Installation, rec.Environment, rec.Service, rec.JobRef, rec.PrincipalRef, rec.UploadRef,
			dbTime(rec.CreatedAt), dbTime(rec.SignedAt), canonical, sig, dbTime(now))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			outcome = "duplicate"
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestJobRecord, Actor: caller, Status: outcome,
			Detail: map[string]any{"job_ref": rec.JobRef, "format": formatDSSE},
		})
	})
	if err != nil {
		s.log.Error("store job record", "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	s.log.Info("job record stored", "outcome", outcome)
	writeJSON(w, http.StatusOK, map[string]string{"status": outcome})
}
