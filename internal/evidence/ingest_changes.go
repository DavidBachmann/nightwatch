package evidence

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// handleChangeRecord stores one change record. The record must arrive in a
// DSSE envelope that the change source's key signed.
func (s *service) handleChangeRecord(w http.ResponseWriter, r *http.Request, caller string) {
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
			"a change record must arrive in a signed DSSE envelope")
		return
	}
	if err := checkEnvelopeKeys(body); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidBody, err.Error())
		return
	}
	rec, sig, err := receipt.VerifyChangeRecord(s.changesKey, env)
	if err != nil {
		code := codeInvalidRecord
		if errors.Is(err, receipt.ErrBadSignature) {
			code = codeBadSignature
		}
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, code, err.Error())
		return
	}
	// Verification has checked effective_at <= coverage_through <=
	// signed_at, so this bounds all three.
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
		res, err := tx.ExecContext(r.Context(), `INSERT INTO change_records
			(installation, environment, credential_ref, sequence, change_ref, kind, effective_at, coverage_through,
			 from_owner, to_owner, region, signed_at, canonical, signature, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO NOTHING`,
			rec.Installation, rec.Environment, rec.CredentialRef, rec.Sequence, rec.ChangeRef, rec.Kind, dbTime(rec.EffectiveAt),
			dbTime(rec.CoverageThrough), rec.FromOwner, rec.ToOwner, rec.Region, dbTime(rec.SignedAt), canonical, sig, dbTime(now))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			outcome = "duplicate"
		}
		// The change ref and the owners are private, so the audit row names
		// only the kind.
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestChangeRecord, Actor: caller, Status: outcome,
			Detail: map[string]any{"kind": rec.Kind, "format": formatDSSE},
		})
	})
	if err != nil {
		s.log.Error("store change record", "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	if outcome == "accepted" {
		s.changed.broadcast()
	}
	s.log.Info("change record stored", "outcome", outcome, "kind", rec.Kind)
	writeJSON(w, http.StatusOK, map[string]string{"status": outcome})
}
