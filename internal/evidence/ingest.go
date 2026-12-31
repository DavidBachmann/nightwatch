package evidence

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// Ingest limits.
const (
	maxReceiptsPerBatch     = 1000
	maxRecordRefsPerReceipt = 10000
	maxAdvisoryBodyBytes    = 16 << 10
)

// outcomeSuccess is the response outcome whose records count as returned.
const outcomeSuccess = "success"

type receiptBatchJSON struct {
	Receipts []responseReceiptJSON `json:"receipts"`
}

type responseReceiptJSON struct {
	RequestRef     string    `json:"request_ref"`
	CredentialRef  string    `json:"credential_ref"`
	IntegrationRef string    `json:"integration_ref"`
	RegionRef      string    `json:"region_ref"`
	ObservedAt     time.Time `json:"observed_at"`
	Outcome        string    `json:"outcome"`
	// RecordRefs is null when the collector cannot list records.
	RecordRefs []string `json:"record_refs"`
	// RowCount is optional. It gives the row total when RecordRefs is null.
	RowCount *int `json:"row_count"`
}

func checkField(name, value string, required bool) error {
	switch {
	case value == "" && required:
		return fmt.Errorf("missing field %q", name)
	case len(value) > maxFieldBytes:
		return fmt.Errorf("field %q exceeds %d bytes", name, maxFieldBytes)
	case !utf8.ValidString(value):
		return fmt.Errorf("field %q is not valid UTF-8", name)
	}
	return nil
}

// checkPast rejects a zero time and a time further ahead of now than the
// allowed clock skew.
func checkPast(name string, t, now time.Time) error {
	if t.IsZero() {
		return fmt.Errorf("missing field %q", name)
	}
	if t.After(now.Add(maxClockSkew)) {
		return fmt.Errorf("field %q is more than %s ahead of the server clock", name, maxClockSkew)
	}
	return nil
}

func (rc responseReceiptJSON) validate(now time.Time) error {
	for _, f := range []struct{ name, value string }{
		{"request_ref", rc.RequestRef},
		{"credential_ref", rc.CredentialRef},
		{"integration_ref", rc.IntegrationRef},
		{"region_ref", rc.RegionRef},
		{"outcome", rc.Outcome},
	} {
		if err := checkField(f.name, f.value, true); err != nil {
			return err
		}
	}
	if err := checkPast("observed_at", rc.ObservedAt, now); err != nil {
		return err
	}
	if len(rc.RecordRefs) > maxRecordRefsPerReceipt {
		return fmt.Errorf("record_refs has %d entries, the limit is %d", len(rc.RecordRefs), maxRecordRefsPerReceipt)
	}
	for i, ref := range rc.RecordRefs {
		if err := checkField(fmt.Sprintf("record_refs[%d]", i), ref, true); err != nil {
			return err
		}
	}
	if rc.RowCount != nil {
		if *rc.RowCount < 0 {
			return errors.New(`field "row_count" must not be negative`)
		}
		if rc.RecordRefs != nil && *rc.RowCount != len(rc.RecordRefs) {
			return errors.New(`field "row_count" does not match the length of record_refs`)
		}
	}
	return nil
}

func (s *service) handleReceipts(w http.ResponseWriter, r *http.Request, source string) {
	now := s.clock.Now()
	var batch receiptBatchJSON
	if e := decodeBody(r, &batch); e != nil {
		s.rejectIngest(w, r, source, e.Status, e.Code, e.Reason)
		return
	}
	if len(batch.Receipts) == 0 {
		s.rejectIngest(w, r, source, http.StatusUnprocessableEntity, codeInvalidReceipt, "receipts must not be empty")
		return
	}
	if len(batch.Receipts) > maxReceiptsPerBatch {
		s.rejectIngest(w, r, source, http.StatusRequestEntityTooLarge, codeBodyTooLarge,
			fmt.Sprintf("batch has %d receipts, the limit is %d", len(batch.Receipts), maxReceiptsPerBatch))
		return
	}
	for i, rc := range batch.Receipts {
		if err := rc.validate(now); err != nil {
			s.rejectIngest(w, r, source, http.StatusUnprocessableEntity, codeInvalidReceipt, fmt.Sprintf("receipts[%d]: %v", i, err))
			return
		}
	}

	accepted, duplicates := 0, 0
	err := s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		insReceipt, err := tx.PrepareContext(r.Context(), `INSERT INTO response_receipts
			(source, request_ref, credential_ref, integration_ref, region_ref, observed_at, outcome, records_listed, row_count, received_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (source, request_ref) DO NOTHING`)
		if err != nil {
			return err
		}
		defer insReceipt.Close()
		insRecord, err := tx.PrepareContext(r.Context(), `INSERT INTO response_records (receipt_id, record_ref) VALUES (?, ?)`)
		if err != nil {
			return err
		}
		defer insRecord.Close()

		for _, rc := range batch.Receipts {
			listed := rc.RecordRefs != nil
			var rowCount sql.NullInt64
			if listed {
				rowCount = sql.NullInt64{Int64: int64(len(rc.RecordRefs)), Valid: true}
			} else if rc.RowCount != nil {
				rowCount = sql.NullInt64{Int64: int64(*rc.RowCount), Valid: true}
			}
			res, err := insReceipt.ExecContext(r.Context(), source, rc.RequestRef, rc.CredentialRef, rc.IntegrationRef,
				rc.RegionRef, dbTime(rc.ObservedAt), rc.Outcome, listed, rowCount, dbTime(now))
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil {
				return err
			} else if n == 0 {
				duplicates++
				continue
			}
			id, err := res.LastInsertId()
			if err != nil {
				return err
			}
			for _, ref := range rc.RecordRefs {
				if _, err := insRecord.ExecContext(r.Context(), id, ref); err != nil {
					return err
				}
			}
			accepted++
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At:     now,
			Action: actionIngestReceipts,
			Actor:  source,
			Status: "accepted",
			Detail: map[string]any{"received": len(batch.Receipts), "accepted": accepted, "duplicates": duplicates},
		})
	})
	if err != nil {
		s.log.Error("store response receipts", "source", source, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	s.log.Info("response receipts stored", "source", source, "accepted", accepted, "duplicates", duplicates)
	writeJSON(w, http.StatusOK, map[string]int{"accepted": accepted, "duplicates": duplicates})
}

// Ingest rejection codes. Rejections reach the audit table only as refusal
// summaries.
const (
	codeInvalidReceipt       = "invalid_receipt"
	codeBadSignature         = "bad_signature"
	codeCoverageAfterSigning = "coverage_after_signing"
	codeFutureTime           = "future_time"
	codeReceiptConflict      = "receipt_conflict"
	codeInvalidCaseID        = "invalid_case_id"
	codeInvalidSignal        = "invalid_signal"
	codeCaseConflict         = "case_conflict"
	codeSignalConflict       = "signal_conflict"
	codeInvalidAdvisory      = "invalid_advisory"
	codeStorageUnavailable   = "storage_unavailable"
)

// formatDSSE is a DSSE envelope, as job_receipts.format records it. Its
// signature covers the PAE of the canonical encoding. A row can also hold
// receipt_json, for a receipt that arrived before envelopes.
const formatDSSE = "dsse"

// verifyJobReceipt decodes the DSSE envelope of a job receipt and verifies
// it. It returns the receipt and the signature that verified.
func (s *service) verifyJobReceipt(body []byte) (receipt.Receipt, string, *requestError) {
	// DSSE requires consumers to ignore unknown envelope fields. The
	// payload, which the signature covers, is still decoded strictly.
	var env receipt.Envelope
	if e := decodeJSON(body, &env, false); e != nil {
		return receipt.Receipt{}, "", e
	}
	if err := checkEnvelopeKeys(body); err != nil {
		return receipt.Receipt{}, "", badRequest(http.StatusUnprocessableEntity, "%v", err)
	}
	r, sig, err := receipt.VerifyEnvelope(s.schedulerKey, env)
	if err != nil {
		code := codeInvalidReceipt
		switch {
		case errors.Is(err, receipt.ErrBadSignature):
			code = codeBadSignature
		case errors.Is(err, receipt.ErrCoverageAfterSigning):
			code = codeCoverageAfterSigning
		}
		return receipt.Receipt{}, "", &requestError{Status: http.StatusUnprocessableEntity, Code: code, Reason: err.Error()}
	}
	return r, sig, nil
}

// checkEnvelopeKeys rejects an envelope that repeats payload, payloadType or
// signatures, or spells one in another letter case. encoding/json takes the
// last of such keys, and a parser that takes the first would read another
// envelope. body must be one valid JSON object.
func checkEnvelopeKeys(body []byte) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	if _, err := dec.Token(); err != nil {
		return err
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := tok.(string)
		if err := dec.Decode(&json.RawMessage{}); err != nil {
			return err
		}
		for _, name := range []string{"payload", "payloadType", "signatures"} {
			// strings.EqualFold folds the way encoding/json matches keys.
			switch {
			case !strings.EqualFold(key, name):
			case key != name:
				return fmt.Errorf("envelope has a key that differs from %q only in letter case", name)
			case seen[name]:
				return fmt.Errorf("envelope repeats the key %q", name)
			default:
				seen[name] = true
			}
		}
	}
	return nil
}

func (s *service) handleJobReceipt(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	body, e := readBody(r)
	if e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	rc, sig, e := s.verifyJobReceipt(body)
	if e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	// Verification has checked coverage_through <= signed_at, so this bounds
	// both.
	if err := checkPast("signed_at", rc.SignedAt, now); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeFutureTime, err.Error())
		return
	}
	canonical, err := rc.Canonical()
	if err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidReceipt, err.Error())
		return
	}

	outcome := ""
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		var stored []byte
		err := tx.QueryRowContext(r.Context(), `SELECT canonical FROM job_receipts WHERE job_id = ?`, rc.JobID).Scan(&stored)
		switch {
		case err == nil && bytes.Equal(stored, canonical):
			outcome = "duplicate"
		case err == nil:
			outcome = codeReceiptConflict
			return nil
		case !errors.Is(err, sql.ErrNoRows):
			return err
		default:
			outcome = "accepted"
			res, err := tx.ExecContext(r.Context(), `INSERT INTO job_receipts
				(job_id, job_kind, approved_by, credential_ref, dataset_scope, window_start, window_end,
				 coverage_through, signed_at, canonical, signature, format, received_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				rc.JobID, rc.JobKind, rc.ApprovedBy, rc.CredentialRef, rc.DatasetScope,
				dbTime(rc.WindowStart), dbTime(rc.WindowEnd), dbTime(rc.CoverageThrough), dbTime(rc.SignedAt),
				canonical, sig, formatDSSE, dbTime(now))
			if err != nil {
				return err
			}
			id, err := res.LastInsertId()
			if err != nil {
				return err
			}
			ins, err := tx.PrepareContext(r.Context(), `INSERT OR IGNORE INTO job_receipt_requests (job_receipt_id, request_ref) VALUES (?, ?)`)
			if err != nil {
				return err
			}
			defer ins.Close()
			for _, ref := range rc.RequestRefs {
				if _, err := ins.ExecContext(r.Context(), id, ref); err != nil {
					return err
				}
			}
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestJobReceipt, Actor: caller, Status: outcome,
			Detail: map[string]any{"job_id": rc.JobID, "job_kind": rc.JobKind, "request_refs": len(rc.RequestRefs), "format": formatDSSE},
		})
	})
	if err != nil {
		s.log.Error("store scheduler receipt", "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	if outcome == codeReceiptConflict {
		s.rejectIngest(w, r, caller, http.StatusConflict, codeReceiptConflict, "a different receipt with this job_id is already stored")
		return
	}
	s.log.Info("scheduler receipt stored", "job_kind", rc.JobKind, "format", formatDSSE, "outcome", outcome)
	writeJSON(w, http.StatusOK, map[string]string{"status": outcome})
}

type signalJSON struct {
	Code             string    `json:"code"`
	Service          string    `json:"service"`
	Environment      string    `json:"environment"`
	IntegrationRef   string    `json:"integration_ref"`
	CredentialRef    string    `json:"credential_ref"`
	WindowStart      time.Time `json:"window_start"`
	WindowEnd        time.Time `json:"window_end"`
	ObservedRequests int       `json:"observed_requests"`
	ExpectedRequests int       `json:"expected_requests"`
	RegionsObserved  int       `json:"regions_observed"`
	RegionsExpected  int       `json:"regions_expected"`
	// RequestRef and Operation name the one request that the signal is
	// about. Operation alone names the operation of a baseline break. Both
	// are optional and private: no strict projection holds them.
	RequestRef string `json:"request_ref"`
	Operation  string `json:"operation"`
	// Rule is what opened a watch case, when it was not one successful
	// request.
	Rule requestset.Trigger `json:"rule"`
}

// signalSubject is the request that a signal is about.
type signalSubject struct {
	RequestRef string `json:"request_ref"`
	Operation  string `json:"operation"`
}

// signalStrict is the investigator's view of a case signal.
type signalStrict struct {
	Code             string    `json:"code"`
	Service          string    `json:"service"`
	Environment      string    `json:"environment"`
	IntegrationRef   string    `json:"integration_ref"`
	CredentialRef    string    `json:"credential_ref"`
	WindowStart      time.Time `json:"window_start"`
	WindowEnd        time.Time `json:"window_end"`
	ObservedRequests int       `json:"observed_requests"`
	ExpectedRequests int       `json:"expected_requests"`
	RegionsObserved  int       `json:"regions_observed"`
	RegionsExpected  int       `json:"regions_expected"`

	Rule requestset.Trigger `json:"rule,omitzero"`
}

type signalOperator struct {
	Signal  json.RawMessage `json:"signal"`
	Subject *signalSubject  `json:"subject,omitempty"`
	// Operation is the operation of a signal that names no request.
	Operation  string    `json:"operation,omitempty"`
	ReceivedAt time.Time `json:"received_at"`
}

// signalSignInFailures is the code of a baseline break in failed sign-ins.
// Failed sign-ins name no credential, so its signal names none.
const signalSignInFailures = "baseline_sign_in_failures"

// signalWatchMatch is the code of a match of an operator's watch. Its
// credential_ref is the watched caller, or "" when the watch matches any
// caller.
const signalWatchMatch = "watch_match"

// signalQuestion is the code of a person's question about a case. Each
// question is a case of its own here, so it gets a fresh copy of requests
// and leaves the evidence of the case that it is about unchanged. Its window
// is the time of the alert, and its credential_ref the caller.
const signalQuestion = "case_question"

const maxQuestionWindow = 2 * time.Hour

// fromRequestSet reports a signal whose case answers from a copy of requests.
func fromRequestSet(code string) bool { return code == signalWatchMatch || code == signalQuestion }

func (sg signalJSON) validate(now time.Time) error {
	signIn, watch := sg.Code == signalSignInFailures, fromRequestSet(sg.Code)
	for _, f := range []struct {
		name, value string
		required    bool
	}{
		{"code", sg.Code, true},
		{"service", sg.Service, true},
		{"environment", sg.Environment, true},
		{"integration_ref", sg.IntegrationRef, !signIn && !watch},
		{"credential_ref", sg.CredentialRef, !signIn && !watch},
	} {
		if err := checkField(f.name, f.value, f.required); err != nil {
			return err
		}
	}
	if err := errors.Join(checkField("request_ref", sg.RequestRef, false), checkField("operation", sg.Operation, false)); err != nil {
		return err
	}
	switch {
	case signIn && (sg.CredentialRef != "" || sg.IntegrationRef != ""):
		return fmt.Errorf("a %s signal names no credential_ref and no integration_ref", signalSignInFailures)
	case signIn && sg.Operation == "":
		return fmt.Errorf("a %s signal needs operation", signalSignInFailures)
	case signIn && sg.RequestRef != "":
		return fmt.Errorf("a %s signal names no request_ref", signalSignInFailures)
	case watch && sg.IntegrationRef != "":
		return fmt.Errorf("a %s signal names no integration_ref", signalWatchMatch)
	case watch && sg.Operation == "":
		return fmt.Errorf("a %s signal needs operation", signalWatchMatch)
	case watch && sg.RequestRef != "":
		return fmt.Errorf("a %s signal names no request_ref", signalWatchMatch)
	case watch && (sg.ObservedRequests < 1 || sg.ExpectedRequests != 0 || sg.RegionsObserved != 0 || sg.RegionsExpected != 0):
		return fmt.Errorf("a %s signal counts at least one observed request and nothing else", signalWatchMatch)
	case sg.Code == signalQuestion:
		if sg.CredentialRef == "" || sg.Rule != (requestset.Trigger{}) || !sg.WindowEnd.After(sg.WindowStart) ||
			sg.WindowEnd.Sub(sg.WindowStart) > maxQuestionWindow {
			return fmt.Errorf("a %s signal needs credential_ref and a window of at most %s, and names no rule", signalQuestion, maxQuestionWindow)
		}
	case watch && (!sg.WindowStart.Equal(sg.WindowStart.Truncate(time.Minute)) || sg.WindowEnd.Sub(sg.WindowStart) != time.Minute):
		return fmt.Errorf("the window of a %s signal is one full minute", signalWatchMatch)
	case !watch && sg.Rule != (requestset.Trigger{}):
		return fmt.Errorf("only a %s signal names a rule", signalWatchMatch)
	case sg.Rule.Check() != nil:
		return fmt.Errorf("rule: %w", sg.Rule.Check())
	case sg.RequestRef != "" && sg.Operation == "":
		return errors.New("request_ref needs operation")
	}
	if sg.WindowStart.IsZero() {
		return errors.New(`missing field "window_start"`)
	}
	if err := checkPast("window_end", sg.WindowEnd, now); err != nil {
		return err
	}
	if !sg.WindowEnd.After(sg.WindowStart) {
		return errors.New("window_end must be after window_start")
	}
	if sg.ObservedRequests < 0 || sg.ExpectedRequests < 0 || sg.RegionsObserved < 0 || sg.RegionsExpected < 0 {
		return errors.New("counts must not be negative")
	}
	return nil
}

var (
	errCaseConflict   = errors.New("case conflict")
	errSignalConflict = errors.New("signal conflict")
	errWatchCase      = errors.New("a watch case has one signal")
)

func (s *service) handleSignal(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	caseID := r.PathValue("case_id")
	if !caseIDPattern.MatchString(caseID) {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidCaseID, "case_id must be 1 to 64 letters, digits, '-' or '_'")
		return
	}
	var sg signalJSON
	if e := decodeBody(r, &sg); e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	if err := sg.validate(now); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidSignal, err.Error())
		return
	}
	if _, ok := s.cfg.credential(sg.CredentialRef); !ok && sg.Code != signalSignInFailures && !fromRequestSet(sg.Code) {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeCredentialNotConfig, "credential_ref is not configured on the evidence service")
		return
	}

	strictJSON, err := json.Marshal(signalStrict{
		Code:             sg.Code,
		Service:          sg.Service,
		Environment:      sg.Environment,
		IntegrationRef:   sg.IntegrationRef,
		CredentialRef:    sg.CredentialRef,
		WindowStart:      sg.WindowStart.UTC(),
		WindowEnd:        sg.WindowEnd.UTC(),
		ObservedRequests: sg.ObservedRequests,
		ExpectedRequests: sg.ExpectedRequests,
		RegionsObserved:  sg.RegionsObserved,
		RegionsExpected:  sg.RegionsExpected,
		Rule:             sg.Rule,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode signal")
		return
	}
	op := signalOperator{Signal: strictJSON, ReceivedAt: now}
	if sg.RequestRef != "" {
		op.Subject = &signalSubject{RequestRef: sg.RequestRef, Operation: sg.Operation}
	} else {
		op.Operation = sg.Operation
	}
	operatorJSON, err := json.Marshal(op)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode signal")
		return
	}

	var seq int
	duplicate := false
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		var stored string
		var subject signalSubject
		err := tx.QueryRowContext(r.Context(), `SELECT seq, payload, request_ref, operation FROM signals
			WHERE case_id = ? AND window_start = ? AND window_end = ?`,
			caseID, dbTime(sg.WindowStart), dbTime(sg.WindowEnd)).Scan(&seq, &stored, &subject.RequestRef, &subject.Operation)
		switch {
		case err == nil && stored == string(strictJSON) && subject == (signalSubject{sg.RequestRef, sg.Operation}):
			duplicate = true
		case err == nil:
			return errSignalConflict
		case !errors.Is(err, sql.ErrNoRows):
			return err
		default:
			if err := ensureCase(r.Context(), tx, caseID, sg, now); err != nil {
				return err
			}
			if err := checkOneWatchSignal(r.Context(), tx, caseID, sg.Code); err != nil {
				return err
			}
			if seq, err = nextSeq(r.Context(), tx, caseID); err != nil {
				return err
			}
			if err := insertEvidence(r.Context(), tx, evidenceRow{
				CaseID: caseID, Seq: seq, Kind: kindSignal, Status: statusOK, Coverage: coverageComplete,
				Request: json.RawMessage(`{}`), Strict: strictJSON, Operator: operatorJSON, CollectedAt: now,
			}); err != nil {
				return err
			}
			if _, err := tx.ExecContext(r.Context(), `INSERT INTO signals (case_id, window_start, window_end, seq, payload, request_ref, operation)
				VALUES (?, ?, ?, ?, ?, ?, ?)`,
				caseID, dbTime(sg.WindowStart), dbTime(sg.WindowEnd), seq, string(strictJSON), sg.RequestRef, sg.Operation); err != nil {
				return err
			}
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestSignal, Actor: caller, CaseID: caseID, Status: statusOK,
			EvidenceID: evidenceID(seq), Detail: map[string]any{"code": sg.Code, "duplicate": duplicate},
		})
	})
	switch {
	case errors.Is(err, errCaseConflict):
		s.rejectIngest(w, r, caller, http.StatusConflict, codeCaseConflict,
			"the case already has a signal for a different service, environment, integration or credential")
		return
	case errors.Is(err, errSignalConflict):
		s.rejectIngest(w, r, caller, http.StatusConflict, codeSignalConflict,
			"the case already has a different signal for this window")
		return
	case errors.Is(err, errWatchCase):
		s.rejectIngest(w, r, caller, http.StatusConflict, codeSignalConflict,
			"a case that a watch opened has one signal and no other")
		return
	case err != nil:
		s.log.Error("store signal", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	s.log.Info("signal stored", "case_id", caseID, "evidence_id", evidenceID(seq), "duplicate", duplicate)
	writeJSON(w, http.StatusOK, map[string]string{"evidence_id": evidenceID(seq)})
}

// ensureCase records the case scope on its first signal. A later signal for
// another scope returns errCaseConflict.
func ensureCase(ctx context.Context, tx *sql.Tx, caseID string, sg signalJSON, now time.Time) error {
	var cs caseScope
	err := tx.QueryRowContext(ctx, `SELECT service, environment, integration_ref, credential_ref FROM cases WHERE case_id = ?`, caseID).
		Scan(&cs.Service, &cs.Environment, &cs.IntegrationRef, &cs.CredentialRef)
	switch {
	case err == nil:
		if cs.Service != sg.Service || cs.Environment != sg.Environment ||
			cs.IntegrationRef != sg.IntegrationRef || cs.CredentialRef != sg.CredentialRef {
			return errCaseConflict
		}
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO cases (case_id, service, environment, integration_ref, credential_ref, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, caseID, sg.Service, sg.Environment, sg.IntegrationRef, sg.CredentialRef, dbTime(now))
	return err
}

// checkOneWatchSignal keeps a watch case to its one signal. A second signal
// could make it a case of another kind, or leave its request copy without
// one minute to belong to.
func checkOneWatchSignal(ctx context.Context, tx *sql.Tx, caseID, code string) error {
	var signals, watches int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(CASE WHEN json_extract(payload, '$.code') IN (?, ?) THEN 1 END)
		FROM signals WHERE case_id = ?`, signalWatchMatch, signalQuestion, caseID).Scan(&signals, &watches); err != nil {
		return err
	}
	if watches > 0 || (signals > 0 && fromRequestSet(code)) {
		return errWatchCase
	}
	return nil
}

type advisoryJSON struct {
	AdvisoryRef     string    `json:"advisory_ref"`
	Provider        string    `json:"provider"`
	Product         string    `json:"product"`
	IntegrationRefs []string  `json:"integration_refs"`
	WindowStart     time.Time `json:"window_start"`
	WindowEnd       time.Time `json:"window_end"`
	IssuedAt        time.Time `json:"issued_at"`
	Title           string    `json:"title"`
	Body            string    `json:"body"`
}

func (a advisoryJSON) validate(now time.Time) error {
	for _, f := range []struct{ name, value string }{
		{"advisory_ref", a.AdvisoryRef},
		{"provider", a.Provider},
		{"product", a.Product},
		{"title", a.Title},
	} {
		if err := checkField(f.name, f.value, true); err != nil {
			return err
		}
	}
	switch {
	case a.Body == "":
		return errors.New(`missing field "body"`)
	case len(a.Body) > maxAdvisoryBodyBytes:
		return fmt.Errorf(`field "body" exceeds %d bytes`, maxAdvisoryBodyBytes)
	case !utf8.ValidString(a.Body):
		return errors.New(`field "body" is not valid UTF-8`)
	}
	if len(a.IntegrationRefs) == 0 {
		return errors.New("integration_refs must not be empty")
	}
	for i, ref := range a.IntegrationRefs {
		if err := checkField(fmt.Sprintf("integration_refs[%d]", i), ref, true); err != nil {
			return err
		}
	}
	if a.WindowStart.IsZero() || a.WindowEnd.IsZero() {
		return errors.New("window_start and window_end are required")
	}
	if !a.WindowEnd.After(a.WindowStart) {
		return errors.New("window_end must be after window_start")
	}
	return checkPast("issued_at", a.IssuedAt, now)
}

func (s *service) handleAdvisory(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	var a advisoryJSON
	if e := decodeBody(r, &a); e != nil {
		s.rejectIngest(w, r, caller, e.Status, e.Code, e.Reason)
		return
	}
	if err := a.validate(now); err != nil {
		s.rejectIngest(w, r, caller, http.StatusUnprocessableEntity, codeInvalidAdvisory, err.Error())
		return
	}
	refs, err := json.Marshal(a.IntegrationRefs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode advisory")
		return
	}

	// The demo reloads an advisory with new times before each run, so a
	// repeated advisory_ref replaces the stored one. Evidence rows keep the
	// values they saw.
	replaced := false
	err = s.store.inWrite(r.Context(), func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM advisories WHERE advisory_ref = ?`, a.AdvisoryRef).Scan(&n); err != nil {
			return err
		}
		replaced = n > 0
		if _, err := tx.ExecContext(r.Context(), `INSERT INTO advisories
			(advisory_ref, provider, product, integration_refs, window_start, window_end, issued_at, title, body, loaded_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (advisory_ref) DO UPDATE SET
				provider = excluded.provider, product = excluded.product, integration_refs = excluded.integration_refs,
				window_start = excluded.window_start, window_end = excluded.window_end, issued_at = excluded.issued_at,
				title = excluded.title, body = excluded.body, loaded_at = excluded.loaded_at`,
			a.AdvisoryRef, a.Provider, a.Product, string(refs), dbTime(a.WindowStart), dbTime(a.WindowEnd),
			dbTime(a.IssuedAt), a.Title, a.Body, dbTime(now)); err != nil {
			return err
		}
		return insertAudit(r.Context(), tx, auditEntry{
			At: now, Action: actionIngestAdvisory, Actor: caller, Status: "accepted",
			Detail: map[string]any{"advisory_ref": a.AdvisoryRef, "replaced": replaced},
		})
	})
	if err != nil {
		s.log.Error("store advisory", "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	s.log.Info("advisory stored", "replaced", replaced)
	status := "accepted"
	if replaced {
		status = "replaced"
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": status})
}
