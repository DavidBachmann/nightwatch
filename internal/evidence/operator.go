package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Evidence row kinds.
const (
	kindSignal = "signal"
	kindTool   = "tool"
)

type evidenceRow struct {
	CaseID      string
	Seq         int
	Kind        string
	Tool        string
	Status      string
	Coverage    string
	Truncated   bool
	ErrorCode   string
	Gaps        []gap
	Request     json.RawMessage
	Strict      json.RawMessage
	Operator    json.RawMessage
	GrantJTI    string
	CollectedAt time.Time
	Origin      *callOrigin
}

func evidenceID(seq int) string { return "E" + strconv.Itoa(seq) }

func parseEvidenceID(id string) (int, bool) {
	digits, found := strings.CutPrefix(id, "E")
	if !found || digits == "" || digits[0] == '0' || len(digits) > 9 {
		return 0, false
	}
	n, err := strconv.Atoi(digits)
	return n, err == nil && n > 0
}

// nextSeq returns the next evidence number for a case. It must run in the
// write transaction that inserts the row.
func nextSeq(ctx context.Context, tx *sql.Tx, caseID string) (int, error) {
	var seq int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) + 1 FROM evidence WHERE case_id = ?`, caseID).Scan(&seq); err != nil {
		return 0, fmt.Errorf("next evidence id: %w", err)
	}
	return seq, nil
}

func insertEvidence(ctx context.Context, tx *sql.Tx, e evidenceRow) error {
	gaps := e.Gaps
	if gaps == nil {
		gaps = []gap{}
	}
	gapsJSON, err := json.Marshal(gaps)
	if err != nil {
		return fmt.Errorf("insert evidence: %w", err)
	}
	origin, err := originColumn(e.Origin)
	if err != nil {
		return fmt.Errorf("insert evidence: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO evidence
		(case_id, seq, kind, tool, status, coverage, truncated, error_code, gaps, request, strict, operator, grant_jti, collected_at, origin)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.CaseID, e.Seq, e.Kind, e.Tool, e.Status, e.Coverage, e.Truncated, e.ErrorCode, string(gapsJSON),
		string(e.Request), string(e.Strict), string(e.Operator), e.GrantJTI, dbTime(e.CollectedAt), origin)
	if err != nil {
		return fmt.Errorf("insert evidence: %w", err)
	}
	return nil
}

// caseScope is what a case is about. It comes from the case's first signal,
// never from tool args.
type caseScope struct {
	CaseID         string
	Service        string
	Environment    string
	IntegrationRef string
	CredentialRef  string
	// Watch reports a case that a watch or a question opened. It answers from
	// its copy of requests, and may name no credential.
	Watch bool
}

func (s *service) loadCase(ctx context.Context, caseID string) (caseScope, bool, error) {
	cs := caseScope{CaseID: caseID}
	err := s.store.read.QueryRowContext(ctx, `SELECT service, environment, integration_ref, credential_ref,
		EXISTS (SELECT 1 FROM signals s WHERE s.case_id = c.case_id AND json_extract(s.payload, '$.code') IN (?, ?))
		FROM cases c WHERE case_id = ?`, signalWatchMatch, signalQuestion, caseID).
		Scan(&cs.Service, &cs.Environment, &cs.IntegrationRef, &cs.CredentialRef, &cs.Watch)
	if errors.Is(err, sql.ErrNoRows) {
		return caseScope{}, false, nil
	}
	if err != nil {
		return caseScope{}, false, fmt.Errorf("load case: %w", err)
	}
	return cs, true, nil
}

// operatorEvidence is one evidence row as the detector sees it: the strict
// projection the investigator got and the operator projection beside it.
// Origin is nil for a row without one.
type operatorEvidence struct {
	CaseID      string          `json:"case_id"`
	EvidenceID  string          `json:"evidence_id"`
	Kind        string          `json:"kind"`
	Tool        string          `json:"tool"`
	Status      string          `json:"status"`
	Coverage    string          `json:"coverage"`
	Truncated   bool            `json:"truncated"`
	ErrorCode   string          `json:"error_code"`
	Gaps        json.RawMessage `json:"gaps"`
	CollectedAt time.Time       `json:"collected_at"`
	GrantJTI    string          `json:"grant_jti"`
	Origin      *callOrigin     `json:"origin,omitempty"`
	Request     json.RawMessage `json:"request"`
	Strict      json.RawMessage `json:"strict"`
	Operator    json.RawMessage `json:"operator"`
}

const evidenceColumns = `case_id, seq, kind, tool, status, coverage, truncated, error_code, gaps, collected_at, grant_jti, origin, request, strict, operator`

func scanEvidence(row interface{ Scan(...any) error }) (operatorEvidence, error) {
	var e operatorEvidence
	var seq int
	var collected, gaps, request, strict, operator string
	var origin sql.NullString
	if err := row.Scan(&e.CaseID, &seq, &e.Kind, &e.Tool, &e.Status, &e.Coverage, &e.Truncated, &e.ErrorCode,
		&gaps, &collected, &e.GrantJTI, &origin, &request, &strict, &operator); err != nil {
		return operatorEvidence{}, err
	}
	t, err := parseDBTime(collected)
	if err != nil {
		return operatorEvidence{}, err
	}
	if e.Origin, err = parseOrigin(origin); err != nil {
		return operatorEvidence{}, err
	}
	e.EvidenceID = evidenceID(seq)
	e.CollectedAt = t
	e.Gaps, e.Request, e.Strict, e.Operator = json.RawMessage(gaps), json.RawMessage(request), json.RawMessage(strict), json.RawMessage(operator)
	return e, nil
}

func (s *service) handleEvidenceList(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	caseID := r.PathValue("case_id")
	if !caseIDPattern.MatchString(caseID) {
		writeError(w, http.StatusNotFound, "not_found", "no such case")
		return
	}
	list := []operatorEvidence{}
	err := s.store.inRead(r.Context(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(r.Context(), `SELECT `+evidenceColumns+` FROM evidence WHERE case_id = ? ORDER BY seq`, caseID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			e, err := scanEvidence(rows)
			if err != nil {
				return err
			}
			list = append(list, e)
		}
		return rows.Err()
	})
	if err != nil {
		s.log.Error("read evidence list", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	body, err := json.Marshal(struct {
		CaseID   string             `json:"case_id"`
		Evidence []operatorEvidence `json:"evidence"`
	}{caseID, list})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode response")
		return
	}
	s.auditedOperatorRead(w, r, now, caller, auditEntry{
		Action: actionOperatorReadBatch, CaseID: caseID, Detail: map[string]any{"rows": len(list)},
	}, body)
}

func (s *service) handleEvidenceGet(w http.ResponseWriter, r *http.Request, caller string) {
	now := s.clock.Now()
	caseID := r.PathValue("case_id")
	seq, valid := parseEvidenceID(r.PathValue("evidence_id"))
	if !caseIDPattern.MatchString(caseID) || !valid {
		writeError(w, http.StatusNotFound, "not_found", "no such evidence")
		return
	}
	var e operatorEvidence
	err := s.store.inRead(r.Context(), func(tx *sql.Tx) error {
		var err error
		e, err = scanEvidence(tx.QueryRowContext(r.Context(), `SELECT `+evidenceColumns+` FROM evidence WHERE case_id = ? AND seq = ?`, caseID, seq))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found", "no such evidence")
		return
	}
	if err != nil {
		s.log.Error("read evidence", "case_id", caseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	body, err := json.Marshal(e)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal", "encode response")
		return
	}
	s.auditedOperatorRead(w, r, now, caller, auditEntry{
		Action: actionOperatorRead, CaseID: caseID, EvidenceID: e.EvidenceID, Tool: e.Tool,
	}, body)
}

// auditedOperatorRead writes the audit row and then the body. Operator data
// leaves only after its read is on record.
func (s *service) auditedOperatorRead(w http.ResponseWriter, r *http.Request, now time.Time, caller string, entry auditEntry, body []byte) {
	entry.At, entry.Actor, entry.Role, entry.Status, entry.ResponseBytes = now, caller, "operator", statusOK, len(body)
	if err := s.audit(r.Context(), entry); err != nil {
		s.log.Error("audit operator read", "case_id", entry.CaseID, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	writeBody(w, http.StatusOK, body)
}
