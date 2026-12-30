package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// Audit actions.
const (
	actionIngestReceipts       = "ingest_receipts"
	actionIngestSessions       = "ingest_sessions"
	actionIngestJobReceipt     = "ingest_job_receipt"
	actionIngestSignal         = "ingest_signal"
	actionIngestAdvisory       = "ingest_advisory"
	actionIngestGatewayRecords = "ingest_gateway_records"
	actionIngestJobRecord      = "ingest_job_record"
	actionIngestChangeRecord   = "ingest_change_record"
	actionIngestRequestSet     = "ingest_request_set"
	actionToolCall             = "tool_call"
	actionOperatorRead         = "operator_read"
	actionOperatorReadBatch    = "operator_read_list"
	// actionRefusalSummary counts refused requests for one route and code.
	actionRefusalSummary = "refusal_summary"
)

// auditEntry is one append-only audit row. Detail must never hold a token, a
// grant, a record ref or a request body.
type auditEntry struct {
	At            time.Time
	Action        string
	Actor         string
	CaseID        string
	Tool          string
	Role          string
	Status        string
	EvidenceID    string
	Fields        []string
	ResponseBytes int
	GrantJTI      string
	Detail        map[string]any
}

func insertAudit(ctx context.Context, tx *sql.Tx, e auditEntry) error {
	fields := e.Fields
	if fields == nil {
		fields = []string{}
	}
	fieldsJSON, err := json.Marshal(fields)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	detail := e.Detail
	if detail == nil {
		detail = map[string]any{}
	}
	detailJSON, err := json.Marshal(detail)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO audit
		(at, action, actor, case_id, tool, role, status, evidence_id, fields, response_bytes, grant_jti, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		dbTime(e.At), e.Action, e.Actor, e.CaseID, e.Tool, e.Role, e.Status, e.EvidenceID,
		string(fieldsJSON), e.ResponseBytes, e.GrantJTI, string(detailJSON))
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

// audit writes one entry in its own transaction. It is for decisions that
// write nothing else.
func (s *service) audit(ctx context.Context, e auditEntry) error {
	return s.store.inWrite(ctx, func(tx *sql.Tx) error { return insertAudit(ctx, tx, e) })
}
