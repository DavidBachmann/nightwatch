package evidence

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// toolWithOrigin posts a tool call whose body carries origin as given.
func (h *harness) toolWithOrigin(token, caseID, tool string, args any, origin any) toolResponse {
	h.t.Helper()
	status, body := h.do("POST", "/v1/tools/"+tool, token, map[string]any{"case_id": caseID, "args": args, "origin": origin})
	var out toolResponse
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatalf("tool %s: decode %q: %v", tool, body, err)
	}
	out.HTTPStatus, out.Raw = status, body
	return out
}

// evidenceRows reads every row of a case in the operator projection.
func (h *harness) evidenceRows(caseID string) []operatorEvidence {
	h.t.Helper()
	status, body := h.do("GET", "/v1/cases/"+caseID+"/evidence", testWatchmanToken, nil)
	if status != http.StatusOK {
		h.t.Fatalf("GET evidence = %d %s", status, body)
	}
	var out struct {
		Evidence []operatorEvidence `json:"evidence"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		h.t.Fatal(err)
	}
	return out.Evidence
}

func TestToolCallKeepsItsOrigin(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))

	sent := callOrigin{Turn: 2, Initiator: initiatorModel, Need: needOptional, Prompt: "expert.v6"}
	res := h.toolWithOrigin(token, "NW-42", "compare_activity", windowArgs(minuteWindow(demoMinute)), sent)
	if res.Status != statusOK || res.EvidenceID != "E2" {
		t.Fatalf("call with an origin = %s", res.Raw)
	}
	// The strict envelope is what the model sees.
	if bytes.Contains(res.Raw, []byte("origin")) || bytes.Contains(res.Raw, []byte("expert.v6")) {
		t.Errorf("the strict envelope holds the origin: %s", res.Raw)
	}
	if res := h.tool(token, "NW-42", "match_jobs", windowArgs(minuteWindow(demoMinute))); res.Status != statusOK {
		t.Fatalf("call without an origin = %s", res.Raw)
	}

	rows := h.evidenceRows("NW-42")
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	if rows[0].Origin != nil || rows[2].Origin != nil {
		t.Errorf("origins of the signal and of the call without one = %+v, %+v; want nil", rows[0].Origin, rows[2].Origin)
	}
	if rows[1].Origin == nil || *rows[1].Origin != sent {
		t.Errorf("stored origin = %+v, want %+v", rows[1].Origin, sent)
	}
	if bytes.Contains(rows[1].Strict, []byte("origin")) {
		t.Errorf("the strict projection of the row holds the origin: %s", rows[1].Strict)
	}

	status, body := h.do("GET", "/v1/cases/NW-42/evidence/E2", testWatchmanToken, nil)
	var one operatorEvidence
	if status != http.StatusOK || json.Unmarshal(body, &one) != nil || one.Origin == nil || *one.Origin != sent {
		t.Errorf("single read = %d %s", status, body)
	}
	_, body = h.do("GET", "/v1/cases/NW-42/evidence/E3", testWatchmanToken, nil)
	if bytes.Contains(body, []byte(`"origin"`)) {
		t.Errorf("a row without an origin names one: %s", body)
	}
}

func TestBadOriginIsRefused(t *testing.T) {
	h := newHarness(t)
	h.clock.Set(demoMinute.Add(5 * time.Minute))
	h.postSignal("NW-42", demoSignal(demoMinute))
	token := h.grant("NW-42", minuteWindow(demoMinute))
	args := windowArgs(minuteWindow(demoMinute))
	model := func(turn int, need string) map[string]any {
		return map[string]any{"turn": turn, "initiator": "model", "need": need, "prompt": "expert.v6"}
	}

	for _, tt := range []struct {
		name   string
		origin any
	}{
		{"negative turn", model(-1, "required")},
		{"turn over 16", model(17, "required")},
		{"turn not an integer", map[string]any{"turn": 1.5, "initiator": "model", "need": "required", "prompt": "expert.v6"}},
		{"unknown initiator", map[string]any{"turn": 1, "initiator": "operator", "need": "required", "prompt": "expert.v6"}},
		{"unknown need", model(1, "wanted")},
		{"empty need", model(1, "")},
		{"prompt without a version", map[string]any{"turn": 1, "initiator": "model", "need": "required", "prompt": "expert"}},
		{"prompt in capitals", map[string]any{"turn": 1, "initiator": "model", "need": "required", "prompt": "Expert.v6"}},
		{"prompt version of four digits", map[string]any{"turn": 1, "initiator": "model", "need": "required", "prompt": "expert.v1000"}},
		{"model call in turn 0", model(0, "required")},
		{"fallback call in a turn", map[string]any{"turn": 1, "initiator": "fallback", "need": "required", "prompt": "expert.v6"}},
		{"optional fallback call", map[string]any{"turn": 0, "initiator": "fallback", "need": "optional", "prompt": "expert.v6"}},
		{"unknown field", map[string]any{"turn": 1, "initiator": "model", "need": "required", "prompt": "expert.v6", "reason": "x"}},
		{"not an object", "model"},
	} {
		res := h.toolWithOrigin(token, "NW-42", "match_jobs", args, tt.origin)
		if res.HTTPStatus != http.StatusUnprocessableEntity || res.Status != statusInvalid || res.ErrorCode != codeInvalidBody ||
			res.EvidenceID != "" {
			t.Errorf("%s: %d %s, want 422 invalid_body without an evidence ID", tt.name, res.HTTPStatus, res.Raw)
		}
	}
	if rows := h.evidenceRows("NW-42"); len(rows) != 1 {
		t.Errorf("refused calls wrote %d rows besides the signal", len(rows)-1)
	}

	// The limits themselves pass, and so does a call without an origin.
	for _, origin := range []any{
		model(16, "prescribed"),
		map[string]any{"turn": 0, "initiator": "fallback", "need": "required", "prompt": "access.v4"},
		nil,
	} {
		if res := h.toolWithOrigin(token, "NW-42", "match_jobs", args, origin); res.Status != statusOK {
			t.Errorf("origin %v: %s", origin, res.Raw)
		}
	}
}

// An evidence database from before the origin column opens, and its rows
// read back without an origin.
func TestRowsFromBeforeTheOriginColumnHaveNone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for v, name := range []string{"0001_init.sql", "0002_job_receipt_format.sql", "0003_access_links.sql", "0004_change_records.sql"} {
		script, err := migrationFiles.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, string(script)); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations VALUES (?, ?)`, v+1, dbTime(demoMinute)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO evidence
		(case_id, seq, kind, tool, status, coverage, truncated, error_code, gaps, request, strict, operator, grant_jti, collected_at)
		VALUES ('NW-42', 2, 'tool', 'match_jobs', 'ok', 'complete', 0, '', '[]', '{}', '{}', '{}', 'jti-1', ?)`,
		dbTime(demoMinute)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	st, err := openStore(ctx, path, demoMinute)
	if err != nil {
		t.Fatalf("openStore: %v", err)
	}
	defer st.Close()
	e, err := scanEvidence(st.read.QueryRowContext(ctx, `SELECT `+evidenceColumns+` FROM evidence WHERE case_id = 'NW-42'`))
	if err != nil {
		t.Fatal(err)
	}
	if e.Origin != nil || e.EvidenceID != "E2" {
		t.Errorf("old row = %+v, want E2 without an origin", e)
	}
	b, _ := json.Marshal(e)
	if strings.Contains(string(b), `"origin"`) {
		t.Errorf("old row names an origin: %s", b)
	}
}
