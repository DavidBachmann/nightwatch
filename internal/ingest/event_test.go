package ingest

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 27, 3, 45, 0, 0, time.UTC)

func readEvent() map[string]any {
	return map[string]any{
		"schema":          1,
		"source":          "access-audit",
		"event_id":        "evt-10025",
		"observed_at":     "2026-12-27T03:41:25Z",
		"service":         "analytics",
		"environment":     "demo",
		"kind":            "read.completed",
		"integration_ref": "analytics-sync",
		"credential_ref":  "cred-17",
		"request_ref":     "req-101",
		"region_ref":      "region-3",
		"outcome":         "success",
	}
}

func heartbeat() map[string]any {
	return map[string]any{
		"schema":      1,
		"source":      "access-audit",
		"event_id":    "hb-1",
		"observed_at": "2026-12-27T03:41:00Z",
		"service":     "analytics",
		"environment": "demo",
		"kind":        "heartbeat",
	}
}

func batch(t *testing.T, events ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func with(e map[string]any, key string, value any) map[string]any {
	e[key] = value
	return e
}

func without(e map[string]any, key string) map[string]any {
	delete(e, key)
	return e
}

func readEvents(n int) []map[string]any {
	out := make([]map[string]any, n)
	for i := range out {
		out[i] = with(readEvent(), "event_id", fmt.Sprintf("evt-%d", i))
	}
	return out
}

// padTo pads a JSON object body with spaces before its closing brace until
// it is size bytes long.
func padTo(t *testing.T, body string, size int) string {
	t.Helper()
	if len(body) > size {
		t.Fatalf("body is already %d bytes", len(body))
	}
	return body[:len(body)-1] + strings.Repeat(" ", size-len(body)) + "}"
}

func TestDecode(t *testing.T) {
	longKey := strings.Repeat("k", 100_000)

	tests := []struct {
		name       string
		body       string
		wantEvents int
		wantStatus int
		wantCode   string
		wantReason string
	}{
		{name: "valid read", body: batch(t, readEvent()), wantEvents: 1},
		{name: "valid heartbeat without read fields", body: batch(t, heartbeat()), wantEvents: 1},
		{name: "failed read is valid", body: batch(t, with(readEvent(), "outcome", "denied")), wantEvents: 1},
		{name: "exactly 1000 events", body: batch(t, readEvents(MaxEvents)...), wantEvents: MaxEvents},
		{name: "exactly 1 MiB", body: padTo(t, batch(t, readEvent()), MaxBodyBytes), wantEvents: 1},

		{"unknown field", batch(t, with(readEvent(), "cookie", "x")), 0, 422, "unknown_field", `events[0]: unknown field "cookie"`},
		{"unknown top-level field", `{"events": [], "extra": 1}`, 0, 422, "unknown_field", `unknown field "extra"`},
		{"long unknown field name is cut", batch(t, with(readEvent(), longKey, 1)), 0, 422, "unknown_field", `unknown field "` + longKey[:64] + `"`},
		{"key in other case", batch(t, with(without(readEvent(), "credential_ref"), "Credential_REF", "cred-17")), 0, 422, "unknown_field", `unknown field "Credential_REF"`},
		{"envelope key in other case", `{"EVENTS": []}`, 0, 422, "unknown_field", `unknown field "EVENTS"`},
		{"repeated event key", strings.Replace(batch(t, readEvent()), `"credential_ref":"cred-17"`, `"credential_ref":"cred-17","credential_ref":"cred-99"`, 1), 0, 422, "duplicate_field", `events[0]: field "credential_ref" appears more than once`},
		{"repeated envelope key", `{"events": [], "events": []}`, 0, 422, "duplicate_field", `field "events" appears more than once`},
		{"unknown schema", batch(t, with(readEvent(), "schema", 2)), 0, 422, "unknown_schema", "unknown schema version"},
		{"missing schema", batch(t, without(readEvent(), "schema")), 0, 422, "missing_field", `missing field "schema"`},
		{"missing credential_ref on a read", batch(t, without(readEvent(), "credential_ref")), 0, 422, "missing_field", `missing field "credential_ref"`},
		{"missing event_id", batch(t, without(readEvent(), "event_id")), 0, 422, "missing_field", `missing field "event_id"`},
		{"unknown kind", batch(t, with(readEvent(), "kind", "write.completed")), 0, 422, "unknown_kind", "unknown kind"},
		{"bad timestamp", batch(t, with(readEvent(), "observed_at", "27/12/2026 03:41")), 0, 422, "bad_timestamp", "RFC 3339"},
		{"timestamp without zone", batch(t, with(readEvent(), "observed_at", "2026-12-27T03:41:25")), 0, 422, "bad_timestamp", "RFC 3339"},
		{"timestamp from the future", batch(t, with(readEvent(), "observed_at", "2026-12-27T03:51:00Z")), 0, 422, "bad_timestamp", "ahead of the server clock"},
		{"wrong value type", batch(t, with(readEvent(), "schema", "1")), 0, 422, "bad_type", `field "events.schema" has the wrong type`},
		{"body is not an object", `[]`, 0, 422, "bad_shape", "object with an events array"},
		{"oversized field", batch(t, with(readEvent(), "request_ref", strings.Repeat("r", MaxFieldBytes+1))), 0, 422, "field_too_long", "exceeds"},
		{"empty batch", `{"events": []}`, 0, 422, "empty_batch", "must not be empty"},
		{"1001 events", batch(t, readEvents(MaxEvents+1)...), 0, 413, "too_many_events", "at most 1000"},
		{"1 MiB plus one byte", padTo(t, batch(t, readEvent()), MaxBodyBytes+1), 0, 413, "too_large", "exceeds"},
		{"malformed JSON", `{"events": [`, 0, 400, "malformed_json", "not valid JSON"},
		{"trailing data", batch(t, readEvent()) + `{}`, 0, 400, "trailing_data", "after the JSON object"},
		{"second invalid event rejects the batch", batch(t, readEvent(), without(readEvent(), "region_ref")), 0, 422, "missing_field", "events[1]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events, err := Decode(strings.NewReader(tt.body), now)
			if tt.wantStatus == 0 {
				if err != nil {
					t.Fatalf("Decode() error = %v", err)
				}
				if len(events) != tt.wantEvents {
					t.Fatalf("Decode() returned %d events, want %d", len(events), tt.wantEvents)
				}
				return
			}
			var rej *Error
			if !errors.As(err, &rej) {
				t.Fatalf("Decode() error = %v, want *Error", err)
			}
			if rej.Status != tt.wantStatus || rej.Code != tt.wantCode || !strings.Contains(rej.Reason, tt.wantReason) {
				t.Errorf("Decode() = %d %s %.200q, want %d %s containing %.200q",
					rej.Status, rej.Code, rej.Reason, tt.wantStatus, tt.wantCode, tt.wantReason)
			}
			if len(rej.Reason) > 200 {
				t.Errorf("reason is %d bytes long", len(rej.Reason))
			}
		})
	}
}

// The operation is optional, and bounded like every other field.
func TestDecodeOperation(t *testing.T) {
	events, err := Decode(strings.NewReader(batch(t, with(readEvent(), "operation", "GET /v1/guests/{id}"), readEvent())), now)
	if err != nil || events[0].Operation != "GET /v1/guests/{id}" || events[1].Operation != "" {
		t.Fatalf("Decode() = %+v, %v", events, err)
	}
	long := with(readEvent(), "operation", strings.Repeat("o", MaxFieldBytes+1))
	if _, err := Decode(strings.NewReader(batch(t, long)), now); err == nil || !strings.Contains(err.Error(), "field_too_long") {
		t.Errorf("long operation = %v, want field_too_long", err)
	}
}

func TestDecodeNormalizes(t *testing.T) {
	events, err := Decode(strings.NewReader(batch(t, with(readEvent(), "observed_at", "2026-12-27T04:41:25.25+01:00"))), now)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 12, 27, 3, 41, 25, 250_000_000, time.UTC)
	if got := events[0].ObservedAt; !got.Equal(want) || got.Location() != time.UTC {
		t.Errorf("ObservedAt = %v, want %v", got, want)
	}
	if !events[0].CountsAsRead() {
		t.Error("successful read does not count as a read")
	}
}

func TestAuthorize(t *testing.T) {
	src := Source{Name: "access-audit", Kinds: []string{KindReadCompleted}}
	events := func(m ...map[string]any) []Event {
		evs, err := Decode(strings.NewReader(batch(t, m...)), now)
		if err != nil {
			t.Fatal(err)
		}
		return evs
	}

	tests := []struct {
		name       string
		events     []Event
		wantReason string
	}{
		{"allowed", events(readEvent()), ""},
		{"payload names another source", events(with(readEvent(), "source", "deploy-log")), "does not match the token"},
		{"kind the source may not send", events(readEvent(), with(heartbeat(), "event_id", "hb-2")), `may not send kind "heartbeat"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Authorize(src, tt.events)
			if tt.wantReason == "" {
				if err != nil {
					t.Fatalf("Authorize() error = %v", err)
				}
				return
			}
			var rej *Error
			if !errors.As(err, &rej) || rej.Status != http.StatusForbidden || !strings.Contains(rej.Reason, tt.wantReason) {
				t.Errorf("Authorize() error = %v, want 403 containing %q", err, tt.wantReason)
			}
		})
	}
}

func TestAuthenticate(t *testing.T) {
	a := NewAuthenticator([]Source{
		{Name: "access-audit", Token: "token-a", Kinds: []string{KindReadCompleted}},
		{Name: "deploy-log", Token: "token-b", Kinds: []string{KindHeartbeat}},
	})
	tests := []struct {
		header string
		want   string
	}{
		{"Bearer token-a", "access-audit"},
		{"bearer token-b", "deploy-log"},
		{"", ""},
		{"Bearer", ""},
		{"Bearer ", ""},
		{"Bearer token-c", ""},
		{"Basic token-a", ""},
		{"token-a", ""},
	}
	for _, tt := range tests {
		t.Run(tt.header, func(t *testing.T) {
			src, ok := a.Authenticate(tt.header)
			if ok != (tt.want != "") || src.Name != tt.want {
				t.Errorf("Authenticate(%q) = %q, %v; want %q", tt.header, src.Name, ok, tt.want)
			}
			if src.Token != "" {
				t.Error("Authenticate returned a token")
			}
		})
	}
}
