package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"
)

// Limits on one intake request.
const (
	MaxBodyBytes = 1 << 20
	MaxEvents    = 1000
	// MaxFieldBytes bounds every string field so one event cannot carry a
	// large blob into storage.
	MaxFieldBytes = 256
	// MaxClockSkew is how far observed_at may run ahead of the server clock.
	MaxClockSkew = 5 * time.Minute
)

// SchemaVersion is the only event schema this package accepts.
const SchemaVersion = 1

// Event kinds.
const (
	KindReadCompleted = "read.completed"
	KindHeartbeat     = "heartbeat"
)

// OutcomeSuccess is the read outcome that counts toward windows.
const OutcomeSuccess = "success"

// KnownKind reports whether this version of the detector understands kind.
func KnownKind(kind string) bool {
	return kind == KindReadCompleted || kind == KindHeartbeat
}

// Event is a validated intake event. ObservedAt is in UTC.
type Event struct {
	Source         string
	EventID        string
	ObservedAt     time.Time
	Service        string
	Environment    string
	Kind           string
	IntegrationRef string
	CredentialRef  string
	RequestRef     string
	RegionRef      string
	Outcome        string
	// Operation is the route of the read, such as GET /v1/guests/{id}. It
	// is optional. A case with one read that names its operation gets the
	// access investigation.
	Operation string
}

// CountsAsRead reports whether the event adds to its window's read count.
func (e Event) CountsAsRead() bool {
	return e.Kind == KindReadCompleted && e.Outcome == OutcomeSuccess
}

// Error is an intake rejection.
type Error struct {
	// Status is the HTTP status for the response.
	Status int
	// Code is a fixed reason code. It is safe to log.
	Code string
	// Reason is the message for the response body. It never contains a
	// payload value. A field name in it is cut to maxNameBytes.
	Reason string
}

func (e *Error) Error() string { return e.Code + ": " + e.Reason }

func reject(status int, code, format string, args ...any) *Error {
	return &Error{Status: status, Code: code, Reason: fmt.Sprintf(format, args...)}
}

func malformed() *Error {
	return reject(http.StatusBadRequest, "malformed_json", "body is not valid JSON")
}

// maxNameBytes bounds a field name that a response repeats.
const maxNameBytes = 64

func clip(name string) string {
	if len(name) > maxNameBytes {
		return name[:maxNameBytes]
	}
	return name
}

type wireBatch struct {
	Events []wireEvent `json:"events"`
}

type wireEvent struct {
	Schema         *int   `json:"schema"`
	Source         string `json:"source"`
	EventID        string `json:"event_id"`
	ObservedAt     string `json:"observed_at"`
	Service        string `json:"service"`
	Environment    string `json:"environment"`
	Kind           string `json:"kind"`
	IntegrationRef string `json:"integration_ref"`
	CredentialRef  string `json:"credential_ref"`
	RequestRef     string `json:"request_ref"`
	RegionRef      string `json:"region_ref"`
	Outcome        string `json:"outcome"`
	Operation      string `json:"operation"`
}

func isEventKey(key string) bool {
	switch key {
	case "schema", "source", "event_id", "observed_at", "service", "environment", "kind",
		"integration_ref", "credential_ref", "request_ref", "region_ref", "outcome", "operation":
		return true
	}
	return false
}

// Decode reads one intake request body and validates every event in it. The
// whole batch fails if one event is invalid. now is the server time, used to
// reject timestamps from the future. A failure is always an *Error.
func Decode(r io.Reader, now time.Time) ([]Event, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxBodyBytes+1))
	if err != nil {
		return nil, reject(http.StatusBadRequest, "read_error", "the body could not be read")
	}
	if len(body) > MaxBodyBytes {
		return nil, reject(http.StatusRequestEntityTooLarge, "too_large", "body exceeds %d bytes", MaxBodyBytes)
	}
	if rej := checkKeys(body); rej != nil {
		return nil, rej
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var batch wireBatch
	if err := dec.Decode(&batch); err != nil {
		return nil, decodeError(err)
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return nil, reject(http.StatusBadRequest, "trailing_data", "body has data after the JSON object")
	}

	if len(batch.Events) == 0 {
		return nil, reject(http.StatusUnprocessableEntity, "empty_batch", "events must not be empty")
	}
	if len(batch.Events) > MaxEvents {
		return nil, reject(http.StatusRequestEntityTooLarge, "too_many_events", "a batch holds at most %d events", MaxEvents)
	}

	events := make([]Event, 0, len(batch.Events))
	for i, w := range batch.Events {
		e, rej := w.validate(now)
		if rej != nil {
			rej.Reason = fmt.Sprintf("events[%d]: %s", i, rej.Reason)
			return nil, rej
		}
		events = append(events, e)
	}
	return events, nil
}

// checkKeys rejects keys that are not exact schema keys, and repeated keys,
// in the envelope and in each event. encoding/json alone would match keys
// without regard to case and let the last repeated key win. A value of the
// wrong shape passes here, and the decoder reports it.
func checkKeys(body []byte) *Error {
	envelope, rej := checkObject(body, func(key string) bool { return key == "events" })
	if rej != nil || envelope == nil {
		return rej
	}
	var events []json.RawMessage
	if err := json.Unmarshal(envelope["events"], &events); err != nil {
		return nil
	}
	for i, raw := range events {
		if _, rej := checkObject(raw, isEventKey); rej != nil {
			rej.Reason = fmt.Sprintf("events[%d]: %s", i, rej.Reason)
			return rej
		}
	}
	return nil
}

// checkObject checks the keys of the JSON object in raw and returns its
// values by key. It returns nil values and no error when raw holds another
// kind of value.
func checkObject(raw []byte, allowed func(string) bool) (map[string]json.RawMessage, *Error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, malformed()
	}
	if tok != json.Delim('{') {
		return nil, nil
	}
	values := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, malformed()
		}
		key, _ := tok.(string)
		if !allowed(key) {
			return nil, reject(http.StatusUnprocessableEntity, "unknown_field", "unknown field %q", clip(key))
		}
		if _, repeated := values[key]; repeated {
			return nil, reject(http.StatusUnprocessableEntity, "duplicate_field", "field %q appears more than once", key)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, malformed()
		}
		values[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, malformed()
	}
	return values, nil
}

func decodeError(err error) *Error {
	var syntax *json.SyntaxError
	var wrongType *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syntax), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return malformed()
	case errors.As(err, &wrongType) && wrongType.Field != "":
		return reject(http.StatusUnprocessableEntity, "bad_type", "field %q has the wrong type", clip(wrongType.Field))
	default:
		return reject(http.StatusUnprocessableEntity, "bad_shape", "body must be an object with an events array")
	}
}

func (w wireEvent) validate(now time.Time) (Event, *Error) {
	unprocessable := func(code, format string, args ...any) (Event, *Error) {
		return Event{}, reject(http.StatusUnprocessableEntity, code, format, args...)
	}
	if w.Schema == nil {
		return unprocessable("missing_field", `missing field "schema"`)
	}
	if *w.Schema != SchemaVersion {
		return unprocessable("unknown_schema", "unknown schema version, want %d", SchemaVersion)
	}

	fields := []struct {
		name     string
		value    string
		required bool
	}{
		{"source", w.Source, true},
		{"event_id", w.EventID, true},
		{"observed_at", w.ObservedAt, true},
		{"service", w.Service, true},
		{"environment", w.Environment, true},
		{"kind", w.Kind, true},
		{"integration_ref", w.IntegrationRef, w.Kind == KindReadCompleted},
		{"credential_ref", w.CredentialRef, w.Kind == KindReadCompleted},
		{"request_ref", w.RequestRef, w.Kind == KindReadCompleted},
		{"region_ref", w.RegionRef, w.Kind == KindReadCompleted},
		{"outcome", w.Outcome, w.Kind == KindReadCompleted},
		{"operation", w.Operation, false},
	}
	for _, f := range fields {
		if f.required && f.value == "" {
			return unprocessable("missing_field", "missing field %q", f.name)
		}
		if len(f.value) > MaxFieldBytes {
			return unprocessable("field_too_long", "field %q exceeds %d bytes", f.name, MaxFieldBytes)
		}
	}

	if !KnownKind(w.Kind) {
		return unprocessable("unknown_kind", "unknown kind")
	}

	observed, err := time.Parse(time.RFC3339, w.ObservedAt)
	if err != nil {
		return unprocessable("bad_timestamp", `field "observed_at" is not an RFC 3339 timestamp`)
	}
	if observed.After(now.Add(MaxClockSkew)) {
		return unprocessable("bad_timestamp", `field "observed_at" is more than %s ahead of the server clock`, MaxClockSkew)
	}

	return Event{
		Source:         w.Source,
		EventID:        w.EventID,
		ObservedAt:     observed.UTC(),
		Service:        w.Service,
		Environment:    w.Environment,
		Kind:           w.Kind,
		IntegrationRef: w.IntegrationRef,
		CredentialRef:  w.CredentialRef,
		RequestRef:     w.RequestRef,
		RegionRef:      w.RegionRef,
		Outcome:        w.Outcome,
		Operation:      w.Operation,
	}, nil
}

// Authorize checks that src may send every event in the batch. The token
// decides the source, so a payload that names another source is rejected.
// Decode has already checked that every kind is known.
func Authorize(src Source, events []Event) error {
	for i, e := range events {
		if e.Source != src.Name {
			return reject(http.StatusForbidden, "source_mismatch", "events[%d]: source does not match the token", i)
		}
		if !slices.Contains(src.Kinds, e.Kind) {
			return reject(http.StatusForbidden, "forbidden_kind", "events[%d]: source %q may not send kind %q", i, src.Name, e.Kind)
		}
	}
	return nil
}
