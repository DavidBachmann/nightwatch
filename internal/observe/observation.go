// Package observe turns the request logs that an application already writes
// into observations: one normalized record for each completed request.
//
// Every source maps to the same Observation: a log export, Fly's live log
// stream and, later, an application hook. A mapping names which input field
// fills each observation field. A field that the mapping does not name never
// enters Nightwatch, and no observation holds headers, raw paths, query
// strings, bodies, IP addresses, email addresses or free text.
package observe

import "time"

// Outcome classifies a completed request by its HTTP status.
type Outcome string

const (
	// OutcomeSuccess is a 2xx status.
	OutcomeSuccess Outcome = "success"
	// OutcomeDenied is 401 or 403.
	OutcomeDenied Outcome = "denied"
	// OutcomeClientError is any other 4xx status.
	OutcomeClientError Outcome = "client_error"
	// OutcomeServerError is a 5xx status.
	OutcomeServerError Outcome = "server_error"
)

// Observation is one completed request. Optional fields are empty, or nil,
// when the source does not provide them; nothing fills a missing field with
// a guess.
type Observation struct {
	// Source is the logical source from the mapping, such as the app name.
	Source      string
	Service     string
	Environment string

	// Time is when the application completed the request, in UTC.
	Time time.Time
	// Arrived is when the transport delivered the line. It is zero when the
	// source does not say.
	Arrived time.Time

	// RequestID is the producer's ID for the request. It is empty when the
	// source has none.
	RequestID string
	// IDScope is the boundary inside which RequestID is unique. It is empty
	// when the mapping confirms that IDs are unique across the source.
	// Without a RequestID, or when the mapping does not confirm that IDs
	// are unique, it identifies the import and the line position instead,
	// so an exact file repeats exactly and every line counts. A live line
	// takes its decoder's session and its number in that session.
	IDScope string

	// Operation is the method and the route template, such as
	// "GET /api/v1/hotels/:hotelId/guests". It is never a raw path.
	Operation string
	Status    int
	Outcome   Outcome

	// UnapprovedRoute says that the route template is valid but not one
	// that the owner approved. Only a reader that keeps such routes sets
	// it, so that a baseline can see a new operation. Watches ignore it.
	UnapprovedRoute bool

	// Region is where the Machine that served the request runs, or where the
	// request came in when the mapping names a caller_region.
	Region   string
	Instance string

	// CredentialRef, IntegrationRef and TenantRef come only from fields
	// that the owner marked as set by the application after
	// authentication.
	CredentialRef  string
	IntegrationRef string
	TenantRef      string

	// Rows is the number of rows in the response, when the source records
	// it.
	Rows *int
	// RecordRefs lists opaque refs of the returned records. Nil means not
	// recorded; an empty, non-nil slice means the response held none.
	RecordRefs []string
}

// Key identifies the observation for deduplication: the same key is the
// same completed request.
func (o Observation) Key() string {
	return o.Source + "\x00" + o.IDScope + "\x00" + o.RequestID
}
