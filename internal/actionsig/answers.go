package actionsig

import (
	"regexp"
	"time"
)

// The states of a credential on the admin port.
const (
	StateActive  = "active"
	StateRevoked = "revoked"
)

// The outcomes of a revoke that the application applied.
const (
	OutcomeRevoked        = "revoked"
	OutcomeAlreadyRevoked = "already_revoked"
)

// The error codes of the admin port.
const (
	CodeUnauthenticated   = "unauthenticated"
	CodeExpired           = "expired"
	CodeWrongApp          = "wrong_app"
	CodeMalformed         = "malformed"
	CodeUnknownCredential = "unknown_credential"
	CodeApprovalUsed      = "approval_used"
)

// Answer is the admin port's answer to a revoke or a state read. State,
// RevokedAt and ApprovalUsed describe the credential and the action's
// approval after the request. Outcome is set when the revoke applied the
// approval. ErrorCode is set for a refusal.
type Answer struct {
	CredentialRef string     `json:"credential_ref,omitempty"`
	State         string     `json:"state,omitempty"`
	Outcome       string     `json:"outcome,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	ApprovalUsed  bool       `json:"approval_used"`
	ErrorCode     string     `json:"error_code,omitempty"`
}

// The results that the responder returns to Watchman.
const (
	// ResultAccepted: the application applied the approval, or the
	// responder read that the credential is revoked under it.
	ResultAccepted = "accepted"
	// ResultRefused: the application refused the action. It changed
	// nothing.
	ResultRefused = "refused"
	// ResultUnknown: the responder could not learn the outcome.
	ResultUnknown = "unknown"
)

// Result is the responder's answer to Watchman for one action. AppStatus
// is the HTTP status of the application's last answer, or 0 without one.
// StateRead says that the responder read the credential's state after an
// answer that did not settle the outcome. Attempts counts the revoke
// requests that it sent.
type Result struct {
	Result    string     `json:"result"`
	AppStatus int        `json:"app_status"`
	Outcome   string     `json:"outcome,omitempty"`
	ErrorCode string     `json:"error_code,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	StateRead bool       `json:"state_read"`
	Attempts  int        `json:"attempts"`
}

var codePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// ValidCode reports whether s may be stored and shown as an error code.
func ValidCode(s string) bool { return codePattern.MatchString(s) }

// Valid reports whether r holds only values that Watchman may store and
// show.
func (r Result) Valid() bool {
	switch r.Result {
	case ResultAccepted, ResultRefused, ResultUnknown:
	default:
		return false
	}
	switch r.Outcome {
	case "", OutcomeRevoked, OutcomeAlreadyRevoked:
	default:
		return false
	}
	return r.AppStatus >= 0 && r.AppStatus < 600 && (r.ErrorCode == "" || ValidCode(r.ErrorCode)) &&
		r.Attempts >= 0 && r.Attempts <= 10
}
