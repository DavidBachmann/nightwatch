package actionsig

import (
	"regexp"
	"time"
)

// The states of a target on the admin port: active, or revoked for a
// credential, invalidated for a session and reset for an account. A reset
// account has no session left and needs a new password.
const (
	StateActive      = "active"
	StateRevoked     = "revoked"
	StateInvalidated = "invalidated"
	StateReset       = "reset"
)

// The outcomes of an action that the application applied: revoked or
// already_revoked for a revoke, invalidated or already_invalidated for an
// invalidation, and reset or already_reset for an account reset.
const (
	OutcomeRevoked            = "revoked"
	OutcomeAlreadyRevoked     = "already_revoked"
	OutcomeInvalidated        = "invalidated"
	OutcomeAlreadyInvalidated = "already_invalidated"
	OutcomeReset              = "reset"
	OutcomeAlreadyReset       = "already_reset"
)

// AppliedState returns the state of a target after an action of kind, or
// "" for an unknown kind.
func AppliedState(kind string) string {
	switch kind {
	case KindRevokeCredential:
		return StateRevoked
	case KindInvalidateSession:
		return StateInvalidated
	case KindResetAccount:
		return StateReset
	}
	return ""
}

// ValidOutcome reports whether outcome may follow an action of kind. The
// empty outcome fits every kind.
func ValidOutcome(kind, outcome string) bool {
	switch kind {
	case KindRevokeCredential:
		return outcome == "" || outcome == OutcomeRevoked || outcome == OutcomeAlreadyRevoked
	case KindInvalidateSession:
		return outcome == "" || outcome == OutcomeInvalidated || outcome == OutcomeAlreadyInvalidated
	case KindResetAccount:
		return outcome == "" || outcome == OutcomeReset || outcome == OutcomeAlreadyReset
	}
	return false
}

// The error codes of the admin port.
const (
	CodeUnauthenticated   = "unauthenticated"
	CodeExpired           = "expired"
	CodeWrongApp          = "wrong_app"
	CodeMalformed         = "malformed"
	CodeUnknownCredential = "unknown_credential"
	CodeUnknownSession    = "unknown_session"
	CodeUnknownAccount    = "unknown_account"
	CodeWrongKind         = "wrong_kind"
	CodeApprovalUsed      = "approval_used"
)

// Answer is the admin port's answer to an action or a state read. State,
// the time of the change and ApprovalUsed describe the target and the
// action's approval after the request. RevokedAt belongs to a credential,
// InvalidatedAt to a session and ResetAt to an account. Outcome is set
// when the action applied the approval. ErrorCode is set for a refusal.
type Answer struct {
	CredentialRef string     `json:"credential_ref,omitempty"`
	State         string     `json:"state,omitempty"`
	Outcome       string     `json:"outcome,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	InvalidatedAt *time.Time `json:"invalidated_at,omitempty"`
	ResetAt       *time.Time `json:"reset_at,omitempty"`
	ApprovalUsed  bool       `json:"approval_used"`
	ErrorCode     string     `json:"error_code,omitempty"`
}

// AppliedAt returns the time at which the application changed the target
// of an action of kind, or nil.
func (a Answer) AppliedAt(kind string) *time.Time {
	switch kind {
	case KindRevokeCredential:
		return a.RevokedAt
	case KindInvalidateSession:
		return a.InvalidatedAt
	case KindResetAccount:
		return a.ResetAt
	}
	return nil
}

// The results that the responder returns to the detector.
const (
	// ResultAccepted: the application applied the approval, or the
	// responder read that the target changed under it.
	ResultAccepted = "accepted"
	// ResultRefused: the application refused the action. It changed
	// nothing.
	ResultRefused = "refused"
	// ResultUnknown: the responder could not learn the outcome.
	ResultUnknown = "unknown"
)

// Result is the responder's answer to the detector for one action. AppStatus
// is the HTTP status of the application's last answer, or 0 without one.
// RevokedAt, InvalidatedAt or ResetAt is the application's time of the
// change, as in Answer. StateRead says that the responder read the
// target's state after an answer that did not settle the outcome. Attempts
// counts the action requests that it sent.
type Result struct {
	Result        string     `json:"result"`
	AppStatus     int        `json:"app_status"`
	Outcome       string     `json:"outcome,omitempty"`
	ErrorCode     string     `json:"error_code,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	InvalidatedAt *time.Time `json:"invalidated_at,omitempty"`
	ResetAt       *time.Time `json:"reset_at,omitempty"`
	StateRead     bool       `json:"state_read"`
	Attempts      int        `json:"attempts"`
}

// AppliedAt returns the application's time of the change for an action of
// kind, or nil.
func (r Result) AppliedAt(kind string) *time.Time {
	return Answer{RevokedAt: r.RevokedAt, InvalidatedAt: r.InvalidatedAt, ResetAt: r.ResetAt}.AppliedAt(kind)
}

// SetAppliedAt sets the time of the change for an action of kind. It
// ignores an unknown kind.
func (r *Result) SetAppliedAt(kind string, at *time.Time) {
	switch kind {
	case KindRevokeCredential:
		r.RevokedAt = at
	case KindInvalidateSession:
		r.InvalidatedAt = at
	case KindResetAccount:
		r.ResetAt = at
	}
}

var codePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// ValidCode reports whether s may be stored and shown as an error code.
func ValidCode(s string) bool { return codePattern.MatchString(s) }

// Valid reports whether r holds only values that the detector may store and
// show.
func (r Result) Valid() bool {
	switch r.Result {
	case ResultAccepted, ResultRefused, ResultUnknown:
	default:
		return false
	}
	if !ValidOutcome(KindRevokeCredential, r.Outcome) && !ValidOutcome(KindInvalidateSession, r.Outcome) &&
		!ValidOutcome(KindResetAccount, r.Outcome) {
		return false
	}
	times := 0
	for _, at := range []*time.Time{r.RevokedAt, r.InvalidatedAt, r.ResetAt} {
		if at != nil {
			times++
		}
	}
	return r.AppStatus >= 0 && r.AppStatus < 600 && (r.ErrorCode == "" || ValidCode(r.ErrorCode)) &&
		r.Attempts >= 0 && r.Attempts <= 10 && times <= 1
}

// ValidFor reports whether r is valid and fits an action of kind: its
// outcome and its time belong to that kind.
func (r Result) ValidFor(kind string) bool {
	if !r.Valid() || !ValidOutcome(kind, r.Outcome) {
		return false
	}
	switch kind {
	case KindRevokeCredential:
		return r.InvalidatedAt == nil && r.ResetAt == nil
	case KindInvalidateSession:
		return r.RevokedAt == nil && r.ResetAt == nil
	case KindResetAccount:
		return r.RevokedAt == nil && r.InvalidatedAt == nil
	}
	return false
}
