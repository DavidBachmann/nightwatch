package feed

import (
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
)

// State is the coverage of one feed.
type State string

const (
	StateImpaired      State = "coverage_impaired"
	StateMissingFields State = "missing_required_fields"
	StateWaiting       State = "waiting_for_first_request"
	StateUnverified    State = "connected_activity_unverified"
	StateReceiving     State = "receiving_requests"
)

// Label is the text that operators see.
func (s State) Label() string {
	switch s {
	case StateImpaired:
		return "Coverage impaired"
	case StateMissingFields:
		return "Watch missing required fields"
	case StateWaiting:
		return "Waiting for first verified request"
	case StateUnverified:
		return "Connected, activity unverified"
	case StateReceiving:
		return "Receiving requests"
	}
	return string(s)
}

// Reasons for a state. They are fixed codes.
const (
	ReasonNotStarted    = "collector_not_started"
	ReasonNotConnected  = "not_connected"
	ReasonStaleCheck    = "subscription_check_stale"
	ReasonOpenGap       = "open_gap"
	ReasonFieldsMissing = "lines_lack_mapped_fields"
	ReasonNoFirst       = "no_verified_request_yet"
	ReasonIdle          = "no_recent_valid_observation"
	ReasonRecent        = "recent_valid_observation"
)

const (
	// StaleAfter is how old the last subscription check may be. The
	// collector checks every 30 seconds while connected, so an older one
	// means a stuck collector or a dead connection.
	StaleAfter = 2 * time.Minute
	// IdleAfter is how long a healthy feed may go without a valid
	// observation before its activity counts as unverified.
	IdleAfter = 10 * time.Minute
)

// Coverage is a feed's state and the reason for it.
type Coverage struct {
	State  State
	Reason string
}

// Assess derives a feed's coverage from its record and its number of open
// gaps. A record with a zero PairedAt means the collector never started.
// A broken feed outranks everything else, because a quiet feed and a
// broken one must never look alike.
func Assess(st cases.FeedStatus, openGaps int, now time.Time) Coverage {
	switch {
	case st.PairedAt.IsZero():
		return Coverage{StateImpaired, ReasonNotStarted}
	case !st.Connected:
		return Coverage{StateImpaired, ReasonNotConnected}
	case st.LastCheckAt.IsZero() || now.Sub(st.LastCheckAt) > StaleAfter:
		return Coverage{StateImpaired, ReasonStaleCheck}
	case openGaps > 0:
		return Coverage{StateImpaired, ReasonOpenGap}
	case st.LastFieldRejectAt.After(st.LastObservationAt):
		return Coverage{StateMissingFields, ReasonFieldsMissing}
	case st.FirstVerifiedAt.IsZero():
		return Coverage{StateWaiting, ReasonNoFirst}
	case now.Sub(st.LastObservationAt) > IdleAfter:
		return Coverage{StateUnverified, ReasonIdle}
	}
	return Coverage{StateReceiving, ReasonRecent}
}
