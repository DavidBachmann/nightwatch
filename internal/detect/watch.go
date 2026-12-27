package detect

import "github.com/DavidBachmann/nightwatch/internal/observe"

// WatchMatch is the signal of an exact-operation watch. A watch case groups
// by its watch, not by credential and signal. An operator chose the
// operation, so the rule names no ATT&CK technique.
const WatchMatch Signal = "watch_match"

// Watch is an exact-operation rule: a successful completion of one
// operation in one app and environment, by one credential. A Watch with no
// CredentialRef is route-only: it matches any caller, also a completion
// whose logs name no credential.
type Watch struct {
	Source        string
	Service       string
	Environment   string
	Operation     string
	CredentialRef string
}

// RouteOnly reports whether the rule matches the operation from any caller.
func (w Watch) RouteOnly() bool { return w.CredentialRef == "" }

// InScope reports whether o comes from the rule's app and environment.
func (w Watch) InScope(o observe.Observation) bool {
	return o.Source == w.Source && o.Service == w.Service && o.Environment == w.Environment
}

// Matches reports whether o matches the rule. One match is enough to fire.
// Nothing else about o counts: not the volume around it, its region, a
// signed receipt or a baseline.
func (w Watch) Matches(o observe.Observation) bool {
	return w.InScope(o) && o.Outcome == observe.OutcomeSuccess && o.Operation == w.Operation &&
		(w.RouteOnly() || o.CredentialRef == w.CredentialRef)
}
