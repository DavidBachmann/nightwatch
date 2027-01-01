package detect

import (
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// WatchMatch is the signal of an exact-operation watch. A watch case groups
// by its watch, not by credential and signal. An operator chose the
// operation, so the rule names no ATT&CK technique.
const WatchMatch Signal = "watch_match"

// Watch is an exact-operation rule: the completions of one operation in one
// app and environment, by one credential. Its Trigger says which outcome
// matches, and how many matches within what time open a case. A Watch with
// no CredentialRef is route-only: it matches any caller, also a completion
// whose logs name no credential.
type Watch struct {
	Source        string
	Service       string
	Environment   string
	Operation     string
	CredentialRef string
	requestset.Trigger
}

// RouteOnly reports whether the rule matches the operation from any caller.
func (w Watch) RouteOnly() bool { return w.CredentialRef == "" }

// InScope reports whether o comes from the rule's app and environment.
func (w Watch) InScope(o observe.Observation) bool {
	return o.Source == w.Source && o.Service == w.Service && o.Environment == w.Environment
}

// Matches reports whether o matches the rule.
// Nothing else about o counts: not the volume around it, its region, a
// signed receipt or a baseline.
func (w Watch) Matches(o observe.Observation) bool {
	return w.InScope(o) && w.Counts(string(o.Outcome)) && o.Operation == w.Operation &&
		(w.RouteOnly() || o.CredentialRef == w.CredentialRef)
}

// FirstSpan finds the earliest matches that open a case. times are the
// completion times of matches, oldest first. first and last are the indexes
// of the first match of the span and of the one that reached the count.
func (w Watch) FirstSpan(times []time.Time) (first, last int, ok bool) {
	n := max(w.Count, 1)
	for last := n - 1; last < len(times); last++ {
		if first := last - n + 1; times[last].Sub(times[first]) <= w.Span() {
			return first, last, true
		}
	}
	return 0, 0, false
}

// Counter follows the matches of a rule, oldest first. It holds one count of
// times at most.
type Counter struct {
	Watch Watch
	times []time.Time
}

// Add takes the next match. It reports whether this match reaches the count.
func (c *Counter) Add(at time.Time) bool {
	if c.times = append(c.times, at); len(c.times) > max(c.Watch.Count, 1) {
		c.times = c.times[1:]
	}
	_, _, ok := c.Watch.FirstSpan(c.times)
	return ok
}

// Restart makes the count start again, as it does after a case.
func (c *Counter) Restart() { c.times = c.times[:0] }

// Span is the time that the matches of one count may take.
func (w Watch) Span() time.Duration { return time.Duration(w.Within) * time.Minute }
