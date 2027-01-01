package detect

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

func TestWatchMatches(t *testing.T) {
	const export = "GET /v1/items/:id/export.csv"
	match := observe.Observation{Source: "api", Service: "api", Environment: "production", Operation: export,
		Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: "key_1"}
	rule := Watch{Source: "api", Service: "api", Environment: "production", Operation: export, CredentialRef: "key_1"}
	routeOnly := rule
	routeOnly.CredentialRef = ""

	edit := func(f func(*observe.Observation)) observe.Observation {
		o := match
		f(&o)
		return o
	}
	tests := []struct {
		name            string
		o               observe.Observation
		rule, routeOnly bool
	}{
		{"the exact request", match, true, true},
		{"another credential", edit(func(o *observe.Observation) { o.CredentialRef = "key_2" }), false, true},
		{"no credential in the logs", edit(func(o *observe.Observation) { o.CredentialRef = "" }), false, true},
		{"denied", edit(func(o *observe.Observation) { o.Status, o.Outcome = 403, observe.OutcomeDenied }), false, false},
		{"server error", edit(func(o *observe.Observation) { o.Status, o.Outcome = 500, observe.OutcomeServerError }), false, false},
		{"another operation", edit(func(o *observe.Observation) { o.Operation = "GET /v1/items/:id" }), false, false},
		{"another method", edit(func(o *observe.Observation) { o.Operation = "POST /v1/items/:id/export.csv" }), false, false},
		{"another environment", edit(func(o *observe.Observation) { o.Environment = "staging" }), false, false},
		{"another service", edit(func(o *observe.Observation) { o.Service = "admin" }), false, false},
		{"another source", edit(func(o *observe.Observation) { o.Source = "admin" }), false, false},
	}
	for _, tt := range tests {
		if got := rule.Matches(tt.o); got != tt.rule {
			t.Errorf("%s: credential rule matches = %t, want %t", tt.name, got, tt.rule)
		}
		if got := routeOnly.Matches(tt.o); got != tt.routeOnly {
			t.Errorf("%s: route-only rule matches = %t, want %t", tt.name, got, tt.routeOnly)
		}
	}
	if !routeOnly.RouteOnly() || rule.RouteOnly() {
		t.Error("RouteOnly is wrong")
	}
	if WatchMatch.Techniques() != nil {
		t.Errorf("the watch names techniques: %v", WatchMatch.Techniques())
	}
}

func TestWatchOutcomes(t *testing.T) {
	for outcome, want := range map[string]map[observe.Outcome]bool{
		"":             {observe.OutcomeSuccess: true},
		"denied":       {observe.OutcomeDenied: true},
		"client_error": {observe.OutcomeClientError: true},
		"server_error": {observe.OutcomeServerError: true},
		"any": {observe.OutcomeSuccess: true, observe.OutcomeDenied: true, observe.OutcomeClientError: true,
			observe.OutcomeServerError: true},
	} {
		w := Watch{Operation: "GET /x", Trigger: requestset.Trigger{Outcome: outcome}}
		for _, o := range requestset.Outcomes {
			o := observe.Outcome(o)
			if got := w.Matches(observe.Observation{Operation: "GET /x", Outcome: o}); got != want[o] {
				t.Errorf("a rule for %q matches %s = %t", outcome, o, got)
			}
		}
	}
}

func TestWatchFirstSpan(t *testing.T) {
	at := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	times := func(offsets ...time.Duration) (out []time.Time) {
		for _, d := range offsets {
			out = append(out, at.Add(d))
		}
		return out
	}
	three := Watch{Trigger: requestset.Trigger{Outcome: "denied", Count: 3, Within: 10}}
	const m = time.Minute
	for name, tc := range map[string]struct {
		w           Watch
		times       []time.Time
		first, last int
		ok          bool
	}{
		"one match":            {Watch{}, times(0, m), 0, 0, true},
		"no match":             {Watch{}, nil, 0, 0, false},
		"below the count":      {three, times(0, m), 0, 0, false},
		"the exact time":       {three, times(0, m, 10*m), 0, 2, true},
		"just past the time":   {three, times(0, m, 10*m+time.Millisecond), 0, 0, false},
		"a stray one before":   {three, times(0, 30*m, 31*m, 32*m, 33*m), 1, 3, true},
		"all at the same time": {three, times(0, 0, 0), 0, 2, true},
	} {
		if first, last, ok := tc.w.FirstSpan(tc.times); first != tc.first || last != tc.last || ok != tc.ok {
			t.Errorf("%s = %d, %d, %t", name, first, last, ok)
		}
	}
}

// Add finds the same matches as a search over all matches so far. After a
// Restart, no match counts twice.
func TestCounter(t *testing.T) {
	at := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)
	for seed := range uint64(50) {
		r := rand.New(rand.NewPCG(seed, 1))
		w := Watch{Trigger: requestset.Trigger{Outcome: "denied", Count: 1 + r.IntN(4)}}
		if w.Several() {
			w.Within = 5
		}
		every, once := Counter{Watch: w}, Counter{Watch: w}
		var times, open []time.Time
		for next := at; len(times) < 40; next = next.Add(time.Duration(r.IntN(4)) * time.Minute) {
			times, open = append(times, next), append(open, next)
			n := len(times)
			if want := n >= w.Count && next.Sub(times[n-w.Count]) <= w.Span(); every.Add(next) != want {
				t.Fatalf("seed %d: match %d reaches the count = %t, want %t", seed, n, !want, want)
			}
			_, _, want := w.FirstSpan(open)
			if got := once.Add(next); got != want {
				t.Fatalf("seed %d: match %d opens a case = %t, want %t", seed, n, got, want)
			}
			if want {
				open = nil
				once.Restart()
			}
		}
	}
}
