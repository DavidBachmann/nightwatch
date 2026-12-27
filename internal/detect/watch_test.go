package detect

import (
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/observe"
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
