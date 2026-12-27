package feed

import (
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
)

func TestAssess(t *testing.T) {
	now := time.Date(2026, 12, 28, 4, 0, 0, 0, time.UTC)
	healthy := cases.FeedStatus{
		Name: "api", FlyApp: testApp, PairedAt: now.Add(-time.Hour), Connected: true,
		LastCheckAt: now.Add(-10 * time.Second), FirstVerifiedAt: now.Add(-50 * time.Minute),
		LastObservationAt: now.Add(-time.Minute),
	}
	with := func(change func(*cases.FeedStatus)) cases.FeedStatus {
		st := healthy
		change(&st)
		return st
	}
	tests := []struct {
		name string
		st   cases.FeedStatus
		gaps int
		want Coverage
	}{
		{"receiving", healthy, 0, Coverage{StateReceiving, ReasonRecent}},
		{"never started", cases.FeedStatus{}, 0, Coverage{StateImpaired, ReasonNotStarted}},
		{"disconnected", with(func(st *cases.FeedStatus) { st.Connected = false }), 1, Coverage{StateImpaired, ReasonNotConnected}},
		{"stale check", with(func(st *cases.FeedStatus) { st.LastCheckAt = now.Add(-StaleAfter - time.Second) }), 0,
			Coverage{StateImpaired, ReasonStaleCheck}},
		{"no check yet", with(func(st *cases.FeedStatus) { st.LastCheckAt = time.Time{} }), 0, Coverage{StateImpaired, ReasonStaleCheck}},
		{"open gap", healthy, 1, Coverage{StateImpaired, ReasonOpenGap}},
		{"fields missing since the last valid line", with(func(st *cases.FeedStatus) { st.LastFieldRejectAt = now.Add(-30 * time.Second) }), 0,
			Coverage{StateMissingFields, ReasonFieldsMissing}},
		{"an older bad line", with(func(st *cases.FeedStatus) { st.LastFieldRejectAt = now.Add(-2 * time.Minute) }), 0,
			Coverage{StateReceiving, ReasonRecent}},
		{"fields missing before any valid line", with(func(st *cases.FeedStatus) {
			st.FirstVerifiedAt, st.LastObservationAt, st.LastFieldRejectAt = time.Time{}, time.Time{}, now
		}), 0, Coverage{StateMissingFields, ReasonFieldsMissing}},
		{"waiting", with(func(st *cases.FeedStatus) { st.FirstVerifiedAt, st.LastObservationAt = time.Time{}, time.Time{} }), 0,
			Coverage{StateWaiting, ReasonNoFirst}},
		{"quiet", with(func(st *cases.FeedStatus) { st.LastObservationAt = now.Add(-IdleAfter - time.Second) }), 0,
			Coverage{StateUnverified, ReasonIdle}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Assess(tc.st, tc.gaps, now); got != tc.want {
				t.Errorf("Assess = %+v, want %+v", got, tc.want)
			}
		})
	}
	for _, s := range []State{StateImpaired, StateMissingFields, StateWaiting, StateUnverified, StateReceiving} {
		if s.Label() == string(s) {
			t.Errorf("state %s has no label", s)
		}
	}
}
