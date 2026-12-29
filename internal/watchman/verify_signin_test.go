package watchman

import (
	"slices"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Without a report, CheckSignInAnswer rejects the answer and shows the
// rule-based report with Watchman's unknowns. A report that claims
// sessions without a sessions_started row is rejected on that claim, and
// the rule-based report replaces it.
func TestCheckSignInAnswerRejects(t *testing.T) {
	start := time.Date(2026, 12, 29, 3, 0, 0, 0, time.UTC)
	sig := client.Signal{Code: "baseline_sign_in_failures", Service: "demo-app", Environment: "demo",
		WindowStart: start, WindowEnd: start.Add(time.Minute), ObservedRequests: 2844}
	three := 3

	none := CheckSignInAnswer("NW-42", sig, "E1", &three, nil, nil)
	if none.Verification != cases.Rejected || !slices.Equal(none.Problems, []string{"sign_in_report"}) ||
		none.Shown.Source != report.SourceDeterministic || none.Shown.Assessment != report.AssessmentSessionsUnknown || none.Review != nil {
		t.Errorf("no report: %+v", none)
	}
	if !slices.ContainsFunc(none.Unknowns, func(u SignInUnknown) bool { return u.Code == unknownFewerSessions }) {
		t.Errorf("unknowns = %+v, want the shortfall of 3 sign-ins without sessions", none.Unknowns)
	}

	claimed := report.DeterministicSignIn(report.BuildFacts(report.Signal{EvidenceID: "E1"}, nil))
	claimed.Source, claimed.SessionsStarted = report.SourceModel, report.SessionsClaim{Sessions: 16, Evidence: []string{}}
	got := CheckSignInAnswer("NW-42", sig, "E1", &three, nil, &claimed)
	if got.Verification != cases.Rejected || !slices.Contains(got.Problems, "sessions_started") || got.Shown.Source != report.SourceDeterministic {
		t.Errorf("claimed sessions: %+v", got)
	}
}
