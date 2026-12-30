package detector

import (
	"slices"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Without a report, CheckSignInAnswer rejects the answer and shows the
// rule-based report with the detector's unknowns. A report that claims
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

	// A report without a judgment is checked as it came: its claim of
	// sessions without a sessions_started row fails.
	claimed := report.DeterministicSignIn(report.BuildFacts(report.Signal{EvidenceID: "E1"}, nil))
	claimed.Source, claimed.SessionsStarted, claimed.Judgment = report.SourceModel, report.SessionsClaim{Sessions: 16, Evidence: []string{}}, nil
	got := CheckSignInAnswer("NW-42", sig, "E1", &three, nil, &claimed)
	if got.Verification != cases.Rejected || !slices.Contains(got.Problems, "sessions_started") || got.Shown.Source != report.SourceDeterministic {
		t.Errorf("claimed sessions: %+v", got)
	}
}

// The detector builds the report again from the judgment and its own fetch of
// the rows. Counts that the investigator's copy changed do not reach the
// shown report. A judgment that names a session without a new operation
// that returned records, or states a number that no row states, is
// rejected.
func TestCheckSignInAnswerRebuilds(t *testing.T) {
	sig := client.Signal{Code: "baseline_sign_in_failures", Service: demoApp, Environment: "production",
		WindowStart: atMinute(70), WindowEnd: atMinute(71), ObservedRequests: 2844, ExpectedRequests: 1}
	three := 3
	rows := signInRows()

	sent := signInModelReport(t)
	sent.SessionsStarted.Sessions = 99
	sent.FollowedSessions[2].Operations[1].NewForAccount = false
	sent.RecommendedAction.Evidence = []string{"E2"}
	got := CheckSignInAnswer("NW-42", sig, "E1", &three, rows, &sent)
	if got.Verification != cases.Verified || got.Shown.Source != report.SourceModel || got.Shown.SessionsStarted.Sessions != signInStarted ||
		!got.Shown.FollowedSessions[2].Operations[1].NewForAccount || !slices.Equal(got.Shown.RecommendedAction.Evidence, []string{"E5"}) ||
		got.Shown.Judgment == nil || got.Shown.Summary != sent.Judgment.Summary || got.Review == nil {
		t.Errorf("rebuilt: %+v", got)
	}

	for _, tt := range []struct {
		name  string
		edit  func(*report.SignInJudgment)
		field string
	}{
		{"a session to review that only read", func(j *report.SignInJudgment) { j.ReviewSession = signInSessionRef(14) }, "review_session"},
		{"an unmeasured number", func(j *report.SignInJudgment) { j.Summary = "The app returned 900 distinct records." }, "summary"},
	} {
		r := signInModelReport(t)
		tt.edit(r.Judgment)
		got := CheckSignInAnswer("NW-42", sig, "E1", &three, rows, &r)
		if got.Verification != cases.Rejected || !slices.Contains(got.Problems, tt.field) || got.Shown.Source != report.SourceDeterministic ||
			got.Shown.ReviewSession != signInSessionRef(signInExport) || got.Review != nil {
			t.Errorf("%s: %+v", tt.name, got)
		}
	}
}
