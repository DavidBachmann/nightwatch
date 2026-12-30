package detector

import (
	"html"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The session rows of another application: the case page builds its facts
// with the same session source check as the detector's verification, so it
// names the missing sessions_started result as a gap. The detector's own
// unknowns stand beside the assessment, apart from the report's words,
// and the live view's handoff keeps one line per code.
func TestSignInViewsShowDetectorsUnknowns(t *testing.T) {
	s, _, inc := signInWithContainment(t)
	h := s.harness
	other := map[string]any{"name": "bookings-app", "service": "nw-bookings", "environment": "production"}
	rows := signInRowsOf(other)
	if f := report.BuildFacts(report.Signal{EvidenceID: "E1"}, evidenceItems(rows)); f.Sessions == nil {
		t.Fatal("without the source check the rows make no sessions fact, so this test proves nothing")
	}
	h.evidence.setRows(rows)
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, signInModelReport(t))))
	h.dispatch()

	v := h.caseJSON("/v1/incidents/" + inc.CaseID())
	if !slices.Contains(v.Gaps, "No usable sessions_started result for the signal window.") {
		t.Errorf("gaps = %q, want the missing sessions_started result", v.Gaps)
	}
	si := v.SignIn
	if si == nil || len(si.DetectorUnknowns) != 5 || si.SuccessfulSignIns == nil || *si.SuccessfulSignIns != 3 {
		t.Fatalf("sign-in view = %+v", si)
	}

	page := s.get("/cases/" + inc.CaseID())
	for _, want := range []string{`data-unknowns="2"`, `<div id="story-detector" class="story-detector" data-unknowns="2" data-coverage="complete">`,
		`<li id="story-unknown-1" data-code="session_source_mismatch">`, `<li id="story-unknown-2" data-code="sessions_fewer_than_sign_ins">`,
		"For the same reason, the detector did not use 3 more evidence rows.",
		"Evidence E2 holds sessions of the session source bookings-app for nw-bookings in production", html.EscapeString(detectorWords),
		"<strong>Gap.</strong> No usable sessions_started result for the signal window."} {
		if !strings.Contains(page, want) {
			t.Errorf("case page lacks %q", want)
		}
	}
	story := page[strings.Index(page, `id="story-verdict"`):]
	story = story[:strings.Index(story, "</section>")]
	if a, w, n := strings.Index(story, `id="story-assessment"`), strings.Index(story, `id="story-detector"`),
		strings.Index(story, `id="story-next-step"`); a < 0 || w < a || n < w {
		t.Errorf("story order: assessment %d, the detector's unknowns %d, next step %d", a, w, n)
	}

	live, _ := s.liveJSON()
	if live.Case == nil || live.Case.Investigation == nil || live.Case.Investigation.Handoff == nil {
		t.Fatalf("live case = %+v", live.Case)
	}
	ho := live.Case.Investigation.Handoff
	var codes []string
	for _, u := range ho.Detector {
		codes = append(codes, u.Code)
	}
	if !slices.Equal(codes, []string{unknownSessionSource, unknownFewerSessions}) || ho.DetectorWords != detectorWords ||
		!strings.HasSuffix(ho.Detector[0].Text, "For the same reason, the detector did not use 3 more evidence rows.") {
		t.Errorf("handoff unknowns = %+v", ho.Detector)
	}
	if fewer := si.DetectorUnknowns[4].Text; ho.Unknown == fewer || ho.Detector[1].Text != fewer {
		t.Errorf("handoff repeats the detector's unknown as the report's: unknown %q, detector %+v", ho.Unknown, ho.Detector)
	}
}

// A sessions_started result with partial coverage: the case page and the
// handoff say what that coverage means, and complete coverage says
// nothing.
func TestSignInViewsShowPartialSessionCoverage(t *testing.T) {
	s, _, inc := signInWithContainment(t)
	h := s.harness
	rows := signInRows()
	rows[1].Coverage = "partial"
	rows[1].Gaps = []client.Gap{{Code: "session_records_behind"}}
	h.evidence.setRows(rows)
	h.investigator.setRespond(answer(signInAnswer(investigator.StatusReported, signInModelReport(t))))
	h.dispatch()

	v := h.caseJSON("/v1/incidents/" + inc.CaseID())
	if v.SignIn == nil || v.SignIn.SessionCoverage != "partial" || !strings.HasPrefix(v.SignIn.CoverageText(), "Session coverage is partial") {
		t.Fatalf("sign-in view = %+v", v.SignIn)
	}
	page := s.get("/cases/" + inc.CaseID())
	if !strings.Contains(page, `data-coverage="partial"`) || !strings.Contains(page, `<li id="story-coverage" data-code="session_coverage">`) {
		t.Error("the case page does not show the partial session coverage")
	}
	live, _ := s.liveJSON()
	if ho := live.Case.Investigation.Handoff; ho == nil || ho.Coverage != v.SignIn.CoverageText() {
		t.Errorf("handoff = %+v, want the coverage text", ho)
	}
	if (SignInView{SessionCoverage: "complete"}).CoverageText() != "" || (SignInView{}).CoverageText() != "" {
		t.Error("complete coverage or no sessions_started result has a coverage text")
	}
}
