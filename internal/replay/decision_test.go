package replay

import (
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// decisionSite publishes and renders a run whose case frame shows a
// proposed containment of the kind action at 10 seconds, and whose live
// frame shows it at 20 seconds. With approve, an operator approves it at
// 50 seconds, and the frames at 52 and 60 seconds show it running and
// done. Without approve, it stays proposed to the end.
func decisionSite(t *testing.T, action string, approve bool) (Timeline, string) {
	t.Helper()
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	at := func(s int) *time.Time {
		v := fixtureTime.Add(time.Duration(s) * time.Second)
		return &v
	}
	proposed := func() *watchman.ContainmentView {
		var cl watchman.CaseLive
		if err := json.Unmarshal(caseLive, &cl); err != nil {
			t.Fatal(err)
		}
		c := cl.Containment
		c.Action, c.ApproveText, c.State, c.Title, c.Result = action, approveText(action), "proposed", "Review containment", ""
		c.ApprovedAt, c.ExecutedAt, c.AppStatus, c.Steps = nil, nil, nil, nil
		c.Effect = watchman.ContainmentEffect{State: "pending"}
		return c
	}
	running := func() *watchman.ContainmentView {
		c := proposed()
		c.State, c.Title, c.ApprovedAt = "running", "Containment running", at(50)
		c.Steps = []watchman.ContainmentStep{{Name: "approved", State: "done", At: at(50)}, {Name: "accepted", State: "active"}}
		return c
	}
	done := func() *watchman.ContainmentView {
		c := running()
		c.State, c.Title, c.Result, c.ExecutedAt = "done", "Containment accepted", "accepted", at(51)
		c.Effect = watchman.ContainmentEffect{State: "verified", Refused: 2, Since: at(51), At: at(58)}
		c.Steps = []watchman.ContainmentStep{{Name: "approved", State: "done", At: at(50)}, {Name: "accepted", State: "done", At: at(51)},
			{Name: "check", State: "done", At: at(58)}, {Name: "others", State: "done"}}
		return c
	}
	type step struct {
		s          int
		live, card *watchman.ContainmentView
	}
	steps := []step{{0, nil, nil}, {10, nil, proposed()}, {20, proposed(), proposed()}, {52, proposed(), proposed()},
		{60, proposed(), proposed()}}
	if approve {
		steps[3].live, steps[3].card, steps[4].live, steps[4].card = running(), running(), done(), done()
	}
	var cv watchman.CaseView
	if err := json.Unmarshal(view, &cv); err != nil {
		t.Fatal(err)
	}
	cv.Containment = steps[len(steps)-1].card
	endView, _ := json.Marshal(cv)
	c := newTestCapture(t, capture.Format)
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	for _, st := range steps {
		var l watchman.LiveView
		var cl watchman.CaseLive
		if err := json.Unmarshal(live, &l); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(caseLive, &cl); err != nil {
			t.Fatal(err)
		}
		l.UpdatedAt, cl.UpdatedAt = *at(st.s), *at(st.s)
		l.Case.Containment, cl.Containment = st.live, st.card
		lb, _ := json.Marshal(l)
		cb, _ := json.Marshal(cl)
		c.save("frames", "/live.json", 200, lb, "")
		c.save("frames", "/cases/NW-42/live.json", 200, cb, "")
	}
	c.save("views", "/v1/incidents/NW-42", 200, endView, "end")
	pub := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "site")
	if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatal(err)
	}
	var tl Timeline
	b, err := os.ReadFile(filepath.Join(out, "replay", "timeline.json"))
	if err != nil || json.Unmarshal(b, &tl) != nil {
		t.Fatalf("timeline = %s, %v", b, err)
	}
	return tl, out
}

// A run with an approved containment hands the approval to the visitor:
// the timeline's decision stands at the last story moment before the
// approval and after the proposal, so the proposal and the report show.
// The span from there to the approval plays in about a second. The
// approval's Activity entry carries the visitor's words, and the case
// page's card holds the visitor's button, which is no form.
func TestAnApprovedContainmentWaitsForTheVisitor(t *testing.T) {
	for _, tc := range []struct {
		action, label, target, visitor string
	}{
		{"invalidate_session", "End this session", "Session 1", "You approved ending Session 1. In the live run, an operator approved at 09:00:50 UTC."},
		{"revoke_credential", "Revoke this key", "the Acme Analytics key",
			"You approved revoking the Acme Analytics key. In the live run, an operator approved at 09:00:50 UTC."},
		{"reset_account", "End all sessions and require a password reset", "Account 1", "You approved ending all sessions of Account 1 " +
			"and requiring a password reset. In the live run, an operator approved at 09:00:50 UTC."},
	} {
		t.Run(tc.action, func(t *testing.T) {
			tl, out := decisionSite(t, tc.action, true)
			d := tl.Decision
			if d == nil {
				t.Fatal("the timeline holds no decision")
			}
			want := Decision{At: "2026-12-30T09:00:20.000Z", ApprovedAt: "2026-12-30T09:00:50.000Z", Label: tc.label, Target: tc.target,
				Href: "/cases/NW-42#containment"}
			if got := *d; got.At != want.At || got.ApprovedAt != want.ApprovedAt || got.Label != want.Label || got.Target != want.Target ||
				got.Href != want.Href {
				t.Errorf("decision = %+v, want %+v", got, want)
			}
			var before, span int64
			for _, s := range tl.Segments {
				switch {
				case s.To <= d.At:
					before += s.PlayMS
				case s.From >= d.At && s.To <= d.ApprovedAt:
					span += s.PlayMS
				}
			}
			if d.PlayMS != before {
				t.Errorf("the decision stands at %d ms of play, want %d: the play before its moment", d.PlayMS, before)
			}
			if span <= 0 || span > 1500 {
				t.Errorf("the 30 seconds up to the approval play in %d ms, want 1.5 s or less", span)
			}
			page, err := os.ReadFile(filepath.Join(out, "cases", "NW-42.html"))
			if err != nil {
				t.Fatal(err)
			}
			text := html.UnescapeString(string(page))
			if !strings.Contains(text, `data-visitor="`+tc.visitor+`"`) {
				t.Errorf("the approval entry lacks the visitor's words %q", tc.visitor)
			}
			for _, want := range []string{`id="containment-decide"`, `<button id="containment-decide-button" class="button danger" type="button">`,
				"If you do not decide, the replay goes on by itself, as the live run did."} {
				if !strings.Contains(text, want) {
					t.Errorf("the case page lacks %q", want)
				}
			}
			if strings.Contains(text, "<form") {
				t.Error("the case page holds a form")
			}
		})
	}
}

// A containment that no operator approved hands nothing to the visitor:
// the timeline has no decision and no entry has the visitor's words.
func TestNoDecisionWithoutAnApproval(t *testing.T) {
	tl, out := decisionSite(t, "invalidate_session", false)
	if tl.Decision != nil {
		t.Errorf("decision = %+v, want none", *tl.Decision)
	}
	b, err := os.ReadFile(filepath.Join(out, "replay", "timeline.json"))
	if err != nil || strings.Contains(string(b), `"decision"`) {
		t.Errorf("timeline.json holds a decision: %v", err)
	}
	page, err := os.ReadFile(filepath.Join(out, "cases", "NW-42.html"))
	if err != nil || strings.Contains(string(page), "data-visitor") {
		t.Errorf("an Activity entry has the visitor's words: %v", err)
	}
}

// The spans from the decision to the approval play in approvalPlay
// together, also when an action cuts them. A wait for another action
// still plays in decisionPlay.
func TestTheApprovalPlaysInASecond(t *testing.T) {
	start := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	for _, tc := range []struct {
		name  string
		acts  []time.Time
		plays []int64
	}{
		{"one span", []time.Time{at(50), at(91)}, []int64{3000, 3000, 1000, 8000, 3000}},
		{"a span cut by an acknowledgement", []time.Time{at(35), at(50), at(91)}, []int64{3000, 3000, 500, 500, 8000, 3000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			segs, total, _ := segments([]time.Time{at(10), at(20)}, tc.acts, start, at(120), interval{at(20), at(50)})
			var plays []int64
			for _, s := range segs {
				plays = append(plays, s.PlayMS)
			}
			var sum int64
			for _, p := range tc.plays {
				sum += p
			}
			if !slices.Equal(plays, tc.plays) || total != sum {
				t.Errorf("segments = %+v, total %d, want plays %v", segs, total, tc.plays)
			}
		})
	}
}
