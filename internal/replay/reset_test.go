package replay

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// The fixed texts of the detector's card of an account reset.
const (
	resetAffects  = "Every session of this account, and its password."
	resetReversal = "The account owner sets a new password."
)

// resetCard makes the fixture's card a done reset of the account of the
// fixture's session, with the effect e. The check step takes the state
// that the detector gives the effect.
func resetCard(c *detector.ContainmentView, e detector.ContainmentEffect) {
	c.Action, c.ApproveText, c.Affects, c.Reversal = resetKind, resetText, resetAffects, resetReversal
	c.OthersLabel = "Other sessions and keys"
	c.State, c.Title, c.Result, c.Effect = "done", "Action accepted", "accepted", e
	check := map[string]string{"verified": "done", "failed": "failed", "unverified": "pending", "pending": "active"}[e.State]
	c.Steps = []detector.ContainmentStep{{Name: "approved", State: "done", At: &fixtureTime}, {Name: "accepted", State: "done"},
		{Name: "check", State: check}, {Name: "others", State: "done"}}
}

// resetCaseLive is a filled case frame whose card is a done reset with
// the effect e.
func resetCaseLive(t *testing.T, e detector.ContainmentEffect) detector.CaseLive {
	t.Helper()
	var v detector.CaseLive
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	resetCard(v.Containment, e)
	return v
}

// The card of a reset holds the fixed texts of the detector's card for the
// kind, with the replay-local names: the action and its button, what it
// affects, the other clients, the note and the reversal. Its status and
// steps say what an operator approved and what the application accepted.
// A frame read back converts again to the same frame.
func TestTheResetCardSaysWhatTheOperatorCardSays(t *testing.T) {
	v := resetCaseLive(t, detector.ContainmentEffect{State: "verified", Refused: 3, SignInsRefused: 1, OthersOK: 275,
		Since: &fixtureTime, At: &fixtureTime})
	cl, err := PublicCaseLive(v, fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	c := cl.Containment
	got := []string{c.Action, c.ActionText, c.ApproveText, c.Affects, c.OthersLabel, c.OtherKeys, c.Note, c.Reversal, c.SessionRef,
		c.AccountRef, c.StatusText, c.Effect.Text}
	want := []string{"reset_account", "End all sessions and require a password reset", "End all sessions and require a password reset",
		resetAffects, "Other sessions and keys", "No change", "This does not undo what was already read.", resetReversal,
		"Session 1", "Account 1",
		"Approved at 09:00:00 UTC. The application accepted the instruction to end all sessions and require a password reset. " +
			"Acceptance does not prove the effect. The detector counts the effect below.",
		"Effect verified: 2 requests with this account's sessions and 1 sign-in with the old password got refused since the application " +
			"reset it, and none succeeded."}
	if !slices.Equal(got, want) {
		t.Errorf("card:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if c.Effect.SignInsRefused != 1 || c.Effect.Refused != 3 {
		t.Errorf("effect = %+v, want 3 refused, 1 of them sign-ins", c.Effect)
	}
	var steps []string
	for _, s := range c.Steps {
		steps = append(steps, s.Label+": "+s.Text)
	}
	wantSteps := []string{
		"Approved: An operator approved ending all sessions and requiring a password reset at 09:00:00 UTC.",
		"Application accepted: The application accepted the instruction to end all sessions and require a password reset.",
		"This account refused: " + want[11],
		"275 other requests succeeded: Requests of other sessions and keys still succeed: 275 requests.",
	}
	if !slices.Equal(steps, wantSteps) {
		t.Errorf("steps:\n%s\nwant:\n%s", strings.Join(steps, "\n"), strings.Join(wantSteps, "\n"))
	}
	local := fixtureScope
	local.local = true
	var back detector.CaseLive
	if err := into(&back, cl); err != nil {
		t.Fatal(err)
	}
	again, err := PublicCaseLive(back, local)
	if err != nil {
		t.Fatalf("the frame read back fails: %v", err)
	}
	if a, b := mustJSON(cl), mustJSON(again); string(a) != string(b) {
		t.Errorf("the frame read back converts to another frame at %s", diffPath(a, b))
	}
	for _, s := range []string{"invalidat", "Invalidat"} {
		if strings.Contains(string(mustJSON(cl)), s) {
			t.Errorf("the public frame says %q", s)
		}
	}
}

// The effect of a reset names the requests with the account's sessions
// and its sign-ins apart: the refused count less the sign-ins, and the
// sign-ins. A zero part is left out. The check step has the detector's words
// for the account.
func TestTheResetEffectWords(t *testing.T) {
	for _, tt := range []struct {
		name         string
		effect       detector.ContainmentEffect
		text, label  string
		checkingText string
	}{
		{"requests and a sign-in refused", detector.ContainmentEffect{State: "verified", Refused: 3, SignInsRefused: 1},
			"Effect verified: 2 requests with this account's sessions and 1 sign-in with the old password got refused since the application " +
				"reset it, and none succeeded.", "This account refused", ""},
		{"requests refused", detector.ContainmentEffect{State: "verified", Refused: 2},
			"Effect verified: 2 requests with this account's sessions got refused since the application reset it, and none succeeded.",
			"This account refused", ""},
		{"a sign-in refused", detector.ContainmentEffect{State: "verified", Refused: 1, SignInsRefused: 1},
			"Effect verified: 1 sign-in with the old password got refused since the application reset it, and none succeeded.",
			"This account refused", ""},
		{"a request and a sign-in succeeded", detector.ContainmentEffect{State: "failed", Refused: 1, SucceededAfter: 2, SignInsSucceeded: 1},
			"Effect failed: 1 request with this account's sessions and 1 sign-in to this account still succeeded.", "This account still works", ""},
		{"nothing came", detector.ContainmentEffect{State: "unverified"},
			"Effect unverified: no request or sign-in of this account since the application reset it.", "Not verified yet", ""},
		{"in the grace", detector.ContainmentEffect{State: "pending"}, "The detector counts the effect once the grace is over.",
			"The detector counts", "The detector counts the requests and sign-ins of this account."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cl, err := PublicCaseLive(resetCaseLive(t, tt.effect), fixtureScope)
			if err != nil {
				t.Fatal(err)
			}
			c := cl.Containment
			check := c.Steps[2]
			wantText := tt.text
			if tt.checkingText != "" {
				wantText = tt.checkingText
			}
			if c.Effect.Text != tt.text || check.Label != tt.label || check.Text != wantText {
				t.Errorf("effect %q, check %q: %q\nwant %q, %q: %q", c.Effect.Text, check.Label, check.Text, tt.text, tt.label, wantText)
			}
		})
	}
}

// Only a reset counts sign-ins, and its sign-ins lie within its totals.
// Another count of sign-ins stops the conversion.
func TestSignInCountsNeedAReset(t *testing.T) {
	for _, tt := range []struct {
		name   string
		action string
		effect detector.ContainmentEffect
		field  string
	}{
		{"a sign-in of a session action", "invalidate_session", detector.ContainmentEffect{State: "verified", Refused: 2, SignInsRefused: 1},
			"containment.effect.sign_ins_refused"},
		{"a sign-in of a revoke", "revoke_credential", detector.ContainmentEffect{State: "failed", SucceededAfter: 2, SignInsSucceeded: 1},
			"containment.effect.sign_ins_refused"},
		{"more refused sign-ins than refusals", resetKind, detector.ContainmentEffect{State: "verified", Refused: 1, SignInsRefused: 2},
			"containment.effect.sign_ins_refused"},
		{"more sign-ins that succeeded than successes", resetKind,
			detector.ContainmentEffect{State: "failed", SucceededAfter: 1, SignInsSucceeded: 2}, "containment.effect.sign_ins_succeeded"},
		{"a negative count", resetKind, detector.ContainmentEffect{State: "verified", Refused: 1, SignInsRefused: -1},
			"containment.effect.sign_ins_refused"},
	} {
		v := resetCaseLive(t, tt.effect)
		v.Containment.Action = tt.action
		var fe *FieldError
		if _, err := PublicCaseLive(v, fixtureScope); !errors.As(err, &fe) || fe.Field != tt.field {
			t.Errorf("%s: error = %v, want a problem with %s", tt.name, err, tt.field)
		}
	}
}

// When the card offers the reset, the recommendation of a sign-in report
// names the reset, on the live view, the case page and the case view, as
// the detector does. With a card that ends one session, or no card, it names
// ending the session.
func TestTheRecommendationFollowsTheCard(t *testing.T) {
	const session = "End the session, then reset the account's password."
	for _, tt := range []struct {
		name   string
		action string
		want   string
	}{
		{"reset", resetKind, resetActionLabel},
		{"one session", "invalidate_session", session},
		{"no card", "", session},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fx := newFixture(t, "zq", 1)
			var l detector.LiveView
			var cl detector.CaseLive
			var cv detector.CaseView
			for _, v := range []any{&l, &cl, &cv} {
				fx.fill(reflect.ValueOf(v).Elem(), "")
			}
			cards := []**detector.ContainmentView{&l.Case.Containment, &cl.Containment, &cv.Containment}
			for _, c := range cards {
				switch tt.action {
				case "":
					*c = nil
				case resetKind:
					resetCard(*c, detector.ContainmentEffect{State: "verified", Refused: 1})
				default:
					(*c).Action = tt.action
				}
			}
			l.Case.Investigation.Handoff.Action = "review_session_invalidation"
			cl.Investigation.Handoff.Action = "review_session_invalidation"
			cv.Report.RecommendedAction.Type = "review_session_invalidation"
			pl, err := PublicLive(l, fixtureScope)
			if err != nil {
				t.Fatal(err)
			}
			pcl, err := PublicCaseLive(cl, fixtureScope)
			if err != nil {
				t.Fatal(err)
			}
			pcv, err := PublicCase(cv, fixtureScope)
			if err != nil {
				t.Fatal(err)
			}
			got := []string{pl.Case.Investigation.Handoff.ActionLabel, pcl.Investigation.Handoff.ActionLabel, pcv.Report.ActionLabel}
			if !slices.Equal(got, []string{tt.want, tt.want, tt.want}) {
				t.Errorf("recommendations %q, want %q", got, tt.want)
			}
		})
	}
}

// publicReset publishes a capture of the fixture views whose card is a
// done reset with the effect e, and returns the public directory.
func publicReset(t *testing.T, e detector.ContainmentEffect) string {
	t.Helper()
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	edit := func(b []byte, card func(any) **detector.ContainmentView, v any) []byte {
		if err := json.Unmarshal(b, v); err != nil {
			t.Fatal(err)
		}
		resetCard(*card(v), e)
		out, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	live = edit(live, func(v any) **detector.ContainmentView { return &v.(*detector.LiveView).Case.Containment }, &detector.LiveView{})
	caseLive = edit(caseLive, func(v any) **detector.ContainmentView { return &v.(*detector.CaseLive).Containment }, &detector.CaseLive{})
	view = edit(view, func(v any) **detector.ContainmentView { return &v.(*detector.CaseView).Containment }, &detector.CaseView{})
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	out := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), out, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"}); err != nil {
		t.Fatal(err)
	}
	return out
}

// The renderer checks the words of a reset's effect against its counts:
// a sign-in count that the text does not tell, a text that the counts do
// not tell, and more sign-ins than refusals each stop the render.
func TestRenderSiteChecksTheResetEffect(t *testing.T) {
	e := detector.ContainmentEffect{State: "verified", Refused: 3, SignInsRefused: 1, Since: &fixtureTime, At: &fixtureTime}
	pub := publicReset(t, e)
	if _, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatalf("render of a reset = %v", err)
	}
	for _, tt := range []struct {
		name, file string
		change     func([]byte) []byte
		want       string
	}{
		{"a sign-in count that the text does not tell", "case/000003.json", replace(`"sign_ins_refused": 1`, `"sign_ins_refused": 2`),
			"case/000003.json: containment.effect.text is not what the converter writes"},
		{"a text that the counts do not tell", "live/000001.json",
			replace(`2 requests with this account's sessions and 1 sign-in`, `3 requests with this account's sessions and 1 sign-in`),
			"live/000001.json: case.containment.effect.text is not what the converter writes"},
		{"more sign-ins than refusals", "views/000002.json", replace(`"sign_ins_refused": 1`, `"sign_ins_refused": 4`),
			"views/000002.json: containment.effect.sign_ins_refused: more than the refused requests and sign-ins"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pub := publicReset(t, e)
			tamper(t, pub, tt.file, tt.change)
			_, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("render = %v, want an error with %q", err, tt.want)
			}
		})
	}
}

// resetRun is effectRun for a reset of Account 6.
func resetRun(effects ...ContainmentEffect) (moments []moment, start, end time.Time) {
	moments, start, end = effectRun(effects...)
	for i, m := range moments {
		c := *m.Case
		cont := *c.Containment
		cont.Action = resetKind
		c.Containment = &cont
		moments[i].Case = &c
	}
	return moments, start, end
}

// Activity tells a reset of an account: the approval in the operator's
// words and in the visitor's, the application's answer, and the detector's
// count, with the requests with the account's sessions and its sign-ins
// apart. Each later refused sign-in gets a line of its own, and later
// requests get the lines of a session, within the same cap. A verified
// reset closes with what is true. No entry says who signed in.
func TestActivityTellsAReset(t *testing.T) {
	at := time.Date(2026, 12, 20, 11, 25, 14, 0, time.UTC)
	verified := func(refused, signIns int64) ContainmentEffect {
		return ContainmentEffect{State: "verified", Refused: refused, SignInsRefused: signIns, At: &at}
	}
	failed := func(succeeded, signIns int64) ContainmentEffect {
		return ContainmentEffect{State: "failed", Refused: 1, SucceededAfter: succeeded, SignInsSucceeded: signIns, At: &at}
	}
	const rest = " after the reset. The reset does not undo what was already read. The case stays open for review."
	request := func(n, total int) string {
		if n == 1 {
			return fmt.Sprintf("success A session of Account 6 made another request. The application refused it. %d requests with its "+
				"sessions refused since the reset.", total)
		}
		return fmt.Sprintf("success The sessions of Account 6 made %d more requests. The application refused them. %d requests with its "+
			"sessions refused since the reset.", n, total)
	}
	const signIn = "success A sign-in to Account 6 with the old password was refused: the password must be reset."
	for _, tt := range []struct {
		name    string
		effects []ContainmentEffect
		entries []string
		closing string
	}{
		{"a request, then a sign-in, then a request", []ContainmentEffect{verified(1, 0), verified(2, 1), verified(3, 1)}, []string{
			"success After the application reset Account 6, the detector saw 1 request with its sessions refused, and none succeeded.",
			signIn, request(1, 2),
		}, "Every session of Account 6 ended. In total, the application refused 2 requests with its sessions and 1 sign-in with the old password" + rest},
		{"both at once", []ContainmentEffect{verified(2, 1)}, []string{
			"success After the application reset Account 6, the detector saw 1 request with its sessions and 1 sign-in with the old " +
				"password refused, and none succeeded.",
		}, "Every session of Account 6 ended. In total, the application refused 1 request with its sessions and 1 sign-in with the old password" + rest},
		{"only a sign-in", []ContainmentEffect{verified(1, 1)}, []string{
			"success After the application reset Account 6, the detector saw 1 sign-in with the old password refused, and none succeeded.",
		}, "Every session of Account 6 ended. In total, the application refused 1 sign-in with the old password" + rest},
		{"requests and sign-ins in one later frame", []ContainmentEffect{verified(1, 0), verified(5, 2)}, []string{
			"success After the application reset Account 6, the detector saw 1 request with its sessions refused, and none succeeded.",
			request(2, 3), "success 2 sign-ins to Account 6 with the old password were refused: the password must be reset.",
		}, "Every session of Account 6 ended. In total, the application refused 3 requests with its sessions and 2 sign-ins with the old password" + rest},
		{"an account that keeps trying", []ContainmentEffect{verified(1, 0), verified(2, 0), verified(3, 1), verified(4, 1), verified(5, 2),
			verified(6, 2), verified(8, 3)}, []string{
			"success After the application reset Account 6, the detector saw 1 request with its sessions refused, and none succeeded.",
			request(1, 2), signIn, request(1, 3), signIn, request(2, 5), signIn,
		}, "Every session of Account 6 ended. In total, the application refused 5 requests with its sessions and 3 sign-ins with the old password" + rest},
		{"verified, then failed", []ContainmentEffect{verified(1, 0), failed(1, 1), failed(3, 1)}, []string{
			"success After the application reset Account 6, the detector saw 1 request with its sessions refused, and none succeeded.",
			"problem After the application reset Account 6, the detector saw 1 sign-in still succeed.",
			"problem The sessions of Account 6 made 2 more requests, and they succeeded. 2 requests with its sessions succeeded since the reset.",
		}, closingTexts[endContainFailed]},
		{"a sign-in that succeeded later", []ContainmentEffect{failed(1, 0), failed(2, 1)}, []string{
			"problem After the application reset Account 6, the detector saw 1 request with its sessions still succeed.",
			"problem A sign-in to Account 6 succeeded after the reset.",
		}, closingTexts[endContainFailed]},
		{"nothing came", []ContainmentEffect{{State: "unverified"}}, []string{
			"follow The detector saw no request or sign-in of Account 6 after the application reset it, so it cannot verify the effect yet.",
		}, closingTexts[endContainUnverified]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			moments, start, end := resetRun(tt.effects...)
			last := moments[len(moments)-1].Case
			entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42",
				"Surge of failed sign-ins on Booking API", start, end, outcome(last.State, last), nil)
			if err != nil {
				t.Fatal(err)
			}
			var effects []string
			for _, e := range slices.Backward(entries) {
				if e.Source == sourceDetector && (strings.Contains(e.Text, "Account 6") || strings.Contains(e.Text, "sign-in")) &&
					!strings.HasPrefix(e.Text, "An operator approved") && !strings.HasPrefix(e.Text, "The detector opened") {
					effects = append(effects, e.Tone+" "+e.Text)
				}
				for _, bad := range []string{"attacker", "owner", "signed in", "Session 16"} {
					if strings.Contains(e.Text, bad) {
						t.Errorf("entry %q says %q", e.Text, bad)
					}
				}
			}
			if !slices.Equal(effects, tt.entries) {
				t.Errorf("effect entries:\n%s\nwant:\n%s", strings.Join(effects, "\n"), strings.Join(tt.entries, "\n"))
			}
			if entries[0].Text != tt.closing || !entries[0].At.Equal(end) {
				t.Errorf("closing = %s %q, want %q at the end", entries[0].At.Format("15:04:05"), entries[0].Text, tt.closing)
			}
		})
	}

	// The approval, in both voices, and the application's answers.
	moments, start, end := resetRun(verified(1, 0))
	entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42",
		"Surge of failed sign-ins on Booking API", start, end, endContainVerified, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s %s %s %s", e.At.Format("15:04:05"), e.Source, e.Tone, e.Text))
		if strings.HasPrefix(e.Text, "An operator approved") && e.Visitor != "You approved ending all sessions of Account 6 and requiring a "+
			"password reset. In the live run, an operator approved at 11:24:56 UTC." {
			t.Errorf("the approval's visitor words = %q", e.Visitor)
		}
	}
	for _, want := range []string{
		"11:24:56 Detector follow An operator approved ending all sessions of Account 6 and requiring a password reset.",
		"11:25:06 Booking API routine The application accepted the instruction to end all sessions of Account 6 and require a password " +
			"reset. Acceptance does not prove the effect.",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("entries lack %q:\n%s", want, strings.Join(got, "\n"))
		}
	}
	for result, want := range map[string]string{
		"refused": "The application refused the instruction to end all sessions of Account 6 and require a password reset. " +
			"The account is unchanged.",
		"not_run": "The instruction to end all sessions of Account 6 and require a password reset was not carried out.",
		"unknown": "The outcome of the instruction to end all sessions of Account 6 and require a password reset is unknown.",
	} {
		moments, start, end := resetRun(ContainmentEffect{State: "pending"})
		c := *moments[len(moments)-1].Case
		cont := *c.Containment
		cont.State, cont.Result = "failed", result
		cont.Steps = []ContainmentStep{{Name: "approved", State: "done"}, {Name: "accepted", State: "failed"}}
		c.Containment = &cont
		moments[len(moments)-1].Case = &c
		entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42",
			"Surge of failed sign-ins on Booking API", start, end, endContainRefused, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(entries, func(e detector.DemoEntry) bool { return e.Text == want }) {
			t.Errorf("%s: entries lack %q", result, want)
		}
	}
}
