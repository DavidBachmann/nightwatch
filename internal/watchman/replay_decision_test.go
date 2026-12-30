package watchman_test

import (
	"encoding/json"
	"html"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// A captured run whose operator approved ending a session hands that
// approval to the visitor. The timeline's decision stands before the
// approval and names the button and the session. The case page and the
// live view hold the visitor's button and no form, and the approval entry
// carries the visitor's words.
func TestReplayHandsTheApprovalToTheVisitor(t *testing.T) {
	dir, _, _ := watchman.CaptureSessionContainmentForReplay(t)
	routes := []string{watchman.SignInAccountOp, watchman.SignInExportOp}
	rs := renderRun(t, dir, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, routes)
	d := rs.tl.Decision
	if d == nil {
		t.Fatal("the timeline holds no decision")
	}
	if d.Label != "End this session" || d.Target != "Session 16" || d.Href != "/cases/NW-42#containment" || d.At >= d.ApprovedAt ||
		d.PlayMS <= 0 || d.PlayMS >= rs.tl.PlayMS {
		t.Errorf("decision = %+v", *d)
	}
	for _, p := range []string{"/cases/NW-42", "/live"} {
		page := string(rs.files[p])
		if !strings.Contains(page, `<button id="containment-decide-button" class="button danger" type="button">`) {
			t.Errorf("%s lacks the visitor's button", p)
		}
		if strings.Contains(page, "<form") {
			t.Errorf("%s holds a form", p)
		}
	}
	act := html.UnescapeString(string(rs.files["/"]))
	want := `data-visitor="You approved ending Session 16. In the live run, an operator approved at ` + d.ApprovedAt[11:19] + ` UTC."`
	if !strings.Contains(act, want) {
		t.Errorf("the approval entry lacks %s", want)
	}
}

// A captured run whose operator approved the reset of an account publishes,
// renders and plays. The decision names the reset and the account by its
// replay-local name, the card holds the operator card's fixed texts for
// the kind, and the Activity tells the approval in both voices, the
// application's answer, the refused request, the refused sign-in in a line
// of its own, the later request and a closing that says what is true. The
// recommendation and the last step of the live view name the reset. No
// file names the account or the session as the application does.
func TestReplayOfAnAccountReset(t *testing.T) {
	dir, operator := watchman.CaptureAccountResetForReplay(t)
	routes := []string{watchman.SignInAccountOp, watchman.SignInExportOp}
	rs := renderRun(t, dir, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, routes)
	d := rs.tl.Decision
	if d == nil {
		t.Fatal("the timeline holds no decision")
	}
	account := d.Target
	if d.Label != "End all sessions and require a password reset" || !regexp.MustCompile(`^Account [1-9][0-9]*$`).MatchString(account) ||
		d.Href != "/cases/NW-42#containment" || d.At >= d.ApprovedAt || d.PlayMS <= 0 || d.PlayMS >= rs.tl.PlayMS {
		t.Errorf("decision = %+v", *d)
	}
	if rs.tl.Incomplete {
		t.Error("the replay of the reset is incomplete")
	}

	var end watchman.CaseLive
	if err := json.Unmarshal(rs.files["/cases/NW-42/live.json"], &end); err != nil || end.Containment == nil {
		t.Fatalf("the last case frame holds no card: %v", err)
	}
	c := end.Containment
	got := []string{c.Action, c.ActionText, c.Affects, c.OthersLabel, c.OtherKeys, c.Note, c.Reversal, c.ApproveText}
	wantCard := []string{operator.Action, operator.ActionText, operator.Affects, operator.OthersLabel, operator.OtherKeys, operator.Note,
		operator.Reversal, operator.ApproveText}
	if !slices.Equal(got, wantCard) || c.Action != "reset_account" || c.AccountRef != account {
		t.Errorf("public card %q of %s, want the operator's %q of %s", got, c.AccountRef, wantCard, account)
	}
	if e := c.Effect; e.State != "verified" || e.Refused != 3 || e.SignInsRefused != 1 || operator.Effect.SignInsRefused != 1 {
		t.Errorf("public effect = %+v, want 3 refused, 1 of them a sign-in", e)
	}

	page := html.UnescapeString(string(rs.files["/"]))
	for _, want := range []string{
		"An operator approved ending all sessions of " + account + " and requiring a password reset.",
		`data-visitor="You approved ending all sessions of ` + account + ` and requiring a password reset. In the live run, an operator ` +
			`approved at ` + d.ApprovedAt[11:19] + ` UTC."`,
		"The application accepted the instruction to end all sessions of " + account + " and require a password reset. " +
			"Acceptance does not prove the effect.",
		"After the application reset " + account + ", the detector saw 1 request with its sessions refused, and none succeeded.",
		"A sign-in to " + account + " with the old password was refused: the password must be reset.",
		"A session of " + account + " made another request. The application refused it. 2 requests with its sessions refused since the reset.",
		"Every session of " + account + " ended. In total, the application refused 2 requests with its sessions and 1 sign-in with " +
			"the old password after the reset. The reset does not undo what was already read. The case stays open for review.",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the Activity lacks %q", want)
		}
	}
	casePage := html.UnescapeString(string(rs.files["/cases/NW-42"]))
	if !strings.Contains(casePage, "End all sessions of the account and require a password reset.") {
		t.Error("the case page does not recommend the reset")
	}
	// The check of the investigator's work ends with what happened after:
	// the reset of the account and the card's steps.
	for _, want := range []string{`<section id="work" class="block work"`,
		": End all sessions and require a password reset (" + account + ").</p>",
		"<li>An operator approved ending all sessions and requiring a password reset at "} {
		if !strings.Contains(casePage, want) {
			t.Errorf("the check of the investigator's work lacks %q", want)
		}
	}
	if live := string(rs.files["/live.json"]); !strings.Contains(live, "The old password no longer works. The case stays open for review.") {
		t.Error("the last step of the live view does not say that the old password no longer works")
	}
	private := regexp.MustCompile(`acct-[0-9]{4}|sess-[0-9a-f]{16}`)
	for p, b := range rs.files {
		if m := private.Find(b); m != nil {
			t.Errorf("%s names %s", p, m)
		}
		if strings.Contains(string(b), "Invalidat") || strings.Contains(string(b), "invalidating") {
			t.Errorf("%s says invalidate", p)
		}
	}
}
