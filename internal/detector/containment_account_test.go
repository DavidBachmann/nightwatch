package detector

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// resetContainment lists the demo app with its key, the sessions of feed
// and the account reset.
func resetContainment(feed string) config.Containment {
	ct := sessionContainment(feed)
	ct.Apps[0].AccountReset = true
	return ct
}

// accountContainment opens one sign-in failure case on the demo feed, as
// signInContainment does, with the account reset on for the demo app.
// With accounts, the feed's mapping trusts account_ref as tenant_ref.
func accountContainment(t *testing.T, accounts bool) (*signInHarness, *fakeResponder, string) {
	t.Helper()
	s := newSignInHarnessWith(t, func(c *config.Config) {
		if accounts {
			m := &c.Feeds[0].Mapping
			m.Fields.TenantRef = "account_ref"
			m.TrustedFields = append(slices.Clone(m.TrustedFields), "account_ref")
		}
	})
	s.w.containment = resetContainment(demoApp)
	f := &fakeResponder{}
	s.w.responder = f
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 70)
	s.burst(atMinute(70), time.Minute, 2844, 3)
	s.load(s.keyReads(atMinute(70)))
	s.evaluateThrough(atMinute(72))
	incs := s.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineSignInFailures {
		t.Fatalf("cases = %+v, want one sign-in case", incs)
	}
	s.reportSignInCase(signInModelReport(t), cases.Verified, "anthropic/claude-opus-5.5")
	at := s.clock.Now()
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeReset, ResetAt: &at, Attempts: 1}
	return s, f, incs[0].CaseID()
}

// accountCompletion is one request of the app that names account as its
// tenant.
func (s *signInHarness) accountCompletion(op, cred, account string, status int, at time.Time) observe.Observation {
	o := s.completion(op, cred, status, at)
	o.TenantRef = account
	return o
}

// On an application with account_reset, a sign-in case proposes to end
// every session of the account that its verified report names, and to
// require a password reset. The account is the target, and the session and
// its new operation stay on the card.
func TestAccountProposalFor(t *testing.T) {
	feeds := []config.Feed{{Name: demoApp, FlyApp: demoApp, Environment: "production",
		SignIn: config.FeedSignIn{Operation: signInOp, SessionPrefix: "sess-"}}}
	rec := doneRecord(cases.StateNeedsHuman, cases.JobResult{DisplayedReport: rawJSON(modelReport()), Verification: cases.Verified,
		ResponseModel: "anthropic/claude-opus-5.5", ReceivedAt: invAt.Add(time.Minute)})
	rec.Incident.Fingerprint = cases.Fingerprint{Signal: detect.BaselineSignInFailures, BaselineFeed: demoApp, Operation: signInOp,
		NoCredential: true, Key: detect.CredentialKey{Service: demoApp, Environment: "production"}}

	stubReviewTarget(t, reviewSession)
	p := proposalFor(rec, resetContainment(demoApp), feeds)
	if p == nil || p.Kind != actionsig.KindResetAccount || p.App != demoApp || p.CredentialRef != reviewAccount ||
		p.TargetName != reviewAccount || p.AccountRef != reviewAccount || p.SessionRef != reviewSession || p.Operation != reviewOperation ||
		p.ProposedBy != ProposedByModel || p.Model != "anthropic/claude-opus-5.5" {
		t.Fatalf("proposal = %+v", p)
	}
	// Without account_reset the same case ends the one session.
	if p := proposalFor(rec, sessionContainment(demoApp), feeds); p == nil || p.Kind != actionsig.KindInvalidateSession ||
		p.CredentialRef != reviewSession || p.SessionRef != "" {
		t.Errorf("proposal without account_reset = %+v", p)
	}
	// An account ref that cannot name an action target offers nothing.
	r := demoReview(reviewSession)
	r.AccountRef = strings.Repeat("a", 129)
	stubReview(t, r, true)
	if p := proposalFor(rec, resetContainment(demoApp), feeds); p != nil {
		t.Errorf("proposal for a long account ref = %+v, want none", p)
	}
}

// The whole path of an account reset: the detector proposes it, a person
// approves the account, the detector signs reset_account and wakes the
// responder, and its own count of the feed verifies the effect from the
// account's session requests and sign-ins. The card, the steps, the
// thread, the timeline and the audit word the reset.
func TestAccountContainmentEndToEnd(t *testing.T) {
	s, f, id := accountContainment(t, true)
	stubReviewTarget(t, reviewSession)
	s.w.runContainment(ctx)
	c := s.caseJSON("/v1/incidents/" + id).Containment
	if c == nil || c.State != ContainmentProposed || c.Action != actionsig.KindResetAccount ||
		c.ActionText != "End all sessions and require a password reset" || c.SessionRef != reviewSession || c.AccountRef != reviewAccount ||
		c.Operation != reviewOperation || c.CredentialRef != reviewAccount || c.Application != "Demo analytics API" ||
		c.Affects != "Every session of this account, and its password." || c.OthersLabel != "Other sessions and keys" ||
		c.OtherKeys != "No change" || c.Reversal != "The account owner sets a new password." ||
		c.ApproveText != "End all sessions and require a password reset" || c.Note != "This does not undo what was already read." ||
		!c.CanApprove {
		t.Fatalf("proposed card = %+v", c)
	}
	_, cookie := s.signIn("")
	_, page := s.sessionPage("/cases/"+id, cookie)
	for _, want := range []string{`data-action="reset_account"`, `<dd id="containment-action">End all sessions and require a password reset</dd>`,
		`<dd id="containment-session">` + reviewSession + `</dd>`, `<dd id="containment-account">` + reviewAccount + `</dd>`,
		`<span id="containment-approve-label">End all sessions and require a password reset</span>`,
		`id="containment-target" type="hidden" name="credential_ref" value="` + reviewAccount + `"`,
		"End all sessions of the account and require a password reset."} {
		if !strings.Contains(page, want) {
			t.Errorf("the case page lacks %s", want)
		}
	}
	// The investigation names the action that the card offers.
	if strings.Contains(page, "Review ending the session") {
		t.Errorf("the case page still recommends ending one session")
	}

	if status, body := s.approveTarget(id, reviewSession); status != http.StatusConflict || !strings.Contains(body, "target") {
		t.Errorf("approve the session on an account reset = %d %s", status, body)
	}
	status, body := s.approveTarget(id, reviewAccount)
	var resp ContainmentResponse
	if err := json.Unmarshal([]byte(body), &resp); status != http.StatusOK || err != nil || resp.Kind != actionsig.KindResetAccount ||
		resp.CredentialRef != reviewAccount {
		t.Fatalf("approve = %d %s", status, body)
	}
	s.clock.Advance(time.Second)
	s.w.runContainment(ctx)
	envs := f.calls()
	if len(envs) != 1 {
		t.Fatalf("responder calls = %d, want 1", len(envs))
	}
	pub := s.cfg.WakeSigning.PrivateKey.Public().(ed25519.PublicKey)
	act, err := actionsig.Open(envs[0], map[string]ed25519.PublicKey{s.cfg.WakeSigning.KeyID: pub}, s.clock.Now())
	if err != nil || act.Kind != actionsig.KindResetAccount || act.App != demoApp || act.CredentialRef != reviewAccount ||
		act.CaseID != id || act.ApprovalID != resp.ApprovalID {
		t.Fatalf("signed action = %+v, %v", act, err)
	}

	c = s.caseJSON("/v1/incidents/" + id).Containment
	if c.State != ContainmentDone ||
		!strings.Contains(c.StatusText, "The application accepted the instruction to end all sessions and require a password reset at") ||
		c.Effect.State != EffectPending || c.Effect.Since == nil ||
		!strings.HasPrefix(c.Effect.Text, "The detector counts the requests and sign-ins of this account from") {
		t.Fatalf("done card = %+v", c)
	}
	since := *c.Effect.Since
	s.clock.Set(since)
	if e := s.caseJSON("/v1/incidents/" + id).Containment.Effect; e.State != EffectUnverified ||
		e.Text != "Effect unverified: no request or sign-in of this account since the application reset it. "+
			"No request by another session or key since then." {
		t.Errorf("effect without requests = %+v", e)
	}

	obs := []observe.Observation{
		s.accountCompletion(reviewOperation, reviewSession, reviewAccount, 200, since.Add(-time.Second)),
		s.accountCompletion(reviewOperation, reviewSession, reviewAccount, 401, since.Add(2*time.Second)),
		s.accountCompletion("GET "+accountRoute, "sess-00000000000b0007", reviewAccount, 401, since.Add(3*time.Second)),
		s.accountCompletion(signInOp, "", reviewAccount, 403, since.Add(time.Second)),
		s.accountCompletion(signInOp, "", "", 401, since.Add(2*time.Second)),
		s.accountCompletion("GET "+accountRoute, "sess-00000000000b0001", "acct-0001", 200, since.Add(2*time.Second)),
		s.accountCompletion(signInOp, "", "acct-0001", 200, since.Add(2*time.Second)),
		s.accountCompletion("GET "+recordsRoute, vendorCred, "", 200, since.Add(3*time.Second)),
	}
	s.load(obs)
	s.clock.Set(since.Add(10 * time.Second))
	v := s.caseJSON("/v1/incidents/" + id)
	c = v.Containment
	want := fmt.Sprintf("Effect verified: 2 requests with this account's sessions and 1 sign-in with the old password refused since %s UTC, "+
		"and none succeeded. Other sessions and keys: 2 requests succeeded.", clockSecond(since))
	if e := c.Effect; e.State != EffectVerified || e.Refused != 3 || e.SucceededAfter != 0 || e.OthersOK != 2 || e.Text != want ||
		e.At == nil || !e.At.Equal(since.Add(time.Second)) {
		t.Errorf("verified effect = %+v\nwant %q", e, want)
	}
	check := stepOfContainment(c, "check")
	wantCheck := fmt.Sprintf("The first request or sign-in of this account was refused at %s UTC. Since then 2 requests with its "+
		"sessions and 1 sign-in with the old password got refused, and none succeeded.", clockSecond(since.Add(time.Second)))
	if check.State != StepDone || check.Label != "This account refused" || check.Text != wantCheck {
		t.Errorf("check step = %+v\nwant %q", check, wantCheck)
	}
	if others := stepOfContainment(c, "others"); others.State != StepDone || others.Label != "2 other requests succeeded" {
		t.Errorf("others step = %+v", others)
	}
	if i := slices.IndexFunc(v.Timeline, func(e TimelineEntry) bool { return e.Text == want }); i < 0 {
		t.Errorf("timeline lacks the effect: %+v", v.Timeline)
	}

	inc := s.harness.record(caseNumber(t, id))
	th, _ := s.threadJSON(id)
	i := slices.IndexFunc(th.Messages, func(m ThreadMessage) bool { return m.ID == id+"/contained" })
	if i < 0 {
		t.Fatalf("thread = %+v, want the contained follow-up", th.Messages)
	}
	wantThread := fmt.Sprintf("The application ended all sessions of %s and required a password reset at %s UTC, on the approval of "+
		"sara. From %s UTC, 2 requests with that account's sessions and 1 sign-in with the old password got refused, and none "+
		"succeeded. Requests with other sessions and keys still succeed: 2 requests since then.",
		reviewAccount, clockSecond(inc.Containment.RevokedAt), clockSecond(since))
	if m := th.Messages[i]; m.Text != wantThread {
		t.Errorf("thread follow-up = %q\nwant %q", m.Text, wantThread)
	}
	for _, a := range inc.Audit {
		if strings.HasPrefix(a.Action, "containment.") && (!strings.Contains(a.Result, reviewAccount) || strings.Contains(a.Result, "revoke")) {
			t.Errorf("audit row %s = %q", a.Action, a.Result)
		}
	}

	// A sign-in of the account after the grace fails the effect.
	s.load([]observe.Observation{s.accountCompletion(signInOp, "", reviewAccount, 200, since.Add(5*time.Second))})
	c = s.caseJSON("/v1/incidents/" + id).Containment
	if e := c.Effect; e.State != EffectFailed || e.SucceededAfter != 1 ||
		e.Text != fmt.Sprintf("Effect failed: 1 sign-in to this account still succeeded after %s UTC.", clockSecond(since)) {
		t.Errorf("failed effect = %+v", e)
	}
	if check := stepOfContainment(c, "check"); check.State != StepFailed || check.Label != "This account still works" {
		t.Errorf("check step after a success = %+v", check)
	}
}

// A feed whose mapping names no account cannot show the effect of a
// reset: the card says so and counts nothing, also no other client.
func TestAccountContainmentWithoutAccountsInTheFeed(t *testing.T) {
	s, _, id := accountContainment(t, false)
	stubReviewTarget(t, reviewSession)
	s.w.runContainment(ctx)
	if status, body := s.approveTarget(id, reviewAccount); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, body)
	}
	s.clock.Advance(time.Second)
	s.w.runContainment(ctx)
	c := s.caseJSON("/v1/incidents/" + id).Containment
	s.load([]observe.Observation{s.accountCompletion("GET "+recordsRoute, vendorCred, "", 200, c.Effect.Since.Add(time.Second))})
	s.clock.Set(c.Effect.Since.Add(10 * time.Second))
	c = s.caseJSON("/v1/incidents/" + id).Containment
	if e := c.Effect; e.State != EffectUnverified || e.OthersOK != 0 ||
		!strings.HasPrefix(e.Text, "Effect unverified: the paired feed names no account, so the detector cannot count") ||
		!strings.Contains(e.Text, "tenant_ref") {
		t.Errorf("effect = %+v", e)
	}
	if others := stepOfContainment(c, "others"); !strings.HasPrefix(others.Text, "Not counted: the detector cannot count this account") {
		t.Errorf("others step = %+v", others)
	}
}

// At execution, the detector checks the account again: when the report names a
// session of another account, or the application no longer offers the
// reset, nothing goes out.
func TestAccountContainmentRechecksTheTarget(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *signInHarness){
		"another account": func(t *testing.T, s *signInHarness) {
			r := demoReview("sess-00000000000c0001")
			r.AccountRef = "acct-0001"
			stubReview(t, r, true)
		},
		"the reset turned off": func(_ *testing.T, s *signInHarness) { s.w.containment = sessionContainment(demoApp) },
	} {
		t.Run(name, func(t *testing.T) {
			s, f, id := accountContainment(t, true)
			stubReviewTarget(t, reviewSession)
			s.w.runContainment(ctx)
			if status, body := s.approveTarget(id, reviewAccount); status != http.StatusOK {
				t.Fatalf("approve = %d %s", status, body)
			}
			change(t, s)
			s.w.executeContainment(ctx)
			if len(f.calls()) != 0 {
				t.Error("the responder ran")
			}
			c := s.caseJSON("/v1/incidents/" + id).Containment
			if c == nil || c.State != ContainmentFailed || c.ErrorCode != cases.CodeTargetChanged ||
				!strings.Contains(c.StatusText, "the target is no longer the account of the session") {
				t.Errorf("card = %+v", c)
			}
		})
	}
}

// A result in the words of an invalidation never counts as the reset's.
func TestAccountContainmentRefusesASessionResult(t *testing.T) {
	s, f, id := accountContainment(t, true)
	stubReviewTarget(t, reviewSession)
	at := s.clock.Now()
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeInvalidated, InvalidatedAt: &at,
		Attempts: 1}
	s.w.runContainment(ctx)
	s.approveTarget(id, reviewAccount)
	s.w.runContainment(ctx)
	c := s.caseJSON("/v1/incidents/" + id).Containment
	if c == nil || c.State != ContainmentFailed || c.ErrorCode != "wrong_kind" ||
		!strings.HasSuffix(c.StatusText, "Check the account before you approve again.") {
		t.Errorf("card = %+v", c)
	}
}

// The card that ends one session says that the password still works, and
// the stylesheet shows that line for that action alone.
func TestSignInNextStepNamesTheOfferedAction(t *testing.T) {
	v := CaseView{
		SignIn: &SignInView{Review: &SignInReview{SessionRef: reviewSession, AccountRef: reviewAccount}},
		Report: &report.Report{RecommendedAction: report.Action{Type: report.ActionReviewSessionInvalidation}},
	}
	session := cases.CaseRecord{Containment: &cases.Containment{Kind: actionsig.KindInvalidateSession}}
	if got := signInNextStep(v, session, true); !strings.HasPrefix(got, "End session "+reviewSession) {
		t.Errorf("next step with a session card = %q", got)
	}
	reset := cases.CaseRecord{Containment: &cases.Containment{Kind: actionsig.KindResetAccount}}
	want := "End all sessions of account " + reviewAccount + " and require a password reset. " +
		"Nightwatch cannot tell who started session " + reviewSession + "."
	if got := signInNextStep(v, reset, true); got != want {
		t.Errorf("next step with a reset card = %q\nwant %q", got, want)
	}
	// After the action, the next step says what is still open.
	reset.Containment.State = cases.ContainmentDone
	want = "Account " + reviewAccount + " can sign in again only after its owner sets a new password. Tell the owner, and review what " +
		"session " + reviewSession + " read."
	if got := signInNextStep(v, reset, true); got != want {
		t.Errorf("next step after the reset = %q\nwant %q", got, want)
	}
	session.Containment.State = cases.ContainmentDone
	want = "Session " + reviewSession + " has ended, but the password still works. Reset the password of account " + reviewAccount + "."
	if got := signInNextStep(v, session, true); got != want {
		t.Errorf("next step after the session ended = %q\nwant %q", got, want)
	}
	if got := recommendationText(reset, report.ActionReviewSessionInvalidation); got != resetRecommendation {
		t.Errorf("thread recommendation with a reset card = %q", got)
	}
	if got := recommendationText(session, report.ActionReviewSessionInvalidation); got != recommendations[report.ActionReviewSessionInvalidation] {
		t.Errorf("thread recommendation with a session card = %q", got)
	}
}

func TestSessionCardSaysThePasswordStillWorks(t *testing.T) {
	s, _, id := signInContainment(t)
	stubReviewTarget(t, reviewSession)
	s.w.runContainment(ctx)
	_, cookie := s.signIn("")
	_, page := s.sessionPage("/cases/"+id, cookie)
	if !strings.Contains(page, `<span>This does not undo what was already read.<span class="containment-note-session"> `+
		`The password still works.</span></span>`) {
		t.Error("the session card lacks the password line")
	}
	if !strings.Contains(page, `<p id="containment-open" class="containment-open">`) || !strings.Contains(page,
		"<span>The password still works. Whoever signed in can sign in again until the owner resets it.</span></p>") {
		t.Error("the session card lacks the line about the open password")
	}
	// The note's short line shows only for an action that ends one session
	// before the application ended it. The open line takes its place then,
	// and only for that action.
	want := map[string]bool{
		`.containment:not([data-action="invalidate_session"]) .containment-note-session`:                  false,
		`.containment[data-containment="done"] .containment-note-session`:                                 false,
		`.containment:not([data-action="invalidate_session"][data-containment="done"]) .containment-open`: false,
	}
	for _, r := range cssRules(string(stylesheet)) {
		for _, sel := range selectors(r.selector) {
			if _, ok := want[sel]; ok && hidesBox.MatchString(r.body) {
				want[sel] = true
			}
		}
	}
	for sel, found := range want {
		if !found {
			t.Errorf("the stylesheet has no rule that hides %s", sel)
		}
	}
}

// stepOfContainment returns the step of a card with the name, or a zero
// step.
func stepOfContainment(c *ContainmentView, name string) ContainmentStep {
	for _, s := range c.Steps {
		if s.Name == name {
			return s
		}
	}
	return ContainmentStep{}
}
