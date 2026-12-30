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
)

const (
	reviewSession   = "sess-00000000000a0001"
	reviewAccount   = "acct-0007"
	reviewOperation = "GET " + customersExport
)

// demoReview is the review session of the demo story, from the demo app's
// session source.
func demoReview(ref string) SignInReview {
	return SignInReview{SessionRef: ref, AccountRef: reviewAccount, Operation: reviewOperation, EvidenceID: "E5",
		Source: "demo-app", Service: demoApp, Environment: "production"}
}

// stubReviewTarget makes the case's checked sign-in report name ref for
// review, or no session when ref is empty, until the test ends.
func stubReviewTarget(t *testing.T, ref string) {
	t.Helper()
	stubReview(t, demoReview(ref), ref != "")
}

// stubReview makes the case's checked sign-in report name r for review,
// or no session without ok, until the test ends.
func stubReview(t *testing.T, r SignInReview, ok bool) {
	t.Helper()
	old := sessionReviewTarget
	sessionReviewTarget = func(cases.CaseRecord) (SignInReview, bool) {
		if !ok {
			return SignInReview{}, false
		}
		return r, true
	}
	t.Cleanup(func() { sessionReviewTarget = old })
}

// sessionContainment lists the demo app with its key and the sessions of
// feed.
func sessionContainment(feed string) config.Containment {
	return config.Containment{
		Responder: config.Responder{URL: "http://127.0.0.1:1", Token: spritesToken, Timeout: config.Duration(time.Minute)},
		Apps: []config.ContainmentApp{{App: demoApp, Name: "Demo analytics API", Feed: feed, Reversal: "Issue a new key",
			Sessions: true, Credentials: []config.ContainmentCredential{{CredentialRef: vendorCred, Name: "analytics-sync"}}}},
	}
}

func TestSessionProposalFor(t *testing.T) {
	ct := sessionContainment(demoApp)
	feeds := []config.Feed{{Name: demoApp, FlyApp: demoApp, Environment: "production",
		SignIn: config.FeedSignIn{Operation: signInOp, SessionPrefix: "sess-"}}}
	signIn := func() cases.CaseRecord {
		rec := doneRecord(cases.StateNeedsHuman, cases.JobResult{DisplayedReport: rawJSON(modelReport()), Verification: cases.Verified,
			ResponseModel: "anthropic/claude-opus-5.5", ReceivedAt: invAt.Add(time.Minute)})
		rec.Incident.Fingerprint = cases.Fingerprint{Signal: detect.BaselineSignInFailures, BaselineFeed: demoApp, Operation: signInOp,
			NoCredential: true, Key: detect.CredentialKey{Service: demoApp, Environment: "production"}}
		return rec
	}

	stubReviewTarget(t, reviewSession)
	p := proposalFor(signIn(), ct, feeds)
	if p == nil || p.Kind != actionsig.KindInvalidateSession || p.App != demoApp || p.CredentialRef != reviewSession ||
		p.TargetName != reviewSession || p.AccountRef != reviewAccount || p.Operation != reviewOperation ||
		p.ProposedBy != ProposedByModel || p.Model != "anthropic/claude-opus-5.5" {
		t.Fatalf("proposal = %+v", p)
	}

	elsewhere := signIn()
	elsewhere.Incident.Fingerprint.BaselineFeed = "other-feed"
	closed := signIn()
	closed.Incident.State = cases.StateResolved
	noSessions := sessionContainment(demoApp)
	noSessions.Apps[0].Sessions = false
	for name, try := range map[string]struct {
		rec   cases.CaseRecord
		ct    config.Containment
		feeds []config.Feed
	}{
		"a case of another feed":    {elsewhere, ct, feeds},
		"a resolved case":           {closed, ct, feeds},
		"an app without sessions":   {signIn(), noSessions, feeds},
		"a feed without the prefix": {signIn(), ct, []config.Feed{{Name: demoApp}}},
		"containment off":           {signIn(), config.Containment{}, feeds},
	} {
		if p := proposalFor(try.rec, try.ct, try.feeds); p != nil {
			t.Errorf("%s: proposal = %+v, want none", name, p)
		}
	}

	otherApp := sessionContainment(demoApp)
	otherApp.Apps[0].App = "nightwatch-demo"
	otherEnv := slices.Clone(feeds)
	otherEnv[0].Environment = "staging"
	for name, try := range map[string]struct {
		edit  func(*SignInReview)
		ct    config.Containment
		feeds []config.Feed
	}{
		"a ref without the prefix":        {func(r *SignInReview) { r.SessionRef = "tok-0123456789abcdef" }, ct, feeds},
		"a bad account ref":               {func(r *SignInReview) { r.AccountRef = "acct 7" }, ct, feeds},
		"a bad operation":                 {func(r *SignInReview) { r.Operation = "export everything" }, ct, feeds},
		"another application's sessions":  {func(r *SignInReview) { r.Source, r.Service = "booking-app", "nw-bookings" }, ct, feeds},
		"sessions of another environment": {func(r *SignInReview) { r.Environment = "staging" }, ct, feeds},
		"no session source":               {func(r *SignInReview) { r.Source, r.Service, r.Environment = "", "", "" }, ct, feeds},
		"an app that is not the source's": {nil, otherApp, feeds},
		"a feed of another environment":   {nil, ct, otherEnv},
	} {
		r := demoReview(reviewSession)
		if try.edit != nil {
			try.edit(&r)
		}
		stubReview(t, r, true)
		if p := proposalFor(signIn(), try.ct, try.feeds); p != nil {
			t.Errorf("%s: proposal = %+v, want none", name, p)
		}
	}
	stubReviewTarget(t, "")
	if p := proposalFor(signIn(), ct, feeds); p != nil {
		t.Errorf("a case without a verified target = %+v, want none", p)
	}
}

// signInContainment opens one sign-in failure case on the demo feed, with
// containment on for the demo app's sessions, a fake responder and the
// investigator's verified answer. It returns the case ID.
func signInContainment(t *testing.T) (*signInHarness, *fakeResponder, string) {
	t.Helper()
	s := newSignInHarness(t)
	s.w.containment = sessionContainment(demoApp)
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
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeInvalidated, InvalidatedAt: &at,
		Attempts: 1}
	return s, f, incs[0].CaseID()
}

func (s *signInHarness) approveTarget(caseID, target string) (int, string) {
	s.t.Helper()
	status, _, body := s.operatorCall(http.MethodPost, "/v1/incidents/"+caseID+"/containment/approval", "bearer "+operatorToken,
		fmt.Sprintf(`{"actor": "sara", "credential_ref": %q}`, target))
	return status, body
}

// The whole path for a sign-in case: the verified report names a session,
// the detector proposes to end it, a person approves through the API,
// the detector signs invalidate_session and wakes the responder, and its own
// count of the paired feed verifies the effect: the session's later
// requests got 401, and other sessions and the key still succeed. The
// card, the live view, the thread and the audit speak of the session and
// never of a revoke.
func TestSessionContainmentEndToEnd(t *testing.T) {
	s, f, id := signInContainment(t)
	stubReviewTarget(t, reviewSession)
	s.w.runContainment(ctx)
	c := s.caseJSON("/v1/incidents/" + id).Containment
	if c == nil || c.State != ContainmentProposed || c.Action != actionsig.KindInvalidateSession || c.ActionText != "End one session" ||
		c.SessionRef != reviewSession || c.AccountRef != reviewAccount || c.Operation != reviewOperation ||
		c.CredentialRef != reviewSession || c.Application != "Demo analytics API" || c.Affects != "Every request with this session's token." ||
		c.OthersLabel != "Other sessions and keys" || c.OtherKeys != "No change" || c.Reversal != "The account can sign in again." ||
		c.ApproveText != "End this session" || c.ProposedBy != ProposedByModel || !c.CanApprove {
		t.Fatalf("proposed card = %+v", c)
	}
	_, cookie := s.signIn("")
	_, page := s.sessionPage("/cases/"+id, cookie)
	for _, want := range []string{`data-action="invalidate_session"`, `<dd id="containment-action">End one session</dd>`,
		`<dd id="containment-session">` + reviewSession + `</dd>`, `<dd id="containment-account">` + reviewAccount + `</dd>`,
		`<dd id="containment-operation">` + reviewOperation + `</dd>`, `<dt id="containment-others-label">Other sessions and keys</dt>`,
		`<span id="containment-approve-label">End this session</span>`,
		`id="containment-target" type="hidden" name="credential_ref" value="` + reviewSession + `"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the case page lacks %s", want)
		}
	}
	if strings.Contains(page, "Revoke this key") {
		t.Error("the case page offers to revoke a key")
	}

	if status, body := s.approveTarget(id, vendorCred); status != http.StatusConflict || !strings.Contains(body, "target") {
		t.Errorf("approve a key on the sign-in case = %d %s", status, body)
	}
	status, body := s.approveTarget(id, reviewSession)
	var resp ContainmentResponse
	if err := json.Unmarshal([]byte(body), &resp); status != http.StatusOK || err != nil || resp.Kind != actionsig.KindInvalidateSession ||
		resp.CredentialRef != reviewSession {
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
	if err != nil || act.Kind != actionsig.KindInvalidateSession || act.App != demoApp || act.CredentialRef != reviewSession ||
		act.CaseID != id || act.ApprovalID != resp.ApprovalID {
		t.Fatalf("signed action = %+v, %v", act, err)
	}

	c = s.caseJSON("/v1/incidents/" + id).Containment
	if c.State != ContainmentDone || !strings.Contains(c.StatusText, "The application accepted the instruction to end the session at") ||
		strings.Contains(c.StatusText, "revoke") || c.Effect.State != EffectPending || c.Effect.Since == nil ||
		!strings.HasPrefix(c.Effect.Text, "The detector counts the requests with this session from") {
		t.Fatalf("done card = %+v", c)
	}
	since := *c.Effect.Since
	s.clock.Set(since)
	if e := s.caseJSON("/v1/incidents/" + id).Containment.Effect; e.State != EffectUnverified ||
		e.Text != sessionWords.noRequest+". No request by another session or key since then." {
		t.Errorf("effect without requests = %+v", e)
	}

	obs := []observe.Observation{
		s.completion(reviewOperation, reviewSession, 200, since.Add(-time.Second)),
		s.completion("GET "+accountRoute, "sess-00000000000b0001", 200, since.Add(2*time.Second)),
		s.completion(reviewOperation, "sess-00000000000b0001", 200, since.Add(2*time.Second)),
		s.completion("GET "+recordsRoute, vendorCred, 200, since.Add(3*time.Second)),
		s.completion(signInOp, "", 200, since.Add(3*time.Second)),
		s.completion("GET "+accountRoute, "sess-00000000000b0002", 401, since.Add(3*time.Second)),
	}
	for i := range 4 {
		obs = append(obs, s.completion(reviewOperation, reviewSession, 401, since.Add(time.Duration(i+1)*time.Second)))
	}
	s.load(obs)
	s.clock.Set(since.Add(10 * time.Second))
	v := s.caseJSON("/v1/incidents/" + id)
	c = v.Containment
	want := fmt.Sprintf("Effect verified: 4 requests with this session refused since %s UTC, and none succeeded. "+
		"Other sessions and keys: 3 requests succeeded.", clockSecond(since))
	if e := c.Effect; e.State != EffectVerified || e.Refused != 4 || e.SucceededAfter != 0 || e.OthersOK != 3 || e.Text != want {
		t.Errorf("verified effect = %+v\nwant %q", e, want)
	}
	for _, e := range v.Timeline {
		if strings.Contains(e.Text, "containment") && strings.Contains(strings.ToLower(e.Text), "revoke") {
			t.Errorf("timeline entry speaks of a revoke: %q", e.Text)
		}
	}

	live, _ := s.liveJSON()
	if lc := live.Case; lc == nil || lc.Containment == nil || lc.Containment.Action != c.Action || lc.Containment.ActionText != c.ActionText ||
		lc.Containment.StatusText != c.StatusText || lc.Containment.Effect.Text != c.Effect.Text {
		t.Errorf("live containment = %+v, want the card's words", live.Case)
	}
	if r := stepOf(live.Case, "resolution"); r.State != LiveStepPending ||
		r.Text != "Open. The case stays open for review after the approved containment." {
		t.Errorf("resolution step after the approved containment = %+v", r)
	}

	inc := s.harness.record(caseNumber(t, id))
	th, _ := s.threadJSON(id)
	i := slices.IndexFunc(th.Messages, func(m ThreadMessage) bool { return m.ID == id+"/contained" })
	if i < 0 {
		t.Fatalf("thread = %+v, want the contained follow-up", th.Messages)
	}
	wantThread := fmt.Sprintf("The application ended session %s of %s at %s UTC, on the approval of sara. From %s UTC, 4 requests "+
		"using that session got refused, and none succeeded. Requests with other sessions and keys still succeed: 3 requests since then.",
		reviewSession, reviewAccount, clockSecond(inc.Containment.RevokedAt), clockSecond(since))
	if m := th.Messages[i]; m.Kind != ThreadFollowUp || m.Text != wantThread {
		t.Errorf("thread follow-up = %q\nwant %q", m.Text, wantThread)
	}
	if got := containmentRows(inc); !slices.Equal(got, []string{"Detector containment.proposed", "sara containment.approved",
		"Detector containment.executed"}) {
		t.Errorf("audit = %v", got)
	}
	for _, a := range inc.Audit {
		if strings.HasPrefix(a.Action, "containment.") && (!strings.Contains(a.Result, "session "+reviewSession) ||
			strings.Contains(a.Result, "revoke")) {
			t.Errorf("audit row %s = %q", a.Action, a.Result)
		}
	}
	if a := inc.Audit[slices.IndexFunc(inc.Audit, func(a cases.AuditEntry) bool { return a.Action == cases.AuditContainmentExecuted })]; !strings.HasPrefix(a.Result, "ended session "+reviewSession) {
		t.Errorf("executed row = %q", a.Result)
	}

	// A success of the session after the grace fails the effect.
	s.load([]observe.Observation{s.completion(reviewOperation, reviewSession, 200, since.Add(5*time.Second))})
	if e := s.caseJSON("/v1/incidents/" + id).Containment.Effect; e.State != EffectFailed || e.SucceededAfter != 1 ||
		!strings.HasPrefix(e.Text, "Effect failed: 1 request with this session still succeeded") {
		t.Errorf("failed effect = %+v", e)
	}
}

// caseNumber returns the incident ID of a case ID such as NW-42.
func caseNumber(t *testing.T, caseID string) int64 {
	t.Helper()
	var n int64
	if _, err := fmt.Sscanf(caseID, "NW-%d", &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A sign-in case whose report names no verified session gets no proposal.
func TestSessionContainmentWithoutTarget(t *testing.T) {
	s, f, id := signInContainment(t)
	stubReviewTarget(t, "")
	s.w.runContainment(ctx)
	if c := s.caseJSON("/v1/incidents/" + id).Containment; c != nil {
		t.Errorf("card = %+v, want none", c)
	}
	if c := s.harness.record(caseNumber(t, id)).Containment; c == nil || c.State != cases.ContainmentNone {
		t.Errorf("containment = %+v, want evaluated with nothing offered", c)
	}
	if len(f.calls()) != 0 {
		t.Error("the responder ran")
	}
}

// At execution, the detector checks the session again: when the case's checked
// report names another session, or none, nothing goes out.
func TestSessionContainmentRechecksTheTarget(t *testing.T) {
	for name, next := range map[string]string{"another session": "sess-00000000000c0001", "no session": ""} {
		t.Run(name, func(t *testing.T) {
			s, f, id := signInContainment(t)
			stubReviewTarget(t, reviewSession)
			s.w.runContainment(ctx)
			if status, body := s.approveTarget(id, reviewSession); status != http.StatusOK {
				t.Fatalf("approve = %d %s", status, body)
			}
			stubReviewTarget(t, next)
			s.w.executeContainment(ctx)
			if len(f.calls()) != 0 {
				t.Error("the responder ran")
			}
			c := s.caseJSON("/v1/incidents/" + id).Containment
			if c == nil || c.State != ContainmentFailed || c.Result != cases.ContainmentNotRun || c.ErrorCode != cases.CodeTargetChanged ||
				!strings.Contains(c.StatusText, "the target is no longer the session that the case's checked report names") {
				t.Errorf("card = %+v", c)
			}
		})
	}
}

// A result in the words of a revoke never counts as the invalidation's.
func TestSessionContainmentRefusesARevokeResult(t *testing.T) {
	s, f, id := signInContainment(t)
	stubReviewTarget(t, reviewSession)
	at := s.clock.Now()
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeRevoked, RevokedAt: &at, Attempts: 1}
	s.w.runContainment(ctx)
	s.approveTarget(id, reviewSession)
	s.w.runContainment(ctx)
	c := s.caseJSON("/v1/incidents/" + id).Containment
	if c == nil || c.State != ContainmentFailed || c.Result != cases.ContainmentNoAnswer || c.ErrorCode != "wrong_kind" ||
		c.StatusText != "Approved by sara at "+clockSecond(*c.ApprovedAt)+" UTC. Outcome unknown: the responder gave the detector no usable "+
			"answer (wrong_kind). Check the session before you approve again." {
		t.Errorf("card = %+v", c)
	}
}

// A key's case keeps the words and the kind of a revoke beside the new
// session fields, which stay empty.
func TestKeyContainmentKeepsTheRevoke(t *testing.T) {
	h, f := containmentHarness(t)
	h.reportCase(*modelReport(), cases.Verified, "")
	h.w.runContainment(ctx)
	c := h.containmentCard()
	if c == nil || c.Action != actionsig.KindRevokeCredential || c.OthersLabel != "Other keys" || c.ApproveText != "Revoke this key" ||
		c.SessionRef != "" || c.AccountRef != "" || c.Operation != "" {
		t.Fatalf("card = %+v", c)
	}
	_, cookie := h.signIn("")
	_, page := h.sessionPage("/cases/NW-42", cookie)
	for _, want := range []string{`data-action="revoke_credential"`, `<dd id="containment-session"></dd>`,
		`<dt id="containment-others-label">Other keys</dt>`, `<span id="containment-approve-label">Revoke this key</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the case page lacks %s", want)
		}
	}
	if status, body := h.approve("cred-17"); status != http.StatusOK || !strings.Contains(body, `"kind":"revoke_credential"`) {
		t.Fatalf("approve = %d %s", status, body)
	}
	h.clock.Advance(time.Second)
	h.w.runContainment(ctx)
	pub := h.cfg.WakeSigning.PrivateKey.Public().(ed25519.PublicKey)
	if envs := f.calls(); len(envs) != 1 {
		t.Fatalf("responder calls = %d", len(envs))
	} else if act, err := actionsig.Open(envs[0], map[string]ed25519.PublicKey{h.cfg.WakeSigning.KeyID: pub}, h.clock.Now()); err != nil ||
		act.Kind != actionsig.KindRevokeCredential {
		t.Errorf("signed action = %+v, %v", act, err)
	}
}
