package cases

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const approvalID = "ap-0123456789abcdef0123456789abcdef"

// reportedCase opens NW-42 and records the investigator's answer, so the
// case is a containment candidate.
func reportedCase(t *testing.T) (*Store, time.Time) {
	t.Helper()
	s := openedCase(t, demo)
	at := minute.Add(90 * time.Second)
	sendFirstPage(t, s, at)
	c := claim(t, s, at)
	if err := s.RecordJobResult(ctx, c, outcome(), at); err != nil {
		t.Fatal(err)
	}
	return s, at
}

func proposal() *ContainmentProposal {
	return &ContainmentProposal{Kind: actionsig.KindRevokeCredential, App: "nightwatch-demo", CredentialRef: "cred-17",
		TargetName: "analytics-sync", ProposedBy: "model", Model: "anthropic/claude-opus-5.5"}
}

const sessionRef = "sess-0123456789abcdef"

func sessionProposal() *ContainmentProposal {
	return &ContainmentProposal{Kind: actionsig.KindInvalidateSession, App: "nightwatch-demo", CredentialRef: sessionRef,
		TargetName: sessionRef, AccountRef: "acct-0007", Operation: "GET /v1/customers/export", ProposedBy: "model",
		Model: "anthropic/claude-opus-5.5"}
}

// signInCase opens a sign-in failure case, which names no credential, and
// records the investigator's answer, so the case is a containment
// candidate. It returns the case's ID.
func signInCase(t *testing.T) (*Store, int64, time.Time) {
	t.Helper()
	s := openStore(t, demo)
	const window = time.Minute
	start := observedAt.Truncate(window)
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", paired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartBaseline(ctx, "api-feed", start, observedAt); err != nil {
		t.Fatal(err)
	}
	var obs []observe.Observation
	for i := range 3 {
		obs = append(obs, signInAttempt(fmt.Sprintf("a-%d", i), 401, start.Add(time.Duration(i)*time.Second)))
	}
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	sc := apiScope("b", paired)
	sc.SessionPrefix = "sess-"
	br := BaselineBreak{Signal: detect.BaselineSignInFailures, Severity: detect.BaselineSignInFailures.Severity(),
		Kind: "sign_in_failures", Service: "api", Environment: "production", Operation: signInOp, NoCredential: true, Event: true,
		Select:   &BaselineSelect{Scope: sc, From: start, To: start.Add(window), Operation: signInOp},
		CaseJSON: []byte(`{}`), CaseText: "counts", Observed: 3, Expected: 1, SignIns: &SignInCount{Attempts: 3, Failed: 3}}
	res, err := s.RecordBaselineWindow(ctx, BaselineWindow{Feed: "api-feed", Start: start, End: start.Add(window),
		Period: 10 * time.Minute, JoinAfter: start.Add(-3 * window), Kind: "sign_in_failures", Breaks: []BaselineBreak{br}}, observedAt)
	if err != nil || len(res) != 1 || !res[0].Opened {
		t.Fatalf("results = %+v, %v", res, err)
	}
	at := observedAt.Add(time.Minute)
	if err := s.RecordJobResult(ctx, claim(t, s, at), outcome(), at); err != nil {
		t.Fatal(err)
	}
	return s, res[0].Incident.ID, at
}

func approval(at time.Time) ContainmentApproval {
	return ContainmentApproval{ApprovalID: approvalID, Actor: "web-ui", CredentialRef: "cred-17", ExpiresAt: at.Add(5 * time.Minute)}
}

func candidates(t *testing.T, s *Store) []ContainmentCandidate {
	t.Helper()
	c, err := s.ContainmentCandidates(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func containmentAudit(t *testing.T, s *Store) []string {
	t.Helper()
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range rec.Audit {
		if strings.HasPrefix(a.Action, "containment.") {
			out = append(out, a.Actor+" "+a.Action+": "+a.Result)
		}
	}
	return out
}

func TestContainmentLifecycle(t *testing.T) {
	s, at := reportedCase(t)
	cands := candidates(t, s)
	if len(cands) != 1 || cands[0].IncidentID != 42 {
		t.Fatalf("candidates = %+v, want NW-42", cands)
	}
	offered, err := s.OfferContainment(ctx, 42, cands[0].ResultID, proposal(), at)
	if err != nil || !offered {
		t.Fatalf("OfferContainment = %v, %v", offered, err)
	}
	if again := candidates(t, s); len(again) != 0 {
		t.Errorf("candidates after the offer = %+v, want none", again)
	}
	if offered, _ := s.OfferContainment(ctx, 42, cands[0].ResultID, proposal(), at); offered {
		t.Error("a second offer proposed again")
	}

	c, err := s.ApproveContainment(ctx, 42, approval(at), at.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if c.State != ContainmentApproved || c.ApprovalID != approvalID || c.ApprovedBy != "web-ui" || c.CaseVersion != 2 ||
		!c.ExpiresAt.Equal(at.Add(5*time.Minute)) {
		t.Errorf("approved = %+v", c)
	}
	if _, err := s.ApproveContainment(ctx, 42, approval(at), at.Add(time.Second)); !errors.Is(err, ErrContainmentState) {
		t.Errorf("a second approval = %v, want ErrContainmentState", err)
	}

	claimed, found, err := s.ClaimContainment(ctx, at.Add(2*time.Second))
	if err != nil || !found || claimed.State != ContainmentRunning || claimed.ApprovalID != approvalID {
		t.Fatalf("claim = %+v, %v, %v", claimed, found, err)
	}
	// The running action holds its approval: nothing more to claim.
	if _, found, err := s.ClaimContainment(ctx, at.Add(3*time.Second)); err != nil || found {
		t.Errorf("a second claim = %v, %v; want nothing", found, err)
	}
	revoked := at.Add(3 * time.Second)
	done, err := s.FinishContainment(ctx, 42, approvalID, ContainmentResult{Result: ContainmentAccepted, AppStatus: 200,
		Outcome: "revoked", RevokedAt: revoked, Attempts: 1}, at.Add(4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if done.State != ContainmentDone || done.AppStatus != 200 || !done.RevokedAt.Equal(revoked) || done.Attempts != 1 ||
		!done.FinishedAt.Equal(at.Add(4*time.Second)) {
		t.Errorf("done = %+v", done)
	}
	want := []string{
		"Detector containment.proposed: revoke cred-17 on nightwatch-demo, proposed by model anthropic/claude-opus-5.5",
		"web-ui containment.approved: revoke cred-17 on nightwatch-demo, approval " + approvalID + ", case version 2, expires " +
			formatTime(at.Add(5*time.Minute)),
		"Detector containment.executed: revoke cred-17 on nightwatch-demo, approval " + approvalID + ": accepted, HTTP 200, revoked",
	}
	if got := containmentAudit(t, s); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil || rec.Containment == nil || rec.Containment.State != ContainmentDone {
		t.Errorf("CaseRecord containment = %+v, %v", rec.Containment, err)
	}
}

func TestContainmentApprovalChecks(t *testing.T) {
	t.Run("nothing proposed", func(t *testing.T) {
		s, at := reportedCase(t)
		if _, err := s.ApproveContainment(ctx, 42, approval(at), at); !errors.Is(err, ErrContainmentState) {
			t.Errorf("approve = %v, want ErrContainmentState", err)
		}
		if _, err := s.OfferContainment(ctx, 42, candidates(t, s)[0].ResultID, nil, at); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ApproveContainment(ctx, 42, approval(at), at); !errors.Is(err, ErrContainmentState) {
			t.Errorf("approve after an empty evaluation = %v, want ErrContainmentState", err)
		}
	})
	t.Run("target changed", func(t *testing.T) {
		s, at := reportedCase(t)
		s.OfferContainment(ctx, 42, candidates(t, s)[0].ResultID, proposal(), at)
		a := approval(at)
		a.CredentialRef = "cred-18"
		if _, err := s.ApproveContainment(ctx, 42, a, at); !errors.Is(err, ErrTargetChanged) {
			t.Errorf("approve another target = %v, want ErrTargetChanged", err)
		}
	})
	t.Run("case closed", func(t *testing.T) {
		s, at := reportedCase(t)
		s.OfferContainment(ctx, 42, candidates(t, s)[0].ResultID, proposal(), at)
		if _, err := s.Resolve(ctx, 42, "operator", "contained elsewhere", "", at); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ApproveContainment(ctx, 42, approval(at), at); !errors.Is(err, ErrResolved) {
			t.Errorf("approve on a closed case = %v, want ErrResolved", err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		s, at := reportedCase(t)
		s.OfferContainment(ctx, 42, candidates(t, s)[0].ResultID, proposal(), at)
		c, err := s.CancelContainment(ctx, 42, "web-ui", at)
		if err != nil || c.State != ContainmentCancelled || c.CancelledBy != "web-ui" {
			t.Fatalf("cancel = %+v, %v", c, err)
		}
		if _, err := s.ApproveContainment(ctx, 42, approval(at), at); !errors.Is(err, ErrContainmentState) {
			t.Errorf("approve after a cancel = %v, want ErrContainmentState", err)
		}
		if got := containmentAudit(t, s); len(got) != 2 || !strings.HasPrefix(got[1], "web-ui containment.cancelled") {
			t.Errorf("audit = %v", got)
		}
		if len(candidates(t, s)) != 0 {
			t.Error("a cancelled case is a candidate again")
		}
	})
}

// The check at execution stops an expired approval, an approval on a
// case that closed after it, and an approval that a cancel withdrew.
func TestContainmentClaimRechecks(t *testing.T) {
	cases := []struct {
		name  string
		after func(t *testing.T, s *Store, at time.Time) time.Time
		code  string
	}{
		{"expired", func(t *testing.T, s *Store, at time.Time) time.Time { return at.Add(5 * time.Minute) }, CodeApprovalExpired},
		{"case closed", func(t *testing.T, s *Store, at time.Time) time.Time {
			if _, err := s.Resolve(ctx, 42, "operator", "done", "", at); err != nil {
				t.Fatal(err)
			}
			return at.Add(time.Second)
		}, CodeCaseClosed},
		{"cancelled", func(t *testing.T, s *Store, at time.Time) time.Time {
			if _, err := s.CancelContainment(ctx, 42, "web-ui", at); err != nil {
				t.Fatal(err)
			}
			return at.Add(time.Second)
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, at := reportedCase(t)
			s.OfferContainment(ctx, 42, candidates(t, s)[0].ResultID, proposal(), at)
			if _, err := s.ApproveContainment(ctx, 42, approval(at), at); err != nil {
				t.Fatal(err)
			}
			now := tc.after(t, s, at)
			if c, found, err := s.ClaimContainment(ctx, now); err != nil || found {
				t.Fatalf("claim = %+v, %v, %v; want nothing to run", c, found, err)
			}
			rec, _ := s.CaseRecord(ctx, 42)
			c := rec.Containment
			if tc.code == "" {
				if c.State != ContainmentCancelled {
					t.Errorf("state = %s, want cancelled", c.State)
				}
				return
			}
			if c.State != ContainmentFailed || c.Result != ContainmentNotRun || c.ErrorCode != tc.code || !c.ExecutedAt.IsZero() {
				t.Errorf("containment = %+v, want failed with %s and no execution", c, tc.code)
			}
			if got := containmentAudit(t, s); !strings.Contains(got[len(got)-1], "containment.failed") || !strings.Contains(got[len(got)-1], tc.code) {
				t.Errorf("audit = %v", got)
			}
		})
	}
}

// A failed action may be approved again, under a new approval ID.
func TestContainmentFailureAndRestart(t *testing.T) {
	s, at := reportedCase(t)
	s.OfferContainment(ctx, 42, candidates(t, s)[0].ResultID, proposal(), at)
	if _, err := s.ApproveContainment(ctx, 42, approval(at), at); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := s.ClaimContainment(ctx, at); !found {
		t.Fatal("nothing to claim")
	}
	n, err := s.ReleaseContainments(ctx, at.Add(time.Second))
	if err != nil || n != 1 {
		t.Fatalf("ReleaseContainments = %d, %v", n, err)
	}
	rec, _ := s.CaseRecord(ctx, 42)
	if c := rec.Containment; c.State != ContainmentFailed || c.Result != ContainmentUnknown || c.ErrorCode != CodeInterrupted {
		t.Errorf("after a restart = %+v", c)
	}
	if _, err := s.FinishContainment(ctx, 42, approvalID, ContainmentResult{Result: ContainmentAccepted}, at); !errors.Is(err, ErrContainmentState) {
		t.Errorf("finish after the release = %v, want ErrContainmentState", err)
	}
	second := approval(at)
	second.ApprovalID = "ap-ffffffffffffffffffffffffffffffff"
	if c, err := s.ApproveContainment(ctx, 42, second, at.Add(2*time.Second)); err != nil || c.State != ContainmentApproved ||
		c.Result != "" || c.ErrorCode != "" {
		t.Errorf("a new approval after the failure = %+v, %v", c, err)
	}
}

// A sign-in failure case names no credential, but it is a candidate, and
// it can carry the end of a session. The approval names the session, the
// claim allows a case without a credential, and the audit says "end
// session" and "ended session", never "revoke".
func TestSessionContainmentLifecycle(t *testing.T) {
	s, id, at := signInCase(t)
	cands := candidates(t, s)
	if len(cands) != 1 || cands[0].IncidentID != id {
		t.Fatalf("candidates = %+v, want the sign-in case %d", cands, id)
	}
	if offered, err := s.OfferContainment(ctx, id, cands[0].ResultID, sessionProposal(), at); err != nil || !offered {
		t.Fatalf("OfferContainment = %v, %v", offered, err)
	}
	rec, err := s.CaseRecord(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if c := rec.Containment; c == nil || c.Kind != actionsig.KindInvalidateSession || c.CredentialRef != sessionRef ||
		c.AccountRef != "acct-0007" || c.Operation != "GET /v1/customers/export" || c.TargetName != sessionRef {
		t.Fatalf("containment = %+v", c)
	}
	wrong := approval(at)
	if _, err := s.ApproveContainment(ctx, id, wrong, at); !errors.Is(err, ErrTargetChanged) {
		t.Errorf("approval of a key on the sign-in case = %v, want ErrTargetChanged", err)
	}
	a := approval(at)
	a.CredentialRef = sessionRef
	if c, err := s.ApproveContainment(ctx, id, a, at.Add(time.Second)); err != nil || c.State != ContainmentApproved {
		t.Fatalf("approve = %+v, %v", c, err)
	}
	claimed, found, err := s.ClaimContainment(ctx, at.Add(2*time.Second))
	if err != nil || !found || claimed.Kind != actionsig.KindInvalidateSession || claimed.CredentialRef != sessionRef {
		t.Fatalf("claim = %+v, %v, %v", claimed, found, err)
	}
	if _, found, err := s.LastContainment(ctx, actionsig.KindInvalidateSession); err != nil || found {
		t.Errorf("LastContainment while it runs = %v, %v; want none", found, err)
	}
	invalidated := at.Add(3 * time.Second)
	if _, err := s.FinishContainment(ctx, id, approvalID, ContainmentResult{Result: ContainmentAccepted, AppStatus: 200,
		Outcome: actionsig.OutcomeInvalidated, RevokedAt: invalidated, Attempts: 1}, at.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	if last, found, err := s.LastContainment(ctx, actionsig.KindInvalidateSession); err != nil || !found || last.IncidentID != id ||
		last.State != ContainmentDone || !last.FinishedAt.Equal(at.Add(4*time.Second)) {
		t.Errorf("LastContainment = %+v, %v, %v; want the finished invalidation", last, found, err)
	}
	if _, found, err := s.LastContainment(ctx, actionsig.KindRevokeCredential); err != nil || found {
		t.Errorf("LastContainment of a revoke = %v, %v; want none", found, err)
	}
	rec, err = s.CaseRecord(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range rec.Audit {
		if strings.HasPrefix(a.Action, "containment.") {
			got = append(got, a.Actor+" "+a.Action+": "+a.Result)
		}
	}
	want := []string{
		"Detector containment.proposed: end session " + sessionRef + " on nightwatch-demo, account acct-0007, " +
			"new operation GET /v1/customers/export, proposed by model anthropic/claude-opus-5.5",
		"web-ui containment.approved: end session " + sessionRef + " on nightwatch-demo, approval " + approvalID +
			", case version " + fmt.Sprint(rec.Containment.CaseVersion) + ", expires " + formatTime(at.Add(5*time.Minute)),
		"Detector containment.executed: ended session " + sessionRef + " on nightwatch-demo, approval " + approvalID +
			": accepted, HTTP 200, ended",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if c := rec.Containment; c.State != ContainmentDone || !c.RevokedAt.Equal(invalidated) {
		t.Errorf("done = %+v", c)
	}
}

// A containment row from before the kinds reads as a revoke.
func TestContainmentKindUpgrade(t *testing.T) {
	s, at := reportedCase(t)
	var path string
	if err := s.db.QueryRow(`SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OfferContainment(ctx, 42, candidates(t, s)[0].ResultID, proposal(), at); err != nil {
		t.Fatal(err)
	}
	// Back to the schema of version 23.
	for _, column := range []string{"kind", "account_ref", "operation", "session_ref"} {
		if _, err := s.db.Exec(`ALTER TABLE containment DROP COLUMN ` + column); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(undoWatchTriggers + `DROP TABLE watch_questions; DROP TABLE job_request_sets;
		ALTER TABLE jobs DROP COLUMN question; PRAGMA user_version = 23`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c, err := containmentOf(ctx, s.db, 42)
	if err != nil || c == nil || c.Kind != actionsig.KindRevokeCredential || c.CredentialRef != "cred-17" || c.AccountRef != "" ||
		c.SessionRef != "" || c.State != ContainmentProposed || c.ApprovalID != "" {
		t.Errorf("containment after the upgrade = %+v, %v", c, err)
	}
	// The upgraded table accepts the account reset.
	if _, err := s.db.Exec(`UPDATE containment SET kind = 'reset_account' WHERE incident_id = 42`); err != nil {
		t.Errorf("the upgraded table refuses an account reset: %v", err)
	}
}

// A failed or cancelled action that ends a session keeps the words of a
// session too.
func TestSessionContainmentFailureAndCancel(t *testing.T) {
	s, id, at := signInCase(t)
	if _, err := s.OfferContainment(ctx, id, candidates(t, s)[0].ResultID, sessionProposal(), at); err != nil {
		t.Fatal(err)
	}
	a := approval(at)
	a.CredentialRef = sessionRef
	if _, err := s.ApproveContainment(ctx, id, a, at); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ClaimContainment(ctx, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinishContainment(ctx, id, approvalID, ContainmentResult{Result: ContainmentRefused, AppStatus: 404,
		ErrorCode: actionsig.CodeUnknownSession, Attempts: 1}, at.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CancelContainment(ctx, id, "web-ui", at.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	rec, err := s.CaseRecord(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range rec.Audit {
		if a.Action == AuditContainmentFailed || a.Action == AuditContainmentCancelled {
			got = append(got, a.Result)
		}
	}
	want := []string{"end session " + sessionRef + " on nightwatch-demo, approval " + approvalID + ": refused, HTTP 404, unknown_session",
		"cancelled ending session " + sessionRef}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The effect of an invalidation counts the session's own requests, and
// takes the other sessions and the keys as others.
func TestCountSessionEffect(t *testing.T) {
	s := openStore(t, demo)
	since := time.Date(2026, 12, 29, 14, 3, 5, 0, time.UTC)
	obs := func(id, cred string, status int, at time.Time) observe.Observation {
		outcome, _ := observe.OutcomeOf(status)
		return observe.Observation{Source: "nw-demo", Service: "nw-demo", Environment: "production", Time: at, RequestID: id,
			Operation: "GET /v1/customers/export", Status: status, Outcome: outcome, CredentialRef: cred}
	}
	batch := []observe.Observation{
		obs("before", sessionRef, 200, since.Add(-time.Second)),
		obs("refused-1", sessionRef, 401, since.Add(time.Second)),
		obs("refused-2", sessionRef, 401, since.Add(2*time.Second)),
		obs("other-session", "sess-00000000000000aa", 200, since.Add(2*time.Second)),
		obs("key", "cred-17", 200, since.Add(3*time.Second)),
		obs("sign-in", "", 200, since.Add(3*time.Second)),
		obs("other-refused", "sess-00000000000000bb", 401, since.Add(3*time.Second)),
	}
	if _, err := s.RecordObservations(ctx, "nw-demo", batch, since.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	e, err := s.CountContainmentEffect(ctx, "nw-demo", sessionRef, "", since, since.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if e.Refused != 2 || e.Succeeded != 0 || e.OthersOK != 2 || !e.FirstRefused.Equal(since.Add(time.Second)) {
		t.Errorf("effect = %+v, want 2 refused and 2 others", e)
	}
}

func TestCountContainmentEffect(t *testing.T) {
	s := openStore(t, demo)
	since := time.Date(2026, 12, 29, 14, 3, 5, 0, time.UTC)
	obs := func(id, cred string, status int, at time.Time) observe.Observation {
		outcome := observe.OutcomeSuccess
		if status >= 400 {
			outcome = observe.OutcomeDenied
		}
		return observe.Observation{Source: "nw-demo", Service: "nw-demo", Environment: "production", Time: at, RequestID: id,
			Operation: "GET /v1/records", Status: status, Outcome: outcome, CredentialRef: cred, IntegrationRef: "analytics-sync"}
	}
	var batch []observe.Observation
	for i := range 3 {
		batch = append(batch, obs(fmt.Sprintf("refused-%d", i), "cred-17", 401, since.Add(time.Duration(i+1)*time.Second)))
	}
	batch = append(batch,
		obs("before", "cred-17", 200, since.Add(-time.Second)),
		obs("forbidden", "cred-17", 403, since.Add(4*time.Second)),
		obs("other-1", "cred-23", 200, since.Add(2*time.Second)),
		obs("other-2", "cred-23", 200, since.Add(3*time.Second)),
		obs("anonymous", "", 200, since.Add(3*time.Second)),
		obs("session", "sess-0123456789abcdef", 200, since.Add(3*time.Second)),
	)
	if _, err := s.RecordObservations(ctx, "nw-demo", batch, since.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	e, err := s.CountContainmentEffect(ctx, "nw-demo", "cred-17", "sess-", since, since.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if e.Refused != 4 || e.Succeeded != 0 || e.OthersOK != 2 || !e.FirstRefused.Equal(since.Add(time.Second)) || !e.FirstSucceeded.IsZero() {
		t.Errorf("effect = %+v", e)
	}
	// Without a session prefix, the session's request is another
	// credential's.
	if e, err := s.CountContainmentEffect(ctx, "nw-demo", "cred-17", "", since, since.Add(time.Hour)); err != nil || e.OthersOK != 3 {
		t.Errorf("effect without a session prefix = %+v, %v", e, err)
	}
	if _, err := s.RecordObservations(ctx, "nw-demo", []observe.Observation{obs("late-ok", "cred-17", 200, since.Add(20*time.Second))},
		since.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if e, _ := s.CountContainmentEffect(ctx, "nw-demo", "cred-17", "sess-", since, since.Add(time.Hour)); e.Succeeded != 1 || !e.FirstSucceeded.Equal(since.Add(20*time.Second)) {
		t.Errorf("effect after a success = %+v", e)
	}
}
