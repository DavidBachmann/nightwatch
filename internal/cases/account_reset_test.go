package cases

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

func resetProposal() *ContainmentProposal {
	return &ContainmentProposal{Kind: actionsig.KindResetAccount, App: "nightwatch-demo", CredentialRef: "acct-0007",
		TargetName: "acct-0007", AccountRef: "acct-0007", Operation: "GET /v1/customers/export", SessionRef: sessionRef,
		ProposedBy: "rule"}
}

// A sign-in failure case can carry the reset of an account. The approval
// names the account, the claim allows a case without a credential, the
// session that the report names stays beside the account, and the audit
// words the reset in full.
func TestAccountContainmentLifecycle(t *testing.T) {
	s, id, at := signInCase(t)
	if offered, err := s.OfferContainment(ctx, id, candidates(t, s)[0].ResultID, resetProposal(), at); err != nil || !offered {
		t.Fatalf("OfferContainment = %v, %v", offered, err)
	}
	rec, err := s.CaseRecord(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if c := rec.Containment; c == nil || c.Kind != actionsig.KindResetAccount || c.CredentialRef != "acct-0007" ||
		c.AccountRef != "acct-0007" || c.SessionRef != sessionRef || c.Operation != "GET /v1/customers/export" {
		t.Fatalf("containment = %+v", c)
	}
	session := approval(at)
	session.CredentialRef = sessionRef
	if _, err := s.ApproveContainment(ctx, id, session, at); !errors.Is(err, ErrTargetChanged) {
		t.Errorf("approval of the session on an account reset = %v, want ErrTargetChanged", err)
	}
	a := approval(at)
	a.CredentialRef = "acct-0007"
	if c, err := s.ApproveContainment(ctx, id, a, at.Add(time.Second)); err != nil || c.State != ContainmentApproved {
		t.Fatalf("approve = %+v, %v", c, err)
	}
	claimed, found, err := s.ClaimContainment(ctx, at.Add(2*time.Second))
	if err != nil || !found || claimed.Kind != actionsig.KindResetAccount || claimed.CredentialRef != "acct-0007" ||
		claimed.SessionRef != sessionRef {
		t.Fatalf("claim = %+v, %v, %v", claimed, found, err)
	}
	reset := at.Add(3 * time.Second)
	if _, err := s.FinishContainment(ctx, id, approvalID, ContainmentResult{Result: ContainmentAccepted, AppStatus: 200,
		Outcome: actionsig.OutcomeReset, RevokedAt: reset, Attempts: 1}, at.Add(4*time.Second)); err != nil {
		t.Fatal(err)
	}
	if last, found, err := s.LastContainment(ctx, actionsig.KindResetAccount); err != nil || !found || last.IncidentID != id {
		t.Errorf("LastContainment = %+v, %v, %v; want the finished reset", last, found, err)
	}
	if _, found, err := s.LastContainment(ctx, actionsig.KindInvalidateSession); err != nil || found {
		t.Errorf("LastContainment of an invalidation = %v, %v; want none", found, err)
	}
	if _, err := s.CancelContainment(ctx, id, "web-ui", at.Add(5*time.Second)); !errors.Is(err, ErrContainmentState) {
		t.Errorf("cancel of a done reset = %v, want ErrContainmentState", err)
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
		"Detector containment.proposed: end all sessions of acct-0007 and require a password reset on nightwatch-demo, session " +
			sessionRef + ", new operation GET /v1/customers/export, proposed by rule",
		"web-ui containment.approved: end all sessions of acct-0007 and require a password reset on nightwatch-demo, approval " +
			approvalID + ", case version " + fmt.Sprint(rec.Containment.CaseVersion) + ", expires " + formatTime(at.Add(5*time.Minute)),
		"Detector containment.executed: ended all sessions of acct-0007 and required a password reset on nightwatch-demo, approval " +
			approvalID + ": accepted, HTTP 200, all sessions ended and a password reset required",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("audit =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if c := rec.Containment; c.State != ContainmentDone || !c.RevokedAt.Equal(reset) {
		t.Errorf("done = %+v", c)
	}
}

// A cancelled reset says what it cancelled, and the kind column refuses a
// kind that it does not know.
func TestAccountContainmentCancelAndKinds(t *testing.T) {
	s, id, at := signInCase(t)
	if _, err := s.OfferContainment(ctx, id, candidates(t, s)[0].ResultID, resetProposal(), at); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CancelContainment(ctx, id, "web-ui", at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	rec, err := s.CaseRecord(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if a := rec.Audit[len(rec.Audit)-1]; a.Action != AuditContainmentCancelled || a.Result != "cancelled the reset of account acct-0007" {
		t.Errorf("cancel audit = %s: %s", a.Action, a.Result)
	}
	if _, err := s.db.Exec(`UPDATE containment SET kind = 'restore_credential' WHERE incident_id = ?`, id); err == nil {
		t.Error("the containment table took an unknown kind")
	}
}

// The effect of an account reset counts the account's session requests and
// sign-ins from the feed's tenant_ref, and counts every other credential or
// session as others. A wrong password names no account, so it does not
// count.
func TestCountAccountEffect(t *testing.T) {
	s := openStore(t, demo)
	since := time.Date(2026, 12, 29, 14, 3, 5, 0, time.UTC)
	obs := func(id, op, cred, account string, status int, at time.Time) observe.Observation {
		outcome, _ := observe.OutcomeOf(status)
		return observe.Observation{Source: "nw-demo", Service: "nw-demo", Environment: "production", Time: at, RequestID: id,
			Operation: op, Status: status, Outcome: outcome, CredentialRef: cred, TenantRef: account}
	}
	const export, login = "GET /v1/customers/export", "POST /auth/login"
	batch := []observe.Observation{
		obs("before", export, sessionRef, "acct-0007", 200, since.Add(-time.Second)),
		obs("refused-1", export, sessionRef, "acct-0007", 401, since.Add(2*time.Second)),
		obs("refused-2", "GET /v1/account", "sess-00000000000000aa", "acct-0007", 401, since.Add(3*time.Second)),
		obs("old-password", login, "", "acct-0007", 403, since.Add(time.Second)),
		obs("wrong-password", login, "", "", 401, since.Add(2*time.Second)),
		obs("other-account", export, "sess-00000000000000bb", "acct-0001", 200, since.Add(2*time.Second)),
		obs("other-sign-in", login, "", "acct-0001", 200, since.Add(2*time.Second)),
		obs("key", "GET /v1/records", "cred-17", "", 200, since.Add(3*time.Second)),
		obs("key-refused", "GET /v1/records", "unknown", "", 401, since.Add(3*time.Second)),
	}
	if _, err := s.RecordObservations(ctx, "nw-demo", batch, since.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	e, err := s.CountAccountEffect(ctx, "nw-demo", "acct-0007", login, since, since.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if e.SessionRefused != 2 || e.SessionSucceeded != 0 || e.SignInRefused != 1 || e.SignInSucceeded != 0 || e.OthersOK != 2 ||
		!e.FirstRefused.Equal(since.Add(time.Second)) || !e.FirstSucceeded.IsZero() {
		t.Errorf("effect = %+v, want 2 session requests and 1 sign-in refused, 2 others", e)
	}

	late := []observe.Observation{
		obs("late-sign-in", login, "", "acct-0007", 200, since.Add(20*time.Second)),
		obs("late-session", export, "sess-00000000000000cc", "acct-0007", 200, since.Add(21*time.Second)),
	}
	if _, err := s.RecordObservations(ctx, "nw-demo", late, since.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	e, err = s.CountAccountEffect(ctx, "nw-demo", "acct-0007", login, since, since.Add(time.Hour))
	if err != nil || e.SignInSucceeded != 1 || e.SessionSucceeded != 1 || !e.FirstSucceeded.Equal(since.Add(20*time.Second)) {
		t.Errorf("effect after successes = %+v, %v", e, err)
	}
	if e, err := s.CountAccountEffect(ctx, "other-feed", "acct-0007", login, since, since.Add(time.Hour)); err != nil ||
		e != (AccountEffect{}) {
		t.Errorf("effect on another feed = %+v, %v; want nothing", e, err)
	}
}
