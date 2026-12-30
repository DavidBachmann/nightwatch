package demo

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
)

func resetAction(approval, ref string) actionsig.Action {
	a := revokeAction(approval)
	a.Kind, a.CredentialRef = actionsig.KindResetAccount, ref
	return a
}

// A signed reset of an account ends every session of that account and
// refuses its old password with 403 password_reset_required. A wrong
// password still gets the answer of any wrong password. Another account's
// session, a new sign-in of that account and the API key keep working.
func TestAdminResetsAnAccount(t *testing.T) {
	var logs syncBuffer
	_, c, base, admin, _, stop := accountApp(t, &logs)
	first := signInAs(t, base, "demo-user-07", passwordSeven)
	second := signInAs(t, base, "demo-user-07", passwordSeven)
	other := signInAs(t, base, "demo-user-01", passwordOne)

	status, ans := adminCall(t, admin, actionsig.PathReset, signedBody(t, wakeKey, resetAction(approvalA, "acct-0007")))
	if status != http.StatusOK || ans.Outcome != actionsig.OutcomeReset || ans.State != actionsig.StateReset || ans.CredentialRef != "acct-0007" ||
		!ans.ApprovalUsed || ans.ResetAt == nil || !ans.ResetAt.Equal(appNow) || ans.InvalidatedAt != nil || ans.RevokedAt != nil {
		t.Fatalf("reset = %d %+v", status, ans)
	}
	for _, s := range []sessionJSON{first, second} {
		if status, _ := sessionGet(t, base, "/v1/customers/export", s.SessionToken); status != http.StatusUnauthorized {
			t.Errorf("session %s of the reset account = %d, want 401", s.SessionRef, status)
		}
	}
	if status, _ := sessionGet(t, base, "/v1/customers/export", other.SessionToken); status != http.StatusOK {
		t.Errorf("the other account's session = %d, want 200", status)
	}
	if s := read(t, base, integrationToken, "key-after-reset"); s != http.StatusOK {
		t.Errorf("the API key got %d after the reset, want 200", s)
	}

	resp, body := login(t, base, loginBody("demo-user-07", passwordSeven), nil)
	var refused struct {
		Error     string `json:"error"`
		ErrorCode string `json:"error_code"`
		Token     string `json:"session_token"`
	}
	if json.Unmarshal(body, &refused) != nil || resp.StatusCode != http.StatusForbidden || refused.ErrorCode != "password_reset_required" ||
		refused.Token != "" || resp.Header.Get("Set-Cookie") != "" {
		t.Errorf("old password after the reset = %d %s, want 403 password_reset_required and no session", resp.StatusCode, body)
	}
	_, wrong := login(t, base, loginBody("demo-user-07", "not-the-password"), nil)
	_, unknown := login(t, base, loginBody("demo-user-99", "not-the-password"), nil)
	if string(wrong) != string(unknown) {
		t.Errorf("a wrong password of the reset account = %s, an unknown user = %s; want the same answer", wrong, unknown)
	}
	signInAs(t, base, "demo-user-01", passwordOne)

	if l := logLine(t, logs.String(), "admin.account_reset", "credential_ref", "acct-0007"); l == nil || l["approval_id"] != approvalA ||
		l["sessions_ended"] != float64(2) {
		t.Errorf("reset line = %v", l)
	}
	var resetLines, wrongLines, okLines int
	for _, l := range completedLines(t, logs.String(), "/auth/login") {
		switch {
		case l["outcome"] == "password_reset_required":
			resetLines++
			if l["status"] != float64(403) || l["account_ref"] != "acct-0007" || l["credential_ref"] != "" {
				t.Errorf("reset sign-in line = %v", l)
			}
		case l["outcome"] == "denied":
			wrongLines++
			if l["account_ref"] != "" {
				t.Errorf("a wrong password logged the account: %v", l)
			}
		case l["outcome"] == "success":
			okLines++
			if l["account_ref"] != "acct-0007" && l["account_ref"] != "acct-0001" {
				t.Errorf("a successful sign-in names no account: %v", l)
			}
		}
	}
	if resetLines != 1 || wrongLines != 2 || okLines != 4 {
		t.Errorf("sign-in lines: %d reset, %d denied, %d success", resetLines, wrongLines, okLines)
	}
	for _, s := range []sessionJSON{first, second} {
		l := logLine(t, logs.String(), "request.completed", "credential_ref", s.SessionRef)
		if l == nil || l["outcome"] != "denied" || l["status"] != float64(401) || l["account_ref"] != "acct-0007" {
			t.Errorf("log line of ended session %s = %v", s.SessionRef, l)
		}
	}
	if l := logLine(t, logs.String(), "request.completed", "credential_ref", other.SessionRef); l == nil || l["account_ref"] != "acct-0001" ||
		l["outcome"] != "success" {
		t.Errorf("log line of the other session = %v", l)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	// The ended sessions get the session records of an ended session, and
	// the refused sign-in starts no session.
	if n := len(c.sessions.Sessions); n != 4 {
		t.Errorf("started sessions = %d, want 4", n)
	}
	denied := 0
	for _, q := range c.sessions.Requests {
		if q.SessionRef == first.SessionRef || q.SessionRef == second.SessionRef {
			if q.Outcome != "denied" || q.Status != http.StatusUnauthorized {
				t.Errorf("session request of an ended session = %+v", q)
			}
			denied++
		}
	}
	if denied != 2 {
		t.Errorf("session requests of the ended sessions = %d, want 2", denied)
	}
}

// The state route reads a reset without using an approval, a replay of the
// approval changes nothing, a new approval finds the account reset
// already, and an expired action is refused.
func TestAdminResetStateReplayAndExpiry(t *testing.T) {
	_, _, base, admin, clk, _ := accountApp(t, io.Discard)
	body := signedBody(t, wakeKey, resetAction(approvalA, "acct-0007"))

	status, ans := adminCall(t, admin, actionsig.PathState, body)
	if status != http.StatusOK || ans.State != actionsig.StateActive || ans.ApprovalUsed || ans.ResetAt != nil {
		t.Fatalf("state before = %d %+v", status, ans)
	}
	if status, _ := adminCall(t, admin, actionsig.PathReset, body); status != http.StatusOK {
		t.Fatalf("reset = %d", status)
	}
	status, ans = adminCall(t, admin, actionsig.PathReset, body)
	if status != http.StatusConflict || ans.ErrorCode != actionsig.CodeApprovalUsed || ans.State != actionsig.StateReset || !ans.ApprovalUsed {
		t.Errorf("replay = %d %+v, want 409 approval_used with the state", status, ans)
	}
	status, ans = adminCall(t, admin, actionsig.PathState, body)
	if status != http.StatusOK || ans.State != actionsig.StateReset || !ans.ApprovalUsed || ans.ResetAt == nil || !ans.ResetAt.Equal(appNow) {
		t.Errorf("state after = %d %+v", status, ans)
	}
	status, ans = adminCall(t, admin, actionsig.PathReset, signedBody(t, wakeKey, resetAction(approvalB, "acct-0007")))
	if status != http.StatusOK || ans.Outcome != actionsig.OutcomeAlreadyReset || !ans.ResetAt.Equal(appNow) {
		t.Errorf("reset under a new approval = %d %+v, want already_reset with the first time", status, ans)
	}

	clk.Set(appNow.Add(2 * time.Minute))
	status, ans = adminCall(t, admin, actionsig.PathReset, signedBody(t, wakeKey, resetAction("ap-cccccccccccccccccccccccccccccccc", "acct-0001")))
	if status != http.StatusUnauthorized || ans.ErrorCode != actionsig.CodeExpired {
		t.Errorf("expired reset = %d %+v, want 401 expired", status, ans)
	}
	signInAs(t, base, "demo-user-01", passwordOne)
}

// The reset route accepts only reset_account for an account that the app
// knows, and no other route accepts reset_account. A refusal changes
// nothing.
func TestAdminResetRefusesWrongTargetsAndRoutes(t *testing.T) {
	_, _, base, admin, _, _ := accountApp(t, io.Discard)
	sess := signInAs(t, base, "demo-user-07", passwordSeven)

	for _, c := range []struct {
		name   string
		path   string
		action actionsig.Action
		status int
		code   string
	}{
		{"an unknown account", actionsig.PathReset, resetAction(approvalA, "acct-0099"), http.StatusNotFound, actionsig.CodeUnknownAccount},
		{"a session ref as the account", actionsig.PathReset, resetAction(approvalA, sess.SessionRef), http.StatusNotFound,
			actionsig.CodeUnknownAccount},
		{"a key as the account", actionsig.PathReset, resetAction(approvalA, "cred-17"), http.StatusNotFound, actionsig.CodeUnknownAccount},
		{"an unknown account on the state route", actionsig.PathState, resetAction(approvalA, "acct-0099"), http.StatusNotFound,
			actionsig.CodeUnknownAccount},
		{"a reset on the invalidate route", actionsig.PathInvalidate, resetAction(approvalA, "acct-0007"), http.StatusBadRequest,
			actionsig.CodeWrongKind},
		{"a reset on the revoke route", actionsig.PathRevoke, resetAction(approvalA, "acct-0007"), http.StatusBadRequest,
			actionsig.CodeWrongKind},
		{"a session action on the reset route", actionsig.PathReset, sessionAction(approvalA, sess.SessionRef), http.StatusBadRequest,
			actionsig.CodeWrongKind},
		{"a key action on the reset route", actionsig.PathReset, revokeAction(approvalA), http.StatusBadRequest, actionsig.CodeWrongKind},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, ans := adminCall(t, admin, c.path, signedBody(t, wakeKey, c.action))
			if status != c.status || ans.ErrorCode != c.code || ans.State != "" || ans.ApprovalUsed {
				t.Errorf("answer = %d %+v, want %d %s", status, ans, c.status, c.code)
			}
		})
	}
	if status, _ := sessionGet(t, base, "/v1/account", sess.SessionToken); status != http.StatusOK {
		t.Errorf("the session got %d after refused actions, want 200", status)
	}
	signInAs(t, base, "demo-user-07", passwordSeven)
	status, ans := adminCall(t, admin, actionsig.PathState, signedBody(t, wakeKey, resetAction(approvalA, "acct-0007")))
	if status != http.StatusOK || ans.State != actionsig.StateActive || ans.ApprovalUsed {
		t.Errorf("account state after refusals = %d %+v, want active with the approval unused", status, ans)
	}
}
