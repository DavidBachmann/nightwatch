package demo

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/clock"
)

const otherToken = "bookings-integration-secret"

var wakeKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))

// twoKeyApp serves an app with the vendor key, a second key and the admin
// port.
func twoKeyApp(t *testing.T, logs io.Writer) (a *app, base, admin string, clk *clock.Fake) {
	t.Helper()
	c := &collector{t: t}
	cfg := testAppConfig(c.watchman().URL, c.evidence().URL)
	cfg.Credentials = append(cfg.Credentials, AppCredential{
		TokenEnv: "TEST_OTHER", CredentialRef: "cred-23", IntegrationRef: "bookings-web", Token: otherToken,
	})
	cfg.Admin = &AdminConfig{ListenAddr: "127.0.0.1:0", App: "nightwatch-demo", WakeSigning: AdminWakeSigning{
		KeyID: "watchman-1", PublicKey: base64.StdEncoding.EncodeToString(wakeKey.Public().(ed25519.PublicKey)),
	}}
	clk = clock.NewFake(appNow)
	a = newApp(cfg, testAppOptions(), clk, slog.New(slog.NewJSONHandler(logs, nil)))
	base, _ = startApp(t, a)
	srv := httptest.NewServer(a.adminHandler())
	t.Cleanup(srv.Close)
	return a, base, srv.URL, clk
}

func revokeAction(approval string) actionsig.Action {
	return actionsig.Action{Version: 1, Kind: actionsig.KindRevokeCredential, App: "nightwatch-demo", CredentialRef: "cred-17",
		CaseID: "NW-42", ApprovalID: approval, IssuedAt: appNow, ExpiresAt: appNow.Add(2 * time.Minute)}
}

const (
	approvalA = "ap-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	approvalB = "ap-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func signedBody(t *testing.T, key ed25519.PrivateKey, a actionsig.Action) []byte {
	t.Helper()
	env, err := actionsig.Sign("watchman-1", key, a)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func adminCall(t *testing.T, admin, path string, body []byte) (int, actionsig.Answer) {
	t.Helper()
	resp, err := http.Post(admin+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var ans actionsig.Answer
	if err := json.NewDecoder(resp.Body).Decode(&ans); err != nil {
		t.Fatalf("%s answered HTTP %d without an answer: %v", path, resp.StatusCode, err)
	}
	return resp.StatusCode, ans
}

func read(t *testing.T, base, token, requestID string) int {
	t.Helper()
	resp := get(t, base+"/v1/records?page=1&limit=1", map[string]string{"Authorization": "Bearer " + token, "X-Request-Id": requestID})
	resp.Body.Close()
	return resp.StatusCode
}

func book(t *testing.T, base, token string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/v1/bookings", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// logLine returns the first JSON log line with msg whose key holds value.
func logLine(t *testing.T, logs, msg, key, value string) map[string]any {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(logs))
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) == nil && m["msg"] == msg && m[key] == value {
			return m
		}
	}
	return nil
}

func TestAdminRevokesOnlyTheNamedKey(t *testing.T) {
	var logs syncBuffer
	_, base, admin, _ := twoKeyApp(t, &logs)
	if s := read(t, base, integrationToken, "before-revoke-01"); s != http.StatusOK {
		t.Fatalf("a read before the revocation got %d", s)
	}

	status, ans := adminCall(t, admin, actionsig.PathRevoke, signedBody(t, wakeKey, revokeAction(approvalA)))
	if status != http.StatusOK || ans.Outcome != actionsig.OutcomeRevoked || ans.State != actionsig.StateRevoked ||
		!ans.ApprovalUsed || ans.RevokedAt == nil || !ans.RevokedAt.Equal(appNow) {
		t.Fatalf("revoke = %d %+v", status, ans)
	}
	if s := read(t, base, integrationToken, "after-revoke-01"); s != http.StatusUnauthorized {
		t.Errorf("the next read with the revoked key got %d, want 401", s)
	}
	if s := read(t, base, otherToken, "other-key-00001"); s != http.StatusOK {
		t.Errorf("the other key got %d after the revocation, want 200", s)
	}
	if s := book(t, base, otherToken); s != http.StatusOK {
		t.Errorf("a booking with the other key got %d, want 200", s)
	}
	if s := book(t, base, integrationToken); s != http.StatusUnauthorized {
		t.Errorf("a booking with the revoked key got %d, want 401", s)
	}

	// The refused read gets the answer of an unknown token, but its log
	// line names the revoked key. No line holds a token.
	text := logs.String()
	denied := logLine(t, text, "request.completed", "request_ref", "after-revoke-01")
	if denied == nil || denied["status"] != float64(401) || denied["outcome"] != "denied" || denied["credential_ref"] != "cred-17" {
		t.Errorf("refused read line = %v", denied)
	}
	if l := logLine(t, text, "request.completed", "credential_ref", "cred-23"); l == nil || l["route"] != "/v1/bookings" && l["route"] != "/v1/records" {
		t.Errorf("other key line = %v", l)
	}
	if l := logLine(t, text, "admin.credential_revoked", "credential_ref", "cred-17"); l == nil || l["approval_id"] != approvalA || l["case_id"] != "NW-42" {
		t.Errorf("revoke line = %v", l)
	}
	for _, secret := range []string{integrationToken, otherToken} {
		if strings.Contains(text, secret) {
			t.Error("a log line holds a token")
		}
	}
}

// A second use of an approval ID changes nothing, a new approval on a
// revoked key is idempotent, and a state read never uses an approval.
func TestAdminRefusesAReplayAndReadsState(t *testing.T) {
	_, _, admin, _ := twoKeyApp(t, io.Discard)
	body := signedBody(t, wakeKey, revokeAction(approvalA))

	status, ans := adminCall(t, admin, actionsig.PathState, body)
	if status != http.StatusOK || ans.State != actionsig.StateActive || ans.ApprovalUsed || ans.Outcome != "" {
		t.Fatalf("state before = %d %+v", status, ans)
	}
	if status, _ := adminCall(t, admin, actionsig.PathRevoke, body); status != http.StatusOK {
		t.Fatalf("revoke = %d", status)
	}
	status, ans = adminCall(t, admin, actionsig.PathRevoke, body)
	if status != http.StatusConflict || ans.ErrorCode != actionsig.CodeApprovalUsed || ans.State != actionsig.StateRevoked || !ans.ApprovalUsed {
		t.Errorf("replay = %d %+v, want 409 approval_used with the state", status, ans)
	}
	status, ans = adminCall(t, admin, actionsig.PathState, body)
	if status != http.StatusOK || ans.State != actionsig.StateRevoked || !ans.ApprovalUsed || ans.RevokedAt == nil {
		t.Errorf("state after = %d %+v", status, ans)
	}

	second := signedBody(t, wakeKey, revokeAction(approvalB))
	status, ans = adminCall(t, admin, actionsig.PathRevoke, second)
	if status != http.StatusOK || ans.Outcome != actionsig.OutcomeAlreadyRevoked || !ans.RevokedAt.Equal(appNow) {
		t.Errorf("revoke under a new approval = %d %+v, want already_revoked with the first time", status, ans)
	}
}

func TestAdminRefusesUnsignedAndWrongActions(t *testing.T) {
	_, base, admin, clk := twoKeyApp(t, io.Discard)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	wrongApp := revokeAction(approvalA)
	wrongApp.App = "acme-demo"
	unknown := revokeAction(approvalB)
	unknown.CredentialRef = "cred-99"

	cases := []struct {
		name   string
		path   string
		body   []byte
		status int
		code   string
	}{
		{"no body", actionsig.PathRevoke, nil, http.StatusUnauthorized, actionsig.CodeUnauthenticated},
		{"not an envelope", actionsig.PathRevoke, []byte(`{"credential_ref":"cred-17"}`), http.StatusUnauthorized, actionsig.CodeUnauthenticated},
		{"wrong key", actionsig.PathRevoke, signedBody(t, other, revokeAction(approvalA)), http.StatusUnauthorized, actionsig.CodeUnauthenticated},
		{"wrong key on state", actionsig.PathState, signedBody(t, other, revokeAction(approvalA)), http.StatusUnauthorized, actionsig.CodeUnauthenticated},
		{"another app", actionsig.PathRevoke, signedBody(t, wakeKey, wrongApp), http.StatusForbidden, actionsig.CodeWrongApp},
		{"unknown credential", actionsig.PathRevoke, signedBody(t, wakeKey, unknown), http.StatusNotFound, actionsig.CodeUnknownCredential},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			status, ans := adminCall(t, admin, c.path, c.body)
			if status != c.status || ans.ErrorCode != c.code || ans.State != "" {
				t.Errorf("answer = %d %+v, want %d %s", status, ans, c.status, c.code)
			}
		})
	}

	clk.Set(appNow.Add(2 * time.Minute))
	if status, ans := adminCall(t, admin, actionsig.PathRevoke, signedBody(t, wakeKey, revokeAction(approvalA))); status != http.StatusUnauthorized ||
		ans.ErrorCode != actionsig.CodeExpired {
		t.Errorf("expired action = %d %+v", status, ans)
	}
	if s := read(t, base, integrationToken, "after-refusals-1"); s != http.StatusOK {
		t.Errorf("the key got %d after refused actions, want 200", s)
	}

	// The admin port serves exactly three routes, each for POST only.
	for _, probe := range []struct{ method, path string }{{"GET", "/"}, {"GET", actionsig.PathState}, {"GET", actionsig.PathInvalidate},
		{"POST", "/v1/actions/restore"}, {"GET", "/v1/records"}} {
		req, _ := http.NewRequest(probe.method, admin+probe.path, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s on the admin port = %d", probe.method, probe.path, resp.StatusCode)
		}
	}
}

// A key revoke and a session invalidation never mix. Each route takes only
// its own kind, a revoke takes only a configured key, and an invalidation
// only a session that the app knows. The state route checks the target of
// the action's kind too. A refusal changes nothing.
func TestAdminKeepsKeysAndSessionsApart(t *testing.T) {
	_, _, base, admin, _, _ := accountApp(t, io.Discard)
	sess := signInAs(t, base, "demo-user-07", passwordSeven)
	keyAsSession := sessionAction(approvalA, "cred-17")
	sessionAsKey := revokeAction(approvalA)
	sessionAsKey.CredentialRef = sess.SessionRef

	for _, c := range []struct {
		name   string
		path   string
		action actionsig.Action
		status int
		code   string
	}{
		{"a key under invalidate_session", actionsig.PathInvalidate, keyAsSession, http.StatusNotFound, actionsig.CodeUnknownSession},
		{"a session under revoke_credential", actionsig.PathRevoke, sessionAsKey, http.StatusNotFound, actionsig.CodeUnknownCredential},
		{"an unknown session", actionsig.PathInvalidate, sessionAction(approvalA, "sess-0123456789abcdef"), http.StatusNotFound,
			actionsig.CodeUnknownSession},
		{"a session action on the revoke route", actionsig.PathRevoke, sessionAction(approvalA, sess.SessionRef), http.StatusBadRequest,
			actionsig.CodeWrongKind},
		{"a key action on the invalidate route", actionsig.PathInvalidate, revokeAction(approvalA), http.StatusBadRequest,
			actionsig.CodeWrongKind},
		{"a key under invalidate_session on the state route", actionsig.PathState, keyAsSession, http.StatusNotFound,
			actionsig.CodeUnknownSession},
		{"a session under revoke_credential on the state route", actionsig.PathState, sessionAsKey, http.StatusNotFound,
			actionsig.CodeUnknownCredential},
	} {
		t.Run(c.name, func(t *testing.T) {
			status, ans := adminCall(t, admin, c.path, signedBody(t, wakeKey, c.action))
			if status != c.status || ans.ErrorCode != c.code || ans.State != "" || ans.ApprovalUsed {
				t.Errorf("answer = %d %+v, want %d %s", status, ans, c.status, c.code)
			}
		})
	}

	if s := read(t, base, integrationToken, "key-after-refusals"); s != http.StatusOK {
		t.Errorf("the key got %d after refused actions, want 200", s)
	}
	if status, _ := sessionGet(t, base, "/v1/account", sess.SessionToken); status != http.StatusOK {
		t.Errorf("the session got %d after refused actions, want 200", status)
	}
	status, ans := adminCall(t, admin, actionsig.PathState, signedBody(t, wakeKey, sessionAction(approvalA, sess.SessionRef)))
	if status != http.StatusOK || ans.State != actionsig.StateActive || ans.ApprovalUsed || ans.InvalidatedAt != nil {
		t.Errorf("session state after refusals = %d %+v, want active with the approval unused", status, ans)
	}
}

func TestAdminConfigChecks(t *testing.T) {
	cfg := testAppConfig("http://watchman.internal:8080", "http://evidence.internal:8080")
	cfg.ListenAddr = "0.0.0.0:8080"
	cfg.Admin = &AdminConfig{ListenAddr: ":8080", App: "Demo", WakeSigning: AdminWakeSigning{KeyID: "watchman 1", PublicKey: "x"}}
	err := cfg.validate()
	for _, want := range []string{"admin.listen_addr must use another port", "admin.app", "admin.wake_signing.key_id", "admin.wake_signing.public_key"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}
