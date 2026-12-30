package demo

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

const (
	passwordOne   = "password-of-user-one"
	passwordSeven = "password-of-user-seven"
)

// testAccounts holds three accounts. The second has no password, so it
// cannot sign in, but it still owns its slice: the third account's records
// start at index 12 + 31 = 43.
func testAccounts() []AppAccount {
	return []AppAccount{
		{Username: "demo-user-01", PasswordEnv: "TEST_PASSWORD_01", AccountRef: "acct-0001", CustomerRecords: 12, Password: passwordOne},
		{Username: "demo-user-02", PasswordEnv: "TEST_PASSWORD_02", AccountRef: "acct-0002", CustomerRecords: 31},
		{Username: "demo-user-07", PasswordEnv: "TEST_PASSWORD_07", AccountRef: "acct-0007", CustomerRecords: 847, Password: passwordSeven},
	}
}

// accountApp serves an app with the test accounts and the admin port. stop
// ends the app and waits for its final flush to the stand-ins.
func accountApp(t *testing.T, logs io.Writer) (a *app, c *collector, base, admin string, clk *clock.Fake, stop func() error) {
	t.Helper()
	c = &collector{t: t}
	cfg := testAppConfig(c.detector().URL, c.evidence().URL)
	cfg.Accounts = testAccounts()
	cfg.Admin = &AdminConfig{ListenAddr: "127.0.0.1:0", App: "nightwatch-demo", WakeSigning: AdminWakeSigning{
		KeyID: "detector-1", PublicKey: base64.StdEncoding.EncodeToString(wakeKey.Public().(ed25519.PublicKey)),
	}}
	clk = clock.NewFake(appNow)
	a = newApp(cfg, testAppOptions(), clk, slog.New(slog.NewJSONHandler(logs, nil)))
	base, stop = startApp(t, a)
	srv := httptest.NewServer(a.adminHandler())
	t.Cleanup(srv.Close)
	return a, c, base, srv.URL, clk, stop
}

// login posts body to POST /auth/login and returns the answer.
func login(t *testing.T, base string, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+"/auth/login", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, b
}

func loginBody(username, password string) string {
	b, _ := json.Marshal(loginJSON{Username: username, Password: password})
	return string(b)
}

// signInAs signs in and fails the test unless it succeeds.
func signInAs(t *testing.T, base, username, password string) sessionJSON {
	t.Helper()
	resp, body := login(t, base, loginBody(username, password), nil)
	var sess sessionJSON
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &sess) != nil {
		t.Fatalf("sign-in as %s = %d %s", username, resp.StatusCode, body)
	}
	return sess
}

// sessionGet sends GET path with the token in the session cookie, or with
// no cookie when token is empty.
func sessionGet(t *testing.T, base, path, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

// completedLines returns the request.completed lines of a route.
func completedLines(t *testing.T, logs, route string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range jsonLines(t, logs, "request.completed") {
		if l["route"] == route {
			out = append(out, l)
		}
	}
	return out
}

func TestSignIn(t *testing.T) {
	var logs syncBuffer
	_, c, base, _, _, stop := accountApp(t, &logs)

	resp, body := login(t, base, loginBody("demo-user-07", passwordSeven), map[string]string{"Fly-Region": "iad", "X-Request-Id": "signin-request-01"})
	var sess sessionJSON
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &sess) != nil {
		t.Fatalf("sign-in = %d %s", resp.StatusCode, body)
	}
	if !sessionRefPattern.MatchString(sess.SessionRef) || len(sess.SessionToken) < 40 || strings.Contains(sess.SessionToken, sess.SessionRef[5:]) ||
		!sess.ExpiresAt.Equal(appNow.Add(30*time.Minute)) {
		t.Errorf("session = %+v", sess)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].Value != sess.SessionToken || !cookies[0].HttpOnly ||
		!cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].MaxAge != 1800 {
		t.Errorf("cookies = %+v", cookies)
	}

	// An unknown username, a wrong password and an account without a
	// password get the same answer.
	_, wrong := login(t, base, loginBody("demo-user-07", "not-the-password"), nil)
	_, unknown := login(t, base, loginBody("demo-user-99", passwordSeven), nil)
	resp, disabled := login(t, base, loginBody("demo-user-02", passwordOne), nil)
	if resp.StatusCode != http.StatusUnauthorized || !bytes.Equal(wrong, unknown) || !bytes.Equal(wrong, disabled) {
		t.Errorf("refusals differ: %q, %q, %q", wrong, unknown, disabled)
	}
	malformed := []string{
		`not json`,
		`{"username": "demo-user-07"}`,
		`{"username": "", "password": "x"}`,
		`{"username": "demo-user-07", "password": "` + passwordSeven + `", "remember": true}`,
		`{"username": "demo-user-07", "password": "` + passwordSeven + `"} {}`,
		loginBody(strings.Repeat("u", maxLoginField+1), passwordSeven),
		`{"username": "demo-user-07", "password": "` + strings.Repeat("p", maxLoginBody) + `"}`,
		`["demo-user-07", "` + passwordSeven + `"]`,
	}
	for _, b := range malformed {
		if resp, body := login(t, base, b, nil); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("body %.40q = %d %s, want 400", b, resp.StatusCode, body)
		}
	}

	lines := completedLines(t, logs.String(), "/auth/login")
	if len(lines) != 4+len(malformed) {
		t.Fatalf("logged %d sign-ins, want %d", len(lines), 4+len(malformed))
	}
	outcomes := map[string]int{}
	for _, l := range lines {
		outcomes[l["outcome"].(string)]++
		if l["method"] != "POST" || l["credential_ref"] != "" || l["records"] != float64(0) {
			t.Errorf("sign-in line = %v", l)
		}
	}
	if outcomes["success"] != 1 || outcomes["denied"] != 3 || outcomes["invalid"] != len(malformed) {
		t.Errorf("outcomes = %v", outcomes)
	}
	if l := lines[0]; l["status"] != float64(200) || l["region_ref"] != "fly-iad" || l["request_ref"] != "signin-request-01" {
		t.Errorf("successful sign-in line = %v", l)
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if len(c.sessions.Sessions) != 1 || len(c.sessions.Requests) != 0 {
		t.Fatalf("session records = %+v", c.sessions)
	}
	if got, want := c.sessions.Sessions[0], (sessionStartedJSON{SessionRef: sess.SessionRef, AccountRef: "acct-0007",
		RequestRef: "signin-request-01", RegionRef: "fly-iad", StartedAt: appNow}); got != want {
		t.Errorf("started session = %+v, want %+v", got, want)
	}
	for _, secret := range []string{passwordSeven, passwordOne, "not-the-password", sess.SessionToken} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logs contain the secret %q", secret)
		}
	}
}

func TestSessionRoutes(t *testing.T) {
	var logs syncBuffer
	_, c, base, _, clk, stop := accountApp(t, &logs)
	seven := signInAs(t, base, "demo-user-07", passwordSeven)
	one := signInAs(t, base, "demo-user-01", passwordOne)

	status, body := sessionGet(t, base, "/v1/account", seven.SessionToken)
	var profile accountJSON
	if status != http.StatusOK || json.Unmarshal(body, &profile) != nil || profile.AccountRef != "acct-0007" ||
		profile.Username != "demo-user-07" || profile.CustomerRecords != 847 || profile.SessionRef != seven.SessionRef ||
		strings.Contains(string(body), "rec-") {
		t.Errorf("account = %d %s", status, body)
	}
	for _, tt := range []struct {
		sess        sessionJSON
		first, last string
		count       int
	}{
		{seven, "rec-000044", "rec-000890", 847},
		{one, "rec-000001", "rec-000012", 12},
	} {
		status, body := sessionGet(t, base, "/v1/customers/export", tt.sess.SessionToken)
		var export exportJSON
		if status != http.StatusOK || json.Unmarshal(body, &export) != nil {
			t.Fatalf("export = %d %s", status, body)
		}
		distinct := map[string]bool{}
		for _, r := range export.Records {
			distinct[r.Ref] = true
		}
		if export.TotalRecords != tt.count || len(distinct) != tt.count || export.Records[0].Ref != tt.first ||
			export.Records[tt.count-1].Ref != tt.last || strings.Contains(string(body), `"account_ref":"acct-1`) {
			t.Errorf("export of %s = %d records from %s to %s", export.AccountRef, len(export.Records), export.Records[0].Ref, export.Records[len(export.Records)-1].Ref)
		}
	}

	// No session, an unknown token and a bearer header log no credential
	// and get no session record.
	if status, _ := sessionGet(t, base, "/v1/account", ""); status != http.StatusUnauthorized {
		t.Errorf("no cookie = %d", status)
	}
	if status, _ := sessionGet(t, base, "/v1/customers/export", "not-a-session-token"); status != http.StatusUnauthorized {
		t.Errorf("unknown token = %d", status)
	}
	if resp := get(t, base+"/v1/account", map[string]string{"Authorization": "Bearer " + seven.SessionToken}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("token as a bearer header = %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodHead, base+"/v1/customers/export", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: seven.SessionToken})
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("HEAD = %v %v", resp, err)
	}

	// An expired session logs its ref until the app forgets it.
	clk.Set(appNow.Add(sessionLifetime))
	if status, _ := sessionGet(t, base, "/v1/customers/export", seven.SessionToken); status != http.StatusUnauthorized {
		t.Errorf("expired session = %d", status)
	}
	clk.Set(appNow.Add(sessionLifetime + sessionMemory))
	if status, _ := sessionGet(t, base, "/v1/account", seven.SessionToken); status != http.StatusUnauthorized {
		t.Errorf("forgotten session = %d", status)
	}

	type line struct {
		route, outcome, credential string
		status, records            int
	}
	var got []line
	for _, l := range jsonLines(t, logs.String(), "request.completed") {
		if l["route"] == "/auth/login" {
			continue
		}
		got = append(got, line{l["route"].(string), l["outcome"].(string), l["credential_ref"].(string), int(l["status"].(float64)), int(l["records"].(float64))})
	}
	want := []line{
		{"/v1/account", "success", seven.SessionRef, 200, 0},
		{"/v1/customers/export", "success", seven.SessionRef, 200, 847},
		{"/v1/customers/export", "success", one.SessionRef, 200, 12},
		{"/v1/account", "denied", "", 401, 0},
		{"/v1/customers/export", "denied", "", 401, 0},
		{"/v1/account", "denied", "", 401, 0},
		{"/v1/customers/export", "denied", seven.SessionRef, 401, 0},
		{"/v1/account", "denied", "", 401, 0},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("session route lines =\n%v\nwant\n%v", got, want)
	}
	if strings.Contains(logs.String(), `"credential_ref":"unknown"`) {
		t.Error("a session route logged the unknown ref")
	}

	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if len(c.sessions.Sessions) != 2 || len(c.sessions.Requests) != 4 {
		t.Fatalf("session records: %d sessions and %d requests, want 2 and 4", len(c.sessions.Sessions), len(c.sessions.Requests))
	}
	export := c.sessions.Requests[1]
	if export.SessionRef != seven.SessionRef || export.Operation != "GET /v1/customers/export" || export.Status != 200 ||
		export.Outcome != "success" || export.RowCount != 847 || len(export.RecordRefs) != 847 || export.RecordRefs[0] != "rec-000044" ||
		!export.ObservedAt.Equal(appNow) {
		t.Errorf("export record = %+v", export)
	}
	account := c.sessions.Requests[0]
	if account.Operation != "GET /v1/account" || account.RecordRefs == nil || len(account.RecordRefs) != 0 || account.RowCount != 0 {
		t.Errorf("account record = %+v", account)
	}
	expired := c.sessions.Requests[3]
	if expired.SessionRef != seven.SessionRef || expired.Status != 401 || expired.Outcome != "denied" || expired.RowCount != 0 ||
		expired.RecordRefs == nil || !expired.ObservedAt.Equal(appNow.Add(sessionLifetime)) {
		t.Errorf("expired record = %+v", expired)
	}
	for _, secret := range []string{seven.SessionToken, one.SessionToken} {
		if strings.Contains(logs.String(), secret) || strings.Contains(fmt.Sprint(c.sessions), secret) {
			t.Error("a log line or a session record holds a session token")
		}
	}
}

func TestSessionStoreForgetsTheOldest(t *testing.T) {
	s := newSessionStore(3)
	acct := account{ref: "acct-0007"}
	var tokens []string
	var refs []string
	for i := range 5 {
		token, sess := s.start(acct, appNow.Add(time.Duration(i)*time.Second))
		tokens, refs = append(tokens, token), append(refs, sess.ref)
	}
	if known, evicted := s.counts(); known != 3 || evicted != 2 {
		t.Errorf("counts = %d known, %d evicted; want 3 and 2", known, evicted)
	}
	now := appNow.Add(5 * time.Second)
	for i, token := range tokens {
		_, ok := s.lookup(token, now)
		if ok != (i >= 2) || s.known(refs[i], now) != (i >= 2) {
			t.Errorf("session %d known %v", i, ok)
		}
	}
	// The third session ends its memory span first.
	later := appNow.Add(2*time.Second + sessionLifetime + sessionMemory)
	if _, ok := s.lookup(tokens[2], later); ok {
		t.Error("the store still knows a session after its memory span")
	}
	if sess, ok := s.lookup(tokens[4], later); !ok || sess.ref != refs[4] {
		t.Error("the store forgot a session before its memory span ended")
	}
	if known, _ := s.counts(); known != 2 {
		t.Errorf("known = %d after pruning, want 2", known)
	}
}

func sessionAction(approval, ref string) actionsig.Action {
	a := revokeAction(approval)
	a.Kind, a.CredentialRef = actionsig.KindInvalidateSession, ref
	return a
}

// A signed invalidation that names a session ref invalidates that session
// alone. Its next request gets 401, logs its ref and gets a session
// record. The other session of the same account and the API key keep
// working.
func TestAdminInvalidatesASession(t *testing.T) {
	var logs syncBuffer
	_, c, base, admin, _, stop := accountApp(t, &logs)
	target := signInAs(t, base, "demo-user-07", passwordSeven)
	other := signInAs(t, base, "demo-user-07", passwordSeven)

	status, ans := adminCall(t, admin, actionsig.PathInvalidate, signedBody(t, wakeKey, sessionAction(approvalA, target.SessionRef)))
	if status != http.StatusOK || ans.Outcome != actionsig.OutcomeInvalidated || ans.State != actionsig.StateInvalidated ||
		ans.CredentialRef != target.SessionRef || !ans.ApprovalUsed || ans.InvalidatedAt == nil || !ans.InvalidatedAt.Equal(appNow) ||
		ans.RevokedAt != nil {
		t.Fatalf("invalidate = %d %+v", status, ans)
	}
	if status, _ := sessionGet(t, base, "/v1/customers/export", target.SessionToken); status != http.StatusUnauthorized {
		t.Errorf("invalidated session = %d, want 401", status)
	}
	if status, _ := sessionGet(t, base, "/v1/customers/export", other.SessionToken); status != http.StatusOK {
		t.Errorf("the other session = %d, want 200", status)
	}
	if s := read(t, base, integrationToken, "key-after-session"); s != http.StatusOK {
		t.Errorf("the API key got %d after the invalidation, want 200", s)
	}
	if status, ans := adminCall(t, admin, actionsig.PathState, signedBody(t, wakeKey, sessionAction(approvalB, target.SessionRef))); status != http.StatusOK ||
		ans.State != actionsig.StateInvalidated || ans.InvalidatedAt == nil || ans.ApprovalUsed {
		t.Errorf("state = %d %+v", status, ans)
	}
	if status, ans := adminCall(t, admin, actionsig.PathInvalidate, signedBody(t, wakeKey, sessionAction(approvalB, target.SessionRef))); status != http.StatusOK ||
		ans.Outcome != actionsig.OutcomeAlreadyInvalidated || !ans.InvalidatedAt.Equal(appNow) {
		t.Errorf("invalidate under a new approval = %d %+v, want already_invalidated with the first time", status, ans)
	}
	if l := logLine(t, logs.String(), "admin.session_invalidated", "credential_ref", target.SessionRef); l == nil || l["approval_id"] != approvalA {
		t.Errorf("invalidation line = %v", l)
	}

	l := logLine(t, logs.String(), "request.completed", "credential_ref", target.SessionRef)
	if l == nil || l["route"] != "/v1/customers/export" || l["outcome"] != "denied" || l["status"] != float64(401) {
		t.Errorf("log line of the invalidated session = %v", l)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := len(c.sessions.Requests); n != 2 || c.sessions.Requests[0].SessionRef != target.SessionRef || c.sessions.Requests[0].Outcome != "denied" {
		t.Errorf("session requests = %+v", c.sessions.Requests)
	}
}
