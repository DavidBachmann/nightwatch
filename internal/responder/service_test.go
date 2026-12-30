package responder

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

var (
	start      = time.Date(2026, 12, 29, 14, 3, 0, 0, time.UTC)
	detectorSK = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	revokedAt  = start.Add(time.Second)
)

const approval = "ap-0123456789abcdef0123456789abcdef"

// adminStub stands in for an application's admin port. respond answers
// the nth call to path, counting from 1 per path.
type adminStub struct {
	mu      sync.Mutex
	calls   map[string]int
	bodies  [][]byte
	respond func(path string, n int, w http.ResponseWriter, r *http.Request)
}

func (a *adminStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.calls[r.URL.Path]++
	n := a.calls[r.URL.Path]
	a.bodies = append(a.bodies, body)
	a.mu.Unlock()
	a.respond(r.URL.Path, n, w, r)
}

func (a *adminStub) count(path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls[path]
}

func answer(w http.ResponseWriter, status int, ans actionsig.Answer) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(ans)
}

var (
	applied    = actionsig.Answer{CredentialRef: "cred-17", State: actionsig.StateRevoked, Outcome: actionsig.OutcomeRevoked, RevokedAt: &revokedAt, ApprovalUsed: true}
	stateUsed  = actionsig.Answer{CredentialRef: "cred-17", State: actionsig.StateRevoked, RevokedAt: &revokedAt, ApprovalUsed: true}
	stateClean = actionsig.Answer{CredentialRef: "cred-17", State: actionsig.StateActive}
)

// hang waits until the responder gives up on the request.
func hang(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

type harness struct {
	t     *testing.T
	clock *clock.Fake
	admin *adminStub
	url   string
	dir   string
	logs  *bytes.Buffer
	stop  func()
}

func newHarness(t *testing.T, respond func(path string, n int, w http.ResponseWriter, r *http.Request)) *harness {
	t.Helper()
	h := &harness{t: t, clock: clock.NewFake(start), admin: &adminStub{calls: map[string]int{}, respond: respond},
		dir: t.TempDir(), logs: &bytes.Buffer{}}
	adminSrv := httptest.NewServer(h.admin)
	t.Cleanup(adminSrv.Close)
	h.start(adminSrv.URL)
	return h
}

func (h *harness) config(adminURL string) Config {
	return Config{ListenAddr: "127.0.0.1:0", StateDir: h.dir, RequestTimeout: Duration(300 * time.Millisecond),
		WakeSigning: WakeSigning{KeyID: "detector-1", PublicKey: base64.StdEncoding.EncodeToString(detectorSK.Public().(ed25519.PublicKey))},
		Apps:        []App{{App: "nightwatch-demo", AdminURL: adminURL}}}
}

// start runs the service on a fresh listener, as a new wake does.
func (h *harness) start(adminURL string) {
	h.t.Helper()
	s, err := newService(h.config(adminURL), deps{client: adminClient(), clock: h.clock, log: slog.New(slog.NewJSONHandler(h.logs, nil))})
	if err != nil {
		h.t.Fatal(err)
	}
	srv := httptest.NewServer(s.handler())
	h.url = srv.URL
	h.stop = func() { srv.Close(); s.close() }
	h.t.Cleanup(h.stop)
}

func action(approvalID string) actionsig.Action {
	return actionsig.Action{Version: 1, Kind: actionsig.KindRevokeCredential, App: "nightwatch-demo", CredentialRef: "cred-17",
		CaseID: "NW-42", ApprovalID: approvalID, IssuedAt: start, ExpiresAt: start.Add(2 * time.Minute)}
}

// run sends one wake with the signed action and returns the status and
// the result.
func (h *harness) run(audience string, key ed25519.PrivateKey, a actionsig.Action) (int, actionsig.Result, string) {
	h.t.Helper()
	env, err := actionsig.Sign("detector-1", key, a)
	if err != nil {
		h.t.Fatal(err)
	}
	return h.runEnvelope(audience, env)
}

// runEnvelope sends one wake with env as it is.
func (h *harness) runEnvelope(audience string, env actionsig.Envelope) (int, actionsig.Result, string) {
	h.t.Helper()
	body, _ := json.Marshal(env)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, h.url+"/v1/actions/run", bytes.NewReader(body))
	signer, err := wakesig.NewSigner("detector-1", detectorSK, audience, h.clock)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := signer.Sign(req, body); err != nil {
		h.t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var res actionsig.Result
	json.Unmarshal(raw, &res)
	return resp.StatusCode, res, string(raw)
}

func TestRunForwardsTheSignedAction(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) { answer(w, http.StatusOK, applied) })
	status, res, _ := h.run(wakesig.AudienceResponder, detectorSK, action(approval))
	if status != http.StatusOK || res.Result != actionsig.ResultAccepted || res.AppStatus != 200 || res.Outcome != actionsig.OutcomeRevoked ||
		res.StateRead || res.Attempts != 1 || res.RevokedAt == nil || !res.RevokedAt.Equal(revokedAt) {
		t.Fatalf("run = %d %+v", status, res)
	}
	// The responder forwards the detector's envelope as it came.
	var env actionsig.Envelope
	if err := json.Unmarshal(h.admin.bodies[0], &env); err != nil {
		t.Fatal(err)
	}
	if a, err := actionsig.Open(env, map[string]ed25519.PublicKey{"detector-1": detectorSK.Public().(ed25519.PublicKey)}, start); err != nil ||
		a.ApprovalID != approval {
		t.Errorf("forwarded envelope = %+v, %v", a, err)
	}
	if strings.Contains(h.logs.String(), env.Signature) {
		t.Error("the log holds the action signature")
	}
}

const sessionRef = "sess-0123456789abcdef"

func sessionAction(approvalID string) actionsig.Action {
	a := action(approvalID)
	a.Kind, a.CredentialRef = actionsig.KindInvalidateSession, sessionRef
	return a
}

var sessionApplied = actionsig.Answer{CredentialRef: sessionRef, State: actionsig.StateInvalidated, Outcome: actionsig.OutcomeInvalidated,
	InvalidatedAt: &revokedAt, ApprovalUsed: true}

// Each kind goes to its own admin route, and its result carries the time
// field of its kind.
func TestEachKindReachesItsOwnRoute(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		switch path {
		case actionsig.PathRevoke:
			answer(w, http.StatusOK, applied)
		case actionsig.PathInvalidate:
			answer(w, http.StatusOK, sessionApplied)
		default:
			answer(w, http.StatusNotFound, actionsig.Answer{})
		}
	})
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, sessionAction(approval))
	if res.Result != actionsig.ResultAccepted || res.Outcome != actionsig.OutcomeInvalidated || res.InvalidatedAt == nil ||
		!res.InvalidatedAt.Equal(revokedAt) || res.RevokedAt != nil || res.Attempts != 1 || !res.ValidFor(actionsig.KindInvalidateSession) {
		t.Errorf("session result = %+v", res)
	}
	if h.admin.count(actionsig.PathInvalidate) != 1 || h.admin.count(actionsig.PathRevoke) != 0 {
		t.Errorf("calls after the session action = %v", h.admin.calls)
	}
	_, res, _ = h.run(wakesig.AudienceResponder, detectorSK, action("ap-11111111111111111111111111111111"))
	if res.Result != actionsig.ResultAccepted || res.Outcome != actionsig.OutcomeRevoked || res.RevokedAt == nil || res.InvalidatedAt != nil {
		t.Errorf("revoke result = %+v", res)
	}
	if h.admin.count(actionsig.PathInvalidate) != 1 || h.admin.count(actionsig.PathRevoke) != 1 {
		t.Errorf("calls after the revoke = %v", h.admin.calls)
	}
}

const accountRef = "acct-0006"

func accountAction(approvalID string) actionsig.Action {
	a := action(approvalID)
	a.Kind, a.CredentialRef = actionsig.KindResetAccount, accountRef
	return a
}

// An account reset goes to the reset route only. When its answer does not
// settle, the state read settles it with the reset's own time, and the
// answer of an invalidation never does.
func TestAnAccountResetReachesTheResetRoute(t *testing.T) {
	reset := actionsig.Answer{CredentialRef: accountRef, State: actionsig.StateReset, Outcome: actionsig.OutcomeReset, ResetAt: &revokedAt,
		ApprovalUsed: true}
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		switch {
		case path == actionsig.PathReset && n == 1:
			answer(w, http.StatusOK, reset)
		case path == actionsig.PathReset:
			hang(w, r)
		case path == actionsig.PathState:
			answer(w, http.StatusOK, actionsig.Answer{CredentialRef: accountRef, State: actionsig.StateReset, ResetAt: &revokedAt,
				ApprovalUsed: true})
		default:
			answer(w, http.StatusOK, sessionApplied)
		}
	})
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, accountAction(approval))
	if res.Result != actionsig.ResultAccepted || res.Outcome != actionsig.OutcomeReset || res.ResetAt == nil || !res.ResetAt.Equal(revokedAt) ||
		res.InvalidatedAt != nil || res.RevokedAt != nil || res.Attempts != 1 || !res.ValidFor(actionsig.KindResetAccount) {
		t.Errorf("reset result = %+v", res)
	}
	if h.admin.count(actionsig.PathReset) != 1 || h.admin.count(actionsig.PathInvalidate) != 0 || h.admin.count(actionsig.PathRevoke) != 0 {
		t.Errorf("calls after the reset = %v", h.admin.calls)
	}

	_, res, _ = h.run(wakesig.AudienceResponder, detectorSK, accountAction("ap-11111111111111111111111111111111"))
	if res.Result != actionsig.ResultAccepted || !res.StateRead || res.ResetAt == nil || !res.ValidFor(actionsig.KindResetAccount) {
		t.Errorf("reset after a timeout = %+v, want accepted from the state read", res)
	}

	// A session answer on the reset route leaves the reset unknown.
	other := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		if path == actionsig.PathState {
			answer(w, http.StatusOK, actionsig.Answer{CredentialRef: accountRef, State: actionsig.StateInvalidated, InvalidatedAt: &revokedAt,
				ApprovalUsed: true})
			return
		}
		answer(w, http.StatusOK, sessionApplied)
	})
	_, res, _ = other.run(wakesig.AudienceResponder, detectorSK, accountAction(approval))
	if res.Result != actionsig.ResultUnknown || res.ResetAt != nil || res.InvalidatedAt != nil || res.Outcome != "" {
		t.Errorf("reset with a session answer = %+v, want unknown", res)
	}
}

// An answer in the words of the other kind never settles an action: a
// session action that the admin port answers as a revoke ends unknown,
// with no time of either kind.
func TestAnAnswerOfTheOtherKindNeverSettles(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		if path == actionsig.PathState {
			answer(w, http.StatusOK, stateUsed)
			return
		}
		answer(w, http.StatusOK, applied)
	})
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, sessionAction(approval))
	if res.Result != actionsig.ResultUnknown || !res.StateRead || res.Attempts != 1 || res.Outcome != "" || res.RevokedAt != nil ||
		res.InvalidatedAt != nil {
		t.Errorf("result = %+v, want unknown", res)
	}
	if h.admin.count(actionsig.PathRevoke) != 0 {
		t.Errorf("the session action reached the revoke route: %v", h.admin.calls)
	}
}

// An action of an unknown kind never reaches the admin port, even with
// the detector's signature on it.
func TestRunRefusesAnUnknownKind(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) { answer(w, http.StatusOK, applied) })
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"kind":"restore_credential","app":"nightwatch-demo",` +
		`"credential_ref":"cred-17","case_id":"NW-42","approval_id":"` + approval + `",` +
		`"issued_at":"2026-12-29T14:03:00Z","expires_at":"2026-12-29T14:05:00Z"}`))
	env := actionsig.Envelope{KeyID: "detector-1", Payload: payload,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(detectorSK, []byte("nightwatch-action-v1\n"+payload)))}
	if status, _, body := h.runEnvelope(wakesig.AudienceResponder, env); status != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "bad_action") {
		t.Errorf("an unknown kind = %d %s", status, body)
	}
	if len(h.admin.calls) != 0 {
		t.Errorf("the admin port got calls: %v", h.admin.calls)
	}
}

// After a timeout, the responder reads the state before anything else,
// and sends no second revoke when the first one landed.
func TestTimeoutReadsStateAndNeverRepeatsALandedWrite(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		switch path {
		case actionsig.PathRevoke:
			hang(w, r)
		case actionsig.PathState:
			answer(w, http.StatusOK, stateUsed)
		}
	})
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, action(approval))
	if res.Result != actionsig.ResultAccepted || !res.StateRead || res.Attempts != 1 || res.RevokedAt == nil {
		t.Errorf("result = %+v, want accepted from the state read after one attempt", res)
	}
	if n := h.admin.count(actionsig.PathRevoke); n != 1 {
		t.Errorf("revoke requests = %d, want 1", n)
	}
}

// A state read that shows the approval unused allows one more revoke.
func TestTimeoutRetriesOnlyAfterTheStateShowsNothingLanded(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		switch {
		case path == actionsig.PathRevoke && n == 1:
			answer(w, http.StatusBadGateway, actionsig.Answer{})
		case path == actionsig.PathRevoke:
			answer(w, http.StatusOK, applied)
		default:
			answer(w, http.StatusOK, stateClean)
		}
	})
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, action(approval))
	if res.Result != actionsig.ResultAccepted || !res.StateRead || res.Attempts != 2 || res.AppStatus != 200 {
		t.Errorf("result = %+v, want accepted on the second attempt", res)
	}
	if h.admin.count(actionsig.PathState) != 1 || h.admin.count(actionsig.PathRevoke) != 2 {
		t.Errorf("calls = %v", h.admin.calls)
	}
}

// When the state read fails too, the result is unknown, and nothing more
// goes out.
func TestUnreadableStateEndsUnknown(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		if path == actionsig.PathRevoke {
			hang(w, r)
			return
		}
		answer(w, http.StatusServiceUnavailable, actionsig.Answer{})
	})
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, action(approval))
	if res.Result != actionsig.ResultUnknown || !res.StateRead || res.Attempts != 1 {
		t.Errorf("result = %+v, want unknown after one attempt", res)
	}
	if h.admin.count(actionsig.PathRevoke) != 1 || h.admin.count(actionsig.PathState) != 1 {
		t.Errorf("calls = %v", h.admin.calls)
	}
}

func TestRefusalsAndReplays(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		answer(w, http.StatusNotFound, actionsig.Answer{ErrorCode: actionsig.CodeUnknownCredential})
	})
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, action(approval))
	if res.Result != actionsig.ResultRefused || res.ErrorCode != actionsig.CodeUnknownCredential || res.AppStatus != 404 || res.StateRead {
		t.Errorf("refused result = %+v", res)
	}

	used := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) {
		ans := stateUsed
		ans.ErrorCode = actionsig.CodeApprovalUsed
		answer(w, http.StatusConflict, ans)
	})
	if _, res, _ := used.run(wakesig.AudienceResponder, detectorSK, action(approval)); res.Result != actionsig.ResultAccepted ||
		res.ErrorCode != actionsig.CodeApprovalUsed {
		t.Errorf("approval_used result = %+v, want accepted", res)
	}
}

func TestRunRefusesBadWakesAndActions(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) { answer(w, http.StatusOK, applied) })
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	if status, _, body := h.run(wakesig.AudienceNotifier, detectorSK, action(approval)); status != http.StatusUnauthorized {
		t.Errorf("a wake for the notifier = %d %s", status, body)
	}
	if status, _, body := h.run(wakesig.AudienceResponder, other, action(approval)); status != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "bad_action") {
		t.Errorf("an action under another key = %d %s", status, body)
	}
	elsewhere := action(approval)
	elsewhere.App = "acme-demo"
	if status, _, body := h.run(wakesig.AudienceResponder, detectorSK, elsewhere); status != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "unknown_app") {
		t.Errorf("an action for an unknown app = %d %s", status, body)
	}
	h.clock.Set(start.Add(3 * time.Minute))
	if status, _, body := h.run(wakesig.AudienceResponder, detectorSK, action(approval)); status != http.StatusUnprocessableEntity ||
		!strings.Contains(body, "expired") {
		t.Errorf("an expired action = %d %s", status, body)
	}
	if n := h.admin.count(actionsig.PathRevoke) + h.admin.count(actionsig.PathState); n != 0 {
		t.Errorf("the admin port got %d calls", n)
	}
}

// A finished approval returns its stored result after a restart, and an
// approval that a lost run started reads the state first.
func TestJournalAcrossWakes(t *testing.T) {
	h := newHarness(t, func(path string, n int, w http.ResponseWriter, r *http.Request) { answer(w, http.StatusOK, applied) })
	_, first, _ := h.run(wakesig.AudienceResponder, detectorSK, action(approval))
	h.stop()
	srv := httptest.NewServer(h.admin)
	t.Cleanup(srv.Close)
	h.start(srv.URL)
	h.clock.Advance(time.Second)
	_, again, _ := h.run(wakesig.AudienceResponder, detectorSK, action(approval))
	a, _ := json.Marshal(again)
	b, _ := json.Marshal(first)
	if string(a) != string(b) || h.admin.count(actionsig.PathRevoke) != 1 {
		t.Errorf("repeat = %+v after %d revokes, want the stored %+v", again, h.admin.count(actionsig.PathRevoke), first)
	}

	const lost = "ap-ffffffffffffffffffffffffffffffff"
	line, _ := json.Marshal(journalLine{ApprovalID: lost, Phase: phaseStarted, At: start})
	h.stop()
	f, err := os.OpenFile(filepath.Join(h.dir, journalFile), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(append(line, '\n'))
	f.Close()
	stateFirst := &adminStub{calls: map[string]int{}, respond: func(path string, n int, w http.ResponseWriter, r *http.Request) {
		if path == actionsig.PathState {
			answer(w, http.StatusOK, stateUsed)
			return
		}
		answer(w, http.StatusOK, applied)
	}}
	srv2 := httptest.NewServer(stateFirst)
	t.Cleanup(srv2.Close)
	h.admin = stateFirst
	h.start(srv2.URL)
	_, res, _ := h.run(wakesig.AudienceResponder, detectorSK, action(lost))
	if res.Result != actionsig.ResultAccepted || !res.StateRead || res.Attempts != 0 || stateFirst.count(actionsig.PathRevoke) != 0 {
		t.Errorf("lost run = %+v with %d revokes, want accepted from the state read alone", res, stateFirst.count(actionsig.PathRevoke))
	}
}

func TestConfigChecks(t *testing.T) {
	data, err := os.ReadFile("../../deploy/responder.example.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Apps[0].App != "nightwatch-demo" || cfg.Apps[0].AdminURL != "http://nightwatch-demo.internal:8081" {
		t.Errorf("example config = %v", cfg)
	}
	bad := `{"state_dir": "state", "request_timeout": "1m", "wake_signing": {"key_id": "w 1", "public_key": "x"},
		"apps": [{"app": "Demo", "admin_url": "https://nightwatch-demo.fly.dev"}, {"app": "Demo", "admin_url": "http://a.internal:8081/x"}]}`
	_, err = parseConfig([]byte(bad))
	for _, want := range []string{"state_dir", "request_timeout", "wake_signing.key_id", "wake_signing.public_key",
		"apps[0].app", "apps[0].admin_url", "apps[1].admin_url"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}
