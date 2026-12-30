package actionsig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	now     = time.Date(2026, 12, 29, 14, 3, 0, 0, time.UTC)
	private = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	keys    = map[string]ed25519.PublicKey{"detector-1": private.Public().(ed25519.PublicKey)}
)

func action() Action {
	return Action{Version: 1, Kind: KindRevokeCredential, App: "nightwatch-demo", CredentialRef: "cred-17",
		CaseID: "NW-42", ApprovalID: "ap-0123456789abcdef0123456789abcdef", IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
}

func sign(t *testing.T, a Action) Envelope {
	t.Helper()
	env, err := Sign("detector-1", private, a)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func TestOpenAcceptsASignedAction(t *testing.T) {
	env := sign(t, action())
	a, err := Open(env, keys, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if a != action() {
		t.Errorf("opened %+v, want %+v", a, action())
	}
	if err := a.For("nightwatch-demo"); err != nil {
		t.Error(err)
	}
	if err := a.For("acme-demo"); !errors.Is(err, ErrWrongApp) {
		t.Errorf("For another app = %v, want ErrWrongApp", err)
	}
}

// Every kind signs and opens the same way, and each has its own route.
func TestEveryKind(t *testing.T) {
	session := action()
	session.Kind, session.CredentialRef = KindInvalidateSession, "sess-0123456789abcdef"
	account := action()
	account.Kind, account.CredentialRef = KindResetAccount, "acct-0006"
	for _, a := range []Action{action(), session, account} {
		got, err := Open(sign(t, a), keys, now.Add(time.Minute))
		if err != nil || got != a {
			t.Errorf("Open of %s = %+v, %v", a.Kind, got, err)
		}
	}
	for kind, want := range map[string]string{KindRevokeCredential: PathRevoke, KindInvalidateSession: PathInvalidate,
		KindResetAccount: PathReset, "restore_credential": ""} {
		if got, ok := ActionPath(kind); got != want || ok != (want != "") || ValidKind(kind) != ok {
			t.Errorf("ActionPath(%q) = %q, %v", kind, got, ok)
		}
	}
	// No route carries out two kinds, and the state route carries out none.
	routes := map[string]string{}
	for _, kind := range []string{KindRevokeCredential, KindInvalidateSession, KindResetAccount} {
		path, _ := ActionPath(kind)
		if other, dup := routes[path]; dup || path == PathState {
			t.Errorf("%s shares the route %s with %q", kind, path, other)
		}
		routes[path] = kind
	}

	// An action of an unknown kind fails Open even with a good signature.
	unknown := Envelope{KeyID: "detector-1", Payload: rawURL.EncodeToString([]byte(`{"v":1,"kind":"restore_credential","app":"nightwatch-demo",` +
		`"credential_ref":"cred-17","case_id":"NW-42","approval_id":"ap-0123456789abcdef0123456789abcdef",` +
		`"issued_at":"2026-12-29T14:03:00Z","expires_at":"2026-12-29T14:05:00Z"}`))}
	unknown.Signature = rawURL.EncodeToString(ed25519.Sign(private, message(unknown.Payload)))
	if _, err := Open(unknown, keys, now); !errors.Is(err, ErrMalformed) {
		t.Errorf("Open of an unknown kind = %v, want ErrMalformed", err)
	}
}

func TestOutcomesPerKind(t *testing.T) {
	if AppliedState(KindRevokeCredential) != StateRevoked || AppliedState(KindInvalidateSession) != StateInvalidated ||
		AppliedState(KindResetAccount) != StateReset || AppliedState("x") != "" {
		t.Error("AppliedState does not map each kind to its state")
	}
	for _, c := range []struct {
		kind, outcome string
		want          bool
	}{
		{KindRevokeCredential, "", true},
		{KindRevokeCredential, OutcomeRevoked, true},
		{KindRevokeCredential, OutcomeAlreadyRevoked, true},
		{KindRevokeCredential, OutcomeInvalidated, false},
		{KindInvalidateSession, OutcomeInvalidated, true},
		{KindInvalidateSession, OutcomeAlreadyInvalidated, true},
		{KindInvalidateSession, OutcomeRevoked, false},
		{KindInvalidateSession, OutcomeReset, false},
		{KindResetAccount, "", true},
		{KindResetAccount, OutcomeReset, true},
		{KindResetAccount, OutcomeAlreadyReset, true},
		{KindResetAccount, OutcomeInvalidated, false},
		{KindResetAccount, OutcomeRevoked, false},
		{"restore_credential", "", false},
	} {
		if got := ValidOutcome(c.kind, c.outcome); got != c.want {
			t.Errorf("ValidOutcome(%q, %q) = %v", c.kind, c.outcome, got)
		}
	}

	at := now
	revoked := Result{Result: ResultAccepted, AppStatus: 200, Outcome: OutcomeRevoked, RevokedAt: &at, Attempts: 1}
	invalidated := Result{Result: ResultAccepted, AppStatus: 200, Outcome: OutcomeInvalidated, InvalidatedAt: &at, Attempts: 1}
	if !revoked.ValidFor(KindRevokeCredential) || revoked.ValidFor(KindInvalidateSession) ||
		!invalidated.ValidFor(KindInvalidateSession) || invalidated.ValidFor(KindRevokeCredential) {
		t.Error("ValidFor lets a result pass for the other kind")
	}
	// A session result must not carry the time of a revoke.
	mixed := invalidated
	mixed.RevokedAt = &at
	if mixed.Valid() || mixed.ValidFor(KindInvalidateSession) {
		t.Error("a result with both times is valid")
	}
	var r Result
	r.SetAppliedAt(KindInvalidateSession, &at)
	if r.InvalidatedAt != &at || r.RevokedAt != nil || r.AppliedAt(KindInvalidateSession) != &at || r.AppliedAt(KindRevokeCredential) != nil {
		t.Errorf("SetAppliedAt for a session = %+v", r)
	}
	ans := Answer{RevokedAt: &at}
	if ans.AppliedAt(KindRevokeCredential) != &at || ans.AppliedAt(KindInvalidateSession) != nil {
		t.Error("Answer.AppliedAt does not follow the kind")
	}

	// An account reset carries its own time, and no result of another kind
	// passes for it.
	reset := Result{Result: ResultAccepted, AppStatus: 200, Outcome: OutcomeReset, ResetAt: &at, Attempts: 1}
	if !reset.ValidFor(KindResetAccount) || reset.ValidFor(KindInvalidateSession) || reset.ValidFor(KindRevokeCredential) ||
		invalidated.ValidFor(KindResetAccount) || revoked.ValidFor(KindResetAccount) {
		t.Error("ValidFor mixes an account reset with another kind")
	}
	for _, mixed := range []Result{
		{Result: ResultAccepted, Outcome: OutcomeReset, ResetAt: &at, InvalidatedAt: &at},
		{Result: ResultAccepted, Outcome: OutcomeReset, ResetAt: &at, RevokedAt: &at},
		{Result: ResultAccepted, Outcome: OutcomeInvalidated, ResetAt: &at},
	} {
		if mixed.ValidFor(KindResetAccount) || mixed.ValidFor(KindInvalidateSession) {
			t.Errorf("%+v passes for a kind", mixed)
		}
	}
	var rr Result
	rr.SetAppliedAt(KindResetAccount, &at)
	if rr.ResetAt != &at || rr.InvalidatedAt != nil || rr.RevokedAt != nil || rr.AppliedAt(KindResetAccount) != &at ||
		rr.AppliedAt(KindInvalidateSession) != nil {
		t.Errorf("SetAppliedAt for an account = %+v", rr)
	}
	if (Answer{ResetAt: &at}).AppliedAt(KindResetAccount) != &at || (Answer{InvalidatedAt: &at}).AppliedAt(KindResetAccount) != nil {
		t.Error("Answer.AppliedAt does not follow the account kind")
	}
}

// An account reset needs an account ref of the usual shape as its target.
func TestAResetRefusesABadTarget(t *testing.T) {
	for _, ref := range []string{"", "acct 0006", "acct-0006\n", strings.Repeat("a", 129)} {
		a := action()
		a.Kind, a.CredentialRef = KindResetAccount, ref
		if _, err := Sign("detector-1", private, a); !errors.Is(err, ErrMalformed) {
			t.Errorf("Sign of a reset of %q = %v, want ErrMalformed", ref, err)
		}
	}
	bad := Envelope{KeyID: "detector-1", Payload: rawURL.EncodeToString([]byte(`{"v":1,"kind":"reset_account","app":"nightwatch-demo",` +
		`"credential_ref":"acct 0006","case_id":"NW-42","approval_id":"ap-0123456789abcdef0123456789abcdef",` +
		`"issued_at":"2026-12-29T14:03:00Z","expires_at":"2026-12-29T14:05:00Z"}`))}
	bad.Signature = rawURL.EncodeToString(ed25519.Sign(private, message(bad.Payload)))
	if _, err := Open(bad, keys, now); !errors.Is(err, ErrMalformed) {
		t.Errorf("Open of a reset with a bad target = %v, want ErrMalformed", err)
	}
}

func TestOpenRefuses(t *testing.T) {
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	forged, err := Sign("detector-1", other, action())
	if err != nil {
		t.Fatal(err)
	}
	good := sign(t, action())
	tampered := good
	a := action()
	a.CredentialRef = "cred-18"
	b, _ := json.Marshal(a)
	tampered.Payload = rawURL.EncodeToString(b)

	long := action()
	long.ExpiresAt = long.IssuedAt.Add(MaxLifetime + time.Second)
	b, _ = json.Marshal(long)
	longEnv := Envelope{KeyID: "detector-1", Payload: rawURL.EncodeToString(b)}
	longEnv.Signature = rawURL.EncodeToString(ed25519.Sign(private, message(longEnv.Payload)))

	extra := Envelope{KeyID: "detector-1", Payload: rawURL.EncodeToString([]byte(`{"v":1,"kind":"revoke_credential","app":"nightwatch-demo",` +
		`"credential_ref":"cred-17","case_id":"NW-42","approval_id":"ap-0123456789abcdef0123456789abcdef",` +
		`"issued_at":"2026-12-29T14:03:00Z","expires_at":"2026-12-29T14:05:00Z","restore":true}`))}
	extra.Signature = rawURL.EncodeToString(ed25519.Sign(private, message(extra.Payload)))

	// A wake signature over the same text must not pass.
	wake := good
	wake.Signature = rawURL.EncodeToString(ed25519.Sign(private, []byte("nightwatch-wake-v1\n"+good.Payload)))

	cases := []struct {
		name string
		env  Envelope
		at   time.Time
		want error
	}{
		{"wrong key", forged, now, ErrBadSignature},
		{"unknown key ID", Envelope{KeyID: "detector-2", Payload: good.Payload, Signature: good.Signature}, now, ErrUnknownKey},
		{"tampered target", tampered, now, ErrBadSignature},
		{"wake signature", wake, now, ErrBadSignature},
		{"expired", good, now.Add(2 * time.Minute), ErrExpired},
		{"issued in the future", good, now.Add(-2 * time.Minute), ErrNotYetValid},
		{"lifetime too long", longEnv, now, ErrMalformed},
		{"unknown field", extra, now, ErrMalformed},
		{"empty signature", Envelope{KeyID: "detector-1", Payload: good.Payload}, now, ErrBadSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := Open(c.env, keys, c.at); !errors.Is(err, c.want) {
				t.Errorf("Open = %v, want %v", err, c.want)
			}
		})
	}
}

func TestSignRefusesABadAction(t *testing.T) {
	for name, change := range map[string]func(*Action){
		"kind":        func(a *Action) { a.Kind = "restore_credential" },
		"app":         func(a *Action) { a.App = "Demo App" },
		"credential":  func(a *Action) { a.CredentialRef = "" },
		"case":        func(a *Action) { a.CaseID = "42" },
		"approval":    func(a *Action) { a.ApprovalID = "approval-1" },
		"no lifetime": func(a *Action) { a.ExpiresAt = a.IssuedAt },
	} {
		a := action()
		change(&a)
		if _, err := Sign("detector-1", private, a); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Sign = %v, want ErrMalformed", name, err)
		}
	}
	if _, err := Sign("detector 1", private, action()); err == nil {
		t.Error("Sign accepted a key ID with a space")
	}
}

func TestDecodeEnvelope(t *testing.T) {
	env := sign(t, action())
	b, _ := json.Marshal(env)
	got, err := DecodeEnvelope(b)
	if err != nil || got != env {
		t.Fatalf("DecodeEnvelope = %+v, %v", got, err)
	}
	if _, err := DecodeEnvelope([]byte(`{"key_id":"detector-1","payload":"x","signature":"y","extra":1}`)); !errors.Is(err, ErrMalformed) {
		t.Errorf("unknown field: %v", err)
	}
	if _, err := DecodeEnvelope([]byte(`{"payload":"` + strings.Repeat("a", MaxEnvelopeBytes) + `"}`)); !errors.Is(err, ErrMalformed) {
		t.Errorf("long envelope: %v", err)
	}
}

func TestNewApprovalID(t *testing.T) {
	a, b := NewApprovalID(), NewApprovalID()
	if !ValidApprovalID(a) || a == b {
		t.Errorf("approval IDs %q and %q", a, b)
	}
}

func TestResultValid(t *testing.T) {
	ok := Result{Result: ResultAccepted, AppStatus: 200, Outcome: OutcomeRevoked, Attempts: 1}
	if !ok.Valid() {
		t.Error("a plain acceptance is not valid")
	}
	if session := (Result{Result: ResultAccepted, AppStatus: 200, Outcome: OutcomeAlreadyInvalidated, Attempts: 1}); !session.Valid() {
		t.Error("a session's acceptance is not valid")
	}
	if account := (Result{Result: ResultAccepted, AppStatus: 200, Outcome: OutcomeAlreadyReset, Attempts: 1}); !account.Valid() {
		t.Error("an account's acceptance is not valid")
	}
	for _, bad := range []Result{
		{Result: "success"},
		{Result: ResultAccepted, Outcome: "restored"},
		{Result: ResultRefused, ErrorCode: "<b>no</b>"},
		{Result: ResultUnknown, AppStatus: 999},
	} {
		if bad.Valid() {
			t.Errorf("%+v is valid", bad)
		}
	}
}
