package demo

import (
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// revocation is one revoked credential, invalidated session or reset
// account: when, and under which approval.
type revocation struct {
	at       time.Time
	approval string
}

// revocations holds the revoked credentials, the invalidated sessions, the
// reset accounts and the approval IDs that the admin port used. All live
// in memory only, as the app's sessions do. So a restart of the app
// restores every credential and lets a reset account sign in with its old
// password again. One lock covers them, so a check and a use of an
// approval ID happen together.
type revocations struct {
	mu          sync.Mutex
	revoked     map[string]revocation
	invalidated map[string]revocation
	reset       map[string]revocation
	// used maps each used approval ID to the expiry of its action. An
	// expired action fails the signature check anyway, so an entry can go
	// after its expiry.
	used map[string]time.Time
}

func newRevocations() *revocations {
	return &revocations{revoked: map[string]revocation{}, invalidated: map[string]revocation{}, reset: map[string]revocation{},
		used: map[string]time.Time{}}
}

// has reports whether the admin port revoked the credential.
func (r *revocations) has(credentialRef string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.revoked[credentialRef]
	return ok
}

// sessionInvalidated reports whether the admin port invalidated the
// session.
func (r *revocations) sessionInvalidated(sessionRef string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.invalidated[sessionRef]
	return ok
}

// accountReset reports whether the admin port reset the account. A reset
// account has no session that works, and its old password no longer signs
// it in.
func (r *revocations) accountReset(accountRef string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.reset[accountRef]
	return ok
}

// targetsLocked returns the map of the action's kind: the revoked
// credentials, the invalidated sessions or the reset accounts.
func (r *revocations) targetsLocked(a actionsig.Action) map[string]revocation {
	switch a.Kind {
	case actionsig.KindInvalidateSession:
		return r.invalidated
	case actionsig.KindResetAccount:
		return r.reset
	}
	return r.revoked
}

// apply applies an action once. A second use of its approval ID changes
// nothing and answers 409. A target that is already revoked, invalidated
// or reset stays as it is, and the approval counts as used.
func (r *revocations) apply(a actionsig.Action, now time.Time) (actionsig.Answer, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, exp := range r.used {
		if !now.Before(exp) {
			delete(r.used, id)
		}
	}
	if _, dup := r.used[a.ApprovalID]; dup {
		ans := r.answerLocked(a)
		ans.ErrorCode = actionsig.CodeApprovalUsed
		return ans, http.StatusConflict
	}
	r.used[a.ApprovalID] = a.ExpiresAt
	outcome, already := actionsig.OutcomeRevoked, actionsig.OutcomeAlreadyRevoked
	switch a.Kind {
	case actionsig.KindInvalidateSession:
		outcome, already = actionsig.OutcomeInvalidated, actionsig.OutcomeAlreadyInvalidated
	case actionsig.KindResetAccount:
		outcome, already = actionsig.OutcomeReset, actionsig.OutcomeAlreadyReset
	}
	targets := r.targetsLocked(a)
	if _, was := targets[a.CredentialRef]; was {
		outcome = already
	} else {
		targets[a.CredentialRef] = revocation{at: now.UTC(), approval: a.ApprovalID}
	}
	ans := r.answerLocked(a)
	ans.Outcome = outcome
	return ans, http.StatusOK
}

// state reads the target and the action's approval without using it.
func (r *revocations) state(a actionsig.Action) actionsig.Answer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.answerLocked(a)
}

func (r *revocations) answerLocked(a actionsig.Action) actionsig.Answer {
	_, used := r.used[a.ApprovalID]
	ans := actionsig.Answer{CredentialRef: a.CredentialRef, State: actionsig.StateActive, ApprovalUsed: used}
	if rv, ok := r.targetsLocked(a)[a.CredentialRef]; ok {
		at := rv.at
		ans.State = actionsig.AppliedState(a.Kind)
		switch a.Kind {
		case actionsig.KindInvalidateSession:
			ans.InvalidatedAt = &at
		case actionsig.KindResetAccount:
			ans.ResetAt = &at
		default:
			ans.RevokedAt = &at
		}
	}
	return ans
}

// adminHandler serves the admin port: exactly POST /v1/actions/revoke,
// POST /v1/actions/invalidate, POST /v1/actions/reset and POST
// /v1/actions/state. Each request must carry an action that the detector
// signed for this app, within its lifetime. The port accepts no other input,
// so the private network route alone authorizes nothing. The revoke route
// accepts only revoke_credential for a configured credential, the invalidate
// route only invalidate_session for a session ref that the app still
// knows, and the reset route only reset_account for a configured account.
// The state route reads the target of any kind.
func (a *app) adminHandler() http.Handler {
	keys := map[string]ed25519.PublicKey{}
	if cfg := a.cfg.Admin; cfg != nil {
		// validate has parsed the key, so the error cannot happen.
		if key, err := wakesig.ParsePublicKey(cfg.WakeSigning.PublicKey); err == nil {
			keys[cfg.WakeSigning.KeyID] = key
		}
	}
	route := func(kind string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { a.handleAdmin(w, r, keys, kind) }
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+actionsig.PathRevoke, route(actionsig.KindRevokeCredential))
	mux.HandleFunc("POST "+actionsig.PathInvalidate, route(actionsig.KindInvalidateSession))
	mux.HandleFunc("POST "+actionsig.PathReset, route(actionsig.KindResetAccount))
	mux.HandleFunc("POST "+actionsig.PathState, route(""))
	return mux
}

// handleAdmin checks the signed action, then applies it or reads the
// state of its target. apply is the kind that the route carries out, or ""
// for the state route.
func (a *app) handleAdmin(w http.ResponseWriter, r *http.Request, keys map[string]ed25519.PublicKey, apply string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, actionsig.MaxEnvelopeBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, actionsig.Answer{ErrorCode: actionsig.CodeMalformed})
		return
	}
	now := a.clock.Now()
	act, status, code := openAction(body, keys, now)
	switch {
	case code != "":
	case act.For(a.cfg.Admin.App) != nil:
		status, code = http.StatusForbidden, actionsig.CodeWrongApp
	case apply != "" && act.Kind != apply:
		status, code = http.StatusBadRequest, actionsig.CodeWrongKind
	case act.Kind == actionsig.KindInvalidateSession && !a.sessions.known(act.CredentialRef, now):
		status, code = http.StatusNotFound, actionsig.CodeUnknownSession
	case act.Kind == actionsig.KindResetAccount &&
		!slices.ContainsFunc(a.cfg.Accounts, func(acct AppAccount) bool { return acct.AccountRef == act.CredentialRef }):
		status, code = http.StatusNotFound, actionsig.CodeUnknownAccount
	case act.Kind == actionsig.KindRevokeCredential &&
		!slices.ContainsFunc(a.creds, func(c credentialEntry) bool { return c.credentialRef == act.CredentialRef }):
		status, code = http.StatusNotFound, actionsig.CodeUnknownCredential
	}
	route := "state"
	switch apply {
	case actionsig.KindRevokeCredential:
		route = "revoke"
	case actionsig.KindInvalidateSession:
		route = "invalidate"
	case actionsig.KindResetAccount:
		route = "reset"
	}
	if code != "" {
		// The codes are fixed words, and the kind and the refs come from a
		// verified action or are empty.
		a.log.Warn("admin.refused", "route", route, "status", status, "error_code", code, "kind", act.Kind,
			"credential_ref", act.CredentialRef, "approval_id", act.ApprovalID)
		writeJSON(w, status, actionsig.Answer{ErrorCode: code})
		return
	}
	if apply == "" {
		writeJSON(w, http.StatusOK, a.revoked.state(act))
		return
	}
	ans, status := a.revoked.apply(act, now)
	attrs := []any{"credential_ref", act.CredentialRef, "case_id", act.CaseID, "approval_id", act.ApprovalID,
		"status", status, "outcome", ans.Outcome, "error_code", ans.ErrorCode}
	switch ans.Outcome {
	case actionsig.OutcomeRevoked:
		a.log.Warn("admin.credential_revoked", attrs...)
	case actionsig.OutcomeInvalidated:
		a.log.Warn("admin.session_invalidated", attrs...)
	case actionsig.OutcomeReset:
		a.log.Warn("admin.account_reset", append(attrs, "sessions_ended", a.sessions.liveOf(act.CredentialRef, now))...)
	default:
		a.log.Info("admin."+route+"_answered", attrs...)
	}
	writeJSON(w, status, ans)
}

// openAction decodes and checks a signed action. A body that carries no
// valid signature gets 401, so a request without the detector's signature
// learns nothing else.
func openAction(body []byte, keys map[string]ed25519.PublicKey, now time.Time) (actionsig.Action, int, string) {
	env, err := actionsig.DecodeEnvelope(body)
	if err != nil {
		return actionsig.Action{}, http.StatusUnauthorized, actionsig.CodeUnauthenticated
	}
	act, err := actionsig.Open(env, keys, now)
	switch {
	case err == nil:
		return act, http.StatusOK, ""
	case errors.Is(err, actionsig.ErrExpired), errors.Is(err, actionsig.ErrNotYetValid):
		return actionsig.Action{}, http.StatusUnauthorized, actionsig.CodeExpired
	case errors.Is(err, actionsig.ErrMalformed):
		return actionsig.Action{}, http.StatusBadRequest, actionsig.CodeMalformed
	}
	return actionsig.Action{}, http.StatusUnauthorized, actionsig.CodeUnauthenticated
}
