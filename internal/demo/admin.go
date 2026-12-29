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

// revocation is one revoked credential or invalidated session: when, and
// under which approval.
type revocation struct {
	at       time.Time
	approval string
}

// revocations holds the revoked credentials and the approval IDs that the
// admin port used. Both live in memory only, so a restart of the app
// restores every credential. One lock covers both, so a check and a use of
// an approval ID happen together.
type revocations struct {
	mu      sync.Mutex
	revoked map[string]revocation
	// used maps each used approval ID to the expiry of its action. An
	// expired action fails the signature check anyway, so an entry can go
	// after its expiry.
	used map[string]time.Time
}

func newRevocations() *revocations {
	return &revocations{revoked: map[string]revocation{}, used: map[string]time.Time{}}
}

func (r *revocations) has(credentialRef string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.revoked[credentialRef]
	return ok
}

// revoke applies an action once. A second use of its approval ID changes
// nothing and answers 409. A credential that is already revoked stays as
// it is, and the approval counts as used.
func (r *revocations) revoke(a actionsig.Action, now time.Time) (actionsig.Answer, int) {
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
	outcome := actionsig.OutcomeAlreadyRevoked
	if _, was := r.revoked[a.CredentialRef]; !was {
		r.revoked[a.CredentialRef] = revocation{at: now.UTC(), approval: a.ApprovalID}
		outcome = actionsig.OutcomeRevoked
	}
	ans := r.answerLocked(a)
	ans.Outcome = outcome
	return ans, http.StatusOK
}

// state reads the credential and the action's approval without using it.
func (r *revocations) state(a actionsig.Action) actionsig.Answer {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.answerLocked(a)
}

func (r *revocations) answerLocked(a actionsig.Action) actionsig.Answer {
	_, used := r.used[a.ApprovalID]
	ans := actionsig.Answer{CredentialRef: a.CredentialRef, State: actionsig.StateActive, ApprovalUsed: used}
	if rv, ok := r.revoked[a.CredentialRef]; ok {
		at := rv.at
		ans.State, ans.RevokedAt = actionsig.StateRevoked, &at
	}
	return ans
}

// adminHandler serves the admin port: exactly POST /v1/actions/revoke and
// POST /v1/actions/state. Each request must carry an action that Watchman
// signed for this app, within its lifetime. The port takes no other input,
// so the private network route alone authorizes nothing. An action's
// credential ref may name a session ref that the app still knows: a
// session's token is a credential too, and the revoke invalidates that one
// session.
func (a *app) adminHandler() http.Handler {
	keys := map[string]ed25519.PublicKey{}
	if cfg := a.cfg.Admin; cfg != nil {
		// validate has parsed the key, so the error cannot happen.
		if key, err := wakesig.ParsePublicKey(cfg.WakeSigning.PublicKey); err == nil {
			keys[cfg.WakeSigning.KeyID] = key
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+actionsig.PathRevoke, func(w http.ResponseWriter, r *http.Request) { a.handleAdmin(w, r, keys, true) })
	mux.HandleFunc("POST "+actionsig.PathState, func(w http.ResponseWriter, r *http.Request) { a.handleAdmin(w, r, keys, false) })
	return mux
}

// handleAdmin checks the signed action, then revokes or reads the state of
// its credential or session.
func (a *app) handleAdmin(w http.ResponseWriter, r *http.Request, keys map[string]ed25519.PublicKey, revoke bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, actionsig.MaxEnvelopeBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, actionsig.Answer{ErrorCode: actionsig.CodeMalformed})
		return
	}
	now := a.clock.Now()
	act, status, code := openAction(body, keys, now)
	if code == "" && act.For(a.cfg.Admin.App) != nil {
		status, code = http.StatusForbidden, actionsig.CodeWrongApp
	}
	if code == "" && !slices.ContainsFunc(a.creds, func(c credentialEntry) bool { return c.credentialRef == act.CredentialRef }) &&
		!a.sessions.known(act.CredentialRef, now) {
		status, code = http.StatusNotFound, actionsig.CodeUnknownCredential
	}
	route := "state"
	if revoke {
		route = "revoke"
	}
	if code != "" {
		// The codes are fixed words, and the refs come from a verified
		// action or are empty.
		a.log.Warn("admin.refused", "route", route, "status", status, "error_code", code,
			"credential_ref", act.CredentialRef, "approval_id", act.ApprovalID)
		writeJSON(w, status, actionsig.Answer{ErrorCode: code})
		return
	}
	if !revoke {
		writeJSON(w, http.StatusOK, a.revoked.state(act))
		return
	}
	ans, status := a.revoked.revoke(act, now)
	attrs := []any{"credential_ref", act.CredentialRef, "case_id", act.CaseID, "approval_id", act.ApprovalID,
		"status", status, "outcome", ans.Outcome, "error_code", ans.ErrorCode}
	if ans.Outcome == actionsig.OutcomeRevoked {
		a.log.Warn("admin.credential_revoked", attrs...)
	} else {
		a.log.Info("admin.revoke_answered", attrs...)
	}
	writeJSON(w, status, ans)
}

// openAction decodes and checks a signed action. A body that carries no
// valid signature gets 401, so a request without Watchman's signature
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
