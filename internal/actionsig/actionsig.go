package actionsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// The kinds of action. An action's CredentialRef names its target: an
// integration credential for KindRevokeCredential, a session ref for
// KindInvalidateSession, and an account ref for KindResetAccount.
const (
	// KindRevokeCredential revokes one integration credential of the
	// application.
	KindRevokeCredential = "revoke_credential"
	// KindInvalidateSession invalidates one session of the application.
	KindInvalidateSession = "invalidate_session"
	// KindResetAccount ends every session of one account and makes the
	// account set a new password before its next sign-in.
	KindResetAccount = "reset_account"
)

// The routes of an application's admin port. Each takes an Envelope as
// the request body. PathRevoke, PathInvalidate and PathReset each carry out
// one kind, and PathState reads the target of any kind.
const (
	PathRevoke     = "/v1/actions/revoke"
	PathInvalidate = "/v1/actions/invalidate"
	PathReset      = "/v1/actions/reset"
	PathState      = "/v1/actions/state"
)

// ValidKind reports whether kind is one of the three kinds.
func ValidKind(kind string) bool {
	_, ok := ActionPath(kind)
	return ok
}

// ActionPath returns the admin route that carries out an action of kind,
// and false for an unknown kind.
func ActionPath(kind string) (string, bool) {
	switch kind {
	case KindRevokeCredential:
		return PathRevoke, true
	case KindInvalidateSession:
		return PathInvalidate, true
	case KindResetAccount:
		return PathReset, true
	}
	return "", false
}

const (
	version = "nightwatch-action-v1"
	// MaxLifetime bounds the time from IssuedAt to ExpiresAt that Open
	// accepts.
	MaxLifetime = 10 * time.Minute
	// MaxSkew is how far in the future an IssuedAt may lie, for clocks that
	// differ a little.
	MaxSkew = 60 * time.Second
	// MaxEnvelopeBytes bounds an Envelope on the wire.
	MaxEnvelopeBytes = 4 << 10
	maxPayloadBytes  = 2 << 10
)

// Errors from Open and For. Test them with errors.Is.
var (
	ErrUnknownKey   = errors.New("actionsig: unknown key ID")
	ErrBadSignature = errors.New("actionsig: bad signature")
	ErrMalformed    = errors.New("actionsig: malformed action")
	ErrNotYetValid  = errors.New("actionsig: the action was issued in the future")
	ErrExpired      = errors.New("actionsig: the action has expired")
	ErrWrongApp     = errors.New("actionsig: the action names another application")
)

var (
	appPattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	refPattern        = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	caseIDPattern     = regexp.MustCompile(`^NW-[1-9][0-9]{0,17}$`)
	approvalIDPattern = regexp.MustCompile(`^ap-[0-9a-f]{32}$`)
	keyIDPattern      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// rawURL decodes base64url without padding. Strict decoding gives each
// byte string one encoding.
var rawURL = base64.RawURLEncoding.Strict()

// ValidApp reports whether s can name an application: a Fly app name.
func ValidApp(s string) bool { return appPattern.MatchString(s) }

// ValidRef reports whether s can be a credential ref, a session ref or an
// account ref in an action.
func ValidRef(s string) bool { return refPattern.MatchString(s) }

// ValidApprovalID reports whether s has the form of an approval ID.
func ValidApprovalID(s string) bool { return approvalIDPattern.MatchString(s) }

// NewApprovalID returns a fresh random approval ID, such as
// ap-0123456789abcdef0123456789abcdef.
func NewApprovalID() string {
	var b [16]byte
	rand.Read(b[:])
	return "ap-" + hex.EncodeToString(b[:])
}

// Action is one approved containment action.
type Action struct {
	Version       int       `json:"v"`
	Kind          string    `json:"kind"`
	App           string    `json:"app"`
	CredentialRef string    `json:"credential_ref"`
	CaseID        string    `json:"case_id"`
	ApprovalID    string    `json:"approval_id"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
}

// check validates every field except the times against now.
func (a Action) check() error {
	switch {
	case a.Version != 1:
		return fmt.Errorf("%w: version %d", ErrMalformed, a.Version)
	case !ValidKind(a.Kind):
		return fmt.Errorf("%w: unknown kind", ErrMalformed)
	case !ValidApp(a.App):
		return fmt.Errorf("%w: app", ErrMalformed)
	case !ValidRef(a.CredentialRef):
		return fmt.Errorf("%w: credential_ref", ErrMalformed)
	case !caseIDPattern.MatchString(a.CaseID):
		return fmt.Errorf("%w: case_id", ErrMalformed)
	case !ValidApprovalID(a.ApprovalID):
		return fmt.Errorf("%w: approval_id", ErrMalformed)
	case a.IssuedAt.IsZero() || !a.ExpiresAt.After(a.IssuedAt):
		return fmt.Errorf("%w: expires_at must follow issued_at", ErrMalformed)
	case a.ExpiresAt.Sub(a.IssuedAt) > MaxLifetime:
		return fmt.Errorf("%w: the lifetime exceeds %s", ErrMalformed, MaxLifetime)
	}
	return nil
}

// For checks that the action names app.
func (a Action) For(app string) error {
	if a.App != app {
		return ErrWrongApp
	}
	return nil
}

// Envelope is a signed action on the wire.
type Envelope struct {
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func message(payload string) []byte { return []byte(version + "\n" + payload) }

// Sign signs a with key under keyID. It refuses an action that Open would
// refuse for its fields.
func Sign(keyID string, key ed25519.PrivateKey, a Action) (Envelope, error) {
	if !keyIDPattern.MatchString(keyID) {
		return Envelope{}, errors.New("actionsig: key ID must be 1 to 64 letters, digits, '.', '-' or '_'")
	}
	if len(key) != ed25519.PrivateKeySize {
		return Envelope{}, fmt.Errorf("actionsig: private key has %d bytes, want %d", len(key), ed25519.PrivateKeySize)
	}
	a.IssuedAt, a.ExpiresAt = a.IssuedAt.UTC(), a.ExpiresAt.UTC()
	if err := a.check(); err != nil {
		return Envelope{}, err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return Envelope{}, err
	}
	payload := rawURL.EncodeToString(b)
	return Envelope{KeyID: keyID, Payload: payload, Signature: rawURL.EncodeToString(ed25519.Sign(key, message(payload)))}, nil
}

// Open checks the envelope's signature with keys, a map from key ID to
// public key, and returns the action when its fields are valid and now
// lies within its lifetime. It does not check the application.
func Open(env Envelope, keys map[string]ed25519.PublicKey, now time.Time) (Action, error) {
	key, ok := keys[env.KeyID]
	if !ok {
		return Action{}, ErrUnknownKey
	}
	sig, err := rawURL.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Action{}, ErrBadSignature
	}
	// The signature comes first, so a request without one learns only
	// that.
	if !ed25519.Verify(key, message(env.Payload), sig) {
		return Action{}, ErrBadSignature
	}
	if len(env.Payload) > rawURL.EncodedLen(maxPayloadBytes) {
		return Action{}, fmt.Errorf("%w: payload too long", ErrMalformed)
	}
	raw, err := rawURL.DecodeString(env.Payload)
	if err != nil {
		return Action{}, fmt.Errorf("%w: payload is not base64url", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var a Action
	if err := dec.Decode(&a); err != nil {
		return Action{}, fmt.Errorf("%w: payload is not an action", ErrMalformed)
	}
	if err := a.check(); err != nil {
		return Action{}, err
	}
	switch {
	case a.IssuedAt.After(now.Add(MaxSkew)):
		return Action{}, ErrNotYetValid
	case !now.Before(a.ExpiresAt):
		return Action{}, ErrExpired
	}
	return a, nil
}

// DecodeEnvelope reads one envelope of at most MaxEnvelopeBytes and
// refuses unknown fields.
func DecodeEnvelope(body []byte) (Envelope, error) {
	if len(body) > MaxEnvelopeBytes {
		return Envelope{}, fmt.Errorf("%w: envelope too long", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var env Envelope
	if err := dec.Decode(&env); err != nil {
		return Envelope{}, fmt.Errorf("%w: body is not an envelope", ErrMalformed)
	}
	return env, nil
}
