package wakesig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// The headers of a signed request.
const (
	HeaderKeyID     = "X-Nightwatch-Key-Id"
	HeaderTimestamp = "X-Nightwatch-Timestamp"
	HeaderNonce     = "X-Nightwatch-Nonce"
	HeaderSignature = "X-Nightwatch-Signature"
)

// The audiences. Each one names the service that receives the request.
const (
	AudienceNotifier     = "notifier"
	AudienceInvestigator = "investigator"
	AudienceResponder    = "responder"
)

// MaxSkew is the largest difference between a request's timestamp and the
// verifier's clock that Verify accepts, in either direction.
const MaxSkew = 300 * time.Second

const (
	version        = "nightwatch-wake-v1"
	maxSkewSeconds = int64(MaxSkew / time.Second)
	maxKeyIDLength = 64
	nonceBytes     = 16
)

// Errors from Verify. Test them with errors.Is.
var (
	ErrMissingHeader = errors.New("wakesig: a signature header is missing or repeated")
	ErrUnknownKey    = errors.New("wakesig: unknown key ID")
	ErrBadTimestamp  = errors.New("wakesig: malformed timestamp")
	ErrSkew          = errors.New("wakesig: timestamp is more than 300 seconds from the verifier's clock")
	ErrBadNonce      = errors.New("wakesig: nonce is not 16 bytes of base64url")
	ErrBadSignature  = errors.New("wakesig: bad signature")
	ErrReplay        = errors.New("wakesig: nonce was already used")
	// ErrReplayStore means the verifier could not record the nonce, so it
	// refuses the request. The request itself may be valid.
	ErrReplayStore = errors.New("wakesig: replay store failed")
)

// rawURL decodes base64url without padding. Strict decoding gives each byte
// string one encoding, so a nonce cannot pass twice under two spellings.
var rawURL = base64.RawURLEncoding.Strict()

// Clock tells the signer and the verifier the time.
type Clock interface {
	Now() time.Time
}

// CheckKeyID accepts 1 to 64 ASCII letters, digits, dots, dashes and
// underscores, so a key ID is always a plain header value.
func CheckKeyID(id string) error {
	if id == "" || len(id) > maxKeyIDLength {
		return fmt.Errorf("wakesig: key ID must have 1 to %d characters", maxKeyIDLength)
	}
	for _, c := range []byte(id) {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_'
		if !ok {
			return errors.New("wakesig: key ID may hold only letters, digits, '.', '-' and '_'")
		}
	}
	return nil
}

func checkAudience(audience string) error {
	if audience != AudienceNotifier && audience != AudienceInvestigator && audience != AudienceResponder {
		return fmt.Errorf("wakesig: unknown audience %q", audience)
	}
	return nil
}

// ParsePrivateKey decodes a standard base64 Ed25519 private key. It accepts
// the 32-byte seed or the 64-byte key that ed25519.GenerateKey returns.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("wakesig: private key is not standard base64")
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		key := ed25519.NewKeyFromSeed(b[:ed25519.SeedSize])
		if !bytes.Equal(key, b) {
			return nil, errors.New("wakesig: private key does not match its seed")
		}
		return key, nil
	default:
		return nil, fmt.Errorf("wakesig: private key has %d bytes, want %d or %d", len(b), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

// ParsePublicKey decodes a standard base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("wakesig: public key is not standard base64")
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("wakesig: public key has %d bytes, want %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// Signer signs requests for one audience.
type Signer struct {
	keyID    string
	key      ed25519.PrivateKey
	audience string
	clock    Clock
}

// NewSigner returns a Signer that signs with key under keyID for audience.
func NewSigner(keyID string, key ed25519.PrivateKey, audience string, clock Clock) (*Signer, error) {
	if err := CheckKeyID(keyID); err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("wakesig: private key has %d bytes, want %d", len(key), ed25519.PrivateKeySize)
	}
	if err := checkAudience(audience); err != nil {
		return nil, err
	}
	if clock == nil {
		return nil, errors.New("wakesig: clock is nil")
	}
	return &Signer{keyID: keyID, key: key, audience: audience, clock: clock}, nil
}

// Sign sets the signature headers on req. body must be the exact bytes that
// req sends.
func (s *Signer) Sign(req *http.Request, body []byte) error {
	if req == nil || req.URL == nil {
		return errors.New("wakesig: request has no URL")
	}
	if req.Header == nil {
		req.Header = http.Header{}
	}
	var n [nonceBytes]byte
	rand.Read(n[:])
	nonce := rawURL.EncodeToString(n[:])
	ts := strconv.FormatInt(s.clock.Now().Unix(), 10)
	sig := ed25519.Sign(s.key, message(s.audience, req, ts, nonce, body))
	req.Header.Set(HeaderKeyID, s.keyID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, rawURL.EncodeToString(sig))
	return nil
}

// ReplayStore keeps accepted nonces across restarts, so a restarted verifier
// still refuses a replay. FileStore implements it.
type ReplayStore interface {
	// Load returns the remembered nonces. Each maps to the last Unix second
	// at which its timestamp passes the skew check.
	Load() (map[string]int64, error)
	// Remember records a nonce. It returns only when the record is durable.
	Remember(nonce string, last int64) error
}

// VerifierOption changes how NewVerifier builds a Verifier.
type VerifierOption func(*Verifier)

// WithReplayStore makes the Verifier load nonces from store at start and
// record each accepted nonce in it.
func WithReplayStore(store ReplayStore) VerifierOption {
	return func(v *Verifier) { v.store = store }
}

// Verifier checks signed requests for one audience. It is safe for
// concurrent use.
type Verifier struct {
	audience string
	keys     map[string]ed25519.PublicKey
	clock    Clock

	store ReplayStore

	mu sync.Mutex
	// seen maps each accepted nonce to the last Unix second at which its
	// timestamp still passes the skew check. Only verified requests add to
	// it, so only a key holder can make it grow.
	seen map[string]int64
}

// NewVerifier returns a Verifier for audience that trusts keys, a map from
// key ID to public key. Several keys allow a key rotation. Without a
// ReplayStore, the Verifier forgets its nonces when the process ends.
func NewVerifier(audience string, keys map[string]ed25519.PublicKey, clock Clock, opts ...VerifierOption) (*Verifier, error) {
	if err := checkAudience(audience); err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("wakesig: verifier needs at least one public key")
	}
	own := make(map[string]ed25519.PublicKey, len(keys))
	for id, key := range keys {
		if err := CheckKeyID(id); err != nil {
			return nil, err
		}
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("wakesig: public key %s has %d bytes, want %d", id, len(key), ed25519.PublicKeySize)
		}
		own[id] = key
	}
	if clock == nil {
		return nil, errors.New("wakesig: clock is nil")
	}
	v := &Verifier{audience: audience, keys: own, clock: clock, seen: map[string]int64{}}
	for _, opt := range opts {
		opt(v)
	}
	if v.store != nil {
		stored, err := v.store.Load()
		if err != nil {
			return nil, fmt.Errorf("%w: load: %w", ErrReplayStore, err)
		}
		now := clock.Now().Unix()
		for nonce, last := range stored {
			if last >= now {
				v.seen[nonce] = last
			}
		}
	}
	return v, nil
}

// signed holds the parsed signature headers of one request.
type signed struct {
	key   ed25519.PublicKey
	ts    int64
	nonce string
	sig   []byte
	now   int64
}

// Precheck runs the checks that need no body: every header is present and
// well formed, the key ID is known and the timestamp is within the skew. A
// server can run it before it reads the body. Verify runs it too.
func (v *Verifier) Precheck(req *http.Request) error {
	_, err := v.parse(req)
	return err
}

func (v *Verifier) parse(req *http.Request) (signed, error) {
	keyID, ok1 := single(req.Header, HeaderKeyID)
	tsText, ok2 := single(req.Header, HeaderTimestamp)
	nonce, ok3 := single(req.Header, HeaderNonce)
	sigText, ok4 := single(req.Header, HeaderSignature)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return signed{}, ErrMissingHeader
	}
	key, ok := v.keys[keyID]
	if !ok {
		return signed{}, ErrUnknownKey
	}
	ts, err := strconv.ParseInt(tsText, 10, 64)
	// The canonical form check rejects "+5", "007" and the like.
	if err != nil || ts < 0 || strconv.FormatInt(ts, 10) != tsText {
		return signed{}, ErrBadTimestamp
	}
	now := v.clock.Now().Unix()
	if ts < now-maxSkewSeconds || ts > now+maxSkewSeconds {
		return signed{}, ErrSkew
	}
	if !validNonce(nonce) {
		return signed{}, ErrBadNonce
	}
	sig, err := rawURL.DecodeString(sigText)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return signed{}, ErrBadSignature
	}
	return signed{key: key, ts: ts, nonce: nonce, sig: sig, now: now}, nil
}

func validNonce(nonce string) bool {
	b, err := rawURL.DecodeString(nonce)
	return err == nil && len(b) == nonceBytes
}

// Verify checks the signature headers of req against body, the exact bytes
// of the request body. It accepts each nonce once.
func (v *Verifier) Verify(req *http.Request, body []byte) error {
	s, err := v.parse(req)
	if err != nil {
		return err
	}
	if !ed25519.Verify(s.key, message(v.audience, req, strconv.FormatInt(s.ts, 10), s.nonce, body), s.sig) {
		return ErrBadSignature
	}
	return v.remember(s.nonce, s.ts+maxSkewSeconds, s.now)
}

// remember records nonce and drops the nonces whose timestamps can no longer
// pass the skew check. A store failure refuses the request, because a nonce
// that is not durable could pass again after a restart.
func (v *Verifier) remember(nonce string, last, now int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for n, l := range v.seen {
		if now > l {
			delete(v.seen, n)
		}
	}
	if _, dup := v.seen[nonce]; dup {
		return ErrReplay
	}
	if v.store != nil {
		if err := v.store.Remember(nonce, last); err != nil {
			return fmt.Errorf("%w: %w", ErrReplayStore, err)
		}
	}
	v.seen[nonce] = last
	return nil
}

func single(h http.Header, name string) (string, bool) {
	values := h.Values(name)
	if len(values) != 1 || values[0] == "" {
		return "", false
	}
	return values[0], true
}

func message(audience string, req *http.Request, ts, nonce string, body []byte) []byte {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	sum := sha256.Sum256(body)
	return []byte(version + "\n" + audience + "\n" + method + "\n" + req.URL.RequestURI() + "\n" +
		ts + "\n" + nonce + "\n" + hex.EncodeToString(sum[:]))
}
