package grant

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Version is the only payload version this package mints and accepts.
const Version = 1

// MinKeyBytes is the shortest HMAC key that Mint and Verify accept.
const MinKeyBytes = 32

// maxTokenBytes bounds the work Verify does on untrusted input.
const maxTokenBytes = 8 << 10

// Errors from Mint and Verify. Verify wraps them, so test with errors.Is.
var (
	ErrKeyTooShort  = errors.New("grant: key is shorter than 32 bytes")
	ErrBadFormat    = errors.New("grant: malformed token")
	ErrBadSignature = errors.New("grant: bad signature")
	ErrExpired      = errors.New("grant: expired")
	ErrWrongVersion = errors.New("grant: unsupported version")
	// ErrLifetimeTooLong means the grant expires further from now than the
	// verifier allows.
	ErrLifetimeTooLong = errors.New("grant: lifetime too long")
)

// VerifyOption adds a check to Verify.
type VerifyOption func(*verifyOptions)

type verifyOptions struct {
	maxLifetime time.Duration
}

// WithMaxLifetime rejects a grant whose expiry is more than d after now. It
// limits the damage of a grant minted with a long expiry.
func WithMaxLifetime(d time.Duration) VerifyOption {
	return func(o *verifyOptions) { o.maxLifetime = d }
}

// Claims is what a grant allows. Times are in UTC.
type Claims struct {
	CaseID string
	Role   string
	Tools  []string
	// WindowStart and WindowEnd bound every time window a tool may query.
	WindowStart time.Time
	WindowEnd   time.Time
	// ExpiresAt has whole-second precision in the token.
	ExpiresAt time.Time
	// JTI identifies the grant in audit records.
	JTI string
}

type payload struct {
	V           int       `json:"v"`
	CaseID      string    `json:"case_id"`
	Role        string    `json:"role"`
	Tools       []string  `json:"tools"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	Exp         int64     `json:"exp"`
	JTI         string    `json:"jti"`
}

var encoding = base64.RawURLEncoding.Strict()

// Mint signs c with key and returns the token.
func Mint(key []byte, c Claims) (string, error) {
	if len(key) < MinKeyBytes {
		return "", ErrKeyTooShort
	}
	p := payload{
		V:           Version,
		CaseID:      c.CaseID,
		Role:        c.Role,
		Tools:       c.Tools,
		WindowStart: c.WindowStart.UTC(),
		WindowEnd:   c.WindowEnd.UTC(),
		Exp:         c.ExpiresAt.Unix(),
		JTI:         c.JTI,
	}
	if p.Tools == nil {
		p.Tools = []string{}
	}
	if err := p.validate(); err != nil {
		return "", fmt.Errorf("grant: mint: %w", err)
	}
	body, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("grant: mint: %w", err)
	}
	return sign(key, body), nil
}

func sign(key, body []byte) string {
	return encoding.EncodeToString(body) + "." + encoding.EncodeToString(mac(key, body))
}

func mac(key, body []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(body)
	return h.Sum(nil)
}

// Verify checks token against key and returns its claims. A grant expires
// when now reaches ExpiresAt.
func Verify(key []byte, token string, now time.Time, opts ...VerifyOption) (Claims, error) {
	var o verifyOptions
	for _, opt := range opts {
		opt(&o)
	}
	if len(key) < MinKeyBytes {
		return Claims{}, ErrKeyTooShort
	}
	if len(token) > maxTokenBytes {
		return Claims{}, fmt.Errorf("%w: token exceeds %d bytes", ErrBadFormat, maxTokenBytes)
	}
	encBody, encSig, ok := strings.Cut(token, ".")
	if !ok || encBody == "" || encSig == "" || strings.Contains(encSig, ".") {
		return Claims{}, fmt.Errorf("%w: want two dot-separated parts", ErrBadFormat)
	}
	body, err := encoding.DecodeString(encBody)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: payload is not base64url", ErrBadFormat)
	}
	sig, err := encoding.DecodeString(encSig)
	if err != nil {
		return Claims{}, fmt.Errorf("%w: signature is not base64url", ErrBadFormat)
	}
	if !hmac.Equal(sig, mac(key, body)) {
		return Claims{}, ErrBadSignature
	}

	// The signature is valid, so the payload came from a key holder. Read
	// the version first: a newer payload may carry fields this version
	// rejects as unknown.
	var head struct {
		V int `json:"v"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return Claims{}, fmt.Errorf("%w: payload is not a JSON object", ErrBadFormat)
	}
	if head.V != Version {
		return Claims{}, fmt.Errorf("%w: %d", ErrWrongVersion, head.V)
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var p payload
	if err := dec.Decode(&p); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrBadFormat, err)
	}
	if err := p.validate(); err != nil {
		return Claims{}, fmt.Errorf("%w: %v", ErrBadFormat, err)
	}

	c := Claims{
		CaseID:      p.CaseID,
		Role:        p.Role,
		Tools:       p.Tools,
		WindowStart: p.WindowStart.UTC(),
		WindowEnd:   p.WindowEnd.UTC(),
		ExpiresAt:   time.Unix(p.Exp, 0).UTC(),
		JTI:         p.JTI,
	}
	if !now.Before(c.ExpiresAt) {
		return Claims{}, ErrExpired
	}
	if o.maxLifetime > 0 && c.ExpiresAt.Sub(now) > o.maxLifetime {
		return Claims{}, ErrLifetimeTooLong
	}
	return c, nil
}

func (p payload) validate() error {
	switch {
	case p.CaseID == "":
		return errors.New("case_id is required")
	case p.Role == "":
		return errors.New("role is required")
	case p.JTI == "":
		return errors.New("jti is required")
	case p.Exp <= 0:
		return errors.New("exp is required")
	case p.WindowStart.IsZero() || p.WindowEnd.IsZero():
		return errors.New("window_start and window_end are required")
	case !p.WindowEnd.After(p.WindowStart):
		return errors.New("window_end must be after window_start")
	}
	return nil
}
