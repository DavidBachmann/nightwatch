package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"
)

// Job kinds.
const (
	KindScheduledSync = "scheduled_sync"
	KindBackfill      = "backfill"
)

// Limits on one receipt.
const (
	MaxFieldBytes  = 256
	MaxRequestRefs = 10000
	// MaxCanonicalBytes keeps a DSSE envelope under the evidence service's
	// 1 MiB body limit. Base64 makes the payload 4/3 as long, so 768,000
	// bytes become 1,024,000. The other 24,576 bytes hold the rest of the
	// envelope, with room for MaxEnvelopeSignatures signatures.
	MaxCanonicalBytes = 768_000
)

// ErrBadSignature means the signature is missing, malformed, or does not
// match the receipt.
var ErrBadSignature = errors.New("receipt: bad signature")

// ErrCoverageAfterSigning means coverage_through is later than signed_at. A
// scheduler cannot vouch for jobs after the moment it signs.
var ErrCoverageAfterSigning = errors.New("receipt: coverage_through is after signed_at")

// Receipt is a scheduler job receipt. Its JSON form, with Signature, is the
// older body of POST /v1/scheduler/receipts. An Envelope is the newer one.
type Receipt struct {
	JobID         string `json:"job_id"`
	JobKind       string `json:"job_kind"`
	ApprovedBy    string `json:"approved_by"`
	CredentialRef string `json:"credential_ref"`
	DatasetScope  string `json:"dataset_scope"`
	// The job's requests were sent in [WindowStart, WindowEnd).
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	RequestRefs []string  `json:"request_refs"`
	// CoverageThrough says the scheduler has reported every approved job up
	// to this time.
	CoverageThrough time.Time `json:"coverage_through"`
	SignedAt        time.Time `json:"signed_at"`
	// Signature is base64 Ed25519 over the canonical encoding.
	Signature string `json:"signature"`
}

// canonical fixes the key order of the signed encoding. Do not reorder.
type canonical struct {
	JobID           string   `json:"job_id"`
	JobKind         string   `json:"job_kind"`
	ApprovedBy      string   `json:"approved_by"`
	CredentialRef   string   `json:"credential_ref"`
	DatasetScope    string   `json:"dataset_scope"`
	WindowStart     string   `json:"window_start"`
	WindowEnd       string   `json:"window_end"`
	RequestRefs     []string `json:"request_refs"`
	CoverageThrough string   `json:"coverage_through"`
	SignedAt        string   `json:"signed_at"`
}

// Validate checks the fields that the signature covers. It does not check
// the signature.
func (r Receipt) Validate() error {
	fields := []struct{ name, value string }{
		{"job_id", r.JobID},
		{"job_kind", r.JobKind},
		{"approved_by", r.ApprovedBy},
		{"credential_ref", r.CredentialRef},
		{"dataset_scope", r.DatasetScope},
	}
	for _, f := range fields {
		if err := checkString(f.name, f.value); err != nil {
			return err
		}
	}
	if r.JobKind != KindScheduledSync && r.JobKind != KindBackfill {
		return fmt.Errorf("receipt: job_kind must be %q or %q", KindScheduledSync, KindBackfill)
	}

	times := []struct {
		name  string
		value time.Time
	}{
		{"window_start", r.WindowStart},
		{"window_end", r.WindowEnd},
		{"coverage_through", r.CoverageThrough},
		{"signed_at", r.SignedAt},
	}
	for _, f := range times {
		if f.value.IsZero() {
			return fmt.Errorf("receipt: %s is required", f.name)
		}
	}
	if !r.WindowEnd.After(r.WindowStart) {
		return errors.New("receipt: window_end must be after window_start")
	}
	if r.CoverageThrough.After(r.SignedAt) {
		return ErrCoverageAfterSigning
	}

	if len(r.RequestRefs) > MaxRequestRefs {
		return fmt.Errorf("receipt: request_refs has %d entries, the limit is %d", len(r.RequestRefs), MaxRequestRefs)
	}
	for i, ref := range r.RequestRefs {
		if err := checkString(fmt.Sprintf("request_refs[%d]", i), ref); err != nil {
			return err
		}
	}
	return nil
}

func checkString(name, value string) error {
	switch {
	case value == "":
		return fmt.Errorf("receipt: %s is required", name)
	case len(value) > MaxFieldBytes:
		return fmt.Errorf("receipt: %s exceeds %d bytes", name, MaxFieldBytes)
	case !utf8.ValidString(value):
		// encoding/json would replace invalid bytes, so two different
		// receipts could share one canonical encoding.
		return fmt.Errorf("receipt: %s is not valid UTF-8", name)
	}
	for _, c := range value {
		// Control characters and the JSON line separators get escaped
		// differently by different encoders, so they would make the
		// canonical form hard to reproduce outside Go.
		if unicode.IsControl(c) || c == '\u2028' || c == '\u2029' {
			return fmt.Errorf("receipt: %s contains a control character or line separator", name)
		}
	}
	return nil
}

// Canonical returns the bytes that the signature covers. It fails when the
// receipt is invalid or the bytes exceed MaxCanonicalBytes.
func (r Receipt) Canonical() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	refs := r.RequestRefs
	if refs == nil {
		refs = []string{}
	}
	c := canonical{
		JobID:           r.JobID,
		JobKind:         r.JobKind,
		ApprovedBy:      r.ApprovedBy,
		CredentialRef:   r.CredentialRef,
		DatasetScope:    r.DatasetScope,
		WindowStart:     formatTime(r.WindowStart),
		WindowEnd:       formatTime(r.WindowEnd),
		RequestRefs:     refs,
		CoverageThrough: formatTime(r.CoverageThrough),
		SignedAt:        formatTime(r.SignedAt),
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(c); err != nil {
		return nil, fmt.Errorf("receipt: encode: %w", err)
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(b) > MaxCanonicalBytes {
		return nil, fmt.Errorf("receipt: canonical encoding has %d bytes, the limit is %d", len(b), MaxCanonicalBytes)
	}
	return b, nil
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// Sign returns the base64 signature of r. It ignores r.Signature.
func Sign(key ed25519.PrivateKey, r Receipt) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("receipt: private key has the wrong length")
	}
	msg, err := r.Canonical()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg)), nil
}

// Verify checks that r is valid and that r.Signature is the signature of
// key over r. A signature failure wraps ErrBadSignature.
func Verify(key ed25519.PublicKey, r Receipt) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("receipt: public key has the wrong length")
	}
	msg, err := r.Canonical()
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(r.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature is not base64 of %d bytes", ErrBadSignature, ed25519.SignatureSize)
	}
	if !ed25519.Verify(key, msg, sig) {
		return ErrBadSignature
	}
	return nil
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("receipt: public key is not base64: %w", err)
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("receipt: public key has %d bytes, want %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// ParsePrivateKey decodes a base64 Ed25519 private key. It accepts the
// 32-byte seed or the 64-byte key that ed25519.GenerateKey returns.
func ParsePrivateKey(s string) (ed25519.PrivateKey, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("receipt: private key is not base64")
	}
	switch len(b) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	case ed25519.PrivateKeySize:
		key := ed25519.NewKeyFromSeed(b[:ed25519.SeedSize])
		if !bytes.Equal(key, b) {
			return nil, errors.New("receipt: private key does not match its seed")
		}
		return key, nil
	default:
		return nil, fmt.Errorf("receipt: private key has %d bytes, want %d or %d", len(b), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}
