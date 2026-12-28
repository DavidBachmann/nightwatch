package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ChangeRecordPayloadType is the DSSE payload type of a Nightwatch change
// record.
const ChangeRecordPayloadType = "application/vnd.nightwatch.change-record+json"

// The kinds of change record.
const (
	// ChangeHandover moves a credential from one owner to another.
	ChangeHandover = "handover"
	// ChangeRelease deploys the credential's worker to a region.
	ChangeRelease = "release"
	// ChangeCheckpoint records no change. It extends the coverage when
	// nothing changes.
	ChangeCheckpoint = "checkpoint"
)

// ChangeRecord is an issuer's statement about one approved change of a
// credential. The issuer numbers the records of each credential 1, 2, 3 and
// so on, in Sequence. CoverageThrough says that records 1 to Sequence are
// every change of the credential up to that time. So a reader that holds
// all of those records knows that no other handover happened before it,
// and a reader that misses one of them does not.
type ChangeRecord struct {
	Installation  string `json:"installation"`
	Environment   string `json:"environment"`
	CredentialRef string `json:"credential_ref"`
	Sequence      int64  `json:"sequence"`
	// ChangeRef is the issuer's ID for the change.
	ChangeRef       string    `json:"change_ref"`
	Kind            string    `json:"kind"`
	EffectiveAt     time.Time `json:"effective_at"`
	CoverageThrough time.Time `json:"coverage_through"`
	// FromOwner and ToOwner are set for a handover only, and Region for a
	// release only. These values are private.
	FromOwner string    `json:"from_owner"`
	ToOwner   string    `json:"to_owner"`
	Region    string    `json:"region"`
	SignedAt  time.Time `json:"signed_at"`
}

// changeRecordCanonical fixes the key order of the signed encoding. Do not
// reorder.
type changeRecordCanonical struct {
	Installation    string `json:"installation"`
	Environment     string `json:"environment"`
	CredentialRef   string `json:"credential_ref"`
	Sequence        int64  `json:"sequence"`
	ChangeRef       string `json:"change_ref"`
	Kind            string `json:"kind"`
	EffectiveAt     string `json:"effective_at"`
	CoverageThrough string `json:"coverage_through"`
	FromOwner       string `json:"from_owner"`
	ToOwner         string `json:"to_owner"`
	Region          string `json:"region"`
	SignedAt        string `json:"signed_at"`
}

// Validate checks every field of the record.
func (r ChangeRecord) Validate() error {
	for _, f := range []struct{ name, value string }{
		{"installation", r.Installation},
		{"environment", r.Environment},
		{"credential_ref", r.CredentialRef},
		{"change_ref", r.ChangeRef},
	} {
		if err := checkString(f.name, f.value); err != nil {
			return err
		}
	}
	if r.Sequence < 1 {
		return errors.New("receipt: sequence must be at least 1")
	}
	type optional struct {
		name, value string
		want        bool
	}
	var fields []optional
	switch r.Kind {
	case ChangeHandover:
		fields = []optional{{"from_owner", r.FromOwner, true}, {"to_owner", r.ToOwner, true}, {"region", r.Region, false}}
	case ChangeRelease:
		fields = []optional{{"from_owner", r.FromOwner, false}, {"to_owner", r.ToOwner, false}, {"region", r.Region, true}}
	case ChangeCheckpoint:
		fields = []optional{{"from_owner", r.FromOwner, false}, {"to_owner", r.ToOwner, false}, {"region", r.Region, false}}
	default:
		return errors.New("receipt: kind must be handover, release or checkpoint")
	}
	for _, f := range fields {
		switch {
		case f.want:
			if err := checkString(f.name, f.value); err != nil {
				return err
			}
		case f.value != "":
			return fmt.Errorf("receipt: %s must be empty in a %s record", f.name, r.Kind)
		}
	}
	switch {
	case r.EffectiveAt.IsZero():
		return errors.New("receipt: effective_at is required")
	case r.CoverageThrough.IsZero():
		return errors.New("receipt: coverage_through is required")
	case r.SignedAt.IsZero():
		return errors.New("receipt: signed_at is required")
	case r.CoverageThrough.Before(r.EffectiveAt):
		return errors.New("receipt: coverage_through must not be before effective_at")
	case r.CoverageThrough.After(r.SignedAt):
		// An issuer cannot vouch for changes that it has not seen yet.
		return errors.New("receipt: coverage_through must not be after signed_at")
	}
	return nil
}

// Canonical returns the bytes that the signature covers. It fails when the
// record is invalid.
func (r ChangeRecord) Canonical() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(changeRecordCanonical{
		Installation:    r.Installation,
		Environment:     r.Environment,
		CredentialRef:   r.CredentialRef,
		Sequence:        r.Sequence,
		ChangeRef:       r.ChangeRef,
		Kind:            r.Kind,
		EffectiveAt:     formatTime(r.EffectiveAt),
		CoverageThrough: formatTime(r.CoverageThrough),
		FromOwner:       r.FromOwner,
		ToOwner:         r.ToOwner,
		Region:          r.Region,
		SignedAt:        formatTime(r.SignedAt),
	}); err != nil {
		return nil, fmt.Errorf("receipt: encode: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SignChangeRecord signs r in a DSSE envelope with ChangeRecordPayloadType.
func SignChangeRecord(key ed25519.PrivateKey, r ChangeRecord) (Envelope, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Envelope{}, errors.New("receipt: private key has the wrong length")
	}
	payload, err := r.Canonical()
	if err != nil {
		return Envelope{}, err
	}
	return sealPayload(key, ChangeRecordPayloadType, payload), nil
}

// VerifyChangeRecord checks env and returns the change record in its
// payload and the signature that verified, in standard base64. It applies
// the rules of VerifyEnvelope with ChangeRecordPayloadType, so a job
// receipt or a job record never verifies as a change record. A signature
// failure wraps ErrBadSignature.
func VerifyChangeRecord(key ed25519.PublicKey, env Envelope) (ChangeRecord, string, error) {
	payload, sig, err := openEnvelope(key, env, ChangeRecordPayloadType)
	if err != nil {
		return ChangeRecord{}, "", err
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var r ChangeRecord
	if err := dec.Decode(&r); err != nil {
		return ChangeRecord{}, "", fmt.Errorf("receipt: envelope payload: %w", err)
	}
	canonical, err := r.Canonical()
	if err != nil {
		return ChangeRecord{}, "", err
	}
	if !bytes.Equal(canonical, payload) {
		return ChangeRecord{}, "", errors.New("receipt: envelope payload is not the canonical encoding of its change record")
	}
	return r, sig, nil
}
