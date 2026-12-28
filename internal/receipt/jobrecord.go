package receipt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// JobRecordPayloadType is the DSSE payload type of a Nightwatch job record.
const JobRecordPayloadType = "application/vnd.nightwatch.job-record+json"

// JobRecord is the scheduler's statement about one worker job: where it
// runs, the principal it runs as and the upload that created it.
type JobRecord struct {
	Installation string `json:"installation"`
	Environment  string `json:"environment"`
	Service      string `json:"service"`
	// JobRef is the job reference that the scheduler generated. The gateway
	// attaches the same reference to the job's requests.
	JobRef       string    `json:"job_ref"`
	PrincipalRef string    `json:"principal_ref"`
	UploadRef    string    `json:"upload_ref"`
	CreatedAt    time.Time `json:"created_at"`
	SignedAt     time.Time `json:"signed_at"`
}

// jobRecordCanonical fixes the key order of the signed encoding. Do not
// reorder.
type jobRecordCanonical struct {
	Installation string `json:"installation"`
	Environment  string `json:"environment"`
	Service      string `json:"service"`
	JobRef       string `json:"job_ref"`
	PrincipalRef string `json:"principal_ref"`
	UploadRef    string `json:"upload_ref"`
	CreatedAt    string `json:"created_at"`
	SignedAt     string `json:"signed_at"`
}

// Validate checks every field of the record.
func (r JobRecord) Validate() error {
	for _, f := range []struct{ name, value string }{
		{"installation", r.Installation},
		{"environment", r.Environment},
		{"service", r.Service},
		{"job_ref", r.JobRef},
		{"principal_ref", r.PrincipalRef},
		{"upload_ref", r.UploadRef},
	} {
		if err := checkString(f.name, f.value); err != nil {
			return err
		}
	}
	switch {
	case r.CreatedAt.IsZero():
		return errors.New("receipt: created_at is required")
	case r.SignedAt.IsZero():
		return errors.New("receipt: signed_at is required")
	case r.CreatedAt.After(r.SignedAt):
		return errors.New("receipt: created_at must not be after signed_at")
	}
	return nil
}

// Canonical returns the bytes that the signature covers. It fails when the
// record is invalid.
func (r JobRecord) Canonical() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(jobRecordCanonical{
		Installation: r.Installation,
		Environment:  r.Environment,
		Service:      r.Service,
		JobRef:       r.JobRef,
		PrincipalRef: r.PrincipalRef,
		UploadRef:    r.UploadRef,
		CreatedAt:    formatTime(r.CreatedAt),
		SignedAt:     formatTime(r.SignedAt),
	}); err != nil {
		return nil, fmt.Errorf("receipt: encode: %w", err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// SignJobRecord signs r in a DSSE envelope with JobRecordPayloadType.
func SignJobRecord(key ed25519.PrivateKey, r JobRecord) (Envelope, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Envelope{}, errors.New("receipt: private key has the wrong length")
	}
	payload, err := r.Canonical()
	if err != nil {
		return Envelope{}, err
	}
	return sealPayload(key, JobRecordPayloadType, payload), nil
}

// VerifyJobRecord checks env and returns the job record in its payload and
// the signature that verified, in standard base64. It applies the rules of
// VerifyEnvelope with JobRecordPayloadType, so a job receipt never
// verifies as a job record. A signature failure wraps ErrBadSignature.
func VerifyJobRecord(key ed25519.PublicKey, env Envelope) (JobRecord, string, error) {
	payload, sig, err := openEnvelope(key, env, JobRecordPayloadType)
	if err != nil {
		return JobRecord{}, "", err
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var r JobRecord
	if err := dec.Decode(&r); err != nil {
		return JobRecord{}, "", fmt.Errorf("receipt: envelope payload: %w", err)
	}
	canonical, err := r.Canonical()
	if err != nil {
		return JobRecord{}, "", err
	}
	if !bytes.Equal(canonical, payload) {
		return JobRecord{}, "", errors.New("receipt: envelope payload is not the canonical encoding of its job record")
	}
	return r, sig, nil
}
