package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// PayloadType is the DSSE payload type of a Nightwatch job receipt.
const PayloadType = "application/vnd.nightwatch.job-receipt+json"

// MaxEnvelopeSignatures bounds the signatures that a verifier tries.
const MaxEnvelopeSignatures = 16

// Envelope is a DSSE JSON envelope that carries one job receipt or one job
// record.
type Envelope struct {
	// Payload is the base64 of the canonical encoding.
	Payload     string              `json:"payload"`
	PayloadType string              `json:"payloadType"`
	Signatures  []EnvelopeSignature `json:"signatures"`
}

// EnvelopeSignature is one signature in an Envelope.
type EnvelopeSignature struct {
	// KeyID is a hint that DSSE does not authenticate. VerifyEnvelope
	// ignores it.
	KeyID string `json:"keyid"`
	// Sig is the base64 Ed25519 signature over the PAE of the payload.
	Sig string `json:"sig"`
}

// SignEnvelope signs r in a DSSE envelope. It ignores r.Signature.
func SignEnvelope(key ed25519.PrivateKey, r Receipt) (Envelope, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Envelope{}, errors.New("receipt: private key has the wrong length")
	}
	payload, err := r.Canonical()
	if err != nil {
		return Envelope{}, err
	}
	return sealPayload(key, PayloadType, payload), nil
}

// sealPayload signs the PAE of payload and wraps both in an envelope.
func sealPayload(key ed25519.PrivateKey, payloadType string, payload []byte) Envelope {
	return Envelope{
		Payload:     base64.StdEncoding.EncodeToString(payload),
		PayloadType: payloadType,
		Signatures: []EnvelopeSignature{{
			KeyID: keyID(key.Public().(ed25519.PublicKey)),
			Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(key, pae(payloadType, payload))),
		}},
	}
}

// VerifyEnvelope checks env and returns the receipt in its payload and the
// signature that verified, in standard base64. At least one signature must
// verify with key over the PAE of the payload. The payload must be the
// canonical encoding of a valid receipt. A signature failure wraps
// ErrBadSignature.
func VerifyEnvelope(key ed25519.PublicKey, env Envelope) (r Receipt, sig string, err error) {
	payload, sig, err := openEnvelope(key, env, PayloadType)
	if err != nil {
		return Receipt{}, "", err
	}
	if r, err = parsePayload(payload); err != nil {
		return Receipt{}, "", err
	}
	return r, sig, nil
}

// openEnvelope checks that env has payloadType and that one of its
// signatures verifies with key over the PAE of the payload. It returns the
// payload and that signature in standard base64.
func openEnvelope(key ed25519.PublicKey, env Envelope, payloadType string) (payload []byte, sig string, err error) {
	if len(key) != ed25519.PublicKeySize {
		return nil, "", errors.New("receipt: public key has the wrong length")
	}
	if env.PayloadType != payloadType {
		return nil, "", fmt.Errorf("receipt: envelope payloadType must be %q", payloadType)
	}
	payload, err = decodeBase64(env.Payload)
	if err != nil {
		return nil, "", errors.New("receipt: envelope payload is not base64")
	}
	switch {
	case len(env.Signatures) == 0:
		return nil, "", fmt.Errorf("%w: envelope has no signatures", ErrBadSignature)
	case len(env.Signatures) > MaxEnvelopeSignatures:
		return nil, "", fmt.Errorf("receipt: envelope has %d signatures, the limit is %d", len(env.Signatures), MaxEnvelopeSignatures)
	}

	// DSSE rejects an envelope that fails to decode, but skips a decoded
	// signature that fails to verify.
	sigs := make([][]byte, len(env.Signatures))
	for i, s := range env.Signatures {
		if sigs[i], err = decodeBase64(s.Sig); err != nil {
			return nil, "", fmt.Errorf("%w: signatures[%d] is not base64", ErrBadSignature, i)
		}
	}
	msg := pae(env.PayloadType, payload)
	for _, s := range sigs {
		if len(s) == ed25519.SignatureSize && ed25519.Verify(key, msg, s) {
			return payload, base64.StdEncoding.EncodeToString(s), nil
		}
	}
	return nil, "", ErrBadSignature
}

// parsePayload reads the receipt from a verified payload. encoding/json
// accepts repeated keys and keys in any letter case. So the payload must
// also equal the canonical encoding byte for byte, and then every reader of
// the signed bytes sees the same receipt.
func parsePayload(payload []byte) (Receipt, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	var r Receipt
	if err := dec.Decode(&r); err != nil {
		return Receipt{}, fmt.Errorf("receipt: envelope payload: %w", err)
	}
	canonical, err := r.Canonical()
	if err != nil {
		return Receipt{}, err
	}
	if !bytes.Equal(canonical, payload) {
		return Receipt{}, errors.New("receipt: envelope payload is not the canonical encoding of its receipt")
	}
	return r, nil
}

// pae is the DSSE pre-authentication encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body.
func pae(payloadType string, payload []byte) []byte {
	b := make([]byte, 0, len("DSSEv1 ")+len(payloadType)+len(payload)+2*20+3)
	b = append(b, "DSSEv1 "...)
	b = strconv.AppendInt(b, int64(len(payloadType)), 10)
	b = append(b, ' ')
	b = append(b, payloadType...)
	b = append(b, ' ')
	b = strconv.AppendInt(b, int64(len(payload)), 10)
	b = append(b, ' ')
	return append(b, payload...)
}

// decodeBase64 accepts standard and URL-safe base64, because DSSE requires
// verifiers to accept both.
func decodeBase64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.Strict().DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.Strict().DecodeString(s)
}

// keyID returns the OpenSSH SHA256 fingerprint of pub, as ssh-keygen -l
// prints it. The DSSE Go reference implementation computes the same value
// for a verifier without a key ID of its own, and skips a signature whose
// keyid differs.
func keyID(pub ed25519.PublicKey) string {
	const algo = "ssh-ed25519"
	blob := make([]byte, 0, 4+len(algo)+4+len(pub))
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(algo)))
	blob = append(blob, algo...)
	blob = binary.BigEndian.AppendUint32(blob, uint32(len(pub)))
	blob = append(blob, pub...)
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
