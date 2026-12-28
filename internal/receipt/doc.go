// Package receipt owns the scheduler's signed statements, the job receipt
// and the job record: their fields, their canonical encodings and their
// Ed25519 signatures.
//
// A job receipt is the scheduler's statement that it approved a job, which
// credential and dataset scope the job used, and which requests the job
// sent. The scheduler signs it with a private key. The evidence service holds
// only the public key and verifies every receipt before it stores it.
//
// The signature covers the canonical encoding of every field except
// signature. The canonical encoding is a JSON object with exactly these keys,
// in this order, and no whitespace:
//
//	job_id, job_kind, approved_by, credential_ref, dataset_scope,
//	window_start, window_end, request_refs, coverage_through, signed_at
//
// Strings use Go encoding/json escaping with HTML escaping turned off. No
// string may hold a control character, U+2028 or U+2029, so every string is
// written as-is apart from the escapes for '"' and '\'. Times are converted
// to UTC and written in Go's time.RFC3339Nano layout: nanosecond precision,
// trailing zeros of the fraction dropped, and no fraction when it is zero.
// So 03:41:00.500 UTC is "2026-12-27T03:41:00.5Z" and a whole second is
// "2026-12-27T03:41:00Z". request_refs keeps its order and is [] when empty.
// coverage_through must not be after signed_at. The encoding must not
// exceed MaxCanonicalBytes. Keys are base64 (standard encoding with padding).
//
// A scheduler sends a receipt in a DSSE envelope (Dead Simple Signing
// Envelope, protocol 1.0.2). The payload is the canonical encoding, and
// payloadType is PayloadType. The signature covers the DSSE
// pre-authentication encoding (PAE) of both:
//
//	"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
//
// SP is one space, and LEN is the byte length in ASCII decimal. So a
// signature made for another payload type never verifies as a job receipt.
// SignEnvelope sets keyid to the OpenSSH SHA256 fingerprint of the public
// key. DSSE does not authenticate keyid, so VerifyEnvelope ignores it. One
// signature that verifies with the configured key is enough. Payload and
// signatures may use standard or URL-safe base64. The payload must equal the
// canonical encoding byte for byte.
//
// A job record is the scheduler's statement about one worker job: the
// installation, environment and service it runs in, its job reference, the
// principal it runs as and the upload that created it. Its canonical
// encoding is a JSON object with exactly these keys, in this order, under
// the same rules for strings and times:
//
//	installation, environment, service, job_ref, principal_ref,
//	upload_ref, created_at, signed_at
//
// created_at must not be after signed_at. A job record arrives only in a
// DSSE envelope with JobRecordPayloadType, so a signature over a job
// receipt never verifies as a job record, and the other way round.
//
// The older format is the receipt JSON with a signature field. Its signature
// covers the canonical encoding itself, without the PAE. Sign and Verify
// handle it, and the evidence service still accepts it.
//
// The scheduler and the demo jobs use SignEnvelope, SignJobRecord and
// ParsePrivateKey. The evidence service must use only VerifyEnvelope,
// VerifyJobRecord, Verify and ParsePublicKey, and must never hold a private
// key. This package must never log a key.
package receipt
