// Package receipt owns the scheduler's signed job receipt: its fields, its
// canonical encoding, and its Ed25519 signature.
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
// coverage_through must not be after signed_at. Keys are base64 (standard
// encoding with padding).
//
// The scheduler and the demo jobs use Sign and ParsePrivateKey. The evidence
// service must use only Verify and ParsePublicKey, and must never hold a
// private key. This package must never log a key.
package receipt
