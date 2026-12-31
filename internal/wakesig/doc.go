// Package wakesig signs and verifies the HTTP requests that the detector sends to
// the Nightwatch Sprites.
//
// The detector holds an Ed25519 private key. Each Sprite holds only the public key
// and its key ID, so a Sprite holds no secret that could sign a request. A
// signed request carries four headers:
//
//	X-Nightwatch-Key-Id     the key ID
//	X-Nightwatch-Timestamp  Unix seconds when the request was signed
//	X-Nightwatch-Nonce      16 random bytes, base64url without padding
//	X-Nightwatch-Signature  base64url Ed25519 signature, without padding
//
// The signature covers this message, with one newline between the parts:
//
//	nightwatch-wake-v1
//	<audience>
//	<method>
//	<path and query>
//	<timestamp>
//	<nonce>
//	<hex SHA-256 of the body>
//
// The audience names the receiving service, so a request signed for the
// notifier fails at the investigator and at the responder. A Verifier
// accepts a timestamp within 300 seconds of its clock and accepts each nonce
// once. The nonce makes two identical requests in the same second differ.
//
// A Verifier keeps its nonces in memory. A Sprite service can restart when
// its Sprite wakes, so a service gives its Verifier a ReplayStore, such as a FileStore on
// the Sprite's disk, to refuse a replay across restarts.
//
// The package owns the message format and its checks. It does not decide what
// a verified request may do. It must never log or return a private key.
package wakesig
