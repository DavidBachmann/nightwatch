// Package grant mints and verifies case grants.
//
// A case grant is a short-lived bearer credential. The detector mints one for each
// investigation job, and the evidence service verifies it on every tool call.
// The token is base64url(JSON payload) + "." + base64url(HMAC-SHA256 of the
// payload), both without padding. The detector and the evidence service share the
// HMAC key. Both must read the key as the raw bytes of the same secret.
//
// The package owns the token format and its checks: format, signature,
// version, expiry and an optional maximum lifetime. It does not decide what
// a grant allows. The evidence
// service checks the case, role, tools and window. This package must never
// log or return a key or a token.
package grant
