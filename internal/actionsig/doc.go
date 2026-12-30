// Package actionsig signs and checks the containment actions that a person
// approves in the detector.
//
// The detector signs each approved action with its wake signing key, the same
// Ed25519 key that signs its requests to the Sprites. The responder Sprite
// forwards the signed action to the application's admin port, and the
// application checks the signature with the public key alone. Neither the
// responder nor the application holds a secret that could sign an action.
//
// An action names one kind, the application, the target, the case, the
// approval and a short lifetime. There are three kinds. revoke_credential
// revokes one integration credential, and invalidate_session invalidates
// one session. reset_account ends every session of one account and makes
// the account set a new password before its next sign-in. Each kind puts
// the target in credential_ref: the credential ref, the session ref or the
// account ref. The admin port carries out each kind on its own route, and
// reads the target of any kind on the state route. On the wire an action
// travels as an Envelope:
//
//	{"key_id": "detector-1", "payload": "<base64url of the action JSON>",
//	 "signature": "<base64url Ed25519 signature>"}
//
// The signature covers the payload text after a version line, with one
// newline between them:
//
//	nightwatch-action-v1
//	<payload>
//
// The version line differs from the one of a wake signature, so a wake
// signature never passes as an action signature, and the other way round.
// Open checks the signature, the fields and the lifetime. The application
// then checks that the action names it, and refuses a second use of the
// same approval ID.
//
// The package also holds the answers that the admin port gives and the
// result that the responder returns to the detector, so the three parts agree
// on one format. It must never log or return a private key.
package actionsig
