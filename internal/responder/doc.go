// Package responder is the responder service that runs on the responder
// Sprite.
//
// A person approves one containment action in the detector: the revoke of one
// integration credential, the invalidation of one session, or the reset of
// one account. The detector then wakes this service with a signed request that
// carries the action, which the detector signed too (package actionsig). The
// service checks both signatures, looks up the application's admin URL in
// its own config, and forwards the signed action over the Fly private
// network to the admin route of the action's kind: /v1/actions/revoke for
// revoke_credential, /v1/actions/invalidate for invalidate_session and
// /v1/actions/reset for reset_account. It refuses any other kind, and it
// never sends an action to the route of another kind. It runs one action
// per wake and answers with the application's answer.
//
// Routes:
//
//	POST /v1/actions/run  forward one signed action and return the result
//	GET  /healthz         report the applications it knows
//
// The service never repeats a write blindly. When the application's answer
// does not settle the outcome (a timeout, a broken connection or HTTP 500
// and above), it reads the target's state with the same signed action,
// which the application never counts as a use. Only when the state read
// shows that the application did not apply the approval does it send the
// action once more. The application refuses a second use of an approval
// ID, so even that retry cannot act twice. When the state read fails too,
// the result is unknown, and the detector shows it as such.
//
// A journal file in Config.StateDir records each approval before the first
// action request and its result after the last answer. The Sprite restarts
// the service on every wake, so a wake that finds an approval started but
// not finished reads the state first, and a wake for a finished approval
// gets the stored result.
//
// The service holds no secret and no connector. Its config holds only
// the detector's public wake key and the admin URLs. It must never log a
// signature or a request body.
package responder
