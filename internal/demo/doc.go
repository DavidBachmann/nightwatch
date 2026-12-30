// Package demo holds the programs behind the live demo: a small analytics
// API, the approved sync job that calls it, a crawler, and the commands that
// plan and sign a backfill, load the provider advisory and generate secrets.
//
// The analytics API serves a fixed synthetic dataset. For every records
// request it queues one response receipt for the evidence service and,
// when its config names the detector, one access event. The queues never block
// a request: when a queue is full, the item is dropped and counted. It also
// takes synthetic bookings from any configured credential. With a booking
// token, the sync job books once a minute as a second client with its own
// credential.
//
// Synthetic accounts sign in at POST /auth/login. A sign-in starts a
// session with a secret token, which the client sends in the session
// cookie, and an opaque session ref, which the app logs and records. A
// sign-in log line names no credential. It names the account in
// account_ref only when the password was right. A session route logs the
// session ref and its account, or neither when the request names no known
// session. A session lasts 30 minutes, and the app knows at most 10,000
// sessions; when full, it forgets the oldest. The app sends each started session, and each
// request that names a known session, to the evidence service as session
// records, through a queue like the receipt queue. Each batch carries a
// delivery mark: the app has sent every session record from delivered_from
// up to delivered_through. A mark never passes the start of a request that
// may still queue a record. The app sends a batch at least every 30
// seconds, also without records, and starts a new delivered_from when it
// starts or loses a record. On a graceful stop, after every request has
// finished and the flush has sent every record, a last batch with
// clean_end ends the run cleanly. The session routes send
// no access event and no response receipt. With sign-in accounts in its
// config, the sync job also signs in about 14 times a minute, once a
// minute with a wrong password, and reads the account after each sign-in.
//
// An optional admin port revokes one credential, invalidates one session or
// resets one account in memory, but only on an action that the detector signed
// for this app (package actionsig), and only once per approval ID. It
// serves a revoke of a configured credential, an invalidation of a session
// that it still knows, a reset of a configured account, and a state read,
// and nothing else. A revoked credential or an invalidated session gets 401
// from the next request on, and its log line still names it. A reset ends
// every session of the account in the same way. The account's old password
// then gets 403 with the code password_reset_required, which the log line
// names as its outcome, with the account. A wrong password still gets the
// answer of any wrong password. The demo has no route that sets a new
// password. A restart restores every credential, ends every session and
// lets a reset account sign in with its old password again.
//
// The crawler sends the same traffic for the attack and for the approved
// backfill. Only the backfill sends request IDs.
//
// # Trust in request refs
//
// The evidence service matches scheduler receipts to response receipts by
// request ref, so a request ref counts as evidence only when the server or a
// keyed scheduler plan made it. The app replaces a client ID that it has
// already seen in the current or the previous minute, so one caller cannot
// hide requests behind a repeated ID. A backfill plan holds a random run
// key. Each backfill request ID is an HMAC of the minute, page and attempt
// under that key, so only the crawl shards and the receipt signer can
// compute the IDs. The job ID alone reveals nothing, and the crawl shards
// never need the scheduler key.
//
// This package must never log a token, a credential, a password, a run key
// or a private key. It must never serve data that looks like real personal
// data.
package demo
