// Package demo holds the programs behind the live demo: a small analytics
// API, the approved sync job that calls it, a crawler, and the commands that
// plan and sign a backfill, load the provider advisory and generate secrets.
//
// The analytics API serves a fixed synthetic dataset. For every records
// request it queues one response receipt for the evidence service and,
// when its config names Watchman, one access event. The queues never block
// a request: when a queue is full, the item is dropped and counted. It also
// takes synthetic bookings from any configured credential. With a booking
// token, the sync job books once a minute as a second client with its own
// credential.
//
// An optional admin port revokes one credential in memory, but only on an
// action that Watchman signed for this app (package actionsig), and only
// once per approval ID. It serves a revoke and a state read and nothing
// else. A revoked credential gets 401 from the next request on, and its
// log line still names it. A restart restores every credential.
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
// This package must never log a token, a credential, a run key or a private
// key. It must never serve data that looks like real personal data.
package demo
