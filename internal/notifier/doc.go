// Package notifier is the notifier service that runs on the notifier Sprite.
//
// The detector cannot use Sprites connectors, so it hands each page and each
// case file to this service. The service checks the request signature,
// validates every field, renders a fixed template and posts the message
// through the Sprites connector gateway, which adds the provider's
// credential. It answers with the provider's receipt only after the provider
// accepted the message.
//
// Routes:
//
//	POST /v1/deliver           send one page, test page or notice to the primary
//	                           route, or a page or watch notice to the route
//	                           that a watch approved
//	POST /v1/export            email the case file of a resolved case through Resend
//	POST /v1/archive           store the PDF of a case, or the weekly report, in the archive
//	POST /v1/questions         read the new questions in the Slack thread of a case
//	POST /v1/answers           post the answer to one in the same thread
//	POST /v1/recipients/check  tell whether an approval is still current
//	GET  /healthz              report which connectors are connected
//
// Every receipt names the route that sent the message: slack, resend or the
// name of a channel. It also names the recipient version of that route: an
// HMAC-SHA256 of the route's connector and recipients, cut to 128 bits. The
// key is a random file in Config.StateDir that never leaves the Sprite, so
// the detector sees when the recipients change but never who they are. A test page can name its route,
// so an operator can approve the email recipients of case files while pages
// go to Slack. A page of a watch names the route and version of an accepted
// test page, and the case file of a watch case names a version on route
// resend. The service sends such a message
// through that route only while the version matches, whichever route is
// primary. Otherwise it answers 409 with recipients_changed or
// route_not_configured and sends nothing. It gives Resend the key of such a
// message with the version appended, because Resend refuses a key that it
// saw with other recipients. A lost key file changes every version, so
// every watch then needs a new test page. A key file of the wrong size stops
// the service at start.
//
// A channel is a JSON request that the config describes, posted through any
// connector. Its receipts name the provider http. Its recipient version
// covers the whole request, because any part of it can choose who gets the
// message.
//
// A notice is fixed text with the IDs of the watches that need a new test
// page and the two commands that recover them. A baseline notice is a
// second fixed text with a feed name, a window and a fixed reason: the
// baseline may have missed a break in that window. A watch notice is a
// third fixed text: whether one watch can tell who calls its operation,
// with the watch ID, the operation template and counts of recent requests
// that lack caller identity. It names the watch's approval, so it goes out
// only as the watch's pages do. No notice holds case data.
//
// A repeated Idempotency-Key returns the first receipt for 24 hours, and a
// request nonce passes once. The Sprite restarts the service on every wake,
// so both records live in files in Config.StateDir on the Sprite's disk,
// which keeps them while the Sprite sleeps. The service syncs each record to
// disk before it relies on it. If the receipt write fails after a provider
// accepted a message, a retry after the next restart can send it twice.
// A channel's answer that means success but lacks the configured values is
// stored as a failure, so no retry repeats its message.
// Every message shows its case ID, and every page shows its update number,
// so people can see such a duplicate.
//
// With copy_to, a page of a built-in rule also goes to one other route after
// the primary one took it. The copy is best effort and all of it is in
// copy.go: it gets one attempt, and it never changes the answer to the
// detector. A page of a watch is never copied, because its recipients were
// approved. In Slack, the later copies of a case reply to the first.
//
// Questions are optional, and all of them are in questions.go. With questions
// on, the people in the Slack channel can ask about a case in its thread. The
// detector asks for new questions, and this service reads only the thread
// that it started for the case. The first message of a case is then kept
// for 24 hours when Slack is the primary route too, and later messages of the
// case reply to it. Chat text is hostile: it goes to the detector as one line
// of plain text, without the name of the person, and never into a log line,
// an error or a receipt.
//
// The archive is optional, and all of it is in archive.go and
// archive_config.go. The archive section describes a document storage behind
// a connector: the request that creates a file, the one that updates it, and
// the links. The type box is a preset of the same description. A connector
// can often do more than that, so this service is the limit: it never
// deletes or shares a file. The ID of a file comes from the storage, so it
// is checked before it goes into a path or a link. The detector gets a
// handle in its place, with a MAC over the case and the storage, so it can
// name only a file that this service stored for that case. When the detector asks
// for a link, a message shows the case's file, or the folder while the
// detector names no file. Resend refuses a repeated key with another text,
// so the detector asks for the same link in every attempt of one message.
//
// The service holds no provider credential. Its only secret is the
// recipient key. It must never send an auth header to the gateway, take a
// recipient from a request, put request text other than
// the validated fields into a message, or log message content. The case file
// of an export or an upload is the one exception: it travels only as the
// attachment or the file, and the service never parses it.
package notifier
