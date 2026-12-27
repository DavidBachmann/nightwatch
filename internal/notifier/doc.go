// Package notifier is the notifier service that runs on the notifier Sprite.
//
// Watchman cannot use Sprites connectors, so it hands each page and each
// case file to this service. The service checks the request signature,
// validates every field, renders a fixed template and posts the message
// through the Sprites connector gateway, which adds the Slack or Resend
// credential. It answers with the provider's receipt only after the provider
// accepted the message.
//
// Routes:
//
//	POST /v1/deliver  send one page to the primary destination
//	POST /v1/export   email the case file of a resolved case through Resend
//	GET  /healthz     report which connectors are connected
//
// A repeated Idempotency-Key returns the first receipt for 24 hours, and a
// request nonce passes once. The Sprite restarts the service on every wake,
// so both records live in files in Config.StateDir on the Sprite's disk,
// which keeps them while the Sprite sleeps. The service syncs each record to
// disk before it relies on it. If the receipt write fails after a provider
// accepted a message, a retry after the next restart can send it twice.
// Every message shows its case ID, and every page shows its update number,
// so people can see such a duplicate.
//
// The service holds no secrets. It must never send an auth header to the
// gateway, take a destination from a request, put request text other than
// the validated fields into a message, or log message content. The case file
// of an export is the one exception: it travels only as the attachment, and
// the service never parses it.
package notifier
