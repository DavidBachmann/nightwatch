// Package notify is the HTTP client for the notifier Sprite's routes: POST
// /v1/deliver for pages and POST /v1/export for the case file email.
//
// It sends one templated message or one case file per call and reports the
// provider receipt.
// Each request carries the Sprite proxy's bearer token and a request
// signature for the notifier audience, so the notifier can check that
// Watchman sent it.
// Any result other than an explicit acceptance is an error, and the caller
// treats it as an uncertain outcome. The package must never send raw event
// data or credential values, and must never retry on its own: the outbox owns
// retries.
package notify
