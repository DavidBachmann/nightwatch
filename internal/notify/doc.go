// Package notify is the HTTP client for the notifier Sprite's routes: POST
// /v1/deliver for pages, POST /v1/export for the case file email, POST
// /v1/archive for the PDF of a case, POST /v1/questions and POST /v1/answers
// for the questions in a Slack thread, and POST /v1/recipients/check for the
// approval check before a watch is enabled.
//
// It sends one templated message or one case file per call and reports the
// provider receipt.
// Each request carries the Sprite proxy's bearer token and a request
// signature for the notifier audience, so the notifier can check that
// the detector sent it.
// Any result other than an explicit acceptance is an error, and the caller
// treats it as an uncertain outcome. The one exception is a
// *StaleApprovalError: the notifier sent nothing, because the approved
// recipients are no longer its recipients. The package must never send raw event
// data or credential values, and must never retry on its own: the outbox and
// the archive loop own the retries.
package notify
