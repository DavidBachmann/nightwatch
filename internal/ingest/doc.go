// Package ingest owns the event intake contract: event schema v1, request
// decoding and validation, and source authentication.
//
// It turns an untrusted request body into validated events and decides which
// source sent them. It must never store events, log tokens or log event
// payloads.
package ingest
