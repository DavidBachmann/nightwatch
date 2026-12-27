package model

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The kinds of model failure that callers branch on. Adapters return them
// inside an *Error, so use errors.Is to test for them.
var (
	// ErrRateLimited means the provider asked the caller to slow down. The
	// *Error may carry a RetryAfter.
	ErrRateLimited = errors.New("rate limited")
	// ErrUnavailable means the provider, the gateway or the network failed,
	// or the provider failed while it generated the reply.
	ErrUnavailable = errors.New("provider unavailable")
	// ErrTimeout means the call ran out of time.
	ErrTimeout = errors.New("model call timed out")
	// ErrOutOfCredit means the provider account has no credit or hit its
	// spending limit.
	ErrOutOfCredit = errors.New("out of credit or budget")
	// ErrInvalidResponse means the reply could not be read.
	ErrInvalidResponse = errors.New("invalid model response")
	// ErrRefused means the model or a safety system declined the request.
	ErrRefused = errors.New("model refused")
	// ErrRejected means the provider or the gateway rejected the request,
	// for example for a bad parameter or a denied connector. Retrying the
	// same request does not help.
	ErrRejected = errors.New("request rejected")
	// ErrInvalidRequest means the request failed local checks and was not
	// sent.
	ErrInvalidRequest = errors.New("invalid model request")
)

const maxErrorMessage = 512

// Error is a failed model call.
type Error struct {
	// Kind is one of the Err values above.
	Kind     error
	Provider string
	// StatusCode is the HTTP status, or zero when no response arrived.
	StatusCode int
	// RetryAfter is how long the provider asked the caller to wait. Zero
	// means it did not say.
	RetryAfter time.Duration
	// Category is the refusal category when the provider names one.
	Category string
	// Message is the provider's explanation. Error shortens it.
	Message string
	// Err is the underlying cause, if any.
	Err error
}

func (e *Error) Error() string {
	var b strings.Builder
	if e.Provider != "" {
		b.WriteString(e.Provider)
		b.WriteString(": ")
	}
	if e.Kind != nil {
		b.WriteString(e.Kind.Error())
	} else {
		b.WriteString("model call failed")
	}
	var details []string
	if e.StatusCode != 0 {
		details = append(details, fmt.Sprintf("HTTP %d", e.StatusCode))
	}
	if e.RetryAfter > 0 {
		details = append(details, "retry after "+e.RetryAfter.String())
	}
	if e.Category != "" {
		details = append(details, "category "+e.Category)
	}
	if len(details) > 0 {
		fmt.Fprintf(&b, " (%s)", strings.Join(details, ", "))
	}
	if e.Message != "" {
		b.WriteString(": ")
		b.WriteString(shorten(e.Message))
	}
	if e.Err != nil {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

// Unwrap returns the kind and the cause, so errors.Is matches both.
func (e *Error) Unwrap() []error {
	var errs []error
	for _, err := range []error{e.Kind, e.Err} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// StatusError classifies an HTTP error status from a provider or the gateway.
func StatusError(provider string, status int, header http.Header, message string) *Error {
	e := &Error{
		Provider:   provider,
		StatusCode: status,
		Message:    shorten(message),
		RetryAfter: parseRetryAfter(header.Get("Retry-After")),
	}
	switch {
	case status == http.StatusTooManyRequests:
		e.Kind = ErrRateLimited
	case status == http.StatusPaymentRequired:
		e.Kind = ErrOutOfCredit
	case status == http.StatusRequestTimeout:
		e.Kind = ErrTimeout
	case status >= 500:
		e.Kind = ErrUnavailable
	default:
		e.Kind = ErrRejected
	}
	return e
}

// parseRetryAfter reads the delay-seconds form only. An HTTP date would need
// the wall clock, and the providers in use send seconds.
func parseRetryAfter(v string) time.Duration {
	secs, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || secs <= 0 || secs > int64(24*time.Hour/time.Second) {
		return 0
	}
	return time.Duration(secs) * time.Second
}

func shorten(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxErrorMessage {
		return s
	}
	cut := maxErrorMessage
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}
