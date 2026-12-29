package demo

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

// maxBookingBody bounds the body of a booking request. The app reads no
// field from it.
const maxBookingBody = 4 << 10

// bookingJSON is the synthetic booking that POST /v1/bookings returns. It
// holds no value from the request.
type bookingJSON struct {
	BookingRef string    `json:"booking_ref"`
	Status     string    `json:"status"`
	CreatedAt  time.Time `json:"created_at"`
}

// handleBooking answers a booking request with a synthetic booking. It
// takes any configured credential, so a second client with its own
// credential keeps working after the admin port revokes another one. It
// sends no access event and no response receipt, because it returns no
// record.
func (a *app) handleBooking(w http.ResponseWriter, r *http.Request) {
	start := a.clock.Now()
	requestRef := a.requestRef(r.Header.Get("X-Request-Id"), start)
	w.Header().Set("X-Request-Id", requestRef)
	credentialRef := unknownRef
	status, outcome := http.StatusOK, outcomeSuccess
	cred, ok, revoked := a.authenticate(r)
	if ok || revoked {
		credentialRef = cred.credentialRef
	}
	_, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, maxBookingBody))
	var tooLarge *http.MaxBytesError
	switch {
	case !ok:
		status, outcome = http.StatusUnauthorized, outcomeDenied
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, status, "missing or invalid bearer token")
	case errors.As(err, &tooLarge):
		status, outcome = http.StatusRequestEntityTooLarge, outcomeInvalid
		writeError(w, status, "the booking request is too large")
	case err != nil:
		status, outcome = http.StatusBadRequest, outcomeInvalid
		writeError(w, status, "the booking request could not be read")
	default:
		writeJSON(w, status, bookingJSON{BookingRef: "bk-" + a.newID(), Status: "confirmed", CreatedAt: start.UTC()})
	}
	_, route, _ := strings.Cut(r.Pattern, " ")
	a.log.Info("request.completed",
		"method", r.Method,
		"route", route,
		"status", status,
		"outcome", outcome,
		"credential_ref", credentialRef,
		"region_ref", regionRef(r.Header.Get("Fly-Region")),
		"request_ref", requestRef,
		"records", 0,
		"duration_ms", a.clock.Now().Sub(start).Milliseconds(),
	)
}
