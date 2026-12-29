package evidence

import (
	"database/sql"
	"errors"
	"net/http"
	"time"
)

// maxHealthRequests bounds the session requests that the health of a
// session source counts, newest first.
const maxHealthRequests = 1000

// codeInvalidQuery refuses a request whose query parameters do not pass
// the field checks.
const codeInvalidQuery = "invalid_query"

// The delivery states of a bound session source.
const (
	deliveryCurrent = "current"
	deliveryBehind  = "behind"
	deliverySilent  = "silent"
)

// sessionSourceHealthJSON answers GET /v1/session-source: the health of
// the session source that the config binds to the sessions of a service in
// an environment. It names no session, account, request or record.
type sessionSourceHealthJSON struct {
	Service     string `json:"service"`
	Environment string `json:"environment"`
	Bound       bool   `json:"bound"`
	Source      string `json:"source"`
	// Delivery is current while the newest delivery mark is less than
	// sessionDeliveryLag old, behind when it is older, and silent before
	// the first mark. It is empty without a bound source.
	Delivery         string     `json:"delivery"`
	DeliveredThrough *time.Time `json:"delivered_through"`
	MarkReceivedAt   *time.Time `json:"mark_received_at"`
	// RunFrom is where the newest delivery run starts. InterruptedAt is the
	// same time when the source sent an earlier run: the source restarted
	// or lost records then, so a time range across it has no complete
	// coverage.
	RunFrom       *time.Time `json:"run_from"`
	InterruptedAt *time.Time `json:"interrupted_at"`
	// Requests counts the newest session requests of the source, at most
	// maxHealthRequests, and WithRecordRefs those that listed their
	// records. LatestRequestAt is the time of the newest one.
	Requests        int        `json:"requests"`
	WithRecordRefs  int        `json:"requests_with_record_refs"`
	LatestRequestAt *time.Time `json:"latest_request_at"`
	CheckedAt       time.Time  `json:"checked_at"`
}

// handleSessionSource reports the health of the session source of a
// service in an environment, from the delivery marks and the newest
// session requests of that source. A service without a bound source gets
// bound false, not an error. The answer holds no case data, so, like
// /v1/health, its read writes no audit row.
func (s *service) handleSessionSource(w http.ResponseWriter, r *http.Request, _ string) {
	now := s.clock.Now()
	q := r.URL.Query()
	h := sessionSourceHealthJSON{Service: q.Get("service"), Environment: q.Get("environment"), CheckedAt: now.UTC()}
	if err := errors.Join(checkField("service", h.Service, true), checkField("environment", h.Environment, true)); err != nil {
		writeError(w, http.StatusBadRequest, codeInvalidQuery, err.Error())
		return
	}
	src, bound := s.cfg.sessionSource(h.Service, h.Environment)
	if !bound {
		writeJSON(w, http.StatusOK, h)
		return
	}
	h.Bound, h.Source, h.Delivery = true, src.Name, deliverySilent
	err := s.store.inRead(r.Context(), func(tx *sql.Tx) error {
		var runs int
		var from, through, received sql.NullString
		if err := tx.QueryRowContext(r.Context(), `SELECT COUNT(*),
				(SELECT delivered_from FROM session_deliveries WHERE source = ? ORDER BY delivered_from DESC LIMIT 1),
				(SELECT MAX(delivered_through) FROM session_deliveries WHERE source = ?),
				(SELECT received_at FROM session_deliveries WHERE source = ? ORDER BY delivered_through DESC LIMIT 1)
			FROM session_deliveries WHERE source = ?`, src.Name, src.Name, src.Name, src.Name).Scan(&runs, &from, &through, &received); err != nil {
			return err
		}
		var err error
		if h.RunFrom, err = nullTime(from); err != nil {
			return err
		}
		if h.DeliveredThrough, err = nullTime(through); err != nil {
			return err
		}
		if h.MarkReceivedAt, err = nullTime(received); err != nil {
			return err
		}
		if runs > 1 {
			h.InterruptedAt = h.RunFrom
		}
		var latest sql.NullString
		if err := tx.QueryRowContext(r.Context(), `SELECT COUNT(*), COALESCE(SUM(records_listed), 0), MAX(observed_at)
			FROM (SELECT records_listed, observed_at FROM session_requests WHERE source = ? ORDER BY id DESC LIMIT ?)`,
			src.Name, maxHealthRequests).Scan(&h.Requests, &h.WithRecordRefs, &latest); err != nil {
			return err
		}
		h.LatestRequestAt, err = nullTime(latest)
		return err
	})
	if err != nil {
		s.log.Error("read the health of a session source", "source", src.Name, "err", err)
		writeError(w, http.StatusServiceUnavailable, codeStorageUnavailable, "storage unavailable")
		return
	}
	switch {
	case h.DeliveredThrough == nil:
	case h.DeliveredThrough.Before(now.Add(-sessionDeliveryLag)):
		h.Delivery = deliveryBehind
	default:
		h.Delivery = deliveryCurrent
	}
	writeJSON(w, http.StatusOK, h)
}
