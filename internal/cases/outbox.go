package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// ErrNotPending means a delivery result arrived for an attempt that no longer
// owns the delivery: the delivery finished, or a later attempt claimed it.
// The store records nothing for such a result.
var ErrNotPending = errors.New("delivery is not pending at this attempt")

// DeliveryStatus is the state of one logical delivery in the outbox.
type DeliveryStatus string

const (
	DeliveryPending  DeliveryStatus = "pending"
	DeliveryAccepted DeliveryStatus = "accepted"
	DeliveryFailed   DeliveryStatus = "failed"
)

// DeliveryKind says which notifier route a delivery uses.
type DeliveryKind string

const (
	// KindPage is a message to a person, sent to POST /v1/deliver.
	KindPage DeliveryKind = "page"
	// KindExport is the case file, sent to POST /v1/export. An attempt
	// renders it and stores it as the payload before the send, and later
	// attempts send the stored file.
	KindExport DeliveryKind = "export"
	// KindTest is a test page with a fixed text, sent to POST /v1/deliver.
	// It belongs to no incident.
	KindTest DeliveryKind = "test"
)

// TestPageSymptom is the fixed text of every test page.
const TestPageSymptom = "Nightwatch test page. No incident."

// Delivery is one logical page or export in the outbox. A page's message
// fields were fixed when it was queued.
type Delivery struct {
	ID             int64
	InstallationID string
	IncidentID     int64
	UpdateNo       int
	Kind           DeliveryKind
	Destination    string
	Status         DeliveryStatus
	Severity       detect.Severity
	Symptom        string
	ObservedAt     time.Time
	CaseLink       string
	// Attempts counts claims. A result is recorded only for the attempt that
	// holds the latest claim.
	Attempts    int
	NextTry     time.Time
	LastError   string
	Provider    string
	ProviderRef string
	// Payload is the stored case file of an export. It is nil until an
	// attempt stores it, and for pages. Only ClaimDelivery loads it.
	Payload []byte
}

// CaseID returns the case ID of the delivery's incident, or "" for a test
// page.
func (d Delivery) CaseID() string {
	if d.Kind == KindTest {
		return ""
	}
	return CaseID(d.IncidentID)
}

// Key returns the logical delivery key, such as <installation>/NW-42/1/primary,
// or <installation>/test/17/primary for a test page. It stays the same across
// retries and differs between installations.
func (d Delivery) Key() string {
	if d.Kind == KindTest {
		return fmt.Sprintf("%s/test/%d/%s", d.InstallationID, d.ID, d.Destination)
	}
	return fmt.Sprintf("%s/%s/%d/%s", d.InstallationID, d.CaseID(), d.UpdateNo, d.Destination)
}

const deliveryColumns = `id, incident_id, update_no, kind, destination, status, severity, symptom, observed_at,
	case_link, attempts, next_try, last_error, provider, provider_ref`

func (s *Store) scanDelivery(row scanner) (Delivery, error) {
	var (
		d                      Delivery
		incident               sql.NullInt64
		kind, status, severity string
		observed, nextTry      string
	)
	if err := row.Scan(&d.ID, &incident, &d.UpdateNo, &kind, &d.Destination, &status, &severity, &d.Symptom,
		&observed, &d.CaseLink, &d.Attempts, &nextTry, &d.LastError, &d.Provider, &d.ProviderRef); err != nil {
		return Delivery{}, err
	}
	d.IncidentID = incident.Int64
	d.InstallationID = s.installationID
	d.Kind = DeliveryKind(kind)
	d.Status = DeliveryStatus(status)
	d.Severity = detect.Severity(severity)
	var err error
	if d.ObservedAt, err = parseTime(observed); err != nil {
		return Delivery{}, err
	}
	if d.NextTry, err = parseTime(nextTry); err != nil {
		return Delivery{}, err
	}
	return d, nil
}

// ClaimDelivery takes the oldest pending page that is due at now, or else the
// oldest due export. It counts the attempt and moves next_try to now plus
// lease, so the delivery becomes due again if this process dies before it
// records a result.
func (s *Store) ClaimDelivery(ctx context.Context, now time.Time, lease time.Duration) (Delivery, bool, error) {
	var (
		d     Delivery
		found bool
	)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		// Pages go before exports: a person waits for a page, nobody waits
		// for a case file.
		d, err = s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries
			WHERE status = 'pending' AND next_try <= ?
			ORDER BY kind = 'export', next_try, id
			LIMIT 1`, formatTime(now)))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("find due delivery: %w", err)
		}
		found = true
		if d.Kind == KindExport {
			if err := tx.QueryRowContext(ctx, `SELECT payload FROM deliveries WHERE id = ?`, d.ID).Scan(&d.Payload); err != nil {
				return fmt.Errorf("read export payload: %w", err)
			}
		}
		d.Attempts++
		d.NextTry = now.Add(lease)
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET attempts = ?, next_try = ?, updated_at = ? WHERE id = ?`,
			d.Attempts, formatTime(d.NextTry), formatTime(now), d.ID); err != nil {
			return fmt.Errorf("claim delivery: %w", err)
		}
		return appendAudit(ctx, tx, now, AuditDeliveryTry, d.Key(), fmt.Sprintf("attempt %d", d.Attempts))
	})
	if err != nil {
		return Delivery{}, false, err
	}
	return d, found, nil
}

// The result updates below match only the attempt that holds the claim.

// MarkAccepted records that the provider accepted the delivery.
func (s *Store) MarkAccepted(ctx context.Context, d Delivery, provider, providerRef string, now time.Time) error {
	return s.recordResult(ctx, d, now, "accepted by "+provider,
		`UPDATE deliveries SET status = 'accepted', provider = ?, provider_ref = ?, last_error = '', updated_at = ?
		WHERE id = ? AND status = 'pending' AND attempts = ?`,
		provider, providerRef, formatTime(now), d.ID, d.Attempts)
}

// ScheduleRetry records an uncertain outcome and makes the delivery due again
// at nextTry.
func (s *Store) ScheduleRetry(ctx context.Context, d Delivery, reason string, nextTry, now time.Time) error {
	return s.recordResult(ctx, d, now, "uncertain, retry scheduled: "+reason,
		`UPDATE deliveries SET next_try = ?, last_error = ?, updated_at = ?
		WHERE id = ? AND status = 'pending' AND attempts = ?`,
		formatTime(nextTry), reason, formatTime(now), d.ID, d.Attempts)
}

// MarkFailed records that the delivery used up its attempts.
func (s *Store) MarkFailed(ctx context.Context, d Delivery, reason string, now time.Time) error {
	return s.recordResult(ctx, d, now, "failed: "+reason,
		`UPDATE deliveries SET status = 'failed', last_error = ?, updated_at = ?
		WHERE id = ? AND status = 'pending' AND attempts = ?`,
		reason, formatTime(now), d.ID, d.Attempts)
}

// FreezePayload stores the case file of an export for the attempt that
// holds the claim. Only the first payload counts: a delivery that already
// has one, or that a later attempt owns, returns ErrNotPending.
func (s *Store) FreezePayload(ctx context.Context, d Delivery, payload []byte, now time.Time) error {
	if len(payload) == 0 {
		return fmt.Errorf("freeze payload of delivery %s: the payload is empty", d.Key())
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE deliveries SET payload = ?, updated_at = ?
			WHERE id = ? AND kind = 'export' AND status = 'pending' AND attempts = ? AND payload IS NULL`,
			payload, formatTime(now), d.ID, d.Attempts)
		if err != nil {
			return fmt.Errorf("store payload: %w", err)
		}
		if n, err := r.RowsAffected(); err != nil {
			return fmt.Errorf("store payload: %w", err)
		} else if n == 0 {
			return ErrNotPending
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("freeze payload of delivery %s attempt %d: %w", d.Key(), d.Attempts, err)
	}
	return nil
}

// ReleaseDelivery returns an interrupted claim. The attempt does not count,
// and the delivery is due again at now. The reason goes to the audit log
// only: last_error keeps the error of the last counted attempt, because
// ClaimJob reads it as an outcome of the page.
func (s *Store) ReleaseDelivery(ctx context.Context, d Delivery, reason string, now time.Time) error {
	return s.recordResult(ctx, d, now, "interrupted, attempt not counted: "+reason,
		`UPDATE deliveries SET attempts = attempts - 1, next_try = ?, updated_at = ?
		WHERE id = ? AND status = 'pending' AND attempts = ?`,
		formatTime(now), formatTime(now), d.ID, d.Attempts)
}

func (s *Store) recordResult(ctx context.Context, d Delivery, now time.Time, result, update string, args ...any) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, update, args...)
		if err != nil {
			return fmt.Errorf("update delivery: %w", err)
		}
		if n, err := r.RowsAffected(); err != nil {
			return fmt.Errorf("update delivery: %w", err)
		} else if n == 0 {
			return ErrNotPending
		}
		return appendAudit(ctx, tx, now, AuditDeliveryResult, d.Key(), result)
	})
	if err != nil {
		return fmt.Errorf("record result of delivery %s attempt %d: %w", d.Key(), d.Attempts, err)
	}
	return nil
}

// Deliveries returns all deliveries in queue order.
func (s *Store) Deliveries(ctx context.Context) ([]Delivery, error) {
	return s.queryDeliveries(ctx, s.db, `SELECT `+deliveryColumns+` FROM deliveries ORDER BY id`)
}

func (s *Store) queryDeliveries(ctx context.Context, q querier, query string, args ...any) ([]Delivery, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query deliveries: %w", err)
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		d, err := s.scanDelivery(rows)
		if err != nil {
			return nil, fmt.Errorf("scan delivery: %w", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query deliveries: %w", err)
	}
	return out, nil
}

// QueueTestPage adds a test page to the outbox and returns it. While a test
// page is pending, it returns that one instead, so a repeated request sends
// one email, not many.
func (s *Store) QueueTestPage(ctx context.Context, now time.Time) (Delivery, error) {
	var d Delivery
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		d, err = s.queueTestPage(ctx, tx, now)
		return err
	})
	if err != nil {
		return Delivery{}, err
	}
	return d, nil
}

func (s *Store) queueTestPage(ctx context.Context, tx *sql.Tx, now time.Time) (Delivery, error) {
	d, err := s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE kind = 'test' AND status = 'pending' ORDER BY id LIMIT 1`))
	if err == nil {
		return d, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Delivery{}, fmt.Errorf("find pending test page: %w", err)
	}
	r, err := tx.ExecContext(ctx, `
		INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom, observed_at, case_link,
			next_try, created_at, updated_at)
		VALUES (NULL, 1, 'test', ?, '', ?, ?, '', ?, ?, ?)`,
		s.opts.Destination, TestPageSymptom, formatTime(now), formatTime(now), formatTime(now), formatTime(now))
	if err != nil {
		return Delivery{}, fmt.Errorf("insert test page: %w", err)
	}
	id, err := r.LastInsertId()
	if err != nil {
		return Delivery{}, fmt.Errorf("insert test page: %w", err)
	}
	if d, err = s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries WHERE id = ?`, id)); err != nil {
		return Delivery{}, fmt.Errorf("read test page: %w", err)
	}
	return d, appendAudit(ctx, tx, now, AuditTestPageQueued, d.Key(), "pending")
}

// TestPage returns the test page with the given delivery ID. It reports
// false for an unknown ID and for a delivery of any other kind.
func (s *Store) TestPage(ctx context.Context, id int64) (Delivery, bool, error) {
	d, err := s.scanDelivery(s.db.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE id = ? AND kind = 'test'`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Delivery{}, false, nil
	}
	if err != nil {
		return Delivery{}, false, fmt.Errorf("read test page %d: %w", id, err)
	}
	return d, true, nil
}

// queuedDelivery is a delivery to add to the outbox.
type queuedDelivery struct {
	kind        DeliveryKind
	destination string
	severity    detect.Severity
	symptom     string
	observedAt  time.Time
}

// queueDelivery adds the incident's next update to the outbox and audits
// it. Pages and exports share one update sequence per incident.
func (s *Store) queueDelivery(ctx context.Context, tx *sql.Tx, inc Incident, q queuedDelivery, now time.Time) error {
	var next int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(update_no), 0) + 1 FROM deliveries WHERE incident_id = ?`,
		inc.ID).Scan(&next); err != nil {
		return fmt.Errorf("allocate update number: %w", err)
	}
	caseLink, err := url.JoinPath(s.opts.CaseLinkBase, inc.CaseID())
	if err != nil {
		return fmt.Errorf("build case link: %w", err)
	}
	d := Delivery{InstallationID: s.installationID, IncidentID: inc.ID, UpdateNo: next, Destination: q.destination}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom, observed_at, case_link,
			next_try, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.IncidentID, d.UpdateNo, q.kind, d.Destination, q.severity, q.symptom, formatTime(q.observedAt), caseLink,
		formatTime(now), formatTime(now), formatTime(now)); err != nil {
		return fmt.Errorf("insert delivery: %w", err)
	}
	action := AuditPageQueued
	if q.kind == KindExport {
		action = AuditExportQueued
	}
	return appendAudit(ctx, tx, now, action, d.Key(), "pending")
}
