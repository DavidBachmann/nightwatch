package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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

// Delivery is one logical page in the outbox. Its message fields were fixed
// when it was queued.
type Delivery struct {
	ID             int64
	InstallationID string
	IncidentID     int64
	UpdateNo       int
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
}

// CaseID returns the case ID of the delivery's incident.
func (d Delivery) CaseID() string { return CaseID(d.IncidentID) }

// Key returns the logical delivery key, such as <installation>/NW-42/1/primary.
// It stays the same across retries and differs between installations.
func (d Delivery) Key() string {
	return fmt.Sprintf("%s/%s/%d/%s", d.InstallationID, d.CaseID(), d.UpdateNo, d.Destination)
}

const deliveryColumns = `id, incident_id, update_no, destination, status, severity, symptom, observed_at, case_link,
	attempts, next_try, last_error, provider, provider_ref`

func (s *Store) scanDelivery(row scanner) (Delivery, error) {
	var (
		d                 Delivery
		status, severity  string
		observed, nextTry string
	)
	if err := row.Scan(&d.ID, &d.IncidentID, &d.UpdateNo, &d.Destination, &status, &severity, &d.Symptom,
		&observed, &d.CaseLink, &d.Attempts, &nextTry, &d.LastError, &d.Provider, &d.ProviderRef); err != nil {
		return Delivery{}, err
	}
	d.InstallationID = s.installationID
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

// ClaimDelivery takes the oldest pending delivery that is due at now. It
// counts the attempt and moves next_try to now plus lease, so the delivery
// becomes due again if this process dies before it records a result.
func (s *Store) ClaimDelivery(ctx context.Context, now time.Time, lease time.Duration) (Delivery, bool, error) {
	var (
		d     Delivery
		found bool
	)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		d, err = s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries
			WHERE status = 'pending' AND next_try <= ?
			ORDER BY next_try, id
			LIMIT 1`, formatTime(now)))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("find due delivery: %w", err)
		}
		found = true
		d.Attempts++
		d.NextTry = now.Add(lease)
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET attempts = ?, next_try = ?, updated_at = ? WHERE id = ?`,
			d.Attempts, formatTime(d.NextTry), formatTime(now), d.ID); err != nil {
			return fmt.Errorf("claim delivery: %w", err)
		}
		return appendAudit(ctx, tx, now, auditDeliveryTry, d.Key(), fmt.Sprintf("attempt %d", d.Attempts))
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

// ReleaseDelivery returns an interrupted claim. The attempt does not count,
// and the delivery is due again at now.
func (s *Store) ReleaseDelivery(ctx context.Context, d Delivery, reason string, now time.Time) error {
	return s.recordResult(ctx, d, now, "interrupted, attempt not counted: "+reason,
		`UPDATE deliveries SET attempts = attempts - 1, next_try = ?, last_error = ?, updated_at = ?
		WHERE id = ? AND status = 'pending' AND attempts = ?`,
		formatTime(now), reason, formatTime(now), d.ID, d.Attempts)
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
		return appendAudit(ctx, tx, now, auditDeliveryResult, d.Key(), result)
	})
	if err != nil {
		return fmt.Errorf("record result of delivery %s attempt %d: %w", d.Key(), d.Attempts, err)
	}
	return nil
}

// Deliveries returns all deliveries in queue order.
func (s *Store) Deliveries(ctx context.Context) ([]Delivery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries ORDER BY id`)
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
