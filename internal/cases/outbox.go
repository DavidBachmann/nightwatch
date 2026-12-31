package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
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
	// KindNotice tells the primary route which watches need a new test
	// page, sent to POST /v1/deliver. It belongs to no incident and holds
	// no case data. Its payload is the JSON list of the watch IDs. A
	// baseline notice has a BaselineNotice as its payload instead. A notice
	// about the evidence of one watch has a WatchNotice, and goes through
	// the watch's page approval.
	KindNotice DeliveryKind = "notice"
)

// TestPageSymptom is the fixed text of every test page.
const TestPageSymptom = "Nightwatch test page. No incident."

// CancelledHeldDelivery is the last error of a held page or case file whose
// watch was disconnected: no approval can release it any more. Health does
// not count it as a failed delivery.
const CancelledHeldDelivery = "cancelled: the watch was disconnected while this waited for a new test page"

// UnconfirmedDelivery starts the last error of a delivery that a channel's
// service answered with success, but without the configured receipt or ok
// value. The message may have arrived, so the outbox never sends it again.
const UnconfirmedDelivery = "the service answered, but the configured receipt or ok value was missing"

// MayHaveArrived reports whether d failed with UnconfirmedDelivery.
func (d Delivery) MayHaveArrived() bool {
	return d.Status == DeliveryFailed && strings.HasPrefix(d.LastError, UnconfirmedDelivery)
}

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
	// Route and RecipientVersion come from the notifier's receipt: the
	// route that sent the message and the version of its recipients. They
	// are empty without a receipt and for receipts that named neither.
	Route            string
	RecipientVersion string
	// ApprovedRoute and ApprovedVersion are the approval that a page or a
	// case file of a watch case carries: the one in force when the detector
	// queued it, or one that an operator released it under. It names them,
	// so the notifier sends it only to the approved recipients. A test page
	// keeps in ApprovedRoute the route that it asks for, or "" for the
	// primary route.
	ApprovedRoute   string
	ApprovedVersion string
	// Payload is the stored case file of an export, or the watch IDs of a
	// notice. It is nil until an attempt stores a case file, and for pages.
	// Only ClaimDelivery loads it.
	Payload []byte
	// ArchiveLink says that a page or a case file links to the archive: to
	// the file ArchiveHandle, or to the folder when that is empty. The first
	// attempt fixes both, and only ClaimDelivery loads them.
	ArchiveLink   bool
	ArchiveHandle string
	// TriageHold is the state of a first page under the triage hold, or ""
	// for a delivery that never entered it. TriageUntil is the deadline of
	// the hold. TriageReason, TriageDecidedAt and TriageEvidence record the
	// decision that ended it.
	TriageHold      TriageHold
	TriageUntil     time.Time
	TriageReason    string
	TriageDecidedAt time.Time
	TriageEvidence  []string
}

// Receipt is the notifier's acceptance of a delivery.
type Receipt struct {
	Provider         string
	ProviderRef      string
	Route            string
	RecipientVersion string
}

// CaseID returns the case ID of the delivery's incident, or "" for a test
// page or a notice.
func (d Delivery) CaseID() string {
	if d.Kind == KindTest || d.Kind == KindNotice {
		return ""
	}
	return CaseID(d.IncidentID)
}

// Key returns the logical delivery key, such as <installation>/NW-42/1/primary,
// or <installation>/test/17/primary for a test page and
// <installation>/notice/18/primary for a notice. It stays the same across
// retries and differs between installations.
func (d Delivery) Key() string {
	if d.Kind == KindTest || d.Kind == KindNotice {
		return fmt.Sprintf("%s/%s/%d/%s", d.InstallationID, d.Kind, d.ID, d.Destination)
	}
	return fmt.Sprintf("%s/%s/%d/%s", d.InstallationID, d.CaseID(), d.UpdateNo, d.Destination)
}

const deliveryColumns = `id, incident_id, update_no, kind, destination, status, severity, symptom, observed_at,
	case_link, attempts, next_try, last_error, provider, provider_ref, route, recipient_version, approved_route,
	approved_version, triage_hold, triage_until, triage_reason, triage_decided_at, triage_evidence`

func (s *Store) scanDelivery(row scanner) (Delivery, error) {
	var (
		d                                 Delivery
		incident                          sql.NullInt64
		kind, status, severity, hold      string
		observed, nextTry, until, decided string
		evidence                          string
	)
	if err := row.Scan(&d.ID, &incident, &d.UpdateNo, &kind, &d.Destination, &status, &severity, &d.Symptom,
		&observed, &d.CaseLink, &d.Attempts, &nextTry, &d.LastError, &d.Provider, &d.ProviderRef, &d.Route,
		&d.RecipientVersion, &d.ApprovedRoute, &d.ApprovedVersion, &hold, &until, &d.TriageReason, &decided,
		&evidence); err != nil {
		return Delivery{}, err
	}
	d.IncidentID = incident.Int64
	d.InstallationID = s.installationID
	d.Kind = DeliveryKind(kind)
	d.Status = DeliveryStatus(status)
	d.Severity = detect.Severity(severity)
	d.TriageHold = TriageHold(hold)
	var err error
	if d.ObservedAt, err = parseTime(observed); err != nil {
		return Delivery{}, err
	}
	if d.NextTry, err = parseTime(nextTry); err != nil {
		return Delivery{}, err
	}
	for _, f := range []struct {
		from string
		to   *time.Time
	}{{until, &d.TriageUntil}, {decided, &d.TriageDecidedAt}} {
		if f.from == "" {
			continue
		}
		if *f.to, err = parseTime(f.from); err != nil {
			return Delivery{}, err
		}
	}
	if err := json.Unmarshal([]byte(evidence), &d.TriageEvidence); err != nil {
		return Delivery{}, fmt.Errorf("decode the triage evidence of delivery %d: %w", d.ID, err)
	}
	return d, nil
}

// heldWatchSQL matches a watch, as w, that does not page: the notifier
// refused its approval, or it was enabled before the detector recorded
// recipient versions. A watch that was never enabled matches nothing. It is
// the SQL form of Watch.PageHold.
const heldWatchSQL = `(w.approval_refused <> '' OR (w.approved_version = '' AND w.enabled_at <> ''))`

// heldDeliverySQL matches a page or a case file of a watch case that the
// outbox holds: it carries no approval, or one that is not the watch's
// current approval of its kind, or one that the notifier refused. It stays
// pending and private until an operator releases it under the current
// approval. It also matches a notice about one watch that waits with the
// watch's pages; see heldWatchNoticeSQL. The query must select FROM
// deliveries without an alias.
const heldDeliverySQL = `((deliveries.kind IN ('page', 'export') AND EXISTS (SELECT 1 FROM incidents i
	JOIN watches w ON w.id = i.watch_id WHERE i.id = deliveries.incident_id AND (deliveries.approved_version = ''
		OR (deliveries.kind = 'page' AND (w.approval_refused <> '' OR deliveries.approved_version <> w.approved_version))
		OR (deliveries.kind = 'export' AND (w.files_refused <> '' OR deliveries.approved_version <> w.files_version)))))
	OR ` + heldWatchNoticeSQL + `)`

// earlierPageSQL matches a page whose case has an earlier page that can still
// go out. An earlier page that the outbox holds does not count, because a
// later page can carry a newer approval.
var earlierPageSQL = `(deliveries.kind = 'page' AND EXISTS (SELECT 1 FROM deliveries e
	WHERE e.incident_id = deliveries.incident_id AND e.update_no < deliveries.update_no AND e.kind = 'page' AND e.status = 'pending'
		AND e.triage_hold <> 'held' AND NOT ` + strings.ReplaceAll(heldDeliverySQL, "deliveries.", "e.") + `))`

var claimDeliverySQL = `SELECT ` + deliveryColumns + ` FROM deliveries
	WHERE status = 'pending' AND next_try <= ? AND triage_hold <> 'held' AND NOT ` + heldDeliverySQL + ` AND NOT ` + earlierPageSQL + `
	ORDER BY kind = 'export', next_try, id
	LIMIT 1`

// ClaimDelivery takes the oldest pending page that is due at now, or else the
// oldest due export. It counts the attempt and moves next_try to now plus
// lease, so the delivery becomes due again if this process dies before it
// records a result. It first releases every page whose triage deadline has
// passed. It skips held deliveries, and a page whose case has an earlier
// page that can still go out.
func (s *Store) ClaimDelivery(ctx context.Context, now time.Time, lease time.Duration) (Delivery, bool, error) {
	var (
		d     Delivery
		found bool
	)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.releaseDueHolds(ctx, tx, now); err != nil {
			return err
		}
		var err error
		// Pages go before exports: a person waits for a page, nobody waits
		// for a case file.
		d, err = s.scanDelivery(tx.QueryRowContext(ctx, claimDeliverySQL, formatTime(now)))
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("find due delivery: %w", err)
		}
		found = true
		if d.Kind == KindExport || d.Kind == KindNotice {
			if err := tx.QueryRowContext(ctx, `SELECT payload FROM deliveries WHERE id = ?`, d.ID).Scan(&d.Payload); err != nil {
				return fmt.Errorf("read the payload of delivery %s: %w", d.Key(), err)
			}
		}
		if err := s.fixArchiveLink(ctx, tx, &d); err != nil {
			return err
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

// MarkAccepted records that the provider accepted the delivery, with the
// notifier's receipt. When the delivery named an approval and the receipt
// names no recipient version, the audit says that the notifier did not
// check the approval, as an older notifier would not.
func (s *Store) MarkAccepted(ctx context.Context, d Delivery, r Receipt, now time.Time) error {
	result := "accepted by " + r.Provider
	if r.Route != "" && r.Route != r.Provider {
		result += " on route " + r.Route
	}
	if ApprovalUnchecked(d, r) {
		result += "; the receipt names no recipient version, so the notifier did not check the approval"
	}
	return s.recordResult(ctx, d, now, result,
		`UPDATE deliveries SET status = 'accepted', provider = ?, provider_ref = ?, route = ?, recipient_version = ?,
			last_error = '', updated_at = ?
		WHERE id = ? AND status = 'pending' AND attempts = ?`,
		r.Provider, r.ProviderRef, r.Route, r.RecipientVersion, formatTime(now), d.ID, d.Attempts)
}

// ExportRoute is the notifier route that emails every case file. A watch
// case's case file carries a case-file approval on this route.
const ExportRoute = "resend"

// NamesApproval reports whether d names an approval to the notifier: a page
// or a case file of a watch case, or a notice about one watch, that
// carries one.
func (d Delivery) NamesApproval() bool {
	return d.ApprovedVersion != "" && (d.Kind == KindPage || d.Kind == KindExport || d.Kind == KindNotice)
}

// ApprovalUnchecked reports whether d named an approval and the receipt r
// names no recipient version.
func ApprovalUnchecked(d Delivery, r Receipt) bool {
	return d.NamesApproval() && r.RecipientVersion == ""
}

// HoldDelivery records that the notifier refused a page or a case file of a
// watch case, or a notice about one watch, with code, which is
// WarningRecipientsChanged or WarningRouteNotConfigured: the approval that
// the delivery named no longer matches the route's recipients, and nothing
// was sent. The delivery stays pending and private, and the attempt does
// not count. The watch's approvals that hold the refused version get the
// refusal, and a refused page approval queues a notice. When the watch has
// a newer approval by now, a page or a case file joins its backlog. When
// the watch is disconnected, a page or a case file is cancelled. A notice
// waits until the evidence monitor sends it on under the watch's next
// approval, or cancels it after a disconnect.
func (s *Store) HoldDelivery(ctx context.Context, d Delivery, code string, now time.Time) error {
	if code != WarningRecipientsChanged && code != WarningRouteNotConfigured {
		return fmt.Errorf("hold delivery %s: unknown refusal %q", d.Key(), code)
	}
	if !d.NamesApproval() {
		return fmt.Errorf("hold delivery %s: the delivery names no approval", d.Key())
	}
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		r, err := tx.ExecContext(ctx, `UPDATE deliveries SET attempts = attempts - 1, next_try = ?, last_error = ?, updated_at = ?
			WHERE id = ? AND status = 'pending' AND attempts = ?`,
			formatTime(now), "the notifier refused the approved recipients: "+code, formatTime(now), d.ID, d.Attempts)
		if err != nil {
			return fmt.Errorf("update delivery: %w", err)
		}
		if n, err := r.RowsAffected(); err != nil {
			return fmt.Errorf("update delivery: %w", err)
		} else if n == 0 {
			return ErrNotPending
		}
		if err := s.freeArchiveLink(ctx, tx, d); err != nil {
			return err
		}
		// A notice about one watch names its watch itself.
		var watchID int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(i.watch_id, d.watch_id) FROM deliveries d
			LEFT JOIN incidents i ON i.id = d.incident_id WHERE d.id = ? AND COALESCE(i.watch_id, d.watch_id) IS NOT NULL`,
			d.ID).Scan(&watchID); err != nil {
			return fmt.Errorf("find the watch of %s: %w", d.Key(), err)
		}
		subject := d.CaseID()
		if subject == "" {
			subject = WatchID(watchID)
		}
		pageRefused, _, err := refuseVersion(ctx, tx, watchID, d.ApprovedRoute, d.ApprovedVersion, code,
			fmt.Sprintf("the notifier refused a %s of %s", d.Kind, subject), now)
		if err != nil {
			return err
		}
		waits := "it stays private until an operator releases it under a new approval of " + WatchID(watchID)
		if err := appendAudit(ctx, tx, now, AuditDeliveryResult, d.Key(), fmt.Sprintf(
			"held: the notifier refused the approved recipients with %s, attempt not counted; %s", code, waits)); err != nil {
			return err
		}
		if _, err := s.cancelHeldDeliveries(ctx, tx, watchID, now); err != nil {
			return err
		}
		if pageRefused {
			_, err = s.queueHoldNotice(ctx, tx, now)
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("hold delivery %s attempt %d: %w", d.Key(), d.Attempts, err)
	}
	return nil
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

// QueueTestPage adds a test page for the primary route to the outbox and
// returns it. While a test page is pending, it returns that one instead,
// so a repeated request sends one email, not many.
func (s *Store) QueueTestPage(ctx context.Context, now time.Time) (Delivery, error) {
	var d Delivery
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		d, err = s.queueTestPage(ctx, tx, "", now)
		return err
	})
	if err != nil {
		return Delivery{}, err
	}
	return d, nil
}

// queueTestPage queues a test page for route, or for the primary route when
// route is "". A pending test page for the same route stands in for a new
// one.
func (s *Store) queueTestPage(ctx context.Context, tx *sql.Tx, route string, now time.Time) (Delivery, error) {
	d, err := s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE kind = 'test' AND status = 'pending' AND approved_route = ? ORDER BY id LIMIT 1`, route))
	if err == nil {
		return d, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Delivery{}, fmt.Errorf("find pending test page: %w", err)
	}
	r, err := tx.ExecContext(ctx, `
		INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom, observed_at, case_link,
			next_try, created_at, updated_at, approved_route)
		VALUES (NULL, 1, 'test', ?, '', ?, ?, '', ?, ?, ?, ?)`,
		s.opts.Destination, TestPageSymptom, formatTime(now), formatTime(now), formatTime(now), formatTime(now), route)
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

// queuedDelivery is a delivery to add to the outbox. A page or a case file
// of a watch case carries the approval in force now, or none. A page with
// a triageUntil waits under the triage hold until then at the latest.
type queuedDelivery struct {
	kind            DeliveryKind
	destination     string
	severity        detect.Severity
	symptom         string
	observedAt      time.Time
	approvedRoute   string
	approvedVersion string
	triageUntil     time.Time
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
	hold, until := "", ""
	if !q.triageUntil.IsZero() {
		hold, until = string(TriageHeld), formatTime(q.triageUntil)
	}
	d := Delivery{InstallationID: s.installationID, IncidentID: inc.ID, UpdateNo: next, Kind: q.kind, Destination: q.destination}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom, observed_at, case_link,
			next_try, created_at, updated_at, approved_route, approved_version, triage_hold, triage_until)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		d.IncidentID, d.UpdateNo, q.kind, d.Destination, q.severity, q.symptom, formatTime(q.observedAt), caseLink,
		formatTime(now), formatTime(now), formatTime(now), q.approvedRoute, q.approvedVersion, hold, until); err != nil {
		return fmt.Errorf("insert delivery: %w", err)
	}
	action := AuditPageQueued
	if q.kind == KindExport {
		action = AuditExportQueued
	}
	if err := appendAudit(ctx, tx, now, action, d.Key(), "pending"); err != nil {
		return err
	}
	if hold == "" {
		return nil
	}
	return appendAudit(ctx, tx, now, AuditPageTriage, d.Key(), "held for triage until "+until)
}
