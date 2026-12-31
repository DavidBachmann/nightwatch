package cases

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// Errors of the watch actions.
var (
	ErrWatchNotFound     = errors.New("no such watch")
	ErrWatchDisconnected = errors.New("the watch is disconnected")
	// ErrNoTestPage refuses to enable a watch whose latest test page the
	// provider has not accepted on the current delivery route, or whose
	// receipt names no recipient version.
	ErrNoTestPage = errors.New("enabling needs an accepted test page on the delivery route")
)

// The reasons why a watch does not page, or why the outbox holds pages or
// case files of its cases.
const (
	// WarningRecipientsChanged: the notifier refused an approval, because
	// the recipients of its route changed after the test page.
	WarningRecipientsChanged = "recipients_changed"
	// WarningRouteNotConfigured: the notifier refused an approval, because
	// its route is no longer in the notifier config.
	WarningRouteNotConfigured = "route_not_configured"
	// WarningNoRecipientVersion: the watch has no approved recipient
	// version, because it was enabled before the detector recorded them.
	WarningNoRecipientVersion = "no_recipient_version"
	// WarningCaseFilesUnapproved: case files wait, and no email test page
	// approved their recipients for this watch.
	WarningCaseFilesUnapproved = "case_files_unapproved"
	// WarningCaseFilesRefused: case files wait, and the notifier refused
	// the watch's case-file approval.
	WarningCaseFilesRefused = "case_files_refused"
	// WarningHeldBacklog: pages or case files from before the watch's
	// current approval wait for an operator to release them.
	WarningHeldBacklog = "held_backlog"
)

// WatchExistsError means that a connected watch already matches requests
// that the new rule would match. Counts is "" when it holds the same rule,
// and else names the requests that it counts.
type WatchExistsError struct {
	ID     int64
	Counts string
}

func (e *WatchExistsError) Error() string { return WatchExistsText(WatchID(e.ID), e.Counts) }

// WatchExistsText is the text of a WatchExistsError.
func WatchExistsText(id, counts string) string {
	if counts != "" {
		return fmt.Sprintf("watch %s already counts %s for this operation and caller, and a request may match only one of them; "+
			"disconnect it first with nightwatch watch disconnect %s", id, counts, id)
	}
	return fmt.Sprintf(`watch %s already holds this rule; to change its question, run nightwatch watch question %s "TEXT"`, id, id)
}

// WatchMode is what a watch does when it matches.
type WatchMode string

const (
	// WatchObserveOnly records matches in a case and pages nobody.
	WatchObserveOnly WatchMode = "observe_only"
	// WatchEnabled records matches and pages once per case and approval.
	WatchEnabled WatchMode = "enabled"
	// WatchPaused evaluates nothing. Matches that arrive while a watch is
	// paused are never recorded.
	WatchPaused WatchMode = "paused"
)

// Watch is an exact-operation rule that an operator added. A zero time
// means the event has not happened.
type Watch struct {
	ID             int64
	Rule           detect.Watch
	MappingVersion int
	Mode           WatchMode
	// StartAfter is the highest observation ID when the watch was added or
	// last changed mode. The watch evaluates only later observations.
	StartAfter int64
	// PagesAfter is the highest observation ID when the watch was last
	// enabled. Only a later match may page.
	PagesAfter int64
	CreatedBy  string
	CreatedAt  time.Time
	// TestPageID is the latest test page sent for the watch, or 0.
	TestPageID int64
	// EnabledTestPageID is the accepted test page that allowed enabling,
	// or 0.
	EnabledTestPageID int64
	EnabledBy         string
	EnabledAt         time.Time
	// ApprovedRoute and ApprovedVersion are the notifier route and the
	// recipient version that the receipt of EnabledTestPageID named. Every
	// page of the watch names them. They are empty for a watch that was
	// enabled before the detector recorded recipient versions.
	ApprovedRoute   string
	ApprovedVersion string
	// ApprovalRefused is the code with which the notifier refused a page
	// under this approval, or "".
	ApprovalRefused string
	// FilesTestPageID, FilesVersion and FilesRefused are the case-file
	// approval: the accepted test page on route resend that approved the
	// recipients of the watch's case files, its recipient version and the
	// code of a refusal. Enabling with a test page on route resend sets them
	// too.
	FilesTestPageID int64
	FilesVersion    string
	FilesRefused    string
	// HeldSince is when the watch stopped paging because its approval was
	// refused or missing. It is zero while the watch can page.
	HeldSince time.Time
	// LastInScopeAt is the completion time of the latest observation from
	// the watch's app and environment, of any operation and outcome.
	LastInScopeAt time.Time
	// Words are the operator's words for the watch. They change neither
	// what it matches nor its approvals.
	Words          WatchWords
	DisconnectedBy string
	DisconnectedAt time.Time
	// OpenCase is the watch's active case, and Conflicts counts the
	// conflicting observations in its scope, by its credential when it has
	// one, that involve its operation. Only Watches sets them.
	// PendingPages and PendingCaseFiles count the pages and case files of
	// its cases that wait in the outbox, and HeldPages and HeldCaseFiles the
	// ones among them that the outbox holds. HeldNotices counts the held
	// evidence notices about the watch. TestPageRoute is the notifier route
	// that the receipt of the latest test page named. Watches and the watch
	// actions set them.
	OpenCase         *WatchCase
	Conflicts        int
	PendingPages     int
	PendingCaseFiles int
	HeldPages        int
	HeldCaseFiles    int
	HeldNotices      int
	TestPageRoute    string
}

// ReleaseKinds says which held deliveries a release sends on. Notices are
// the evidence notices about the watch, which go under the page approval.
type ReleaseKinds struct {
	Pages     bool
	CaseFiles bool
	Notices   bool
}

// PageReleaseRoute returns the route that a release sends the held pages
// through, or "" while the page approval is missing or refused.
func (w Watch) PageReleaseRoute() string {
	if w.PageHold() != "" || w.ApprovedVersion == "" {
		return ""
	}
	return w.ApprovedRoute
}

// CaseFileReleaseRoute returns the route that a release sends the held case
// files through, or "" while the case-file approval is missing or refused.
func (w Watch) CaseFileReleaseRoute() string {
	if w.FilesHold() != "" {
		return ""
	}
	return ExportRoute
}

// PageHold returns why the watch does not page, or "" when it can. A watch
// that was never enabled has no approval and no page to hold.
// heldWatchSQL is the same rule in SQL.
func (w Watch) PageHold() string {
	switch {
	case w.ApprovalRefused != "":
		return w.ApprovalRefused
	case w.ApprovedVersion == "" && !w.EnabledAt.IsZero():
		return WarningNoRecipientVersion
	}
	return ""
}

// FilesHold returns why the watch's case files cannot go by email, or ""
// when its case-file approval is current.
func (w Watch) FilesHold() string {
	switch {
	case w.FilesRefused != "":
		return WarningCaseFilesRefused
	case w.FilesVersion == "":
		return WarningCaseFilesUnapproved
	}
	return ""
}

// Holds reports whether the outbox holds d, a delivery of a case of w.
// heldDeliverySQL is the same rule in SQL.
func (w Watch) Holds(d Delivery) bool {
	if d.Status != DeliveryPending {
		return false
	}
	switch d.Kind {
	case KindPage:
		return d.ApprovedVersion == "" || w.ApprovalRefused != "" || d.ApprovedVersion != w.ApprovedVersion
	case KindExport:
		return d.ApprovedVersion == "" || w.FilesRefused != "" || d.ApprovedVersion != w.FilesVersion
	}
	return false
}

// DeliveryWarning returns the most pressing reason why the watch does not
// page or the outbox holds deliveries of its cases, or "". A page hold
// counts while the watch is enabled or has held deliveries. It reads the
// counts, so only a watch from Watches or a watch action has it.
func (w Watch) DeliveryWarning() string {
	held := w.HeldPages + w.HeldCaseFiles + w.HeldNotices
	if hold := w.PageHold(); hold != "" && (w.Mode == WatchEnabled && w.Connected() || held > 0) {
		return hold
	}
	if hold := w.FilesHold(); hold != "" && w.HeldCaseFiles > 0 {
		return hold
	}
	if held > 0 {
		return WarningHeldBacklog
	}
	return ""
}

// WatchID returns the watch's ID, such as W-3.
func (w Watch) WatchID() string { return WatchID(w.ID) }

// WatchID formats a watch number as a watch ID.
func WatchID(id int64) string { return fmt.Sprintf("W-%d", id) }

// Connected reports whether the watch is not disconnected.
func (w Watch) Connected() bool { return w.DisconnectedAt.IsZero() }

// WatchCase is one case of a watch. Matches excludes the matches that
// later conflicted, which Conflicted counts.
type WatchCase struct {
	ID         int64
	State      State
	Matches    int
	Conflicted int
}

const watchCaseColumns = `id, state, watch_matches - ` + laterConflictedSQL + `, ` + laterConflictedSQL

// CaseID returns the case ID.
func (c WatchCase) CaseID() string { return CaseID(c.ID) }

// WatchChange is the receipt of a watch action: the watch after the action
// and the data that stays.
type WatchChange struct {
	Watch    Watch
	Previous WatchMode
	// Changed is false when the watch was already in the asked state.
	Changed bool
	// Cases are the watch's cases, oldest first.
	Cases []WatchCase
	// PendingPages counts pages of the watch's cases that wait in the
	// outbox. A pause or a disconnect does not stop them.
	PendingPages int
	// LateMatches counts the matches stored before a mode change or a
	// disconnect that the evaluation had not read yet. The change recorded
	// them first, in the mode the watch had.
	LateMatches int
	// TestPage is the test page that allowed enabling, or that approved
	// case files. Only those actions set it.
	TestPage *Delivery
	// Released counts the held pages, case files and evidence notices that
	// a release sent on under the watch's current approvals.
	Released int
	// Cancelled counts the held pages and case files that a disconnect
	// cancelled, because no approval can release them any more.
	Cancelled int
	// Recovery is set when an enabling ends a time without paging.
	Recovery *Recovery
}

// Recovery describes the time without paging that an enabling ended.
type Recovery struct {
	// HeldSince is when the watch stopped paging.
	HeldSince time.Time
	// TestPages counts the test pages that operators sent for the watch
	// since then.
	TestPages int
	// BacklogChoice is what the operator chose for the held pages, case
	// files and evidence notices that the enabling could release, or ""
	// when none waited.
	BacklogChoice string
}

// The choices for a held backlog at an enabling.
const (
	BacklogReleased    = "release"
	BacklogKeptPrivate = "keep_private"
)

// Approval is what an operator approves when enabling a watch: the
// accepted test page and the route and recipient version that its receipt
// named.
type Approval struct {
	TestPageID       int64
	Route            string
	RecipientVersion string
}

const watchColumns = `id, source, service, environment, operation, credential_ref, mapping_version, mode, start_after,
	pages_after, created_by, created_at, test_page_id, enabled_test_page_id, enabled_by, enabled_at, last_in_scope_at,
	disconnected_by, disconnected_at, approved_route, approved_version, approval_refused, files_test_page_id,
	files_version, files_refused, held_since, outcome, trigger_count, trigger_minutes, ` + watchWordsColumns

func scanWatch(row scanner) (Watch, error) {
	var (
		w                                                        Watch
		mode, created, enabled, inScope, disconnected, heldSince string
		testPage, enabledTestPage, filesTestPage                 sql.NullInt64
		asked, outcome                                           string
		count, minutes                                           int
	)
	if err := row.Scan(&w.ID, &w.Rule.Source, &w.Rule.Service, &w.Rule.Environment, &w.Rule.Operation,
		&w.Rule.CredentialRef, &w.MappingVersion, &mode, &w.StartAfter, &w.PagesAfter, &w.CreatedBy, &created, &testPage,
		&enabledTestPage, &w.EnabledBy, &enabled, &inScope, &w.DisconnectedBy, &disconnected, &w.ApprovedRoute,
		&w.ApprovedVersion, &w.ApprovalRefused, &filesTestPage, &w.FilesVersion, &w.FilesRefused, &heldSince,
		&outcome, &count, &minutes, &w.Words.Name, &w.Words.Question, &w.Words.Route, &w.Words.UpdatedBy, &asked); err != nil {
		return Watch{}, err
	}
	var err error
	if w.Rule.Trigger, err = requestset.NewTrigger(outcome, &count, requestset.Minutes(minutes)); err != nil {
		return Watch{}, fmt.Errorf("stored rule of %s: %w", w.WatchID(), err)
	}
	w.Mode = WatchMode(mode)
	w.TestPageID, w.EnabledTestPageID, w.FilesTestPageID = testPage.Int64, enabledTestPage.Int64, filesTestPage.Int64
	for _, f := range []struct {
		from string
		to   *time.Time
	}{
		{created, &w.CreatedAt},
		{enabled, &w.EnabledAt},
		{inScope, &w.LastInScopeAt},
		{disconnected, &w.DisconnectedAt},
		{heldSince, &w.HeldSince},
		{asked, &w.Words.UpdatedAt},
	} {
		if f.from == "" {
			continue
		}
		t, err := parseTime(f.from)
		if err != nil {
			return Watch{}, err
		}
		*f.to = t
	}
	return w, nil
}

func watchByID(ctx context.Context, q querier, id int64) (Watch, error) {
	w, err := scanWatch(q.QueryRowContext(ctx, `SELECT `+watchColumns+` FROM watches WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Watch{}, ErrWatchNotFound
	}
	if err != nil {
		return Watch{}, fmt.Errorf("load watch %s: %w", WatchID(id), err)
	}
	return w, nil
}

// Watch returns the watch with the given number.
func (s *Store) Watch(ctx context.Context, id int64) (Watch, error) {
	return watchByID(ctx, s.db, id)
}

// watchConflictsSQL counts the conflicts of a watch. It names its index,
// because SQLite prefers the one of the watch's app, which holds every
// observation of that app. The first migration creates both.
const watchConflictsSQL = `SELECT COUNT(*) FROM observations o INDEXED BY observations_conflicted
	WHERE o.conflict = 1 AND o.id > ? AND o.source = ? AND o.service = ? AND o.environment = ?
		AND (? = '' OR o.credential_ref = ?)
		AND (o.operation = ? OR EXISTS (SELECT 1 FROM observation_conflicts c
			WHERE c.feed = o.feed AND c.key = o.key AND c.operation = ?))`

// Watches returns every watch in ID order, each with its open case and its
// conflicts.
func (s *Store) Watches(ctx context.Context) ([]Watch, error) {
	out, err := s.WatchesWithDeliveries(ctx)
	if err != nil {
		return nil, err
	}
	for i := range out {
		w := &out[i]
		var c WatchCase
		err := s.db.QueryRowContext(ctx, `SELECT `+watchCaseColumns+` FROM incidents
			WHERE watch_id = ? AND state <> 'resolved'`, w.ID).Scan(&c.ID, &c.State, &c.Matches, &c.Conflicted)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return nil, fmt.Errorf("find the open case of %s: %w", w.WatchID(), err)
		default:
			w.OpenCase = &c
		}
		// A conflict involves the operation when either copy has it, so
		// both arrival orders count the same. The log keeps no credential
		// of the other copy, so a credential rule filters on the stored one.
		if err := s.db.QueryRowContext(ctx, watchConflictsSQL,
			w.StartAfter, w.Rule.Source, w.Rule.Service, w.Rule.Environment, w.Rule.CredentialRef, w.Rule.CredentialRef,
			w.Rule.Operation, w.Rule.Operation,
		).Scan(&w.Conflicts); err != nil {
			return nil, fmt.Errorf("count the conflicts of %s: %w", w.WatchID(), err)
		}
	}
	return out, nil
}

// WatchesWithDeliveries is Watches without the open case and the conflicts,
// whose count reads the observations.
func (s *Store) WatchesWithDeliveries(ctx context.Context) ([]Watch, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+watchColumns+` FROM watches ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query watches: %w", err)
	}
	var out []Watch
	for rows.Next() {
		w, err := scanWatch(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan watch: %w", err)
		}
		out = append(out, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query watches: %w", err)
	}
	for i := range out {
		if err := countWatchDeliveries(ctx, s.db, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// countWatchDeliveries sets the counts of the pages and case files of the
// watch's cases that wait in the outbox, and of the held ones among them,
// and the count of the held evidence notices about the watch. It also
// reads the route of the watch's latest test page.
func countWatchDeliveries(ctx context.Context, q querier, w *Watch) error {
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE kind = 'page'), COUNT(*) FILTER (WHERE kind = 'export'),
			COUNT(*) FILTER (WHERE kind = 'page' AND `+heldDeliverySQL+`),
			COUNT(*) FILTER (WHERE kind = 'export' AND `+heldDeliverySQL+`),
			COALESCE((SELECT route FROM deliveries WHERE id = ?), '')
		FROM deliveries WHERE status = 'pending' AND incident_id IN (SELECT id FROM incidents WHERE watch_id = ?)`,
		w.TestPageID, w.ID).Scan(&w.PendingPages, &w.PendingCaseFiles, &w.HeldPages, &w.HeldCaseFiles, &w.TestPageRoute); err != nil {
		return fmt.Errorf("count the pending deliveries of %s: %w", w.WatchID(), err)
	}
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM deliveries WHERE status = 'pending' AND kind = 'notice'
		AND watch_id = ? AND `+heldDeliverySQL, w.ID).Scan(&w.HeldNotices); err != nil {
		return fmt.Errorf("count the held notices of %s: %w", w.WatchID(), err)
	}
	return nil
}

// refuseVersion records that the notifier refused version on route, for
// the approvals of watch id that hold it: the page approval, and on route
// resend the case-file approval. A refused page approval also starts the
// time without paging. It audits each new refusal with what, and reports
// which approvals got a new refusal.
func refuseVersion(ctx context.Context, tx *sql.Tx, id int64, route, version, code, what string, now time.Time) (page, files bool, err error) {
	if version == "" {
		return false, false, nil
	}
	r, err := tx.ExecContext(ctx, `UPDATE watches SET approval_refused = ?, updated_at = ?,
			held_since = CASE WHEN held_since = '' THEN ? ELSE held_since END
		WHERE id = ? AND approved_route = ? AND approved_version = ? AND approval_refused = ''`,
		code, formatTime(now), formatTime(now), id, route, version)
	if err != nil {
		return false, false, fmt.Errorf("record the refusal on %s: %w", WatchID(id), err)
	}
	n, err := r.RowsAffected()
	if err != nil {
		return false, false, fmt.Errorf("record the refusal on %s: %w", WatchID(id), err)
	}
	if page = n == 1; page {
		if err := appendAudit(ctx, tx, now, AuditWatchApprovalRefused, WatchID(id),
			fmt.Sprintf("%s: the page approval on route %s is refused with %s", what, route, code)); err != nil {
			return false, false, err
		}
	}
	if route != ExportRoute {
		return page, false, nil
	}
	if r, err = tx.ExecContext(ctx, `UPDATE watches SET files_refused = ?, updated_at = ?
		WHERE id = ? AND files_version = ? AND files_refused = ''`, code, formatTime(now), id, version); err != nil {
		return false, false, fmt.Errorf("record the refusal on %s: %w", WatchID(id), err)
	}
	if n, err = r.RowsAffected(); err != nil {
		return false, false, fmt.Errorf("record the refusal on %s: %w", WatchID(id), err)
	}
	if files = n == 1; files {
		if err := appendAudit(ctx, tx, now, AuditWatchApprovalRefused, WatchID(id),
			fmt.Sprintf("%s: the case-file approval is refused with %s", what, code)); err != nil {
			return false, false, err
		}
	}
	return page, files, nil
}

// cancelHeldDeliveries cancels the held pages and case files of a
// disconnected watch, or of every disconnected watch when watchID is 0. No
// approval can release them any more. It returns how many it cancelled.
func (s *Store) cancelHeldDeliveries(ctx context.Context, tx *sql.Tx, watchID int64, now time.Time) (int, error) {
	held, err := s.queryDeliveries(ctx, tx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE status = 'pending' AND `+heldDeliverySQL+` AND incident_id IN (SELECT i.id FROM incidents i
			JOIN watches w ON w.id = i.watch_id WHERE w.disconnected_at <> '' AND (? = 0 OR w.id = ?))
		ORDER BY id`, watchID, watchID)
	if err != nil {
		return 0, err
	}
	for _, d := range held {
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET status = 'failed', last_error = ?, updated_at = ?
			WHERE id = ? AND status = 'pending'`, CancelledHeldDelivery, formatTime(now), d.ID); err != nil {
			return 0, fmt.Errorf("cancel delivery %s: %w", d.Key(), err)
		}
		if err := appendAudit(ctx, tx, now, AuditDeliveryResult, d.Key(), CancelledHeldDelivery); err != nil {
			return 0, err
		}
	}
	return len(held), nil
}

// noticeShown bounds the watch IDs that a notice lists. The notifier counts
// the rest.
const noticeShown = 20

// queueHoldNotice queues one notice when a watch newly needs a new test
// page: a connected watch whose approval is missing or refused, while it is
// enabled or has pending deliveries. The notice names every such watch.
// Each watch remembers the hold that the latest notice named, so a hold
// gets one notice, not one per evaluation. It returns the notice when it
// queued one.
func (s *Store) queueHoldNotice(ctx context.Context, tx *sql.Tx, now time.Time) (*Delivery, error) {
	rows, err := tx.QueryContext(ctx, `SELECT w.id, w.approval_refused, w.approved_version, w.hold_noticed FROM watches w
		WHERE w.disconnected_at = '' AND `+heldWatchSQL+`
			AND (w.mode = 'enabled' OR EXISTS (SELECT 1 FROM deliveries d JOIN incidents i ON i.id = d.incident_id
				WHERE i.watch_id = w.id AND d.status = 'pending' AND d.kind IN ('page', 'export')))
		ORDER BY w.id`)
	if err != nil {
		return nil, fmt.Errorf("find held watches: %w", err)
	}
	type held struct {
		id   int64
		hold string
	}
	var (
		watches []held
		changed bool
	)
	for rows.Next() {
		var (
			w                         held
			refused, version, noticed string
		)
		if err := rows.Scan(&w.id, &refused, &version, &noticed); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan held watch: %w", err)
		}
		code := refused
		if code == "" {
			code = WarningNoRecipientVersion
		}
		w.hold = code + ":" + version
		changed = changed || w.hold != noticed
		watches = append(watches, w)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("find held watches: %w", err)
	}
	if !changed {
		return nil, nil
	}
	ids := make([]string, len(watches))
	for i, w := range watches {
		ids[i] = WatchID(w.id)
		if _, err := tx.ExecContext(ctx, `UPDATE watches SET hold_noticed = ? WHERE id = ?`, w.hold, w.id); err != nil {
			return nil, fmt.Errorf("record the notice of %s: %w", ids[i], err)
		}
	}
	payload, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	shown := strings.Join(ids[:min(len(ids), noticeShown)], ", ")
	if more := len(ids) - noticeShown; more > 0 {
		shown += fmt.Sprintf(" and %d more", more)
	}
	symptom := fmt.Sprintf("Notice: %d watches need a new test page: %s.", len(ids), shown)
	if len(ids) == 1 {
		symptom = "Notice: 1 watch needs a new test page: " + shown + "."
	}
	r, err := tx.ExecContext(ctx, `
		INSERT INTO deliveries (incident_id, update_no, kind, destination, severity, symptom, observed_at, case_link,
			next_try, created_at, updated_at, payload)
		VALUES (NULL, 1, 'notice', ?, '', ?, ?, '', ?, ?, ?, ?)`,
		s.opts.Destination, symptom, formatTime(now), formatTime(now), formatTime(now), formatTime(now), payload)
	if err != nil {
		return nil, fmt.Errorf("insert notice: %w", err)
	}
	id, err := r.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("insert notice: %w", err)
	}
	d, err := s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries WHERE id = ?`, id))
	if err != nil {
		return nil, fmt.Errorf("read notice: %w", err)
	}
	return &d, appendAudit(ctx, tx, now, AuditNoticeQueued, d.Key(), "pending: "+shown)
}

// HoldReview is what ReviewHolds did.
type HoldReview struct {
	// Cancelled counts the held deliveries of disconnected watches that it
	// cancelled.
	Cancelled int
	// Notice is the notice that it queued, or nil.
	Notice *Delivery
}

// ReviewHolds cancels the held deliveries of disconnected watches, starts
// the time without paging of a watch from before recipient versions, and
// queues a notice when a watch newly needs a new test page. The detector runs it
// at start, which covers watches from before recipient versions, and after
// each approval check.
func (s *Store) ReviewHolds(ctx context.Context, now time.Time) (HoldReview, error) {
	var r HoldReview
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if r.Cancelled, err = s.cancelHeldDeliveries(ctx, tx, 0, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE watches AS w SET held_since = ?
			WHERE w.held_since = '' AND w.disconnected_at = '' AND `+heldWatchSQL, formatTime(now)); err != nil {
			return fmt.Errorf("start the time without paging: %w", err)
		}
		r.Notice, err = s.queueHoldNotice(ctx, tx, now)
		return err
	})
	if err != nil {
		return HoldReview{}, fmt.Errorf("review held watches: %w", err)
	}
	return r, nil
}

// RefuseApproval records that the notifier's check refused version on route
// with code, before any delivery tried it. The page approval and the
// case-file approval of the watch that hold the version get the refusal;
// an approval that differs by now, or has a refusal already, stays as it
// is. It reports whether it recorded a refusal. A refused page approval
// queues a notice.
func (s *Store) RefuseApproval(ctx context.Context, id int64, route, version, code string, now time.Time) (bool, error) {
	if code != WarningRecipientsChanged && code != WarningRouteNotConfigured {
		return false, fmt.Errorf("refuse the approval of %s: unknown refusal %q", WatchID(id), code)
	}
	var recorded bool
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		page, files, err := refuseVersion(ctx, tx, id, route, version, code, "the notifier's check", now)
		if err != nil {
			return err
		}
		recorded = page || files
		if page {
			_, err = s.queueHoldNotice(ctx, tx, now)
		}
		return err
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}

// AddWatch stores an explicit watch in observe-only mode. The watch starts
// after the latest stored observation, so observations from before it
// never match it.
func (s *Store) AddWatch(ctx context.Context, rule detect.Watch, mappingVersion int, actor string, now time.Time) (Watch, error) {
	return s.AddWatchWithWords(ctx, rule, mappingVersion, WatchWords{}, actor, now)
}

// AddWatchWithWords is AddWatch with the operator's words for the watch.
func (s *Store) AddWatchWithWords(ctx context.Context, rule detect.Watch, mappingVersion int, words WatchWords, actor string,
	now time.Time) (Watch, error) {
	if err := errors.Join(words.check(), rule.Check()); err != nil {
		return Watch{}, err
	}
	var w Watch
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		existing, err := overlappingWatch(ctx, tx, rule)
		if err != nil {
			return err
		}
		if existing != nil {
			return existing
		}
		var id int64
		outcome, _, _ := rule.Fields()
		if err := tx.QueryRowContext(ctx, `
			INSERT INTO watches (source, service, environment, operation, credential_ref, outcome, trigger_count, trigger_minutes,
				mapping_version, mode, start_after, created_by, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'observe_only', (SELECT COALESCE(MAX(id), 0) FROM observations), ?, ?, ?)
			RETURNING id`,
			rule.Source, rule.Service, rule.Environment, rule.Operation, rule.CredentialRef,
			outcome, max(rule.Count, 1), int(rule.Within), mappingVersion, actor, formatTime(now), formatTime(now)).Scan(&id); err != nil {
			return fmt.Errorf("insert watch: %w", err)
		}
		if err := saveWatchWords(ctx, tx, id, words, actor, now); err != nil {
			return err
		}
		if w, err = watchByID(ctx, tx, id); err != nil {
			return err
		}
		counts := ""
		if rule.Trigger != (requestset.Trigger{}) {
			counts = ", " + rule.Reach()
		}
		return appendAuditAs(ctx, tx, now, actor, AuditWatchAdded, w.WatchID(),
			fmt.Sprintf("%s in observe_only mode, %s%s, mapping version %d", rule.Operation, callerText(rule), counts, mappingVersion))
	})
	if err != nil {
		return Watch{}, err
	}
	return w, nil
}

// overlappingWatch returns the connected watch that can match a request that
// rule matches too, or nil. Two rules for the same operation and caller are
// apart only when their outcomes are.
func overlappingWatch(ctx context.Context, q querier, rule detect.Watch) (*WatchExistsError, error) {
	outcome, _, _ := rule.Fields()
	w, err := scanWatch(q.QueryRowContext(ctx, `SELECT `+watchColumns+` FROM watches
		WHERE source = ? AND service = ? AND environment = ? AND operation = ? AND credential_ref = ? AND disconnected_at = ''
			AND (outcome = ? OR 'any' IN (outcome, ?)) ORDER BY id LIMIT 1`,
		rule.Source, rule.Service, rule.Environment, rule.Operation, rule.CredentialRef, outcome, outcome))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("find an equal watch: %w", err)
	case w.Rule == rule:
		return &WatchExistsError{ID: w.ID}, nil
	}
	return &WatchExistsError{ID: w.ID, Counts: w.Rule.Noun(2)}, nil
}

// matchSQL is Watch.Matches in SQL, for the observations that may match a
// watch: live ones on an approved route without a conflict.
func matchSQL(r detect.Watch) (string, []any) {
	outcomes := []string{r.Filter()}
	if r.Outcome == requestset.Any {
		outcomes = requestset.Outcomes
	}
	cond := `source = ? AND service = ? AND environment = ? AND operation = ? AND outcome IN ('` + strings.Join(outcomes, "', '") + `')
		AND conflict = 0 AND history_id IS NULL AND unapproved = 0`
	args := []any{r.Source, r.Service, r.Environment, r.Operation}
	if !r.RouteOnly() {
		cond, args = cond+` AND credential_ref = ?`, append(args, r.CredentialRef)
	}
	return cond, args
}

// matchAnyCallerSQL is matchSQL for the rule without its credential.
func matchAnyCallerSQL(r detect.Watch) (string, []any) {
	r.CredentialRef = ""
	return matchSQL(r)
}

// callerText names who a rule matches, without the credential ref.
func callerText(r detect.Watch) string {
	if r.RouteOnly() {
		return "any caller"
	}
	return "one credential"
}

// QueueWatchTestPage queues a test page through the outbox, as
// QueueTestPage does, and records it as the watch's latest test page.
// route names the notifier route to test, or "" for the route in the
// watch's words, and without one for the primary route. A test page on
// ExportRoute can approve the watch's case files.
func (s *Store) QueueWatchTestPage(ctx context.Context, id int64, route, actor string, now time.Time) (Watch, Delivery, error) {
	var (
		w Watch
		d Delivery
	)
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		if w, err = watchByID(ctx, tx, id); err != nil {
			return err
		}
		if !w.Connected() {
			return ErrWatchDisconnected
		}
		route := cmp.Or(route, w.Words.Route)
		if d, err = s.queueTestPage(ctx, tx, route, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE watches SET test_page_id = ?, updated_at = ? WHERE id = ?`,
			d.ID, formatTime(now), id); err != nil {
			return fmt.Errorf("record the test page of %s: %w", w.WatchID(), err)
		}
		w.TestPageID = d.ID
		notifierRoute := route
		if notifierRoute == "" {
			notifierRoute = "the primary route"
		}
		return appendAuditAs(ctx, tx, now, actor, AuditWatchTestPage, w.WatchID(),
			fmt.Sprintf("test page %d on route %s, notifier route %s", d.ID, d.Destination, notifierRoute))
	})
	if err != nil {
		return Watch{}, Delivery{}, err
	}
	return w, d, nil
}

// SetWatchMode moves a connected watch to observe-only or paused. A change
// first records the matches stored before it in the mode the watch had, as
// a caught-up evaluation would, and the new mode applies only to later
// observations. A paused watch records nothing, so resuming never records
// what arrived during the pause. EnableWatch enables a watch.
func (s *Store) SetWatchMode(ctx context.Context, id int64, mode WatchMode, actor string, now time.Time) (WatchChange, error) {
	switch mode {
	case WatchObserveOnly, WatchPaused:
	case WatchEnabled:
		return WatchChange{}, errors.New("enable a watch with EnableWatch, after the notifier confirmed its approval")
	default:
		return WatchChange{}, fmt.Errorf("unknown watch mode %q", mode)
	}
	return s.changeWatchMode(ctx, id, mode, Approval{}, false, actor, now)
}

// WatchApproval returns what enabling the watch would approve: its latest
// test page, when the provider accepted it on the current delivery route
// and its receipt names a recipient version. The detector asks the notifier
// whether that version is still current, and then calls EnableWatch.
func (s *Store) WatchApproval(ctx context.Context, id int64) (Approval, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Approval{}, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()
	w, err := watchByID(ctx, tx, id)
	if err != nil {
		return Approval{}, err
	}
	if !w.Connected() {
		return Approval{}, ErrWatchDisconnected
	}
	tp, err := s.acceptedTestPage(ctx, tx, w)
	if err != nil {
		return Approval{}, err
	}
	return Approval{TestPageID: tp.ID, Route: tp.Route, RecipientVersion: tp.RecipientVersion}, nil
}

// EnableWatch enables a connected watch with a, the approval from
// WatchApproval that the notifier confirmed. Only a match stored after the
// change to enabled may page. Enabling an enabled watch again replaces its
// approval. An approval on ExportRoute also approves the watch's case
// files. Pages, case files and evidence notices from before the approval
// stay private, unless release is true: then the held pages and notices go
// out under it, and the held case files too when it approved them. When
// the approval changes the route or the recipients and the watch is
// degraded, the evidence monitor queues one current notice under it.
// EnableWatch refuses when the watch's latest test page is no longer the
// one in a.
func (s *Store) EnableWatch(ctx context.Context, id int64, a Approval, release bool, actor string, now time.Time) (WatchChange, error) {
	return s.changeWatchMode(ctx, id, WatchEnabled, a, release, actor, now)
}

// CaseFilesApproval returns what approving the watch's case files would
// approve: its latest test page, when it went to ExportRoute and the
// provider accepted it with a recipient version. The detector asks the notifier
// whether that version is still current, and then calls ApproveCaseFiles.
func (s *Store) CaseFilesApproval(ctx context.Context, id int64) (Approval, error) {
	a, err := s.WatchApproval(ctx, id)
	if err != nil {
		return Approval{}, err
	}
	if a.Route != ExportRoute {
		return Approval{}, fmt.Errorf("%w: test page %d went to route %s; case files need a test page on route %s",
			ErrNoTestPage, a.TestPageID, a.Route, ExportRoute)
	}
	return a, nil
}

// ApproveCaseFiles records a, the approval from CaseFilesApproval that the
// notifier confirmed, as the watch's case-file approval, in any mode. Case
// files from before it stay private, unless release is true. Held pages
// stay private either way, and the watch's paging does not change.
func (s *Store) ApproveCaseFiles(ctx context.Context, id int64, a Approval, release bool, actor string, now time.Time) (WatchChange, error) {
	var c WatchChange
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		w, err := watchByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if !w.Connected() {
			return ErrWatchDisconnected
		}
		c.Previous = w.Mode
		tp, err := s.confirmedTestPage(ctx, tx, w, a)
		if err != nil {
			return err
		}
		if tp.Route != ExportRoute {
			return fmt.Errorf("%w: test page %d went to route %s; case files need a test page on route %s",
				ErrNoTestPage, tp.ID, tp.Route, ExportRoute)
		}
		c.TestPage = &tp
		if w.FilesTestPageID != tp.ID || w.FilesVersion != tp.RecipientVersion || w.FilesRefused != "" {
			c.Changed = true
			if _, err := tx.ExecContext(ctx, `UPDATE watches SET files_test_page_id = ?, files_version = ?, files_refused = '',
				updated_at = ? WHERE id = ?`, tp.ID, tp.RecipientVersion, formatTime(now), id); err != nil {
				return fmt.Errorf("approve the case files of %s: %w", w.WatchID(), err)
			}
			if err := appendAuditAs(ctx, tx, now, actor, AuditWatchCaseFiles, w.WatchID(),
				fmt.Sprintf("case files approved with test page %d accepted by %s on route %s", tp.ID, tp.Provider, tp.Route)); err != nil {
				return err
			}
		}
		if release {
			if c.Released, err = s.releaseHeld(ctx, tx, id, ReleaseKinds{CaseFiles: true}, actor, now); err != nil {
				return err
			}
			c.Changed = c.Changed || c.Released > 0
		}
		return s.fillWatchChange(ctx, tx, id, &c)
	})
	if err != nil {
		return WatchChange{}, err
	}
	return c, nil
}

// enabledKinds returns what an enabling with test page tp may release: the
// held pages and evidence notices, and the held case files when tp
// approved them too.
func enabledKinds(tp Delivery) ReleaseKinds {
	return ReleaseKinds{Pages: true, CaseFiles: tp.Route == ExportRoute, Notices: true}
}

// ReleaseHeld sends the watch's held deliveries of the asked kinds on under
// its current approvals: a page or an evidence notice under the page
// approval, a case file under the case-file approval. A delivery whose
// approval is missing or refused stays held. It does not check with the
// notifier, which refuses a stale approval anyway.
func (s *Store) ReleaseHeld(ctx context.Context, id int64, kinds ReleaseKinds, actor string, now time.Time) (WatchChange, error) {
	if !kinds.Pages && !kinds.CaseFiles && !kinds.Notices {
		return WatchChange{}, errors.New("a release needs pages, case files, notices or a mix of them")
	}
	var c WatchChange
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		w, err := watchByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if !w.Connected() {
			return ErrWatchDisconnected
		}
		c.Previous = w.Mode
		if c.Released, err = s.releaseHeld(ctx, tx, id, kinds, actor, now); err != nil {
			return err
		}
		c.Changed = c.Released > 0
		return s.fillWatchChange(ctx, tx, id, &c)
	})
	if err != nil {
		return WatchChange{}, err
	}
	return c, nil
}

// releaseHeld gives the held deliveries of the asked kinds of the watch's
// cases, and its held evidence notices, its current, unrefused approval of
// their kind, and audits each. It returns how many it released.
func (s *Store) releaseHeld(ctx context.Context, tx *sql.Tx, id int64, kinds ReleaseKinds, actor string, now time.Time) (int, error) {
	w, err := watchByID(ctx, tx, id)
	if err != nil {
		return 0, err
	}
	held, err := s.queryDeliveries(ctx, tx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE status = 'pending' AND `+heldDeliverySQL+`
			AND (incident_id IN (SELECT id FROM incidents WHERE watch_id = ?) OR watch_id = ?)
		ORDER BY id`, id, id)
	if err != nil {
		return 0, err
	}
	released := 0
	for _, d := range held {
		var route, version string
		switch {
		case d.Kind == KindPage && kinds.Pages, d.Kind == KindNotice && kinds.Notices:
			route, version = w.PageReleaseRoute(), w.ApprovedVersion
		case d.Kind == KindExport && kinds.CaseFiles:
			route, version = w.CaseFileReleaseRoute(), w.FilesVersion
		}
		if route == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET approved_route = ?, approved_version = ?, next_try = ?,
			updated_at = ? WHERE id = ? AND status = 'pending'`, route, version, formatTime(now), formatTime(now), d.ID); err != nil {
			return 0, fmt.Errorf("release delivery %s: %w", d.Key(), err)
		}
		if err := appendAuditAs(ctx, tx, now, actor, AuditDeliveryReleased, d.Key(),
			fmt.Sprintf("released under the current approval of %s on route %s", WatchID(id), route)); err != nil {
			return 0, err
		}
		released++
	}
	return released, nil
}

// confirmedTestPage returns the watch's latest accepted test page when it
// is still the one in a, which the notifier confirmed.
func (s *Store) confirmedTestPage(ctx context.Context, tx *sql.Tx, w Watch, a Approval) (Delivery, error) {
	tp, err := s.acceptedTestPage(ctx, tx, w)
	if err != nil {
		return Delivery{}, err
	}
	if tp.ID != a.TestPageID || tp.Route != a.Route || tp.RecipientVersion != a.RecipientVersion {
		return Delivery{}, fmt.Errorf("%w: test page %d replaced test page %d while the notifier checked it; try again",
			ErrNoTestPage, tp.ID, a.TestPageID)
	}
	return tp, nil
}

// changeWatchMode moves the watch to mode. For WatchEnabled, approved is
// the approval to record, and release sends held deliveries on under it.
func (s *Store) changeWatchMode(ctx context.Context, id int64, mode WatchMode, approved Approval, release bool, actor string, now time.Time) (WatchChange, error) {
	var c WatchChange
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		w, err := watchByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if !w.Connected() {
			return ErrWatchDisconnected
		}
		c.Previous = w.Mode
		var tp Delivery
		if mode == WatchEnabled {
			if tp, err = s.confirmedTestPage(ctx, tx, w, approved); err != nil {
				return err
			}
		}
		renew := mode == WatchEnabled && w.Mode == WatchEnabled && (w.EnabledTestPageID != tp.ID ||
			w.ApprovedRoute != tp.Route || w.ApprovedVersion != tp.RecipientVersion || w.ApprovalRefused != "")
		if w.Mode == mode && !renew {
			if release {
				if c.Released, err = s.releaseHeld(ctx, tx, id, enabledKinds(tp), actor, now); err != nil {
					return err
				}
				c.Changed = c.Released > 0
			}
			return s.fillWatchChange(ctx, tx, id, &c)
		}
		c.Changed = true
		if c.LateMatches, err = s.catchUpWatch(ctx, tx, w, now); err != nil {
			return err
		}
		result := "enabled again with a new approval"
		late := fmt.Sprintf("in %s mode", w.Mode)
		if w.Mode != mode {
			result = fmt.Sprintf("%s to %s", w.Mode, mode)
		} else {
			late = "under the earlier approval"
		}
		if c.LateMatches > 0 {
			result += fmt.Sprintf(", %d late matches recorded first %s", c.LateMatches, late)
		}
		// The catch-up applied the old mode and approval to every stored
		// observation, and a paused watch skips what arrived during the
		// pause, so the new mode starts after the latest one.
		if _, err := tx.ExecContext(ctx, `UPDATE watches
			SET start_after = (SELECT COALESCE(MAX(id), 0) FROM observations), mode = ?, updated_at = ? WHERE id = ?`,
			mode, formatTime(now), id); err != nil {
			return fmt.Errorf("set the mode of %s: %w", w.WatchID(), err)
		}
		if mode == WatchEnabled {
			c.TestPage = &tp
			result += fmt.Sprintf(", test page %d accepted by %s on route %s", tp.ID, tp.Provider, tp.Route)
			if w.PageHold() != "" && !w.HeldSince.IsZero() {
				c.Recovery = &Recovery{HeldSince: w.HeldSince}
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE action = ? AND target = ? AND at > ?`,
					AuditWatchTestPage, w.WatchID(), formatTime(w.HeldSince)).Scan(&c.Recovery.TestPages); err != nil {
					return fmt.Errorf("count the test pages of %s: %w", w.WatchID(), err)
				}
				if err := countWatchDeliveries(ctx, tx, &w); err != nil {
					return err
				}
				if w.HeldPages > 0 || w.HeldNotices > 0 || tp.Route == ExportRoute && w.HeldCaseFiles > 0 {
					c.Recovery.BacklogChoice = BacklogKeptPrivate
					if release {
						c.Recovery.BacklogChoice = BacklogReleased
					}
				}
				result += fmt.Sprintf(", paging was off since %s, %d test pages sent since then",
					formatTime(w.HeldSince), c.Recovery.TestPages)
			}
			// A renewal moves pages_after too: a page under the new approval
			// tells only of matches that the approval covers.
			if _, err := tx.ExecContext(ctx, `UPDATE watches SET enabled_test_page_id = ?, enabled_by = ?, enabled_at = ?,
				approved_route = ?, approved_version = ?, approval_refused = '', hold_noticed = '', held_since = '',
				pages_after = (SELECT COALESCE(MAX(id), 0) FROM observations), updated_at = ? WHERE id = ?`,
				tp.ID, actor, formatTime(now), tp.Route, tp.RecipientVersion, formatTime(now), id); err != nil {
				return fmt.Errorf("enable %s: %w", w.WatchID(), err)
			}
			if tp.Route == ExportRoute {
				if _, err := tx.ExecContext(ctx, `UPDATE watches SET files_test_page_id = ?, files_version = ?, files_refused = ''
					WHERE id = ?`, tp.ID, tp.RecipientVersion, id); err != nil {
					return fmt.Errorf("approve the case files of %s: %w", w.WatchID(), err)
				}
				result += ", which approves case files too"
			}
			// The degraded notice of the episode went to, or waits for, the
			// earlier recipients. The new ones get one current notice from the
			// evidence monitor instead of that history.
			if w.ApprovedRoute != tp.Route || w.ApprovedVersion != tp.RecipientVersion {
				if _, err := tx.ExecContext(ctx, `UPDATE watch_health SET noticed = 0, updated_at = ?
					WHERE watch_id = ? AND noticed = 1`, formatTime(now), id); err != nil {
					return fmt.Errorf("renew the evidence notices of %s: %w", w.WatchID(), err)
				}
				// Future only: an approval that replaces an earlier one and keeps
				// the backlog private lets its notices count only the requests
				// after it. A release, or a first enabling, shows the window.
				bounded := !release && !w.EnabledAt.IsZero()
				if _, err := tx.ExecContext(ctx, `UPDATE watch_health SET
						shown_after = CASE WHEN ? THEN (SELECT COALESCE(MAX(id), 0) FROM observations) ELSE 0 END,
						shown = CASE WHEN ? THEN 0 ELSE length(recent) END, updated_at = ?
					WHERE watch_id = ?`, bounded, bounded, formatTime(now), id); err != nil {
					return fmt.Errorf("set the notice boundary of %s: %w", w.WatchID(), err)
				}
			}
		}
		if err := appendAuditAs(ctx, tx, now, actor, AuditWatchMode, w.WatchID(), result); err != nil {
			return err
		}
		if mode == WatchEnabled && release {
			if c.Released, err = s.releaseHeld(ctx, tx, id, enabledKinds(tp), actor, now); err != nil {
				return err
			}
		}
		return s.fillWatchChange(ctx, tx, id, &c)
	})
	if err != nil {
		return WatchChange{}, err
	}
	return c, nil
}

// acceptedTestPage returns the watch's latest test page when the provider
// accepted it on the current delivery route and its receipt names the
// notifier route and recipient version.
func (s *Store) acceptedTestPage(ctx context.Context, tx *sql.Tx, w Watch) (Delivery, error) {
	if w.TestPageID == 0 {
		return Delivery{}, fmt.Errorf("%w: %s has no test page yet", ErrNoTestPage, w.WatchID())
	}
	d, err := s.scanDelivery(tx.QueryRowContext(ctx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE id = ? AND kind = 'test'`, w.TestPageID))
	if err != nil {
		return Delivery{}, fmt.Errorf("read the test page of %s: %w", w.WatchID(), err)
	}
	switch {
	case d.Destination != s.opts.Destination:
		return Delivery{}, fmt.Errorf("%w: test page %d went to route %s, and pages now go to route %s",
			ErrNoTestPage, d.ID, d.Destination, s.opts.Destination)
	case d.Status != DeliveryAccepted:
		return Delivery{}, fmt.Errorf("%w: test page %d is %s", ErrNoTestPage, d.ID, d.Status)
	case d.Route == "" || d.RecipientVersion == "":
		return Delivery{}, fmt.Errorf("%w: the receipt of test page %d names no recipient version, so the detector cannot tell "+
			"which recipients it reached; send a new test page, and update the notifier if this repeats", ErrNoTestPage, d.ID)
	}
	return d, nil
}

// DisconnectWatch stops a watch for good. It first records the matches
// stored before it, in the mode the watch had. The watch row stays, so its
// cases keep their scope and the audit log its subject. Pending deliveries
// of its cases still go out, except held ones: no approval can release
// them any more, so the disconnect cancels them. A repeated disconnect
// returns the stored one with Changed false.
func (s *Store) DisconnectWatch(ctx context.Context, id int64, actor string, now time.Time) (WatchChange, error) {
	var c WatchChange
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		w, err := watchByID(ctx, tx, id)
		if err != nil {
			return err
		}
		c.Previous = w.Mode
		if w.Connected() {
			c.Changed = true
			if c.LateMatches, err = s.catchUpWatch(ctx, tx, w, now); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE watches SET mode = 'paused', disconnected_by = ?, disconnected_at = ?,
				updated_at = ? WHERE id = ?`, actor, formatTime(now), formatTime(now), id); err != nil {
				return fmt.Errorf("disconnect %s: %w", w.WatchID(), err)
			}
			if err := appendAuditAs(ctx, tx, now, actor, AuditWatchDisconnected, w.WatchID(),
				fmt.Sprintf("disconnected in %s mode, %d late matches recorded first", w.Mode, c.LateMatches)); err != nil {
				return err
			}
			if c.Cancelled, err = s.cancelHeldDeliveries(ctx, tx, id, now); err != nil {
				return err
			}
		}
		return s.fillWatchChange(ctx, tx, id, &c)
	})
	if err != nil {
		return WatchChange{}, err
	}
	return c, nil
}

// fillWatchChange reads the watch after a change, its cases and its pages
// that still wait in the outbox.
func (s *Store) fillWatchChange(ctx context.Context, tx *sql.Tx, id int64, c *WatchChange) error {
	var err error
	if c.Watch, err = watchByID(ctx, tx, id); err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+watchCaseColumns+` FROM incidents WHERE watch_id = ? ORDER BY id`, id)
	if err != nil {
		return fmt.Errorf("query the cases of %s: %w", c.Watch.WatchID(), err)
	}
	defer rows.Close()
	for rows.Next() {
		var wc WatchCase
		if err := rows.Scan(&wc.ID, &wc.State, &wc.Matches, &wc.Conflicted); err != nil {
			return fmt.Errorf("scan a case of %s: %w", c.Watch.WatchID(), err)
		}
		c.Cases = append(c.Cases, wc)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("query the cases of %s: %w", c.Watch.WatchID(), err)
	}
	if err := countWatchDeliveries(ctx, tx, &c.Watch); err != nil {
		return err
	}
	c.PendingPages = c.Watch.PendingPages
	return nil
}

// maxPreviewRows bounds each list in a watch preview.
const maxPreviewRows = 20

// ScopeCount is the number of stored observations of one app and
// environment.
type ScopeCount struct {
	Source       string
	Service      string
	Environment  string
	Observations int
}

// OperationCount is the number of stored observations of one operation.
type OperationCount struct {
	Operation    string
	Observations int
}

// WatchPreview is what a rule meets in the store before an operator adds
// it as a watch.
type WatchPreview struct {
	// Existing is the connected watch that matches the same requests, or nil.
	Existing *WatchExistsError
	// Scopes are the apps and environments that the feeds delivered, most
	// observations first.
	Scopes []ScopeCount
	// InScope counts the stored observations of the rule's app and
	// environment. A new watch starts after all of them.
	InScope int
	// WatchedSeen counts the stored observations of the watched operation
	// in scope, from any caller and with any outcome.
	WatchedSeen int
	// Excluded are the other operations in scope, most observations first,
	// and ExcludedTotal counts them all.
	Excluded      []OperationCount
	ExcludedTotal int
	// Past are the stored observations that the rule would have matched.
	Past PastMatches
	// Failed counts the stored observations without success that a rule for
	// one credential would have matched from any caller, and Unnamed those
	// among them that name no caller.
	Failed, Unnamed int
}

// PastMatches counts the live observations that a rule matches, and the UTC
// days that hold one. First and Last are zero without a match. Reached is
// how often they reached a count of more than 1, when each match counts
// once.
type PastMatches struct {
	Matches, Days, Reached int
	First, Last            time.Time
}

// PreviewWatch reports what rule meets in the store: an equal watch, the
// apps and environments that the feeds delivered, and the operations in
// the rule's scope that it leaves out.
func (s *Store) PreviewWatch(ctx context.Context, rule detect.Watch) (WatchPreview, error) {
	var p WatchPreview
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return WatchPreview{}, fmt.Errorf("begin read: %w", err)
	}
	defer tx.Rollback()

	if p.Existing, err = overlappingWatch(ctx, tx, rule); err != nil {
		return WatchPreview{}, err
	}

	var first, last sql.NullString
	cond, args := matchSQL(rule)
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT substr(completed_at, 1, 10)), MIN(completed_at), MAX(completed_at)
		FROM observations WHERE `+cond, args...).
		Scan(&p.Past.Matches, &p.Past.Days, &first, &last); err != nil {
		return WatchPreview{}, fmt.Errorf("count the past matches: %w", err)
	}
	if first.Valid {
		if p.Past.First, err = parseTime(first.String); err == nil {
			p.Past.Last, err = parseTime(last.String)
		}
		if err != nil {
			return WatchPreview{}, err
		}
	}
	if rule.Several() {
		if p.Past.Reached, err = timesReached(ctx, tx, rule); err != nil {
			return WatchPreview{}, err
		}
	}
	if !rule.RouteOnly() && rule.Filter() != "success" {
		cond, args = matchAnyCallerSQL(rule)
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(credential_ref = ''), 0) FROM observations
			WHERE outcome <> 'success' AND `+cond, args...).Scan(&p.Failed, &p.Unnamed); err != nil {
			return WatchPreview{}, fmt.Errorf("count the requests without a caller: %w", err)
		}
	}

	// A watch never matches history or an unapproved route, so neither
	// counts here.
	rows, err := tx.QueryContext(ctx, `SELECT source, service, environment, COUNT(*) FROM observations
		WHERE history_id IS NULL AND unapproved = 0
		GROUP BY source, service, environment ORDER BY COUNT(*) DESC, source, service, environment LIMIT ?`, maxPreviewRows)
	if err != nil {
		return WatchPreview{}, fmt.Errorf("query scopes: %w", err)
	}
	for rows.Next() {
		var c ScopeCount
		if err := rows.Scan(&c.Source, &c.Service, &c.Environment, &c.Observations); err != nil {
			rows.Close()
			return WatchPreview{}, fmt.Errorf("scan scope: %w", err)
		}
		p.Scopes = append(p.Scopes, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return WatchPreview{}, fmt.Errorf("query scopes: %w", err)
	}

	if rows, err = tx.QueryContext(ctx, `SELECT operation, COUNT(*) FROM observations
		WHERE source = ? AND service = ? AND environment = ? AND history_id IS NULL AND unapproved = 0
		GROUP BY operation ORDER BY COUNT(*) DESC, operation`,
		rule.Source, rule.Service, rule.Environment); err != nil {
		return WatchPreview{}, fmt.Errorf("query operations: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c OperationCount
		if err := rows.Scan(&c.Operation, &c.Observations); err != nil {
			return WatchPreview{}, fmt.Errorf("scan operation: %w", err)
		}
		p.InScope += c.Observations
		switch {
		case c.Operation == rule.Operation:
			p.WatchedSeen = c.Observations
		case len(p.Excluded) < maxPreviewRows:
			p.Excluded = append(p.Excluded, c)
			p.ExcludedTotal++
		default:
			p.ExcludedTotal++
		}
	}
	if err := rows.Err(); err != nil {
		return WatchPreview{}, fmt.Errorf("query operations: %w", err)
	}
	return p, nil
}

// timesReached counts how often the stored matches of rule reached its
// count, when each match counts once. It holds one count of times at most.
func timesReached(ctx context.Context, q querier, rule detect.Watch) (int, error) {
	cond, args := matchSQL(rule)
	rows, err := q.QueryContext(ctx, `SELECT completed_at FROM observations WHERE `+cond+` ORDER BY completed_at`, args...)
	if err != nil {
		return 0, fmt.Errorf("read the past matches: %w", err)
	}
	defer rows.Close()
	reached := 0
	var open []time.Time
	for rows.Next() {
		var completed string
		if err := rows.Scan(&completed); err != nil {
			return 0, fmt.Errorf("read the past matches: %w", err)
		}
		at, err := parseTime(completed)
		if err != nil {
			return 0, err
		}
		if open = append(open, at); len(open) > rule.Count {
			open = open[1:]
		}
		if _, _, ok := rule.FirstSpan(open); ok {
			reached, open = reached+1, open[:0]
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read the past matches: %w", err)
	}
	return reached, nil
}

// WatchProgress tells how far the watch evaluation has read.
type WatchProgress struct {
	// Cursor is the ID of the last observation that the evaluation read.
	Cursor int64
	// Latest is the ID of the latest stored observation.
	Latest int64
}

// WatchProgress returns the evaluation cursor and the latest observation
// ID.
func (s *Store) WatchProgress(ctx context.Context) (WatchProgress, error) {
	var p WatchProgress
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT observation_id FROM watch_cursor),
		(SELECT COALESCE(MAX(id), 0) FROM observations)`).Scan(&p.Cursor, &p.Latest); err != nil {
		return WatchProgress{}, fmt.Errorf("read the watch cursor: %w", err)
	}
	return p, nil
}

// WatchResult is what one evaluation recorded for one watch.
type WatchResult struct {
	Watch    Watch
	Incident Incident
	// Opened reports that this evaluation opened the case.
	Opened bool
	// Matched counts the observations of this evaluation that matched.
	Matched int
	// Paged reports that this evaluation queued the case's page.
	Paged bool
}

// WatchEvaluation is the outcome of one EvaluateWatches call.
type WatchEvaluation struct {
	// Read counts the observations read. Fewer than the limit means the
	// evaluation has caught up.
	Read    int
	Cursor  int64
	Results []WatchResult
}

// EvaluateWatches reads up to limit observations after the cursor, in ID
// order, and applies every observing and enabled watch to them. One
// transaction records the matches, opens or updates the cases, queues any
// page and moves the cursor, so a restart neither repeats nor skips an
// observation. A watch evaluates only observations after its StartAfter.
// An observation that holds a conflict never matches. A rule with a count
// opens a case once that many stored matches complete within its time, in
// whatever order and in whatever batches they arrive.
//
// A watch case pages at most once per page approval: when its watch is
// enabled, the case has no page under the watch's current route and
// recipient version, and a match came after the watch's PagesAfter. Later
// matches only update the case. The page counts only the matches after
// PagesAfter. So after new recipients are approved, an open case pages
// them once, about the activity since the approval.
func (s *Store) EvaluateWatches(ctx context.Context, now time.Time, limit int) (WatchEvaluation, error) {
	p, err := s.WatchProgress(ctx)
	if err != nil {
		return WatchEvaluation{}, err
	}
	ev := WatchEvaluation{Cursor: p.Cursor}
	if p.Cursor >= p.Latest {
		return ev, nil
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		var cursor int64
		if err := tx.QueryRowContext(ctx, `SELECT observation_id FROM watch_cursor`).Scan(&cursor); err != nil {
			return fmt.Errorf("read the watch cursor: %w", err)
		}
		watches, err := activeWatches(ctx, tx)
		if err != nil {
			return err
		}
		if len(watches) == 0 {
			// A watch that an operator adds or resumes later starts after
			// the latest observation, so nothing stored now can match.
			r := tx.QueryRowContext(ctx, `UPDATE watch_cursor SET observation_id = (SELECT COALESCE(MAX(id), 0) FROM observations)
				RETURNING observation_id`)
			return r.Scan(&ev.Cursor)
		}
		// No watch evaluates an observation at or before its StartAfter.
		earliest := watches[0].StartAfter
		for _, w := range watches[1:] {
			earliest = min(earliest, w.StartAfter)
		}
		from := max(cursor, earliest)
		obs, err := observationsSince(ctx, tx, from, limit)
		if err != nil {
			return fmt.Errorf("read observations: %w", err)
		}
		ev.Read = len(obs)
		ev.Cursor = from
		if len(obs) > 0 {
			ev.Cursor = obs[len(obs)-1].ID
		}
		if ev.Results, err = s.applyWatches(ctx, tx, watches, obs, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE watch_cursor SET observation_id = ?`, ev.Cursor); err != nil {
			return fmt.Errorf("move the watch cursor: %w", err)
		}
		return nil
	})
	if err != nil {
		return WatchEvaluation{}, fmt.Errorf("evaluate watches: %w", err)
	}
	return ev, nil
}

// applyWatches applies the watches to observations in ID order: it records
// activity in each watch's scope and the matches of each watch.
func (s *Store) applyWatches(ctx context.Context, tx *sql.Tx, watches []Watch, obs []StoredObservation, now time.Time) ([]WatchResult, error) {
	matched := make([][]StoredObservation, len(watches))
	inScope := make([]time.Time, len(watches))
	for _, o := range obs {
		for i, w := range watches {
			// A history import gets new IDs, so its rows must never reach
			// a watch.
			if o.History || o.ID <= w.StartAfter || !w.Rule.InScope(o.Observation) {
				continue
			}
			if o.Time.After(inScope[i]) {
				inScope[i] = o.Time
			}
			if !o.Conflict && !o.UnapprovedRoute && w.Rule.Matches(o.Observation) {
				matched[i] = append(matched[i], o)
			}
		}
	}
	var results []WatchResult
	for i, w := range watches {
		if !inScope[i].IsZero() {
			if _, err := tx.ExecContext(ctx, `UPDATE watches SET last_in_scope_at = MAX(last_in_scope_at, ?) WHERE id = ?`,
				formatTime(inScope[i]), w.ID); err != nil {
				return nil, fmt.Errorf("record activity in the scope of %s: %w", w.WatchID(), err)
			}
		}
		if len(matched[i]) == 0 {
			continue
		}
		res, err := s.recordWatchMatches(ctx, tx, w, matched[i], now)
		if err != nil {
			return nil, err
		}
		if res.Matched > 0 {
			results = append(results, res)
		}
	}
	return results, nil
}

// catchUpBatch bounds each read of catchUpWatch.
const catchUpBatch = 1000

// catchUpWatch applies an active watch, in its current mode, to the stored
// observations that the evaluation has not read yet. A mode change or a
// disconnect calls it first, so a match stored before the change gets the
// case and the page that a caught-up evaluation would have given it. The
// change then moves the watch's start past these observations, so the
// evaluation never reads them again for this watch. It returns the
// matches it recorded.
func (s *Store) catchUpWatch(ctx context.Context, tx *sql.Tx, w Watch, now time.Time) (int, error) {
	if !w.Connected() || (w.Mode != WatchObserveOnly && w.Mode != WatchEnabled) {
		return 0, nil
	}
	var cursor int64
	if err := tx.QueryRowContext(ctx, `SELECT observation_id FROM watch_cursor`).Scan(&cursor); err != nil {
		return 0, fmt.Errorf("read the watch cursor: %w", err)
	}
	matched := 0
	for after := max(cursor, w.StartAfter); ; {
		obs, err := observationsSince(ctx, tx, after, catchUpBatch)
		if err != nil {
			return 0, fmt.Errorf("read observations: %w", err)
		}
		results, err := s.applyWatches(ctx, tx, []Watch{w}, obs, now)
		if err != nil {
			return 0, err
		}
		for _, r := range results {
			matched += r.Matched
		}
		if len(obs) < catchUpBatch {
			return matched, nil
		}
		after = obs[len(obs)-1].ID
	}
}

// activeWatches returns the connected watches that observe or page.
func activeWatches(ctx context.Context, q querier) ([]Watch, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+watchColumns+` FROM watches
		WHERE mode IN ('observe_only', 'enabled') AND disconnected_at = '' ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query active watches: %w", err)
	}
	defer rows.Close()
	var out []Watch
	for rows.Next() {
		w, err := scanWatch(rows)
		if err != nil {
			return nil, fmt.Errorf("scan watch: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("query active watches: %w", err)
	}
	return out, nil
}

// storedMatch is a stored match of a watch. caseID is the case of the watch
// that holds it, or 0.
type storedMatch struct {
	id, caseID int64
	at         time.Time
}

// watchMatchesSQL is the query of watchMatches. The + keeps SQLite on the
// index by completion time, and away from every stored request for the
// operation.
func watchMatchesSQL(cond string) string {
	return `SELECT id, completed_at, COALESCE((SELECT i.id FROM incident_observations l
			JOIN incidents i ON i.id = l.incident_id WHERE l.observation_id = observations.id AND i.watch_id = ?), 0)
		FROM observations WHERE ` + cond + ` AND completed_at >= ? AND +id <= ? ORDER BY completed_at, id`
}

// watchMatches returns the stored matches of w that completed at from or
// later, up to the observation ID upto, oldest first. It leaves out those
// that do not count for the case openCase, or for a new one when it is 0:
// the matches of another case of w, and those from before its start.
func watchMatches(ctx context.Context, q querier, w Watch, openCase int64, from time.Time, upto int64) ([]storedMatch, error) {
	cond, args := matchSQL(w.Rule)
	rows, err := q.QueryContext(ctx, watchMatchesSQL(cond),
		append(append([]any{w.ID}, args...), formatTime(from), upto)...)
	if err != nil {
		return nil, fmt.Errorf("read the matches of %s: %w", w.WatchID(), err)
	}
	defer rows.Close()
	var out []storedMatch
	for rows.Next() {
		var (
			m         storedMatch
			completed string
		)
		if err := rows.Scan(&m.id, &completed, &m.caseID); err != nil {
			return nil, fmt.Errorf("read the matches of %s: %w", w.WatchID(), err)
		}
		if m.caseID != openCase && m.caseID != 0 || m.caseID == 0 && m.id <= w.StartAfter {
			continue
		}
		if m.at, err = parseTime(completed); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read the matches of %s: %w", w.WatchID(), err)
	}
	return out, nil
}

// firstSpan is Watch.FirstSpan of matches, oldest first.
func firstSpan(rule detect.Watch, matches []storedMatch) (first, last int, ok bool) {
	times := make([]time.Time, len(matches))
	for i, m := range matches {
		times[i] = m.at
	}
	return rule.FirstSpan(times)
}

// recordWatchMatches handles the new matches of a watch, in ID order. It
// opens the watch's case once stored matches reach the count of its rule,
// or updates the active one. The result is zero when it did neither. The
// case holds every match from the first one of the earliest span that
// reached the count. So a late match from before that span joins only when
// it makes an earlier span. The function queues the case's page when the
// watch is enabled, the case has none under the watch's current approval
// yet, and the matches since that approval reach the count. A new case of a
// watch with a question also gets an investigation, and the page never waits
// for it.
func (s *Store) recordWatchMatches(ctx context.Context, tx *sql.Tx, w Watch, matched []StoredObservation, now time.Time) (WatchResult, error) {
	res := WatchResult{Watch: w}
	inc, found, err := activeWatchIncident(ctx, tx, w.ID)
	if err != nil {
		return WatchResult{}, err
	}
	mayPage := w.Mode == WatchEnabled
	if mayPage && found {
		var paged bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM deliveries
			WHERE incident_id = ? AND kind = 'page' AND approved_route = ? AND approved_version = ?)`,
			inc.ID, w.ApprovedRoute, w.ApprovedVersion).Scan(&paged); err != nil {
			return WatchResult{}, fmt.Errorf("find the page of %s: %w", inc.CaseID(), err)
		}
		mayPage = !paged
	}

	matches := make([]storedMatch, len(matched))
	for i, o := range matched {
		matches[i] = storedMatch{id: o.ID, at: o.Time}
	}
	slices.SortStableFunc(matches, func(a, b storedMatch) int { return a.at.Compare(b.at) })
	// A single match opens, joins and pages alone. For a count, one that
	// completes later than its time after the case's start can make no earlier
	// span, so it only joins.
	if w.Rule.Several() && (!found || mayPage || matches[0].at.Before(inc.FirstSeen.Add(w.Rule.Span()))) {
		if matches, err = watchMatches(ctx, tx, w, inc.ID, matches[0].at.Add(-w.Rule.Span()), matched[len(matched)-1].ID); err != nil {
			return WatchResult{}, err
		}
	}
	start := inc.FirstSeen
	var reached time.Time
	if i, j, ok := firstSpan(w.Rule, matches); ok && (!found || matches[i].at.Before(start)) {
		start, reached = matches[i].at, matches[j].at
	} else if !found {
		return WatchResult{}, nil
	}
	// joined are the matches that the case gets now, and told those that its
	// page may tell of.
	var joined, told []storedMatch
	for _, m := range matches {
		if m.caseID == 0 && m.at.Before(start) {
			continue
		}
		if m.caseID == 0 {
			joined = append(joined, m)
		}
		if mayPage && m.id > w.PagesAfter {
			told = append(told, m)
		}
	}
	if len(joined) == 0 {
		return WatchResult{}, nil
	}
	first, last := joined[0].at, joined[len(joined)-1].at
	pages := false
	if i, _, ok := firstSpan(w.Rule, told); ok {
		pages, told = true, told[i:]
	}

	investigates := false
	if !found {
		var next int64
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) + 1 FROM incidents`).Scan(&next); err != nil {
			return WatchResult{}, fmt.Errorf("allocate incident number: %w", err)
		}
		severity := detect.Moderate
		if pages {
			severity = detect.Critical
		}
		id := max(next, s.opts.CaseIDStart)
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
				first_seen, last_seen, opened_at, updated_at, watch_id)
			VALUES (?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, w.Rule.Service, w.Rule.Environment, w.Rule.CredentialRef, detect.WatchMatch, severity, StateDetected,
			formatTime(first), formatTime(last), formatTime(now), formatTime(now), w.ID); err != nil {
			return WatchResult{}, fmt.Errorf("insert watch case: %w", err)
		}
		if err := appendAudit(ctx, tx, now, AuditIncidentOpened, CaseID(id),
			fmt.Sprintf("%s %s, watch %s", severity, detect.WatchMatch, w.WatchID())); err != nil {
			return WatchResult{}, err
		}
		if investigates, err = s.queueWatchInvestigation(ctx, tx, w, id, reached, now); err != nil {
			return WatchResult{}, err
		}
		inc.ID, res.Opened = id, true
	}

	link, err := tx.PrepareContext(ctx, `INSERT INTO incident_observations (incident_id, observation_id) VALUES (?, ?)
		ON CONFLICT DO NOTHING`)
	if err != nil {
		return WatchResult{}, fmt.Errorf("prepare match link: %w", err)
	}
	defer link.Close()
	for _, m := range joined {
		r, err := link.ExecContext(ctx, inc.ID, m.id)
		if err != nil {
			return WatchResult{}, fmt.Errorf("link match to case: %w", err)
		}
		if n, err := r.RowsAffected(); err != nil {
			return WatchResult{}, fmt.Errorf("link match to case: %w", err)
		} else if n == 1 {
			res.Matched++
		}
	}
	bump := 1
	if res.Opened {
		bump = 0
	}
	if _, err := tx.ExecContext(ctx, `UPDATE incidents SET watch_matches = watch_matches + ?, first_seen = MIN(first_seen, ?),
		last_seen = MAX(last_seen, ?), version = version + ?, updated_at = ? WHERE id = ?`,
		res.Matched, formatTime(first), formatTime(last), bump, formatTime(now), inc.ID); err != nil {
		return WatchResult{}, fmt.Errorf("update watch case %s: %w", CaseID(inc.ID), err)
	}
	if inc, err = incidentByID(ctx, tx, inc.ID); err != nil {
		return WatchResult{}, err
	}
	if !res.Opened {
		if err := appendAudit(ctx, tx, now, AuditIncidentUpdated, inc.CaseID(),
			fmt.Sprintf("watch %s matched %d more, %d in total, version %d", w.WatchID(), res.Matched, inc.WatchMatches, inc.Version)); err != nil {
			return WatchResult{}, err
		}
	}

	if pages {
		if inc.Severity != detect.Critical {
			// The case opened without consent to page: in observe-only
			// mode, or from a match stored before the enabling. The page
			// that it now sends is critical.
			if _, err := tx.ExecContext(ctx, `UPDATE incidents SET severity = 'critical' WHERE id = ?`, inc.ID); err != nil {
				return WatchResult{}, fmt.Errorf("raise the severity of %s: %w", inc.CaseID(), err)
			}
			if err := appendAudit(ctx, tx, now, AuditIncidentUpdated, inc.CaseID(),
				fmt.Sprintf("severity %s to critical: watch %s is enabled and matched after the enabling",
					inc.Severity, w.WatchID())); err != nil {
				return WatchResult{}, err
			}
			inc.Severity = detect.Critical
		}
		// The page tells only of the matches since the enabling, which
		// its approval covers. The case keeps the earlier ones.
		if err := s.queueDelivery(ctx, tx, inc, queuedDelivery{
			kind:            KindPage,
			destination:     s.opts.Destination,
			severity:        detect.Critical,
			symptom:         watchSymptom(w, len(told), told[0].at, told[len(told)-1].at, investigates),
			observedAt:      told[len(told)-1].at,
			approvedRoute:   w.ApprovedRoute,
			approvedVersion: w.ApprovedVersion,
		}, now); err != nil {
			return WatchResult{}, err
		}
		res.Paged = true
	}
	res.Incident = inc
	return res, nil
}

func activeWatchIncident(ctx context.Context, q querier, watchID int64) (Incident, bool, error) {
	inc, err := scanIncident(q.QueryRowContext(ctx, `SELECT `+incidentColumns+` FROM incidents
		WHERE watch_id = ? AND state <> 'resolved'`, watchID))
	if errors.Is(err, sql.ErrNoRows) {
		return Incident{}, false, nil
	}
	if err != nil {
		return Incident{}, false, fmt.Errorf("find the active case of %s: %w", WatchID(watchID), err)
	}
	return inc, true, nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// maxSymptomRunes is the notifier's limit on the page text.
const maxSymptomRunes = 300

// WatchHeadline is the first line of every message about a watch: the name
// that the operator gave it, or else its ID.
func WatchHeadline(w Watch) string {
	if w.Words.Name != "" {
		return w.Words.Name + "."
	}
	return "Watch " + w.WatchID() + " matched."
}

// watchSymptom is the fixed page text of a watch case: the headline, then
// the app, the operation, and the count and window of the matches that the
// page reports. The last line says when an investigation follows. It holds
// no credential or tenant value. When the text would pass the notifier's
// limit, it drops the app, then the operation, then the name.
func watchSymptom(w Watch, count int, first, last time.Time, investigates bool) string {
	matches := "1 match"
	switch {
	case w.Rule.Trigger != (requestset.Trigger{}):
		matches = w.Rule.Requests(count)
	case count != 1:
		matches = fmt.Sprintf("%d matches", count)
	}
	app := w.Rule.Service
	if app == "" {
		app = w.Rule.Source
	}
	if w.Rule.Environment != "" {
		app += " (" + w.Rule.Environment + ")"
	}
	window, follows := windowText(first, last), ""
	if investigates {
		follows = "\nAn investigation has started. One update follows."
	}
	head := WatchHeadline(w)
	for _, text := range []string{
		fmt.Sprintf("%s\n%s for %s on %s, %s.%s", head, matches, w.Rule.Operation, app, window, follows),
		fmt.Sprintf("%s\n%s for %s, %s.%s", head, matches, w.Rule.Operation, window, follows),
		fmt.Sprintf("%s\n%s, %s.%s", head, matches, window, follows),
	} {
		if utf8.RuneCountInString(text) <= maxSymptomRunes {
			return text
		}
	}
	return fmt.Sprintf("Watch %s matched.\n%s, %s.%s", w.WatchID(), matches, window, follows)
}

// windowText says when the matches completed, in UTC.
func windowText(first, last time.Time) string {
	first, last = first.UTC(), last.UTC()
	const day, clock = "2006-01-02", "15:04:05"
	switch {
	case first.Equal(last):
		return "at " + first.Format(clock) + " UTC on " + first.Format(day)
	case first.Format(day) == last.Format(day):
		return "from " + first.Format(clock) + " to " + last.Format(clock) + " UTC on " + first.Format(day)
	}
	return "from " + first.Format(day+" "+clock) + " to " + last.Format(day+" "+clock) + " UTC"
}
