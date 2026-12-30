package cases

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// legacyDatabase builds a database with the migrations up to version n
// only, as an older build left it, and returns its path and connection.
func legacyDatabase(t *testing.T, n int) (string, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		number, _, _ := strings.Cut(e.Name(), "_")
		version, err := strconv.Atoi(number)
		if err != nil {
			t.Fatal(err)
		}
		if version > n {
			continue
		}
		script, err := fs.ReadFile(migrationFiles, "migrations/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(string(script)); err != nil {
			t.Fatalf("migration %s: %v", e.Name(), err)
		}
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", n)); err != nil {
		t.Fatal(err)
	}
	return path, db
}

// undoWatchTriggers takes migration 0027 back, as far as it must before the
// migration can run again.
const undoWatchTriggers = `DROP INDEX observations_matchable; ALTER TABLE watches DROP COLUMN trigger_count;
	ALTER TABLE watches DROP COLUMN trigger_minutes; `

// latestVersion is the number of the newest migration.
func latestVersion(t *testing.T) int {
	t.Helper()
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	number, _, _ := strings.Cut(entries[len(entries)-1].Name(), "_")
	version, err := strconv.Atoi(number)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

// addLegacyCase stores case NW-42 and its accepted page with a provider
// receipt, in the columns that every schema since version 4 has.
func addLegacyCase(t *testing.T, db *sql.DB) {
	t.Helper()
	at := formatTime(minute)
	if _, err := db.Exec(`INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal,
		severity, state, first_seen, last_seen, opened_at, updated_at)
		VALUES (42, 'fictionalco-api', 'production', 'analytics-vendor', 'int_7f3a', 'integration_read_surge',
			'critical', 'reported', ?, ?, ?, ?)`, at, at, at, at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO deliveries (incident_id, update_no, destination, status, severity, symptom,
		observed_at, case_link, attempts, next_try, provider, provider_ref, created_at, updated_at, kind)
		VALUES (42, 1, 'primary', 'accepted', 'critical', 'integration_read_surge', ?, 'https://x/NW-42', 1, ?,
			'resend', 'email-1', ?, ?, 'page')`, at, at, at, at); err != nil {
		t.Fatal(err)
	}
}

// legacyRows reads the case and its receipt in the columns of version 5,
// so a later column cannot hide a change.
func legacyRows(t *testing.T, db *sql.DB) string {
	t.Helper()
	var out strings.Builder
	for _, q := range []string{
		`SELECT id, service, environment, integration_ref, credential_ref, signal, severity, state, version,
			first_seen, last_seen, opened_at, updated_at, assessment, acknowledged_at, acknowledged_by,
			resolved_at, resolved_by, resolution FROM incidents ORDER BY id`,
		`SELECT id, incident_id, update_no, destination, status, severity, symptom, observed_at, case_link,
			attempts, next_try, last_error, provider, provider_ref, created_at, updated_at, kind, payload
			FROM deliveries ORDER BY id`,
	} {
		rows, err := db.Query(q)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintf(&out, "%v\n", vals)
		}
		rows.Close()
	}
	return out.String()
}

// checkUpgraded opens the database twice and checks that the watch and
// feed reads work and that the case and its receipt stay as they were.
func checkUpgraded(t *testing.T, path, before string, watches int) {
	t.Helper()
	for open := range 2 {
		s, err := Open(ctx, path, demo)
		if err != nil {
			t.Fatalf("open %d: %v", open+1, err)
		}
		var version int
		if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != latestVersion(t) {
			t.Errorf("open %d: version %d, %v; want %d", open+1, version, err, latestVersion(t))
		}
		if after := legacyRows(t, s.db); after != before {
			t.Errorf("open %d: the case or its receipt changed:\nbefore %s\nafter  %s", open+1, before, after)
		}
		if list, err := s.Watches(ctx); err != nil || len(list) != watches {
			t.Errorf("open %d: watches = %d, %v; want %d", open+1, len(list), err, watches)
		}
		if list, err := s.FeedStatuses(ctx); err != nil || len(list) != 0 {
			t.Errorf("open %d: feeds = %+v, %v", open+1, list, err)
		}
		if gaps, err := s.FeedGaps(ctx, "api", 10); err != nil || len(gaps) != 0 {
			t.Errorf("open %d: gaps = %+v, %v", open+1, gaps, err)
		}
		if p, found, err := s.LastPage(ctx); err != nil || !found || p.CaseID != "NW-42" || p.Status != DeliveryAccepted {
			t.Errorf("open %d: last page = %+v, %v, %v", open+1, p, found, err)
		}
		if incs, err := s.Incidents(ctx); err != nil || len(incs) != 1 || incs[0].CaseID() != "NW-42" {
			t.Errorf("open %d: incidents = %+v, %v", open+1, incs, err)
		}
		if open == 0 {
			// A feed record and a gap can be written after the upgrade.
			if _, err := s.StartFeed(ctx, "api", "fictionalco-api", "production", "b", minute); err != nil {
				t.Errorf("start a feed after the upgrade: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = Open(ctx, path, demo)
			if err != nil {
				t.Fatal(err)
			}
			if list, err := s.FeedStatuses(ctx); err != nil || len(list) != 1 {
				t.Errorf("feeds after a write and a reopen = %+v, %v", list, err)
			}
			if _, err := s.db.Exec(`DELETE FROM feeds`); err != nil {
				t.Fatal(err)
			}
		}
		s.Close()
	}
}

func TestUpgradeFromVersion5(t *testing.T) {
	path, db := legacyDatabase(t, 5)
	addLegacyCase(t, db)
	before := legacyRows(t, db)
	db.Close()
	checkUpgraded(t, path, before, 0)
}

func TestUpgradeFromVersion6(t *testing.T) {
	path, db := legacyDatabase(t, 6)
	addLegacyCase(t, db)
	at := formatTime(minute)
	if _, err := db.Exec(`INSERT INTO watches (source, service, environment, operation, credential_ref, outcome,
		mapping_version, mode, start_after, created_by, created_at, updated_at)
		VALUES ('fictionalco-api', 'fictionalco-api', 'production', 'GET /v1/items/:id/export.csv', 'int_7f3a',
			'success', 1, 'observe_only', 0, 'operator', ?, ?)`, at, at); err != nil {
		t.Fatal(err)
	}
	before := legacyRows(t, db)
	db.Close()
	checkUpgraded(t, path, before, 1)
}

// A watch that an operator enabled before recipient versions existed has a
// pending page. After the upgrade the outbox holds the page, the watch
// shows why, and its old test page cannot enable it again. A new test page
// and enabling release the page.
func TestUpgradeHoldsWatchEnabledWithoutVersion(t *testing.T) {
	path, db := legacyDatabase(t, 7)
	at := formatTime(minute)
	for _, q := range []string{
		`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity, symptom, observed_at, case_link,
			attempts, next_try, provider, provider_ref, created_at, updated_at, kind)
			VALUES (1, NULL, 1, 'primary', 'accepted', '', 'Nightwatch test page. No incident.', ?, '', 1, ?, 'resend', 're_old',
				?, ?, 'test')`,
		`INSERT INTO watches (id, source, service, environment, operation, credential_ref, outcome, mapping_version, mode,
			start_after, pages_after, created_by, created_at, test_page_id, enabled_test_page_id, enabled_by, enabled_at, updated_at)
			VALUES (1, 'fictionalco-api', 'fictionalco-api', 'production', 'GET /v1/items/:id/export.csv', 'int_7f3a', 'success',
				1, 'enabled', 0, 0, 'jon', ?, 1, 1, 'jon', ?, ?)`,
		`INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state, first_seen,
			last_seen, opened_at, updated_at, watch_id, watch_matches)
			VALUES (42, 'fictionalco-api', 'production', '', 'int_7f3a', 'watch_match', 'critical', 'detected', ?, ?, ?, ?, 1, 1)`,
		`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity, symptom, observed_at, case_link,
			attempts, next_try, created_at, updated_at, kind)
			VALUES (2, 42, 1, 'primary', 'pending', 'critical', 'Watch W-1: 1 match.', ?, 'https://x/NW-42', 0, ?, ?, ?, 'page')`,
	} {
		args := make([]any, strings.Count(q, "?"))
		for i := range args {
			args[i] = at
		}
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	w := watchFromList(t, s, 1)
	if w.Mode != WatchEnabled || w.ApprovedVersion != "" || w.DeliveryWarning() != WarningNoRecipientVersion || w.PendingPages != 1 {
		t.Fatalf("upgraded watch = %+v, warning %q", w, w.DeliveryWarning())
	}
	if w.TestPageID != 1 || w.EnabledTestPageID != 1 {
		t.Errorf("test pages of the upgraded watch = %d and %d, want 1 and 1: the copy of the outbox lost them",
			w.TestPageID, w.EnabledTestPageID)
	}
	if d, ok, err := s.ClaimDelivery(ctx, minute.Add(time.Hour), time.Minute); err != nil || ok {
		t.Fatalf("claim after the upgrade = %+v, %v, %v; want the page held", d, ok, err)
	}
	if _, err := tryEnable(s, 1, "jon", minute); !errors.Is(err, ErrNoTestPage) || !strings.Contains(err.Error(), "test page 1") {
		t.Errorf("enable with the old test page: %v", err)
	}
	// The detector starts: the review starts the time without paging and queues
	// the notice.
	if r, err := s.ReviewHolds(ctx, minute); err != nil || r.Notice == nil {
		t.Fatalf("ReviewHolds() = %+v, %v; want a notice", r, err)
	}
	sendNotices(t, s, minute)
	if w := watchFromList(t, s, 1); !w.HeldSince.Equal(minute) {
		t.Errorf("held since %v, want %v", w.HeldSince, minute)
	}

	_, tp, err := s.QueueWatchTestPage(ctx, 1, "", "jon", minute.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	d, ok, err := s.ClaimDelivery(ctx, minute.Add(time.Hour), time.Minute)
	if err != nil || !ok || d.ID != tp.ID {
		t.Fatalf("claim = %+v, %v, %v; want the new test page, not the held page", d, ok, err)
	}
	if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re_new", Route: "resend", RecipientVersion: testedVersion},
		minute.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c := enableReleasing(t, s, 1, "jon", minute.Add(time.Hour))
	if c.Released != 1 || c.Watch.ApprovedVersion != testedVersion || c.Recovery == nil ||
		!c.Recovery.HeldSince.Equal(minute) || c.Recovery.TestPages != 1 || !c.Watch.HeldSince.IsZero() {
		t.Fatalf("enable with the new test page = %+v, recovery %+v", c, c.Recovery)
	}
	d, ok, err = s.ClaimDelivery(ctx, minute.Add(time.Hour), time.Minute)
	if err != nil || !ok || d.ID != 2 || d.ApprovedRoute != "resend" || d.ApprovedVersion != testedVersion {
		t.Errorf("claim after the new approval = %+v, %v, %v; want the page with the approval", d, ok, err)
	}
}

// Pending deliveries from version 8 take their watch's approval. A watch
// approved on route resend covers its case files, and a watch approved on
// route slack does not, so its case file stays private. The cases and
// their deliveries come a minute after the approval, so version 14 keeps
// the approval.
func TestUpgradeFromVersion8StampsPendingDeliveries(t *testing.T) {
	path, db := legacyDatabase(t, 8)
	enabled, at := formatTime(minute), formatTime(minute.Add(time.Minute))
	for i, q := range []string{
		`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity, symptom, observed_at, case_link,
			attempts, next_try, provider, provider_ref, created_at, updated_at, kind, route, recipient_version)
			VALUES (1, NULL, 1, 'primary', 'accepted', '', 'test', ?, '', 1, ?, 'resend', 're_1', ?, ?, 'test', 'resend',
				'0123456789abcdef0123456789abcdef'),
			(2, NULL, 1, 'primary', 'accepted', '', 'test', ?, '', 1, ?, 'slack', 'ts_1', ?, ?, 'test', 'slack',
				'5ac05ac05ac05ac05ac05ac05ac05ac0')`,
		`INSERT INTO watches (id, source, service, environment, operation, credential_ref, outcome, mapping_version, mode,
			start_after, created_by, created_at, test_page_id, enabled_test_page_id, enabled_by, enabled_at, updated_at,
			approved_route, approved_version)
			VALUES (1, 'fictionalco-api', 'fictionalco-api', 'production', 'GET /v1/a', 'int_7f3a', 'success', 1, 'enabled', 0,
				'jon', ?, 1, 1, 'jon', ?, ?, 'resend', '0123456789abcdef0123456789abcdef'),
			(2, 'fictionalco-api', 'fictionalco-api', 'production', 'GET /v1/b', 'int_7f3a', 'success', 1, 'enabled', 0,
				'jon', ?, 2, 2, 'jon', ?, ?, 'slack', '5ac05ac05ac05ac05ac05ac05ac05ac0')`,
		`INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state, first_seen,
			last_seen, opened_at, updated_at, watch_id, watch_matches)
			VALUES (42, 'fictionalco-api', 'production', '', 'int_7f3a', 'watch_match', 'critical', 'resolved', ?, ?, ?, ?, 1, 1),
			(43, 'fictionalco-api', 'production', '', 'int_7f3a', 'watch_match', 'critical', 'resolved', ?, ?, ?, ?, 2, 1)`,
		`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity, symptom, observed_at, case_link,
			attempts, next_try, created_at, updated_at, kind)
			VALUES (3, 42, 1, 'primary', 'pending', 'critical', 'Watch W-1: 1 match.', ?, 'https://x/NW-42', 0, ?, ?, ?, 'page'),
			(4, 42, 2, 'email', 'pending', 'critical', 'Case file of NW-42', ?, 'https://x/NW-42', 0, ?, ?, ?, 'export'),
			(5, 43, 1, 'email', 'pending', 'critical', 'Case file of NW-43', ?, 'https://x/NW-43', 0, ?, ?, ?, 'export')`,
	} {
		args := make([]any, strings.Count(q, "?"))
		for j := range args {
			args[j] = at
			if i < 2 {
				args[j] = enabled
			}
		}
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(ctx, path, demo)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if w := watchFromList(t, s, 1); w.FilesVersion != testedVersion || w.FilesTestPageID != 1 || w.DeliveryWarning() != "" {
		t.Errorf("resend watch = %+v, want its case files approved", w)
	}
	if w := watchFromList(t, s, 2); w.FilesVersion != "" || w.HeldCaseFiles != 1 || w.DeliveryWarning() != WarningCaseFilesUnapproved {
		t.Errorf("slack watch = %+v, warning %q", w, w.DeliveryWarning())
	}
	var claimed []int64
	for {
		d, ok, err := s.ClaimDelivery(ctx, minute.Add(time.Hour), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		if d.ApprovedRoute != ExportRoute || d.ApprovedVersion != testedVersion {
			t.Errorf("delivery %d carries %s %s, want the resend approval", d.ID, d.ApprovedRoute, d.ApprovedVersion)
		}
		claimed = append(claimed, d.ID)
	}
	if !slices.Equal(claimed, []int64{3, 4}) {
		t.Errorf("claimed = %v, want the page and case file of W-1 and not the case file of W-2", claimed)
	}
}

// A page and a case file wait in the outbox under recipients A. Before the
// upgrade, an operator approves recipients B, and version 9 gives both the
// approval of B. After the upgrade, B gets neither on its own: both stay
// private until an operator releases them, one kind at a time. A page
// queued after the approval of B, and a case file that an operator
// released under B, still go out. The test starts from version 8, where an
// older build approved B, and from version 12, where version 9 already ran.
// It queues the page and the case file an hour before the approval, and
// in the same millisecond, where the stored times cannot tell the order.
// From version 16, the database holds what the first version 14 left: a
// delivery queued in the same millisecond still carries B, and version 18
// must hold it. From version 9 on, two case files share the queue time, and
// an operator released only one of them, so only that one reaches B, also
// after a restart.
func TestUpgradeHoldsDeliveriesQueuedBeforeTheApproval(t *testing.T) {
	approved, after := minute.Add(time.Hour), minute.Add(2*time.Hour)
	for _, tc := range []struct {
		from   int
		queued time.Time
		when   string
	}{{8, minute, "an hour before"}, {12, minute, "an hour before"}, {8, approved, "at"}, {12, approved, "at"},
		{16, approved, "at"}} {
		from, queued := tc.from, tc.queued
		t.Run(fmt.Sprintf("from version %d, queued %s the approval", from, tc.when), func(t *testing.T) {
			path, db := legacyDatabase(t, from)
			stamp, stampCols := "", ""
			if from >= 9 {
				// What version 9 left: every pending delivery carries B.
				stamp, stampCols = ", 'resend', '"+changedVersion+"'", ", approved_route, approved_version"
			}
			for _, q := range []struct {
				sql  string
				args []any
			}{
				{`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity, symptom, observed_at,
					case_link, attempts, next_try, provider, provider_ref, created_at, updated_at, kind, route, recipient_version)
					VALUES (1, NULL, 1, 'primary', 'accepted', '', 'test', ?1, '', 1, ?1, 'resend', 're_1', ?1, ?1, 'test',
						'resend', '` + testedVersion + `'),
					(2, NULL, 1, 'primary', 'accepted', '', 'test', ?2, '', 1, ?2, 'resend', 're_2', ?2, ?2, 'test',
						'resend', '` + changedVersion + `')`, []any{formatTime(queued.Add(-time.Minute)), formatTime(approved)}},
				{`INSERT INTO watches (id, source, service, environment, operation, credential_ref, outcome, mapping_version,
					mode, start_after, created_by, created_at, test_page_id, enabled_test_page_id, enabled_by, enabled_at,
					updated_at, approved_route, approved_version)
					VALUES (1, 'fictionalco-api', 'fictionalco-api', 'production', 'GET /v1/a', 'int_7f3a', 'success', 1,
						'enabled', 0, 'jon', ?1, 2, 2, 'jon', ?2, ?2, 'resend', '` + changedVersion + `')`,
					[]any{formatTime(queued.Add(-time.Hour)), formatTime(approved)}},
				{`INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
					first_seen, last_seen, opened_at, updated_at, watch_id, watch_matches)
					VALUES (42, 'fictionalco-api', 'production', '', 'int_7f3a', 'watch_match', 'critical', 'resolved',
						?1, ?1, ?1, ?1, 1, 1),
					(43, 'fictionalco-api', 'production', '', 'int_7f3a', 'watch_match', 'critical', 'detected',
						?2, ?2, ?2, ?2, 1, 1)`, []any{formatTime(queued), formatTime(after)}},
				{`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity, symptom, observed_at,
					case_link, attempts, next_try, created_at, updated_at, kind` + stampCols + `)
					VALUES (3, 42, 1, 'primary', 'pending', 'critical', 'Watch W-1: 1 match.', ?1, 'https://x/NW-42', 0, ?1,
						?1, ?1, 'page'` + stamp + `),
					(4, 42, 2, 'email', 'pending', 'critical', 'Case file of NW-42', ?1, 'https://x/NW-42', 0, ?1, ?1, ?1,
						'export'` + stamp + `),
					(5, 43, 1, 'primary', 'pending', 'critical', 'Watch W-1: 1 match.', ?2, 'https://x/NW-43', 0, ?2,
						?2, ?2, 'page'` + stamp + `)`, []any{formatTime(queued), formatTime(after)}},
			} {
				if _, err := db.Exec(q.sql, q.args...); err != nil {
					t.Fatal(err)
				}
			}
			want := []int64{5}
			if from >= 9 {
				if _, err := db.Exec(`UPDATE watches SET files_test_page_id = 2, files_version = ? WHERE id = 1`,
					changedVersion); err != nil {
					t.Fatal(err)
				}
				// An operator released case file 6 under B after version 9.
				var installation string
				if err := db.QueryRow(`SELECT value FROM meta WHERE key = 'installation_id'`).Scan(&installation); err != nil {
					t.Fatal(err)
				}
				at := formatTime(queued)
				if _, err := db.Exec(`INSERT INTO deliveries (id, incident_id, update_no, destination, status, severity,
					symptom, observed_at, case_link, attempts, next_try, created_at, updated_at, kind, approved_route,
					approved_version)
					VALUES (6, 42, 3, 'email', 'pending', 'critical', 'Case file of NW-42', ?, 'https://x/NW-42', 0, ?, ?, ?,
						'export', 'resend', ?)`, at, at, at, at, changedVersion); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`INSERT INTO audit (at, actor, action, target, result) VALUES (?, 'sara', ?, ?, 'released')`,
					formatTime(after), AuditDeliveryReleased, installation+"/NW-42/3/email"); err != nil {
					t.Fatal(err)
				}
				want = []int64{5, 6}
			}
			db.Close()

			s, err := Open(ctx, path, demo)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			w := watchFromList(t, s, 1)
			if w.FilesVersion != changedVersion || w.HeldPages != 1 || w.HeldCaseFiles != 1 ||
				w.DeliveryWarning() != WarningHeldBacklog {
				t.Fatalf("upgraded watch = %+v, warning %q; want the page and case file from before B held",
					w, w.DeliveryWarning())
			}
			// The notifier first claims after a restart, so the hold and the
			// audited release must both survive one.
			s.Close()
			if s, err = Open(ctx, path, demo); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			// claimAll sends every due delivery to B, as the notifier would.
			claimAll := func(at time.Time) []int64 {
				t.Helper()
				var ids []int64
				for {
					d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
					if err != nil {
						t.Fatal(err)
					}
					if !ok {
						return ids
					}
					if d.ApprovedRoute != ExportRoute || d.ApprovedVersion != changedVersion {
						t.Errorf("delivery %d carries %q %q, want the approval of B", d.ID, d.ApprovedRoute, d.ApprovedVersion)
					}
					if err := s.MarkAccepted(ctx, d, Receipt{Provider: "resend", ProviderRef: "re", Route: ExportRoute,
						RecipientVersion: changedVersion}, at); err != nil {
						t.Fatal(err)
					}
					ids = append(ids, d.ID)
				}
			}
			if got := claimAll(after); !slices.Equal(got, want) {
				t.Fatalf("claimed after the upgrade = %v, want %v and nothing from before the approval of B", got, want)
			}
			s.Close()

			// The deliveries stay private across a restart, until an operator
			// releases them: the case file first, then the page.
			if s, err = Open(ctx, path, demo); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if got := claimAll(after.Add(time.Hour)); len(got) != 0 {
				t.Fatalf("claimed after a restart = %v, want nothing", got)
			}
			r, err := s.ReleaseHeld(ctx, 1, ReleaseKinds{CaseFiles: true}, "sara", after)
			if err != nil || r.Released != 1 || r.Watch.HeldPages != 1 || r.Watch.HeldCaseFiles != 0 {
				t.Fatalf("release of the case files = %+v, %v", r, err)
			}
			if got := claimAll(after); !slices.Equal(got, []int64{4}) {
				t.Fatalf("claimed after the case-file release = %v, want the case file only", got)
			}
			if r, err = s.ReleaseHeld(ctx, 1, ReleaseKinds{Pages: true}, "sara", after); err != nil || r.Released != 1 {
				t.Fatalf("release of the pages = %+v, %v", r, err)
			}
			if got := claimAll(after); !slices.Equal(got, []int64{3}) {
				t.Fatalf("claimed after the page release = %v, want the page", got)
			}
		})
	}
}

// TestVersionWithoutItsTables opens a database that an earlier draft
// stamped with version 7 for its own tables. Migrations skip version 7 and
// apply the later versions on top, so only the table check can refuse it.
func TestVersionWithoutItsTables(t *testing.T) {
	path, db := legacyDatabase(t, 6)
	if _, err := db.Exec("PRAGMA user_version = 7"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	_, err := Open(ctx, path, demo)
	if err == nil || !strings.Contains(err.Error(), "missing tables: feeds, feed_gaps") ||
		!strings.Contains(err.Error(), fmt.Sprintf("schema version %d", latestVersion(t))) {
		t.Errorf("open a version 7 database without the feed tables: err = %v", err)
	}
}

func TestSchemaTables(t *testing.T) {
	s := openStore(t, Options{})
	rows, err := s.db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var have []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		have = append(have, name)
	}
	want := slices.Sorted(slices.Values(schemaTables))
	if !slices.Equal(have, want) {
		t.Errorf("tables of a new database = %v, want schemaTables %v", have, want)
	}
}
