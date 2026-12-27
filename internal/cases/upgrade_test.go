package cases

import (
	"database/sql"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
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
		if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 7 {
			t.Errorf("open %d: version %d, %v; want 7", open+1, version, err)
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

// TestVersionWithoutItsTables opens a database that an earlier draft
// stamped with version 7 for its own tables. Migrations skip version 7, so
// only the table check can refuse it.
func TestVersionWithoutItsTables(t *testing.T) {
	path, db := legacyDatabase(t, 6)
	if _, err := db.Exec("PRAGMA user_version = 7"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	_, err := Open(ctx, path, demo)
	if err == nil || !strings.Contains(err.Error(), "missing tables: feeds, feed_gaps") ||
		!strings.Contains(err.Error(), "schema version 7") {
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
