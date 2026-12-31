package cases

import (
	"database/sql"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// plan is how SQLite runs query, one step a line.
func plan(t *testing.T, s *Store, query string, args ...any) string {
	t.Helper()
	rows, err := s.db.QueryContext(ctx, `EXPLAIN QUERY PLAN `+query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var steps []string
	for rows.Next() {
		var (
			id, parent, unused int
			step               string
		)
		if err := rows.Scan(&id, &parent, &unused, &step); err != nil {
			t.Fatal(err)
		}
		steps = append(steps, step)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(steps, "\n")
}

// These queries run for each page view on a table of millions of rows. Each
// reads the conflicts, a bounded walk or the newest IDs, never every
// observation of an app or a feed.
func TestPlansReadNoWholeFeed(t *testing.T) {
	s := openStore(t, Options{CaseIDStart: 1})
	for name, tt := range map[string]struct {
		query string
		args  []any
		want  string
	}{
		"conflicts of a watch": {watchConflictsSQL, []any{0, "api", "api", "production", "", "", "GET /x", "GET /x"},
			"USING INDEX observations_conflicted"},
		"walk to the first live": {firstLive.walkSQL(), []any{"api", edgeWalk, "2026"}, "USING INDEX observations_feed_completed"},
		"walk to the last live":  {lastLive.walkSQL(), []any{"api", edgeWalk, "2026"}, "USING INDEX observations_feed_completed"},
		"newer first live":       {firstLive.newerSQL(), []any{5, "api", "2026"}, "USING INTEGER PRIMARY KEY (rowid>?)"},
		"newer last live":        {lastLive.newerSQL(), []any{5, "api", "2026"}, "USING INTEGER PRIMARY KEY (rowid>?)"},
	} {
		got := plan(t, s, tt.query, tt.args...)
		if !strings.Contains(got, tt.want) || strings.Contains(got, "observations_scope") || strings.Contains(got, "SCAN o") {
			t.Errorf("%s: plan =\n%s\nwant %q", name, got, tt.want)
		}
	}
}

// The remembered edge always equals the one that the whole table gives,
// also with late lines, history before the live lines and a later pairing.
func TestLiveEdgeMatchesTheTable(t *testing.T) {
	s := openStore(t, Options{CaseIDStart: 1})
	r := rand.New(rand.NewPCG(1, 2))
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	pairings := []time.Time{start, start.Add(40 * time.Hour), start.Add(90 * time.Hour)}
	if _, err := s.ImportHistory(ctx, HistoryRequest{Scope: BaselineScope{Feed: "api", Bindings: []string{"b"}},
		Observations: weeklyObservations("old", edgeWalk+5, start.Add(-time.Hour)), Lines: 1, Hole: time.Hour, Actor: "jon"}, start); err != nil {
		t.Fatal(err)
	}
	edges := func(step int) {
		t.Helper()
		for _, k := range []edgeKind{firstLive, lastLive} {
			for _, at := range pairings {
				var want string
				if err := s.db.QueryRowContext(ctx, k.fullSQL(), "api", formatTime(at)).Scan(&want); err != nil {
					t.Fatal(err)
				}
				var got time.Time
				if err := s.inTx(ctx, func(tx *sql.Tx) (err error) {
					got, err = s.liveEdge(ctx, tx, k, "api", at)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if (want == "") != got.IsZero() || want != "" && formatTime(got) != want {
					t.Fatalf("step %d: %s of %s = %s, want %q", step, k.function, at, got, want)
				}
			}
		}
	}
	edges(-1)
	for i := range 120 {
		at := start.Add(time.Duration(i) * time.Hour)
		var obs []observe.Observation
		for j := range 1 + r.IntN(4) {
			late := time.Duration(0)
			if r.IntN(5) == 0 {
				late = time.Duration(r.IntN(200)) * time.Hour
			}
			obs = append(obs, weeklyObservations(fmt.Sprintf("s%d-%d", i, j), 1, at.Add(-late))...)
		}
		if _, err := s.RecordObservations(ctx, []string{"api", "other"}[r.IntN(8)/7], obs, at); err != nil {
			t.Fatal(err)
		}
		if r.IntN(3) > 0 {
			edges(i)
		}
	}
	// A store that opens again finds the same edges.
	s.edges = liveEdges{}
	edges(999)
}
