package inquiry

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The list holds exactly the headline subset's successful requests: here,
// the 47 changed requests and none of the denied attempts or the request
// at the window's end.
func TestReconcileListsRequestIDs(t *testing.T) {
	t.Parallel()
	s, c := exampleCase(t, "loki", true)
	rec, err := s.Reconcile(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.ByID || rec.Len() != 47 || rec.Reason != "" {
		t.Fatalf("reconciliation = by ID %t, %d requests, reason %q", rec.ByID, rec.Len(), rec.Reason)
	}
	path := filepath.Join(t.TempDir(), "reconcile.csv")
	if err := os.WriteFile(path, []byte("old content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rec.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("file mode = %v, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.HasPrefix(text, "# PRIVATE. ") {
		t.Errorf("file does not start with the private mark:\n%s", text)
	}
	for _, leak := range []string{"hotel_", "int_7f3a", "analytics-vendor"} {
		if strings.Contains(text, leak) {
			t.Errorf("file holds %q", leak)
		}
	}
	var body []string
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(l, "#") {
			body = append(body, l)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(strings.Join(body, "\n"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 48 || strings.Join(rows[0], ",") != "request_id,time_utc,operation" {
		t.Fatalf("rows = %d, header %v", len(rows), rows[0])
	}
	for i, row := range rows[1:] {
		want := fmt.Sprintf("sl-28-%d", 812+i)
		if row[0] != want || row[2] != example().changed || !strings.HasPrefix(row[1], "2026-12-28T03:41:5") {
			t.Errorf("row %d = %v, want %s", i, row, want)
		}
	}
}

// Without trusted unique request IDs the list gives time ranges and counts,
// and says why.
func TestReconcileFallsBackToRanges(t *testing.T) {
	t.Parallel()
	s, c := exampleCase(t, "express", true)
	rec, err := s.Reconcile(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ByID || len(rec.Requests) != 0 || len(rec.Ranges) != 1 || rec.Ranges[0].Count != 47 {
		t.Fatalf("reconciliation = %+v", rec)
	}
	out := string(rec.Bytes())
	for _, want := range []string{
		"# It lists 47 successful completion lines for GET /api/v1/hotels/:hotelId/guests/export.csv, 2026-12-28 03:30 to 04:00 UTC.\n",
		"# Request IDs in this export are not confirmed unique, so the list gives time ranges and counts instead.\n",
		"from_utc,to_utc,operation,count\n2026-12-28T03:41:00Z,2026-12-28T03:42:00Z,GET /api/v1/hotels/:hotelId/guests/export.csv,47\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}

	// A request ID inside an ID scope does not name a unique request, even
	// when the owner confirmed uniqueness.
	obs := smallObservations([]night{{20, map[string]int{"GET /a": 2}}}, "k1")
	obs[2].RequestID, obs[2].IDScope = obs[1].RequestID, "machine-2"
	s2 := newStore(t)
	c2 := investigate(t, s2, obs, Question{Window: smallWindow, Focus: "GET /a"})
	rec2, err := s2.Reconcile(context.Background(), c2)
	if err != nil {
		t.Fatal(err)
	}
	if rec2.ByID || !strings.HasPrefix(rec2.Reason, "Some completions in this list have no unique request ID") {
		t.Errorf("reconciliation = by ID %t, reason %q", rec2.ByID, rec2.Reason)
	}
	if p := rec2.Preview(5); !strings.Contains(p, "GET /a,2") {
		t.Errorf("preview = %s", p)
	}
}

// A case from another store cannot draw on this store's membership, and a
// list must hold as many completions as the case's fact says.
func TestReconcileRefusesForeignCase(t *testing.T) {
	t.Parallel()
	s, c := exampleCase(t, "app", true)
	if _, err := newStore(t).Reconcile(context.Background(), c); err == nil {
		t.Error("reconciled a case the store does not hold")
	}
	changed := clone(c)
	for i, f := range changed.Facts {
		if f.Subset == changed.Headline.Subset && f.Metric == MetricSuccessful && f.Window.equal(changed.Window) {
			*changed.Facts[i].Value = 46
		}
	}
	if _, err := s.Reconcile(context.Background(), changed); err == nil || !strings.Contains(err.Error(), "the case says 46") {
		t.Errorf("err = %v, want a count mismatch", err)
	}
}

// A case that leads with the whole window has nothing narrower to list.
func TestReconcileNeedsAHeadlineSubset(t *testing.T) {
	t.Parallel()
	s, c := exampleCase(t, "ordinary", false)
	if _, err := s.Reconcile(context.Background(), c); !errors.Is(err, ErrNoHeadlineSubset) {
		t.Errorf("err = %v, want ErrNoHeadlineSubset", err)
	}
}
