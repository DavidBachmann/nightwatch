package inquiry

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ErrNoHeadlineSubset means the case leads with the whole window, so it has
// no narrower set of completions to reconcile.
var ErrNoHeadlineSubset = errors.New("the case leads with the whole window, so it has no narrower set of completions to list; run the investigation with a focus")

// Reconciliation is the private list of the headline subset's successful
// completions, for the credential's owner to check against its own records.
// It lists request IDs only when the snapshot confirms they are unique;
// otherwise it lists time ranges and counts, and Reason says why.
type Reconciliation struct {
	CaseID   string
	Subset   string
	Selector Selector
	// Unit is the unit of the counts: requests or completion lines.
	Unit     Unit
	ByID     bool
	Reason   string
	Requests []ReconciledRequest
	Ranges   []ReconciledRange
}

// ReconciledRequest is one successful request in the list.
type ReconciledRequest struct {
	RequestID string
	Time      time.Time
	Operation string
}

// ReconciledRange counts successful completions of one operation in one
// minute.
type ReconciledRange struct {
	Window    Interval
	Operation string
	Count     int
}

// Reconcile builds the reconciliation list for the case's headline subset.
// It lists request IDs only when the owner confirmed they are unique and
// every member of the subset names a unique request, as the unit of the
// subset's successful count says.
func (s *Store) Reconcile(ctx context.Context, c *Case) (Reconciliation, error) {
	if c.Headline.Subset == windowSubset {
		return Reconciliation{}, fmt.Errorf("reconcile: %w", ErrNoHeadlineSubset)
	}
	sub, ok := c.subset(c.Headline.Subset)
	if !ok {
		return Reconciliation{}, fmt.Errorf("reconcile: case has no subset %s", c.Headline.Subset)
	}
	r := newReader(c)
	want := r.fact(sub.Ref, MetricSuccessful)
	if r.err != nil {
		return Reconciliation{}, fmt.Errorf("reconcile: %w", r.err)
	}
	var stored int64
	if err := s.db.QueryRowContext(ctx, `SELECT members FROM subsets WHERE case_id = ? AND ref = ? AND snapshot_id = ?`,
		c.ID, sub.Ref, c.Snapshot).Scan(&stored); err != nil {
		return Reconciliation{}, fmt.Errorf("reconcile: subset %s of case %s: %w", sub.Ref, c.ID, err)
	}
	if stored != sub.Members {
		return Reconciliation{}, fmt.Errorf("reconcile: subset %s does not match the store", sub.Ref)
	}
	sn, err := loadSnapshot(ctx, s.db, c.Snapshot)
	if err != nil {
		return Reconciliation{}, fmt.Errorf("reconcile: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT o.request_id, o.time, o.operation FROM observations o
		JOIN subset_members m ON m.seq = o.seq
		WHERE m.case_id = ? AND m.ref = ? AND o.snapshot_id = ? AND o.outcome = 'success'
		ORDER BY o.time, o.seq`, c.ID, sub.Ref, c.Snapshot)
	if err != nil {
		return Reconciliation{}, fmt.Errorf("reconcile: %w", err)
	}
	defer rows.Close()
	var reqs []ReconciledRequest
	for rows.Next() {
		var (
			x ReconciledRequest
			t string
		)
		if err := rows.Scan(&x.RequestID, &t, &x.Operation); err != nil {
			return Reconciliation{}, fmt.Errorf("reconcile: %w", err)
		}
		if x.Time, err = parseDBTime(t); err != nil {
			return Reconciliation{}, fmt.Errorf("reconcile: %w", err)
		}
		reqs = append(reqs, x)
	}
	if err := rows.Err(); err != nil {
		return Reconciliation{}, fmt.Errorf("reconcile: %w", err)
	}
	if int64(len(reqs)) != want.int() {
		return Reconciliation{}, fmt.Errorf("reconcile: the store holds %d successful members of %s, the case says %d",
			len(reqs), sub.Ref, want.int())
	}

	rec := Reconciliation{CaseID: c.ID, Subset: sub.Ref, Selector: sub.Selector, Unit: want.Unit}
	switch {
	case !sn.info.OwnerConfirmedUnique:
		rec.Reason = "Request IDs in this export are not confirmed unique, so the list gives time ranges and counts instead."
	case want.Unit != UnitRequests:
		rec.Reason = "Some completions in this list have no unique request ID, so the list gives time ranges and counts instead."
	}
	if rec.Reason == "" {
		rec.ByID = true
		rec.Requests = reqs
		return rec, nil
	}
	type key struct {
		minute    int64
		operation string
	}
	index := map[key]int{}
	for _, x := range reqs {
		minute := x.Time.Truncate(time.Minute)
		k := key{minute.UnixNano(), x.Operation}
		if i, ok := index[k]; ok {
			rec.Ranges[i].Count++
			continue
		}
		index[k] = len(rec.Ranges)
		rec.Ranges = append(rec.Ranges, ReconciledRange{
			Window:    Interval{From: minute, To: minute.Add(time.Minute)},
			Operation: x.Operation,
			Count:     1,
		})
	}
	slices.SortStableFunc(rec.Ranges, func(a, b ReconciledRange) int {
		if c := a.Window.From.Compare(b.Window.From); c != 0 {
			return c
		}
		return strings.Compare(a.Operation, b.Operation)
	})
	return rec, nil
}

// Len is the number of successful completions the list covers.
func (r Reconciliation) Len() int {
	if r.ByID {
		return len(r.Requests)
	}
	n := 0
	for _, x := range r.Ranges {
		n += x.Count
	}
	return n
}

func (r Reconciliation) header() []string {
	lines := []string{
		"PRIVATE. This file comes from a private investigation. Review it before you share it.",
		fmt.Sprintf("It lists %s for %s, %s.", count(int64(r.Len()), r.Unit, "successful"),
			r.Selector.Operation, windowText(r.Selector.Window)),
	}
	if r.ByID {
		lines = append(lines,
			"Fields: request ID, completion time in UTC, operation. The file holds no tenant, credential or record values.",
			"The recipient needs its own job history with these request IDs to reconcile them.")
	} else {
		lines = append(lines, r.Reason,
			"Fields: range start and end in UTC, operation, and the count of successful "+manyOf(r.Unit)+". The file holds no request IDs.")
	}
	return lines
}

// Bytes renders the list: comment lines that mark it private and describe
// the fields, then CSV.
func (r Reconciliation) Bytes() []byte {
	var b bytes.Buffer
	for _, l := range r.header() {
		b.WriteString("# " + l + "\n")
	}
	w := csv.NewWriter(&b)
	if r.ByID {
		w.Write([]string{"request_id", "time_utc", "operation"})
		for _, x := range r.Requests {
			w.Write([]string{x.RequestID, x.Time.UTC().Format("2006-01-02T15:04:05.000Z"), x.Operation})
		}
	} else {
		w.Write([]string{"from_utc", "to_utc", "operation", "count"})
		for _, x := range r.Ranges {
			w.Write([]string{x.Window.From.UTC().Format(time.RFC3339), x.Window.To.UTC().Format(time.RFC3339),
				x.Operation, fmt.Sprint(x.Count)})
		}
	}
	w.Flush()
	return b.Bytes()
}

// Preview shows the header and the first rows, so the operator can check
// the fields before the file is written.
func (r Reconciliation) Preview(rows int) string {
	lines := strings.Split(strings.TrimRight(string(r.Bytes()), "\n"), "\n")
	head := len(r.header()) + 1
	if len(lines) <= head+rows {
		return strings.Join(lines, "\n") + "\n"
	}
	return strings.Join(lines[:head+rows], "\n") + fmt.Sprintf("\n... %d more rows\n", len(lines)-head-rows)
}

// WriteFile writes the list to path, readable only by its owner.
func (r Reconciliation) WriteFile(path string) error {
	if err := writePrivateFile(path, r.Bytes()); err != nil {
		return fmt.Errorf("write reconciliation list: %w", err)
	}
	return nil
}
