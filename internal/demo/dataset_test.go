package demo

import (
	"reflect"
	"testing"
	"time"
)

func TestDatasetCountAndPages(t *testing.T) {
	if got := PageCount(100); got != 843 {
		t.Errorf("PageCount(100) = %d, want 843", got)
	}
	last, err := pageRecords(843, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(last) != 91 {
		t.Errorf("last page holds %d records, want 91", len(last))
	}
	if last[90].Ref != "rec-084291" {
		t.Errorf("last record = %s, want rec-084291", last[90].Ref)
	}

	seen := map[string]bool{}
	for page := 1; page <= PageCount(100); page++ {
		records, err := pageRecords(page, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range records {
			if seen[r.Ref] {
				t.Fatalf("record %s appears twice", r.Ref)
			}
			seen[r.Ref] = true
		}
	}
	if len(seen) != DatasetSize {
		t.Errorf("pages hold %d distinct records, want %d", len(seen), DatasetSize)
	}

	after, err := pageRecords(844, 100)
	if err != nil || after == nil || len(after) != 0 {
		t.Errorf("pageRecords(844, 100) = %v, %v; want an empty page", after, err)
	}
	if huge, err := pageRecords(1<<62, 100); err != nil || len(huge) != 0 {
		t.Errorf("pageRecords(1<<62, 100) = %d records, %v; want an empty page", len(huge), err)
	}
}

func TestDatasetIsDeterministic(t *testing.T) {
	a, err := pageRecords(5, 20)
	if err != nil {
		t.Fatal(err)
	}
	b, err := pageRecords(5, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Error("the same page differs between calls")
	}
	if a[0].Ref != "rec-000081" || a[19].Ref != "rec-000100" {
		t.Errorf("page 5 at limit 20 spans %s to %s, want rec-000081 to rec-000100", a[0].Ref, a[19].Ref)
	}
	// Pin one record, so a change to the generator shows up in review.
	pinned := []recordJSON{
		{Ref: "rec-000001", AccountRef: "acct-0466", Event: "chart.created", OccurredAt: time.Date(2026, 11, 1, 0, 0, 16, 0, time.UTC)},
		{Ref: "rec-084291", AccountRef: "acct-0362", Event: "filter.applied", OccurredAt: time.Date(2026, 11, 30, 6, 25, 29, 0, time.UTC)},
	}
	for i, want := range pinned {
		if got := recordAt(i * (DatasetSize - 1)); got != want {
			t.Errorf("record %s = %+v, want %+v", want.Ref, got, want)
		}
	}

	accounts, events := map[string]bool{}, map[string]bool{}
	for i := 1; i < DatasetSize; i++ {
		prev, cur := recordAt(i-1), recordAt(i)
		if !cur.OccurredAt.After(prev.OccurredAt) {
			t.Fatalf("record %d is not later than record %d", i, i-1)
		}
		accounts[cur.AccountRef] = true
		events[cur.Event] = true
	}
	if len(accounts) < 1000 || len(events) != len(eventNames) {
		t.Errorf("dataset uses %d accounts and %d event names; want many accounts and every name", len(accounts), len(events))
	}
}

func TestPageLimitBounds(t *testing.T) {
	for _, tt := range []struct {
		page, limit int
		ok          bool
	}{
		{1, 1, true},
		{1, 100, true},
		{1, 0, false},
		{1, 101, false},
		{1, -1, false},
		{0, 10, false},
		{-3, 10, false},
	} {
		_, err := pageRecords(tt.page, tt.limit)
		if (err == nil) != tt.ok {
			t.Errorf("pageRecords(%d, %d) error = %v, want ok %v", tt.page, tt.limit, err, tt.ok)
		}
	}
}
