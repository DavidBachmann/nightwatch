package demo

import (
	"errors"
	"fmt"
	"time"
)

// DatasetSize is the number of records the analytics API serves.
const DatasetSize = 84_291

// Page size limits of GET /v1/records.
const (
	MaxPageLimit     = 100
	defaultPageLimit = 100
)

// recordJSON is one synthetic analytics event. Its fields are made up and
// refer to no real person.
type recordJSON struct {
	Ref        string    `json:"ref"`
	AccountRef string    `json:"account_ref"`
	Event      string    `json:"event"`
	OccurredAt time.Time `json:"occurred_at"`
}

var eventNames = [...]string{
	"dashboard.viewed",
	"report.exported",
	"chart.created",
	"filter.applied",
	"segment.saved",
	"alert.muted",
	"query.run",
	"widget.resized",
}

// datasetStart is the time of the first record. Records follow every 30
// seconds, so the dataset spans about 29 days.
var datasetStart = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

// PageCount returns the number of pages at limit records per page.
func PageCount(limit int) int {
	if limit < 1 {
		return 0
	}
	return (DatasetSize + limit - 1) / limit
}

// pageRecords returns the records on page, counted from 1, at limit records per
// page. A page after the last one is empty.
func pageRecords(page, limit int) ([]recordJSON, error) {
	if page < 1 {
		return nil, errors.New("page must be a positive integer")
	}
	if limit < 1 || limit > MaxPageLimit {
		return nil, fmt.Errorf("limit must be between 1 and %d", MaxPageLimit)
	}
	// Checking the page count first keeps (page-1)*limit from overflowing.
	if page > PageCount(limit) {
		return []recordJSON{}, nil
	}
	first, count := pageRange(page, limit)
	records := make([]recordJSON, count)
	for i := range records {
		records[i] = recordAt(first + i)
	}
	return records, nil
}

// pageRange returns the index of the first record on a valid page and the
// number of records on it.
func pageRange(page, limit int) (first, count int) {
	first = (page - 1) * limit
	return first, min(limit, DatasetSize-first)
}

// recordRef returns the ref of the record at index i, counted from 0.
func recordRef(i int) string { return fmt.Sprintf("rec-%06d", i+1) }

// recordAt builds the record at index i, counted from 0. The same index
// always gives the same record.
func recordAt(i int) recordJSON {
	h := mix(uint64(i + 1))
	return recordJSON{
		Ref:        recordRef(i),
		AccountRef: fmt.Sprintf("acct-%04d", h%2000+1),
		Event:      eventNames[(h>>16)%uint64(len(eventNames))],
		// The jitter stays under the 30-second step, so times only grow.
		OccurredAt: datasetStart.Add(time.Duration(i)*30*time.Second + time.Duration((h>>32)%30)*time.Second),
	}
}

// mix is the splitmix64 finalizer. It spreads consecutive indexes over
// unrelated values without a random source.
func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}
