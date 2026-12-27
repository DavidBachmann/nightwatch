package demo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

const (
	crawlPageLimit = MaxPageLimit
	// crawlStartOffset keeps a crawl that waits for a minute clear of the
	// minute boundary, so all its requests land inside that minute.
	crawlStartOffset = 2 * time.Second
	// crawlLateStart is how far past its start time a crawl for a minute
	// may begin. A later start could spill into the next minute.
	crawlLateStart = time.Second
	crawlTimeout   = 10 * time.Second
	// crawlRetryPause is the wait before the one retry of a failed page.
	crawlRetryPause = 250 * time.Millisecond
)

// waiter tells the time and sleeps. Tests use a fake that moves its clock
// instead of sleeping.
type waiter interface {
	Now() time.Time
	SleepUntil(ctx context.Context, t time.Time) error
}

type systemWaiter struct{ clock.System }

func (w systemWaiter) SleepUntil(ctx context.Context, t time.Time) error {
	d := t.Sub(w.Now())
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ParseMinute reads "next-minute" or an RFC 3339 time on a minute boundary,
// and returns the start of that minute in UTC.
func ParseMinute(value string, now time.Time) (time.Time, error) {
	if value == "next-minute" {
		return now.UTC().Truncate(time.Minute).Add(time.Minute), nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("minute %q: want next-minute or an RFC 3339 time such as 2026-12-27T03:41:00Z", value)
	}
	if !t.Equal(t.Truncate(time.Minute)) {
		return time.Time{}, fmt.Errorf("minute %q is not on a minute boundary", value)
	}
	return t.UTC(), nil
}

// CrawlOptions configures one crawl shard.
type CrawlOptions struct {
	// Target is the base URL of the analytics API.
	Target string
	Token  string
	// Shard counts from 1 to Shards.
	Shard  int
	Shards int
	Pages  int
	// Retries is the number of pages that all shards together request a
	// second time.
	Retries  int
	Workers  int
	Deadline time.Duration
	// Minute is the UTC minute to run in. The crawl starts 2 seconds after
	// the minute begins. The zero value starts at once.
	Minute time.Time
	// JobID marks a backfill crawl. It needs RunKey and Minute, and every
	// request then sends an X-Request-Id that the run key derives from the
	// minute, page and attempt.
	JobID  string
	RunKey []byte
}

func (o CrawlOptions) validate() error {
	var p problems
	if err := checkBaseURL(o.Target); err != nil {
		p.add("target: %v", err)
	}
	if o.Token == "" {
		p.add("the integration token is empty")
	}
	if o.Shards < 1 || o.Shard < 1 || o.Shard > o.Shards {
		p.add("shard %d/%d: want i/n with 1 <= i <= n", o.Shard, o.Shards)
	}
	if err := checkPlan(o.Pages, o.Retries); err != nil {
		p.add("%v", err)
	}
	if o.Workers < 1 {
		p.add("workers must be at least 1")
	}
	if o.Deadline <= 0 {
		p.add("deadline must be positive")
	}
	if !o.Minute.IsZero() && crawlStartOffset+o.Deadline > time.Minute {
		p.add("deadline %s plus the %s start offset runs past the end of the minute", o.Deadline, crawlStartOffset)
	}
	switch {
	case o.JobID == "" && o.RunKey != nil:
		p.add("a run key needs a job ID")
	case o.JobID == "":
	case !jobIDPattern.MatchString(o.JobID):
		p.add("job ID must be 1 to 64 letters, digits, '.', '_' or '-'")
	case len(o.RunKey) != runKeySize:
		p.add("a backfill crawl needs a %d-byte run key", runKeySize)
	case o.Minute.IsZero():
		p.add("a backfill crawl needs an explicit start minute")
	}
	return p.err("crawl options")
}

func checkPlan(pages, retries int) error {
	switch {
	case pages < 1:
		return errors.New("pages must be at least 1")
	case retries < 0 || retries > pages:
		return fmt.Errorf("retries must be between 0 and pages (%d)", pages)
	case pages+retries > receipt.MaxRequestRefs:
		return fmt.Errorf("pages plus retries must not exceed %d, the request limit of one job receipt", receipt.MaxRequestRefs)
	}
	return nil
}

type plannedRequest struct {
	Page    int
	Attempt int
}

// planShard returns the requests of one shard in send order. Page p belongs
// to shard (p-1) mod shards + 1. After its first attempts, each shard
// requests the pages from 1 to retries that it owns a second time.
func planShard(shard, shards, pages, retries int) []plannedRequest {
	var plan []plannedRequest
	for p := shard; p <= pages; p += shards {
		plan = append(plan, plannedRequest{Page: p, Attempt: 1})
	}
	for p := shard; p <= retries; p += shards {
		plan = append(plan, plannedRequest{Page: p, Attempt: 2})
	}
	return plan
}

// CrawlSummary reports what one crawl shard did. Statuses and Errors count
// the final attempt of each planned request.
type CrawlSummary struct {
	Planned int
	// Sent counts planned requests that went out.
	Sent int
	// Retried counts second attempts after a 5xx answer or a transport
	// failure.
	Retried  int
	Statuses map[int]int
	// Errors counts requests whose final attempt failed in transport.
	Errors int
	// Skipped counts requests not sent before the deadline.
	Skipped  int
	Duration time.Duration
}

// Succeeded returns the number of requests with a 2xx answer.
func (s CrawlSummary) Succeeded() int {
	n := 0
	for status, count := range s.Statuses {
		if status >= 200 && status <= 299 {
			n += count
		}
	}
	return n
}

func (s CrawlSummary) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "planned %d, sent %d, retried %d, skipped %d, transport errors %d, duration %s\n",
		s.Planned, s.Sent, s.Retried, s.Skipped, s.Errors, s.Duration.Round(time.Millisecond))
	for _, status := range slices.Sorted(maps.Keys(s.Statuses)) {
		fmt.Fprintf(&b, "status %d: %d\n", status, s.Statuses[status])
	}
	return b.String()
}

// Crawl runs one shard against the analytics API and returns its summary.
// It sends an X-Request-Id only when opts.JobID is set.
func Crawl(ctx context.Context, opts CrawlOptions) (CrawlSummary, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = max(opts.Workers, 1)
	client := &http.Client{Transport: transport, Timeout: crawlTimeout}
	return crawl(ctx, client, systemWaiter{}, opts)
}

func crawl(ctx context.Context, client *http.Client, w waiter, opts CrawlOptions) (CrawlSummary, error) {
	if err := opts.validate(); err != nil {
		return CrawlSummary{}, err
	}
	plan := planShard(opts.Shard, opts.Shards, opts.Pages, opts.Retries)
	if !opts.Minute.IsZero() {
		startAt := opts.Minute.Add(crawlStartOffset)
		if err := w.SleepUntil(ctx, startAt); err != nil {
			return CrawlSummary{}, fmt.Errorf("wait for the start minute: %w", err)
		}
		if now := w.Now(); now.After(startAt.Add(crawlLateStart)) {
			return CrawlSummary{}, fmt.Errorf("too late: the crawl for %s had to start by %s, and it is %s",
				opts.Minute.Format(time.RFC3339), startAt.Add(crawlLateStart).Format(time.RFC3339), now.Format(time.RFC3339))
		}
	}

	ctx, cancel := context.WithTimeout(ctx, opts.Deadline)
	defer cancel()
	base := strings.TrimSuffix(opts.Target, "/")
	start := w.Now()

	var (
		mu  sync.Mutex
		sum = CrawlSummary{Planned: len(plan), Statuses: map[int]int{}}
		get = func(id string, page int) (int, error) {
			return getRecords(ctx, client, base, opts.Token, page, crawlPageLimit, id)
		}
	)
	work := make(chan plannedRequest)
	var wg sync.WaitGroup
	for range opts.Workers {
		wg.Go(func() {
			for req := range work {
				if ctx.Err() != nil {
					mu.Lock()
					sum.Skipped++
					mu.Unlock()
					continue
				}
				requestID := ""
				if opts.JobID != "" {
					requestID = backfillRequestID(opts.RunKey, opts.Minute, req.Page, req.Attempt)
				}
				status, err := get(requestID, req.Page)
				// The retry reuses the request ID, because it is the same
				// request. If the first attempt reached the app, the app
				// replaces the repeated ID and the retry stays unmatched.
				retried := false
				if (err != nil || status >= 500) && pause(ctx, crawlRetryPause) {
					retried = true
					status, err = get(requestID, req.Page)
				}
				mu.Lock()
				sum.Sent++
				if retried {
					sum.Retried++
				}
				if err != nil {
					sum.Errors++
				} else {
					sum.Statuses[status]++
				}
				mu.Unlock()
			}
		})
	}

feed:
	for i, req := range plan {
		select {
		case work <- req:
		case <-ctx.Done():
			mu.Lock()
			sum.Skipped += len(plan) - i
			mu.Unlock()
			break feed
		}
	}
	close(work)
	wg.Wait()
	sum.Duration = w.Now().Sub(start)
	return sum, nil
}

// pause waits for d. It returns false when ctx ends first.
func pause(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// getRecords requests one page from the analytics API and returns the
// status. It sends X-Request-Id only when requestID is not empty.
func getRecords(ctx context.Context, client *http.Client, base, token string, page, limit int, requestID string) (int, error) {
	u := fmt.Sprintf("%s/v1/records?page=%d&limit=%d", base, page, limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if requestID != "" {
		req.Header.Set("X-Request-Id", requestID)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, fmt.Errorf("read page %d: %w", page, err)
	}
	return resp.StatusCode, nil
}
