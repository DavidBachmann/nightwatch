package demo

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

var (
	crawlMinute = time.Date(2026, 12, 27, 4, 41, 0, 0, time.UTC)
	testRunKey  = bytes.Repeat([]byte{9}, runKeySize)
)

func TestPlanShardCoversEveryPageOnce(t *testing.T) {
	for _, shards := range []int{1, 2, 3, 7} {
		for _, retries := range []int{0, 4, 10} {
			pages := 843
			seen := map[plannedRequest]int{}
			sizes := []int{}
			for shard := 1; shard <= shards; shard++ {
				plan := planShard(shard, shards, pages, retries)
				sizes = append(sizes, len(plan))
				retrying := false
				for _, req := range plan {
					seen[req]++
					if req.Attempt == 2 {
						retrying = true
					} else if retrying {
						t.Fatalf("shards %d: shard %d sends a first attempt after a retry", shards, shard)
					}
				}
			}
			total := 0
			for req, n := range seen {
				total += n
				if n != 1 {
					t.Errorf("shards %d retries %d: %+v sent %d times", shards, retries, req, n)
				}
			}
			if total != pages+retries {
				t.Errorf("shards %d retries %d: %d requests, want %d", shards, retries, total, pages+retries)
			}
			for p := 1; p <= pages; p++ {
				if seen[plannedRequest{p, 1}] != 1 {
					t.Errorf("shards %d: page %d first attempt missing", shards, p)
				}
				if (seen[plannedRequest{p, 2}] == 1) != (p <= retries) {
					t.Errorf("shards %d retries %d: page %d retry is wrong", shards, retries, p)
				}
			}
			if slices.Max(sizes)-slices.Min(sizes) > 2 {
				t.Errorf("shards %d: uneven shard sizes %v", shards, sizes)
			}
		}
	}
}

// pageRecorder stands in for the analytics API and records each request.
// fail decides the status of a request; nil answers 200.
type pageRecorder struct {
	mu       sync.Mutex
	ids      []string
	idsByPg  map[int][]string
	pages    map[int]int
	noHeader int
	fail     func(page, attempt int) int
}

func (p *pageRecorder) server(t *testing.T) *httptest.Server {
	p.pages = map[int]int{}
	p.idsByPg = map[int][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if r.Header.Get("Authorization") != "Bearer "+integrationToken || r.URL.Query().Get("limit") != "100" {
			t.Errorf("crawl request has the wrong token or limit: %s", r.URL)
		}
		p.mu.Lock()
		p.pages[page]++
		attempt := p.pages[page]
		if id, ok := r.Header["X-Request-Id"]; ok {
			p.ids = append(p.ids, id[0])
			p.idsByPg[page] = append(p.idsByPg[page], id[0])
		} else {
			p.noHeader++
		}
		p.mu.Unlock()
		status := http.StatusOK
		if p.fail != nil {
			status = p.fail(page, attempt)
		}
		if status == 0 {
			// Drop the connection, so the client sees a transport error.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.WriteHeader(status)
		w.Write([]byte(`{"records":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func crawlOptions(target string, shard int) CrawlOptions {
	return CrawlOptions{Target: target, Token: integrationToken, Shard: shard, Shards: 3, Pages: 843, Retries: 4,
		Workers: 8, Deadline: 20 * time.Second}
}

func backfillOptions(target string, shard int) CrawlOptions {
	o := crawlOptions(target, shard)
	o.JobID, o.RunKey, o.Minute = "backfill-7", testRunKey, crawlMinute
	return o
}

// onTime is a waiter whose clock reaches the crawl minute when it sleeps.
func onTime() *fakeWaiter {
	return &fakeWaiter{Fake: clock.NewFake(crawlMinute.Add(-40 * time.Second))}
}

func signerConfig(evidenceURL string) SyncConfig {
	return SyncConfig{
		CredentialRef: "cred-17",
		DatasetScope:  "analytics.records",
		Evidence:      Endpoint{URL: evidenceURL, Token: "scheduler-token"},
		SchedulerKey:  testSchedulerKey(),
	}
}

func backfill() BackfillOptions {
	return BackfillOptions{JobID: "backfill-7", RunKey: testRunKey, Minute: crawlMinute, Pages: 843, Retries: 4, ApprovedBy: "data-team-lead"}
}

func TestBackfillReceiptMatchesCrawlRequestIDs(t *testing.T) {
	rec := &pageRecorder{}
	api := rec.server(t)
	stored := &jobReceipts{}
	ev := stored.server(t, "scheduler-token")

	for shard := 1; shard <= 3; shard++ {
		sum, err := crawl(context.Background(), http.DefaultClient, onTime(), backfillOptions(api.URL, shard))
		if err != nil {
			t.Fatal(err)
		}
		if sum.Skipped != 0 || sum.Errors != 0 || sum.Retried != 0 || sum.Succeeded() != sum.Planned {
			t.Fatalf("shard %d: %s", shard, sum)
		}
	}
	if rec.noHeader != 0 || len(rec.ids) != 847 {
		t.Fatalf("crawl sent %d requests with an ID and %d without, want 847 and 0", len(rec.ids), rec.noHeader)
	}
	for p := 1; p <= 843; p++ {
		want := 1
		if p <= 4 {
			want = 2
		}
		if rec.pages[p] != want {
			t.Errorf("page %d requested %d times, want %d", p, rec.pages[p], want)
		}
	}

	now := crawlMinute.Add(50 * time.Second)
	r, status, err := postBackfillReceipt(context.Background(), http.DefaultClient, clock.NewFake(now), signerConfig(ev.URL), backfill())
	if err != nil || status != "accepted" {
		t.Fatalf("postBackfillReceipt = %q, %v", status, err)
	}
	posted := stored.byID()["backfill-7"]
	if err := receipt.Verify(testSchedulerKey().Public().(ed25519.PublicKey), posted); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !slices.Equal(posted.RequestRefs, r.RequestRefs) {
		t.Error("the posted receipt differs from the returned one")
	}
	if posted.JobKind != receipt.KindBackfill || posted.ApprovedBy != "data-team-lead" ||
		!posted.WindowStart.Equal(crawlMinute) || !posted.WindowEnd.Equal(crawlMinute.Add(time.Minute)) ||
		!posted.SignedAt.Equal(now) || !posted.CoverageThrough.Equal(now) {
		t.Errorf("receipt = %+v", posted)
	}

	sent := slices.Sorted(slices.Values(rec.ids))
	signed := slices.Sorted(slices.Values(posted.RequestRefs))
	if !slices.Equal(sent, signed) {
		t.Error("the receipt's request_refs differ from the IDs the crawl sent")
	}
	if len(slices.Compact(signed)) != 847 {
		t.Error("request IDs repeat")
	}
	// The receipt lists IDs in page order: first attempts, then retries.
	id := func(page, attempt int) string { return backfillRequestID(testRunKey, crawlMinute, page, attempt) }
	if posted.RequestRefs[0] != id(1, 1) || posted.RequestRefs[842] != id(843, 1) || posted.RequestRefs[843] != id(1, 2) {
		t.Error("request_refs are not in page order")
	}
}

func TestBackfillReceiptRefusedOnceTheMinuteEnds(t *testing.T) {
	stored := &jobReceipts{}
	ev := stored.server(t, "scheduler-token")
	for _, now := range []time.Time{crawlMinute.Add(time.Minute), crawlMinute.Add(time.Minute + 30*time.Second)} {
		_, _, err := postBackfillReceipt(context.Background(), http.DefaultClient, clock.NewFake(now), signerConfig(ev.URL), backfill())
		if err == nil || !strings.Contains(err.Error(), "complete scheduler coverage") {
			t.Errorf("at %s: error = %v, want a refusal that explains the coverage", now.Format(time.TimeOnly), err)
		}
	}
	// Before the crawl starts is fine: the backfill is approved in advance.
	if _, _, err := postBackfillReceipt(context.Background(), http.DefaultClient, clock.NewFake(crawlMinute.Add(-time.Minute)), signerConfig(ev.URL), backfill()); err != nil {
		t.Errorf("before the minute: %v", err)
	}
	if n := len(stored.byID()); n != 1 {
		t.Errorf("evidence got %d receipts, want only the early one", n)
	}
}

func TestCrawlWithoutJobIDSendsNoRequestID(t *testing.T) {
	rec := &pageRecorder{}
	api := rec.server(t)
	sum, err := crawl(context.Background(), http.DefaultClient, systemWaiter{}, crawlOptions(api.URL, 2))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Planned != 282 || sum.Succeeded() != 282 {
		t.Errorf("shard 2/3 summary: %s", sum)
	}
	if len(rec.ids) != 0 || rec.noHeader != 282 {
		t.Errorf("crawl sent %d request IDs, want none", len(rec.ids))
	}
}

func TestCrawlRetriesAFailedPageOnce(t *testing.T) {
	rec := &pageRecorder{fail: func(page, attempt int) int {
		switch {
		case page == 4 && attempt == 1:
			return http.StatusServiceUnavailable
		case page == 7 && attempt == 1:
			return 0
		case page == 10:
			return http.StatusBadGateway
		case page == 13:
			return http.StatusTooManyRequests
		}
		return http.StatusOK
	}}
	api := rec.server(t)
	opts := backfillOptions(api.URL, 1)
	opts.Pages, opts.Retries = 15, 0
	// Without keep-alives the transport cannot replay a GET on its own after
	// a dropped connection, so every retry here is the crawl's.
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	sum, err := crawl(context.Background(), client, onTime(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Planned != 5 || sum.Retried != 3 || sum.Succeeded() != 3 || sum.Statuses[http.StatusBadGateway] != 1 ||
		sum.Statuses[http.StatusTooManyRequests] != 1 || sum.Errors != 0 {
		t.Errorf("summary: %s", sum)
	}
	for _, page := range []int{4, 7, 10} {
		ids := rec.idsByPg[page]
		if len(ids) != 2 || ids[0] != ids[1] {
			t.Errorf("page %d: request IDs %v, want two equal IDs", page, ids)
		}
	}
	if rec.pages[13] != 1 {
		t.Errorf("a 429 was retried")
	}
}

func TestCrawlStopsAtDeadline(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	t.Cleanup(api.Close)
	opts := crawlOptions(api.URL, 1)
	opts.Workers = 2
	opts.Deadline = 100 * time.Millisecond
	start := time.Now()
	sum, err := crawl(context.Background(), http.DefaultClient, systemWaiter{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("crawl took %s past a 100ms deadline", time.Since(start))
	}
	if sum.Errors != 2 || sum.Retried != 0 || sum.Skipped != sum.Planned-2 || sum.Succeeded() != 0 {
		t.Errorf("summary: %s", sum)
	}
}

func TestCrawlWaitsForTheMinute(t *testing.T) {
	rec := &pageRecorder{}
	api := rec.server(t)
	w := onTime()
	opts := crawlOptions(api.URL, 1)
	opts.Minute = crawlMinute
	if _, err := crawl(context.Background(), http.DefaultClient, w, opts); err != nil {
		t.Fatal(err)
	}
	if got := w.Now(); !got.Equal(crawlMinute.Add(2 * time.Second)) {
		t.Errorf("crawl started at %v, want 2 seconds past the minute", got)
	}
}

func TestCrawlRefusesALateStart(t *testing.T) {
	rec := &pageRecorder{}
	api := rec.server(t)
	for _, tt := range []struct {
		now  time.Time
		late bool
	}{
		{crawlMinute.Add(3 * time.Second), false},
		{crawlMinute.Add(3*time.Second + time.Millisecond), true},
		{crawlMinute.Add(30 * time.Second), true},
	} {
		w := &fakeWaiter{Fake: clock.NewFake(tt.now)}
		_, err := crawl(context.Background(), http.DefaultClient, w, backfillOptions(api.URL, 1))
		if late := err != nil && strings.Contains(err.Error(), "too late"); late != tt.late {
			t.Errorf("start at %s: error = %v, want late %v", tt.now.Format(time.TimeOnly), err, tt.late)
		}
	}
}

func TestCrawlRejectsBadOptions(t *testing.T) {
	for name, edit := range map[string]func(*CrawlOptions){
		"shard zero":                  func(o *CrawlOptions) { o.Shard = 0 },
		"shard past n":                func(o *CrawlOptions) { o.Shard = 4 },
		"no token":                    func(o *CrawlOptions) { o.Token = "" },
		"retries > pages":             func(o *CrawlOptions) { o.Retries = 844 },
		"no workers":                  func(o *CrawlOptions) { o.Workers = 0 },
		"bad job ID":                  func(o *CrawlOptions) { o.JobID = "job id" },
		"relative target":             func(o *CrawlOptions) { o.Target = "/v1" },
		"too many to sign":            func(o *CrawlOptions) { o.Pages = receipt.MaxRequestRefs; o.Retries = 1 },
		"backfill without a minute":   func(o *CrawlOptions) { o.Minute = time.Time{} },
		"backfill without a run key":  func(o *CrawlOptions) { o.RunKey = nil },
		"short run key":               func(o *CrawlOptions) { o.RunKey = o.RunKey[:16] },
		"run key without a job ID":    func(o *CrawlOptions) { o.JobID = "" },
		"deadline past the minute":    func(o *CrawlOptions) { o.Deadline = 58*time.Second + time.Millisecond },
		"attack deadline past minute": func(o *CrawlOptions) { o.JobID, o.RunKey, o.Deadline = "", nil, 59*time.Second },
	} {
		opts := backfillOptions("http://localhost:1", 1)
		edit(&opts)
		if _, err := crawl(context.Background(), http.DefaultClient, onTime(), opts); err == nil {
			t.Errorf("%s: crawl accepted the options", name)
		}
	}
	opts := backfillOptions("http://localhost:1", 1)
	opts.Deadline = 58 * time.Second
	if err := opts.validate(); err != nil {
		t.Errorf("a deadline that ends on the minute was refused: %v", err)
	}
}

func TestBackfillRequestIDsAreKeyed(t *testing.T) {
	id := backfillRequestID(testRunKey, crawlMinute, 12, 1)
	if !uuidPattern.MatchString(id) || id[14] != '8' || !slices.Contains([]byte("89ab"), id[19]) {
		t.Errorf("ID %q is not a version 8 UUID", id)
	}
	if !requestIDPattern.MatchString(id) {
		t.Errorf("the API would replace ID %q", id)
	}
	if backfillRequestID(testRunKey, crawlMinute, 12, 1) != id {
		t.Error("the same inputs give different IDs")
	}
	otherKey := bytes.Repeat([]byte{8}, runKeySize)
	for name, other := range map[string]string{
		"run key": backfillRequestID(otherKey, crawlMinute, 12, 1),
		"minute":  backfillRequestID(testRunKey, crawlMinute.Add(time.Minute), 12, 1),
		"page":    backfillRequestID(testRunKey, crawlMinute, 13, 1),
		"attempt": backfillRequestID(testRunKey, crawlMinute, 12, 2),
	} {
		if other == id {
			t.Errorf("another %s gives the same ID %q", name, id)
		}
	}
}

func TestBackfillPlan(t *testing.T) {
	var a, b bytes.Buffer
	if err := WriteBackfillPlan(&a); err != nil {
		t.Fatal(err)
	}
	if err := WriteBackfillPlan(&b); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{}
	for line := range strings.Lines(a.String()) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("line %q is not NAME=VALUE", line)
		}
		vars[name] = value
	}
	if !jobIDPattern.MatchString(vars[JobIDEnv]) || !strings.HasPrefix(vars[JobIDEnv], "backfill-") {
		t.Errorf("job ID = %q", vars[JobIDEnv])
	}
	if _, err := ParseRunKey(vars[RunKeyEnv]); err != nil {
		t.Errorf("run key: %v", err)
	}
	if a.String() == b.String() {
		t.Error("two plans are the same")
	}
	if _, err := ParseRunKey("c2hvcnQ="); err == nil {
		t.Error("ParseRunKey accepted a short key")
	}
}

func TestParseMinute(t *testing.T) {
	now := time.Date(2026, 12, 27, 3, 41, 30, 0, time.UTC)
	for _, tt := range []struct {
		in   string
		want time.Time
	}{
		{"next-minute", time.Date(2026, 12, 27, 3, 42, 0, 0, time.UTC)},
		{"2026-12-27T03:45:00Z", time.Date(2026, 12, 27, 3, 45, 0, 0, time.UTC)},
		{"2026-12-27T04:45:00+01:00", time.Date(2026, 12, 27, 3, 45, 0, 0, time.UTC)},
	} {
		got, err := ParseMinute(tt.in, now)
		if err != nil || !got.Equal(tt.want) || got.Location() != time.UTC {
			t.Errorf("ParseMinute(%q) = %v, %v; want %v", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "now", "2026-12-27T03:45:10Z", "2026-12-27 03:45"} {
		if _, err := ParseMinute(bad, now); err == nil {
			t.Errorf("ParseMinute(%q) succeeded", bad)
		}
	}
}
