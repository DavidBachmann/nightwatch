package simulate

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/demo"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// The simulated installation. The names match the example configs in
// deploy/ and the demo app.
const (
	service        = "analytics"
	environment    = "demo"
	integrationRef = "analytics-sync"
	credentialRef  = "cred-17"
	datasetScope   = "analytics.records"
	homeRegion     = "fly-iad"
	// eventSource is the collector name that the detector knows the app by.
	eventSource = "access-audit"
	// receiptSource is the collector name that the evidence service knows
	// the app by.
	receiptSource   = "demo-app"
	syncApprover    = "scheduler"
	backfillBy      = "data-team-lead"
	baselinePerMin  = 12
	maxReceiptBatch = 250
)

// The traffic of one minute, shaped like the live demo: the approved sync
// job reads 12 pages of 20 records, one every 5 seconds, and three crawl
// shards read every page of 100 records, then 4 pages a second time.
const (
	syncRequests  = baselinePerMin
	syncPageSize  = 20
	syncFirst     = 2500 * time.Millisecond
	syncInterval  = 5 * time.Second
	crawlPageSize = demo.MaxPageLimit
	crawlRetries  = 4
	crawlFirst    = 2 * time.Second
	crawlSpan     = 40 * time.Second
)

var crawlRegions = []string{"fly-fra", "fly-sin", "fly-sjc"}

// request is one successful records request.
type request struct {
	ref    string
	region string
	at     time.Time
	// first is the index of the first record on the page, counted from 0.
	first, records int
}

// traffic is what the demo app and the scheduler would report for one
// minute.
type traffic struct {
	minute time.Time
	sync   []request
	crawl  []request
	// coverageThrough is how far the sync receipt says the scheduler has
	// reported every approved job. Zero means up to the time of sending.
	coverageThrough time.Time
	// noJobSource sends no job receipt: the installation has no scheduler.
	noJobSource bool
}

func newTraffic(minute time.Time) traffic {
	t := traffic{minute: minute}
	for i := range syncRequests {
		t.sync = append(t.sync, request{
			ref:     newRequestRef(),
			region:  homeRegion,
			at:      minute.Add(syncFirst + time.Duration(i)*syncInterval),
			first:   i * syncPageSize,
			records: syncPageSize,
		})
	}
	pages := demo.PageCount(crawlPageSize)
	plan := make([]int, 0, pages+crawlRetries)
	for p := 1; p <= pages; p++ {
		plan = append(plan, p)
	}
	for p := 1; p <= crawlRetries; p++ {
		plan = append(plan, p)
	}
	for i, page := range plan {
		first := (page - 1) * crawlPageSize
		t.crawl = append(t.crawl, request{
			ref:     newRequestRef(),
			region:  crawlRegions[(page-1)%len(crawlRegions)],
			at:      minute.Add(crawlFirst + time.Duration(i)*crawlSpan/time.Duration(len(plan))),
			first:   first,
			records: min(crawlPageSize, demo.DatasetSize-first),
		})
	}
	return t
}

func (t traffic) all() []request { return append(append([]request(nil), t.sync...), t.crawl...) }

func newRequestRef() string { return "req-" + rand.Text() }

// recordRef is the demo app's ref of the record at index i, counted from 0.
func recordRef(i int) string { return fmt.Sprintf("rec-%06d", i+1) }

// eventJSON is one access event in the detector's event schema.
type eventJSON struct {
	Schema         int    `json:"schema"`
	Source         string `json:"source"`
	EventID        string `json:"event_id"`
	ObservedAt     string `json:"observed_at"`
	Service        string `json:"service"`
	Environment    string `json:"environment"`
	Kind           string `json:"kind"`
	IntegrationRef string `json:"integration_ref"`
	CredentialRef  string `json:"credential_ref"`
	RequestRef     string `json:"request_ref"`
	RegionRef      string `json:"region_ref"`
	Outcome        string `json:"outcome"`
	Operation      string `json:"operation,omitempty"`
}

// receiptJSON is one response receipt for the evidence service.
type receiptJSON struct {
	RequestRef     string    `json:"request_ref"`
	CredentialRef  string    `json:"credential_ref"`
	IntegrationRef string    `json:"integration_ref"`
	RegionRef      string    `json:"region_ref"`
	ObservedAt     time.Time `json:"observed_at"`
	Outcome        string    `json:"outcome"`
	RecordRefs     []string  `json:"record_refs"`
	// RowCount must equal the length of RecordRefs when both are set.
	RowCount *int `json:"row_count,omitempty"`
}

// send delivers the minute through the real HTTP APIs with the real tokens,
// in the order that lets the case close at once: the advisory, the response
// receipts and the scheduler receipts reach the evidence service before
// the events reach the detector. backfill adds a signed backfill receipt for
// every crawl request, signed before the crawl began. Traffic without a
// job source sends no scheduler receipt.
func (st *stack) send(ctx context.Context, t traffic, backfill bool) error {
	if _, err := demo.PostAdvisory(ctx, demo.AdvisoryOptions{EvidenceURL: st.evidenceURL, Token: st.secrets.evidenceDetector}); err != nil {
		return fmt.Errorf("load the advisory: %w", err)
	}

	all := t.all()
	for start := 0; start < len(all); start += maxReceiptBatch {
		batch := all[start:min(start+maxReceiptBatch, len(all))]
		body := struct {
			Receipts []receiptJSON `json:"receipts"`
		}{make([]receiptJSON, len(batch))}
		for i, r := range batch {
			refs := make([]string, r.records)
			for k := range refs {
				refs[k] = recordRef(r.first + k)
			}
			body.Receipts[i] = receiptJSON{
				RequestRef: r.ref, CredentialRef: credentialRef, IntegrationRef: integrationRef,
				RegionRef: r.region, ObservedAt: r.at, Outcome: ingest.OutcomeSuccess, RecordRefs: refs, RowCount: &r.records,
			}
		}
		if err := st.post(ctx, st.evidenceURL+"/v1/receipts", st.secrets.receipts, body); err != nil {
			return fmt.Errorf("send response receipts: %w", err)
		}
	}

	if !t.noJobSource {
		if err := st.sendJobReceipts(ctx, t, backfill); err != nil {
			return err
		}
	}

	events := struct {
		Events []eventJSON `json:"events"`
	}{make([]eventJSON, 0, len(all))}
	for _, r := range all {
		events.Events = append(events.Events, eventJSON{
			Schema: ingest.SchemaVersion, Source: eventSource, EventID: "evt-" + rand.Text(),
			ObservedAt: r.at.Format(time.RFC3339Nano), Service: service, Environment: environment,
			Kind: ingest.KindReadCompleted, IntegrationRef: integrationRef, CredentialRef: credentialRef,
			RequestRef: r.ref, RegionRef: r.region, Outcome: ingest.OutcomeSuccess,
		})
	}
	if err := st.post(ctx, st.intakeURL+"/v1/events", st.secrets.accessAudit, events); err != nil {
		return fmt.Errorf("send access events: %w", err)
	}
	return nil
}

// sendJobReceipts posts the sync job's signed receipt and, with backfill,
// the backfill's receipt, signed before the crawl began.
func (st *stack) sendJobReceipts(ctx context.Context, t traffic, backfill bool) error {
	now := time.Now().UTC()
	if backfill {
		if err := st.postBackfill(ctx, t, t.minute.Add(-time.Minute)); err != nil {
			return err
		}
	}
	through := now
	if !t.coverageThrough.IsZero() {
		through = t.coverageThrough
	}
	if err := st.postJobReceipt(ctx, receipt.Receipt{
		JobID:   "sync-" + t.minute.Format("20060102T1504Z"),
		JobKind: receipt.KindScheduledSync, ApprovedBy: syncApprover,
		RequestRefs: refsOf(t.sync), CoverageThrough: through, SignedAt: now,
	}, t.minute); err != nil {
		return fmt.Errorf("send the sync receipt: %w", err)
	}
	return nil
}

// postBackfill posts the signed receipt of the approved backfill for every
// crawl request, signed at signed.
func (st *stack) postBackfill(ctx context.Context, t traffic, signed time.Time) error {
	suffix := make([]byte, 6)
	rand.Read(suffix)
	if err := st.postJobReceipt(ctx, receipt.Receipt{
		JobID:   "backfill-" + hex.EncodeToString(suffix),
		JobKind: receipt.KindBackfill, ApprovedBy: backfillBy,
		RequestRefs: refsOf(t.crawl), CoverageThrough: signed, SignedAt: signed,
	}, t.minute); err != nil {
		return fmt.Errorf("send the backfill receipt: %w", err)
	}
	return nil
}

// sendLateBackfill waits until the case view shows ready, and at least
// delay after the detector opened the case, then posts the backfill receipt,
// signed when it is sent. ready is an event in the case, so the receipt
// arrives at the same point of every run, however long the run takes. It
// reports the send time on sent. It gives up when ctx ends.
func (st *stack) sendLateBackfill(ctx context.Context, t traffic, delay time.Duration, ready func(detector.CaseView) bool,
	sent chan<- time.Time) {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var (
		caseID   string
		detected time.Time
	)
	for detected.IsZero() {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if caseID == "" {
			list, err := st.operator.Incidents(ctx)
			if err != nil || len(list) == 0 {
				continue
			}
			caseID = list[len(list)-1].CaseID
		}
		if v, _, err := st.operator.Incident(ctx, caseID); err == nil && ready(v) {
			detected = v.OpenedAt
		}
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(time.Until(detected.Add(delay))):
	}
	now := time.Now().UTC()
	if err := st.postBackfill(ctx, t, now); err != nil {
		return
	}
	sent <- now
}

func refsOf(rs []request) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.ref
	}
	return out
}

// postJobReceipt signs r for the minute's window with the scheduler key and
// posts it in a DSSE envelope.
func (st *stack) postJobReceipt(ctx context.Context, r receipt.Receipt, minute time.Time) error {
	r.CredentialRef, r.DatasetScope = credentialRef, datasetScope
	r.WindowStart, r.WindowEnd = minute, minute.Add(time.Minute)
	env, err := receipt.SignEnvelope(st.secrets.schedulerKey, r)
	if err != nil {
		return err
	}
	return st.post(ctx, st.evidenceURL+"/v1/scheduler/receipts", st.secrets.scheduler, env)
}

// post sends body as JSON with a bearer token and expects a 2xx answer.
func (st *stack) post(ctx context.Context, url, token string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := st.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s answered %d: %s", req.URL.Path, resp.StatusCode, bytes.TrimSpace(answer))
	}
	return nil
}
