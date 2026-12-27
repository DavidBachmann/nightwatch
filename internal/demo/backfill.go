package demo

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// Environment variables that carry one backfill plan to the crawl shards and
// to the receipt signer.
const (
	JobIDEnv  = "NIGHTWATCH_BACKFILL_JOB_ID"
	RunKeyEnv = "NIGHTWATCH_BACKFILL_RUN_KEY"
)

// WriteBackfillPlan writes a fresh backfill job ID and run key to w as
// environment variable assignments. Each control run needs a new plan.
func WriteBackfillPlan(w io.Writer) error {
	suffix := make([]byte, 6)
	rand.Read(suffix)
	_, err := fmt.Fprintf(w, "# Backfill plan. Set both variables on every crawl Machine and where backfill-receipt runs.\n%s=backfill-%s\n%s=%s\n",
		JobIDEnv, hex.EncodeToString(suffix), RunKeyEnv, base64.StdEncoding.EncodeToString(randomBytes(runKeySize)))
	return err
}

// BackfillOptions describes a backfill crawl and its receipt. RunKey,
// Minute, Pages and Retries must match the crawl shards.
type BackfillOptions struct {
	JobID  string
	RunKey []byte
	// Minute is the UTC minute the crawl runs in. It is the receipt window.
	Minute     time.Time
	Pages      int
	Retries    int
	ApprovedBy string
}

func (o BackfillOptions) validate() error {
	var p problems
	if !jobIDPattern.MatchString(o.JobID) {
		p.add("job ID must be 1 to 64 letters, digits, '.', '_' or '-'")
	}
	if len(o.RunKey) != runKeySize {
		p.add("run key must be %d bytes", runKeySize)
	}
	if o.Minute.IsZero() || !o.Minute.Equal(o.Minute.Truncate(time.Minute)) {
		p.add("minute must be the start of a minute")
	}
	if err := checkPlan(o.Pages, o.Retries); err != nil {
		p.add("%v", err)
	}
	p.ref("approved_by", o.ApprovedBy)
	return p.err("backfill options")
}

// backfillRequestIDs returns every X-Request-Id that the crawl shards of a
// backfill send, in page order: all first attempts, then the retries.
func backfillRequestIDs(runKey []byte, minute time.Time, pages, retries int) []string {
	ids := make([]string, 0, pages+retries)
	for page := 1; page <= pages; page++ {
		ids = append(ids, backfillRequestID(runKey, minute, page, 1))
	}
	for page := 1; page <= retries; page++ {
		ids = append(ids, backfillRequestID(runKey, minute, page, 2))
	}
	return ids
}

// PostBackfillReceipt signs one backfill receipt that lists every request of
// the backfill crawl, and posts it to the evidence service in a DSSE
// envelope. It returns the receipt and the service's status: "accepted" or
// "duplicate".
//
// It refuses once the crawl minute has ended. Two seconds after that minute
// ends, the sync job signs a receipt that declares complete scheduler
// coverage for it, so a later backfill receipt would contradict that
// statement. The window may lie in the future, so the receipt can be posted
// before the crawl starts.
func PostBackfillReceipt(ctx context.Context, cfg SyncConfig, opts BackfillOptions) (receipt.Receipt, string, error) {
	return postBackfillReceipt(ctx, &http.Client{Timeout: 30 * time.Second}, clock.System{}, cfg, opts)
}

func postBackfillReceipt(ctx context.Context, client *http.Client, clk clockReader, cfg SyncConfig, opts BackfillOptions) (receipt.Receipt, string, error) {
	if err := opts.validate(); err != nil {
		return receipt.Receipt{}, "", err
	}
	now := clk.Now().UTC()
	windowEnd := opts.Minute.UTC().Add(time.Minute)
	if !now.Before(windowEnd) {
		return receipt.Receipt{}, "", fmt.Errorf("the crawl minute ended at %s: the sync receipt for that minute declares complete scheduler coverage, so a backfill receipt must be posted before the minute ends",
			windowEnd.Format(time.RFC3339))
	}
	r := receipt.Receipt{
		JobID:           opts.JobID,
		JobKind:         receipt.KindBackfill,
		ApprovedBy:      opts.ApprovedBy,
		CredentialRef:   cfg.CredentialRef,
		DatasetScope:    cfg.DatasetScope,
		WindowStart:     opts.Minute.UTC(),
		WindowEnd:       windowEnd,
		RequestRefs:     backfillRequestIDs(opts.RunKey, opts.Minute, opts.Pages, opts.Retries),
		CoverageThrough: now,
		SignedAt:        now,
	}
	env, err := receipt.SignEnvelope(cfg.SchedulerKey, r)
	if err != nil {
		return receipt.Receipt{}, "", fmt.Errorf("sign backfill receipt: %w", err)
	}
	status, err := postJobReceipt(ctx, client, cfg.Evidence, env)
	if err != nil {
		return r, "", fmt.Errorf("post backfill receipt: %w", err)
	}
	return r, status, nil
}
