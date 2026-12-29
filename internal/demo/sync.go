package demo

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

// The sync schedule. A minute's requests go out at 2.5 s, 7.5 s and so on
// to 57.5 s, clear of both minute boundaries. Its receipt goes out 2 s after
// the minute ends, before the first request of the next minute. The booking
// goes out at 30 s, after the sixth request and before the seventh.
const (
	syncRequestsPerMinute = 12
	syncFirstRequest      = 2500 * time.Millisecond
	syncInterval          = 5 * time.Second
	syncReadsBeforeBook   = 6
	syncBookingAt         = 30 * time.Second
	syncPageLimit         = 20
	syncReceiptDelay      = 2 * time.Second
	syncRequestTimeout    = 4 * time.Second
	syncApprover          = "scheduler"
	receiptPostTimeout    = 45 * time.Second
	// stopPostTimeout bounds the receipt posts when the job stops.
	stopPostTimeout = 10 * time.Second
)

// RunSync runs the approved sync job until ctx ends. Every minute it sends
// 12 requests to the analytics API, one every 5 seconds. Two seconds after
// the minute ends, it signs a scheduler receipt for them and posts it to the
// evidence service. When it stops, it signs the minute it was in. Without
// a scheduler key in its config, no job history is connected, and the job
// only sends its requests.
//
// With a booking token, the job also acts as a second client, the booking
// app: it sends one booking a minute with that credential. A revoke of the
// sync job's credential does not stop the bookings, and no receipt lists
// them. With sign-in accounts, it also signs in about 14 times a minute as
// those accounts and reads the account after each sign-in. It signs in as
// each rare sign-in account about once per rare_sign_in_interval.
func RunSync(ctx context.Context, cfg SyncConfig, logger *slog.Logger) error {
	return newSyncJob(cfg, systemWaiter{}, logger).run(ctx)
}

type syncJob struct {
	cfg     SyncConfig
	client  *http.Client
	wait    waiter
	log     *slog.Logger
	newID   func() string
	backoff backoff
	// page is the next page to request, counted from 1.
	page int
	wg   sync.WaitGroup
}

func newSyncJob(cfg SyncConfig, w waiter, log *slog.Logger) *syncJob {
	return &syncJob{
		cfg:     cfg,
		client:  &http.Client{Timeout: 30 * time.Second},
		wait:    w,
		log:     log,
		newID:   newRequestID,
		backoff: backoff{Base: time.Second, Cap: 10 * time.Second},
		page:    1,
	}
}

// syncMinute holds the request IDs that the job sent in one minute.
type syncMinute struct {
	start time.Time
	ids   []string
}

func (j *syncJob) run(ctx context.Context) error {
	defer j.wg.Wait()
	minute := j.wait.Now().UTC().Truncate(time.Minute).Add(time.Minute)
	j.log.Info("sync job started", "first_minute", minute, "target", j.cfg.TargetURL)
	switch {
	case j.cfg.BookingTokenEnv == "":
		j.log.Info("sync job sends no bookings", "reason", "booking_token_env is not set")
	case j.cfg.BookingToken == "":
		j.log.Warn("sync job sends no bookings", "reason", "environment variable "+j.cfg.BookingTokenEnv+" is unset or empty")
	}
	all := slices.Concat(j.cfg.SignInAccounts, j.cfg.RareSignInAccounts)
	for _, a := range all {
		if a.Password == "" {
			j.log.Warn("sign-in account skipped", "reason", "environment variable "+a.PasswordEnv+" is unset or empty")
		}
	}
	familiar, rare := usableAccounts(j.cfg.SignInAccounts), usableAccounts(j.cfg.RareSignInAccounts)
	switch {
	case len(all) == 0:
		j.log.Info("sync job sends no sign-ins", "reason", "sign_in_accounts is not set")
	case len(familiar)+len(rare) == 0:
		j.log.Warn("sync job sends no sign-ins", "reason", "no sign-in account has a password")
	default:
		// The sign-in client stops when run returns, also on an error.
		signInCtx, stopSignIns := context.WithCancel(ctx)
		defer stopSignIns()
		j.wg.Go(func() { j.signIns(signInCtx, familiar, rare) })
	}
	var prev *syncMinute
	for {
		if prev != nil {
			if err := j.wait.SleepUntil(ctx, minute.Add(syncReceiptDelay)); err != nil {
				return j.stop(ctx, prev)
			}
			if err := j.sendReceipt(ctx, prev, receiptPostTimeout); err != nil {
				return err
			}
		}
		cur := &syncMinute{start: minute}
		for i := range syncRequestsPerMinute {
			if i == syncReadsBeforeBook && j.cfg.BookingToken != "" {
				if err := j.wait.SleepUntil(ctx, minute.Add(syncBookingAt)); err != nil {
					return j.stop(ctx, cur)
				}
				j.wg.Go(func() { j.book(ctx) })
			}
			if err := j.wait.SleepUntil(ctx, minute.Add(syncFirstRequest+time.Duration(i)*syncInterval)); err != nil {
				return j.stop(ctx, cur)
			}
			id, page := j.newID(), j.nextPage()
			cur.ids = append(cur.ids, id)
			j.wg.Go(func() { j.fetch(ctx, page, id) })
		}
		prev = cur
		minute = minute.Add(time.Minute)
	}
}

// stop signs the receipts that are still open, so the requests the job has
// already sent stay attributed.
func (j *syncJob) stop(ctx context.Context, open ...*syncMinute) error {
	for _, m := range open {
		if m == nil || len(m.ids) == 0 {
			continue
		}
		if err := j.sendReceipt(ctx, m, stopPostTimeout); err != nil {
			return err
		}
	}
	j.log.Info("sync job stopping")
	return nil
}

func (j *syncJob) nextPage() int {
	page := j.page
	j.page = page%PageCount(syncPageLimit) + 1
	return page
}

// fetch sends one sync request. It outlives ctx for up to the request
// timeout, so a request in flight at shutdown still completes.
func (j *syncJob) fetch(ctx context.Context, page int, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), syncRequestTimeout)
	defer cancel()
	status, err := getRecords(ctx, j.client, strings.TrimSuffix(j.cfg.TargetURL, "/"), j.cfg.Token, page, syncPageLimit, id)
	if err != nil {
		j.log.Warn("sync request failed", "page", page, "request_id", id, "err", err)
		return
	}
	j.log.Info("sync request", "page", page, "request_id", id, "status", status)
}

// book sends one booking with the booking app's credential. Like fetch, it
// outlives ctx for up to the request timeout.
func (j *syncJob) book(ctx context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), syncRequestTimeout)
	defer cancel()
	status, id, err := postBooking(ctx, j.client, strings.TrimSuffix(j.cfg.TargetURL, "/"), j.cfg.BookingToken)
	if err != nil {
		j.log.Warn("booking failed", "err", err)
		return
	}
	j.log.Info("booking", "request_id", id, "status", status)
}

// postBooking sends one synthetic booking and returns the status and the
// request ID in the answer. It sends no X-Request-Id, so the app assigns
// the ID.
func postBooking(ctx context.Context, client *http.Client, base, token string) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/bookings", strings.NewReader("{}"))
	if err != nil {
		return 0, "", fmt.Errorf("build booking request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return 0, "", fmt.Errorf("read the booking answer: %w", err)
	}
	return resp.StatusCode, resp.Header.Get("X-Request-Id"), nil
}

// sendReceipt signs the receipt for m now and posts it in the background.
func (j *syncJob) sendReceipt(ctx context.Context, m *syncMinute, timeout time.Duration) error {
	if j.cfg.SchedulerKey == nil {
		return nil
	}
	now := j.wait.Now().UTC()
	r := receipt.Receipt{
		JobID:           "sync-" + m.start.Format("20060102T1504Z"),
		JobKind:         receipt.KindScheduledSync,
		ApprovedBy:      syncApprover,
		CredentialRef:   j.cfg.CredentialRef,
		DatasetScope:    j.cfg.DatasetScope,
		WindowStart:     m.start,
		WindowEnd:       m.start.Add(time.Minute),
		RequestRefs:     m.ids,
		CoverageThrough: now,
		SignedAt:        now,
	}
	env, err := receipt.SignEnvelope(j.cfg.SchedulerKey, r)
	if err != nil {
		return fmt.Errorf("sign receipt %s: %w", r.JobID, err)
	}
	j.wg.Go(func() { j.post(ctx, r, env, timeout) })
	return nil
}

func (j *syncJob) post(ctx context.Context, r receipt.Receipt, env receipt.Envelope, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	var status string
	err := retry(ctx, j.backoff,
		func(ctx context.Context) error {
			var err error
			status, err = postJobReceipt(ctx, j.client, j.cfg.Evidence, env)
			return err
		},
		func(attempt int, err error) {
			j.log.Warn("scheduler receipt post failed, will retry", "job_id", r.JobID, "attempt", attempt, "err", err)
		})
	if err != nil {
		j.log.Error("scheduler receipt not stored", "job_id", r.JobID, "err", err)
		return
	}
	j.log.Info("scheduler receipt stored", "job_id", r.JobID, "requests", len(r.RequestRefs), "status", status)
}

// postJobReceipt posts a job receipt envelope and returns the evidence
// service's status: "accepted" or "duplicate".
func postJobReceipt(ctx context.Context, client *http.Client, evidence Endpoint, env receipt.Envelope) (string, error) {
	var out struct {
		Status string `json:"status"`
	}
	url := strings.TrimSuffix(evidence.URL, "/") + "/v1/scheduler/receipts"
	if err := postJSON(ctx, client, url, evidence.Token, env, &out); err != nil {
		return "", err
	}
	return out.Status, nil
}
