package detector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

type retryPolicy struct {
	base        time.Duration
	cap         time.Duration
	maxAttempts int
	lease       time.Duration
}

// backoff returns the delay after the given attempt (1 for the first): base
// doubled per earlier attempt, capped, with equal jitter. jitter is in [0, 1),
// so the delay is in [d/2, d).
func backoff(attempt int, base, cap time.Duration, jitter float64) time.Duration {
	d := min(base, cap)
	for i := 1; i < attempt && d < cap; i++ {
		// Doubling stops at the cap, so d never overflows.
		if d > cap/2 {
			d = cap
			break
		}
		d *= 2
	}
	half := d / 2
	return half + time.Duration(jitter*float64(d-half))
}

// deliverDue sends due deliveries one at a time. Each delivery is claimed in
// its own short transaction, and no transaction is open while the notifier
// call runs.
func (w *Detector) deliverDue(ctx context.Context) {
	for range maxDeliveriesPerTick {
		if ctx.Err() != nil {
			return
		}
		d, ok, err := w.store.ClaimDelivery(ctx, w.clock.Now(), w.retry.lease)
		if err != nil {
			w.log.Error("claim delivery", "err", err)
			return
		}
		if !ok {
			return
		}
		w.deliver(ctx, d)
	}
}

// send sends a page, a test page, a notice, or the case file of an export
// for the notifier to email. An export's ObservedAt is the time the case was
// resolved. A page and a case file name their approval when they have one.
func (w *Detector) send(ctx context.Context, d cases.Delivery) (notify.Receipt, error) {
	switch d.Kind {
	case cases.KindTest:
		return w.notifier.Deliver(ctx, d.Key(), notify.Message{Kind: notify.KindTest, DeliveryID: d.ID, Route: d.ApprovedRoute})
	case cases.KindNotice:
		if b, ok := d.BaselineNotice(); ok {
			return w.notifier.Deliver(ctx, d.Key(), notify.Message{Kind: notify.KindNotice, DeliveryID: d.ID,
				Baseline: &notify.BaselineNotice{Feed: b.Feed, WindowStart: b.WindowStart, WindowEnd: b.WindowEnd, Reason: b.Reason}})
		}
		if n, ok := d.WatchNotice(); ok {
			return w.sendWatchNotice(ctx, d, n)
		}
		var ids []string
		if err := json.Unmarshal(d.Payload, &ids); err != nil || len(ids) == 0 {
			return notify.Receipt{}, fmt.Errorf("read the watch IDs of notice %s: %v", d.Key(), err)
		}
		shown := ids[:min(len(ids), notify.MaxNoticeWatches)]
		return w.notifier.Deliver(ctx, d.Key(), notify.Message{Kind: notify.KindNotice, DeliveryID: d.ID,
			WatchIDs: shown, MoreWatches: len(ids) - len(shown)})
	case cases.KindExport:
		file, err := w.exportPayload(ctx, d)
		if err != nil {
			return notify.Receipt{}, err
		}
		e := notify.Export{CaseID: d.CaseID(), ResolvedAt: d.ObservedAt, CaseLink: d.CaseLink, Content: file, Archive: archiveRef(d)}
		if d.NamesApproval() {
			e.Approval = notify.Approval{Route: d.ApprovedRoute, RecipientVersion: d.ApprovedVersion}
		}
		return w.notifier.Export(ctx, d.Key(), e)
	}
	return w.notifier.Deliver(ctx, d.Key(), notify.Message{
		DeliveryID:       d.ID,
		CaseID:           d.CaseID(),
		UpdateNo:         d.UpdateNo,
		Severity:         string(d.Severity),
		Symptom:          d.Symptom,
		ObservedAt:       d.ObservedAt,
		CaseLink:         d.CaseLink,
		Route:            d.ApprovedRoute,
		RecipientVersion: d.ApprovedVersion,
		Archive:          archiveRef(d),
	})
}

// errCaseFileWaits fails an export attempt whose case file would hold no
// evidence. The attempt counts, and the next attempt renders the file again.
var errCaseFileWaits = errors.New("the evidence service did not answer, so the case file waits for the next attempt")

// exportPayload returns the stored case file of an export. The first
// attempt that renders the file stores it before the send. The case file
// holds live data, and a provider that accepted a timed-out send refuses
// the same idempotency key with a different payload.
//
// While the evidence service is down, the first (maxAttempts-1)/2 attempts
// store nothing, so a short outage does not fix a file without evidence for
// every retry. The next attempt stores the file without evidence, and the
// notifier keeps the rest of the attempts. A shutdown also cancels the
// evidence call, so it stores nothing.
func (w *Detector) exportPayload(ctx context.Context, d cases.Delivery) ([]byte, error) {
	if len(d.Payload) > 0 {
		return d.Payload, nil
	}
	file, evidenceDown, err := w.caseFile(ctx, d.IncidentID)
	if err != nil {
		return nil, fmt.Errorf("render the case file: %w", err)
	}
	waits := (w.retry.maxAttempts - 1) / 2
	if evidenceDown && (d.Attempts <= waits || ctx.Err() != nil) {
		return nil, errCaseFileWaits
	}
	if err := w.store.FreezePayload(ctx, d, file, w.clock.Now()); err != nil {
		return nil, err
	}
	return file, nil
}

func (w *Detector) deliver(ctx context.Context, d cases.Delivery) {
	receipt, sendErr := w.send(ctx, d)

	// A send cut short by shutdown says nothing about the notifier.
	interrupted := sendErr != nil && ctx.Err() != nil
	// Record the outcome even during shutdown, so every attempt in the audit
	// log has a result.
	ctx = context.WithoutCancel(ctx)
	now := w.clock.Now()
	attrs := []any{"case_id", d.CaseID(), "delivery_key", d.Key(), "attempt", d.Attempts}
	noun := string(d.Kind)

	var (
		err   error
		stale *notify.StaleApprovalError
		taken *notify.TakenError
	)
	switch {
	case sendErr == nil:
		r := cases.Receipt{Provider: receipt.Provider, ProviderRef: receipt.ProviderRef, Route: receipt.Route,
			RecipientVersion: receipt.RecipientVersion}
		if err = w.store.MarkAccepted(ctx, d, r, now); err == nil {
			w.log.Info(noun+" accepted by provider", append(attrs, "provider", receipt.Provider, "route", receipt.Route)...)
			if cases.ApprovalUnchecked(d, r) {
				// An older notifier ignores the approval and sends to its
				// primary route, as after a rollback of the notifier.
				w.log.Warn(noun+" receipt names no recipient version, so the notifier did not check the approval; "+
					"update the notifier", attrs...)
			}
		}

	case interrupted:
		if err = w.store.ReleaseDelivery(ctx, d, sendErr.Error(), now); err == nil {
			w.log.Warn(noun+" delivery interrupted by shutdown, attempt not counted", attrs...)
		}

	// The notifier sent nothing, and a retry would get the same answer. The
	// delivery waits until an operator approves the current recipients.
	case errors.As(sendErr, &stale) && d.NamesApproval():
		if err = w.store.HoldDelivery(ctx, d, stale.Code, now); err == nil {
			w.log.Warn(noun+" held: the notifier refused the approved recipients; send a new test page and approve again",
				append(attrs, "route", d.ApprovedRoute, "error_code", stale.Code)...)
		}

	// A test page for a route that the notifier does not have can never go
	// out.
	case errors.As(sendErr, &stale) && d.Kind == cases.KindTest:
		reason := fmt.Sprintf("the notifier config has no route %s; add it there, or test another route", d.ApprovedRoute)
		if err = w.store.MarkFailed(ctx, d, reason, now); err == nil {
			w.log.Warn("test page failed: the notifier does not have the route", append(attrs, "route", d.ApprovedRoute)...)
		}

	// The message may be out, and a retry would get the same answer.
	case errors.As(sendErr, &taken):
		reason := fmt.Sprintf("%s, so the message may have arrived (%s)", cases.UnconfirmedDelivery, taken.Code)
		if err = w.store.MarkFailed(ctx, d, reason, now); err == nil {
			w.log.Error(noun+" unconfirmed: check receipt and ok of the channel in the notifier config",
				append(attrs, "error_code", taken.Code)...)
		}

	case d.Attempts >= w.retry.maxAttempts:
		if err = w.store.MarkFailed(ctx, d, sendErr.Error(), now); err == nil {
			w.log.Error(noun+" failed: delivery used up its attempts without a provider acceptance",
				append(attrs, "err", sendErr)...)
		}

	default:
		nextTry := now.Add(backoff(d.Attempts, w.retry.base, w.retry.cap, rand.Float64()))
		if err = w.store.ScheduleRetry(ctx, d, sendErr.Error(), nextTry, now); err == nil {
			w.log.Warn(noun+" delivery uncertain, retry scheduled", append(attrs, "next_try", nextTry, "err", sendErr)...)
		}
	}

	switch {
	case errors.Is(err, cases.ErrNotPending):
		w.log.Warn("delivery result discarded: a later attempt owns the delivery or it has finished", attrs...)
	case err != nil:
		w.log.Error("record delivery result", append(attrs, "err", err)...)
	}
}
