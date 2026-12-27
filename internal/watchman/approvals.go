package watchman

import (
	"context"
	"errors"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

// approvalCheckInterval is how often Watchman asks the notifier whether the
// approval of each enabled watch is still current. Each check wakes the
// notifier Sprite once per distinct approval, so a shorter interval costs
// awake time. A changed recipient list shows within this interval, before
// any case needs a page.
const approvalCheckInterval = 10 * time.Minute

// checkApprovals asks the notifier about the approval of every enabled
// watch and records each refusal, so the watch list and the coverage view
// show it before a match. Then it reviews the holds: it cancels what a
// disconnect left held, and queues one notice when a watch newly needs a
// new test page, also for a watch from before recipient versions. A
// notifier that does not answer changes nothing.
func (w *Watchman) checkApprovals(ctx context.Context) {
	list, err := w.store.Watches(ctx)
	if err != nil {
		w.log.Error("read watches for the approval check", "err", err)
		return
	}
	checked := map[notify.Approval]error{}
	for _, wa := range list {
		if !wa.Connected() || wa.Mode != cases.WatchEnabled || wa.PageHold() != "" {
			continue
		}
		a := notify.Approval{Route: wa.ApprovedRoute, RecipientVersion: wa.ApprovedVersion}
		err, done := checked[a]
		if !done {
			err = w.notifier.CheckApproval(ctx, a)
			checked[a] = err
			if err != nil && !errors.As(err, new(*notify.StaleApprovalError)) {
				w.log.Warn("approval check failed; the watches keep their approval", "route", a.Route, "err", err)
			}
		}
		var stale *notify.StaleApprovalError
		if !errors.As(err, &stale) {
			continue
		}
		recorded, err := w.store.RefuseApproval(ctx, wa.ID, a.Route, a.RecipientVersion, stale.Code, w.clock.Now())
		switch {
		case err != nil:
			w.log.Error("record the refused approval", "watch_id", wa.WatchID(), "err", err)
		case recorded:
			w.log.Warn("approval refused: the recipients changed after the test page; send a new test page and enable the watch again",
				"watch_id", wa.WatchID(), "route", a.Route, "error_code", stale.Code)
		}
	}
	w.reviewHolds(ctx)
}

// reviewHolds runs the store's hold review and logs what it did.
func (w *Watchman) reviewHolds(ctx context.Context) {
	r, err := w.store.ReviewHolds(ctx, w.clock.Now())
	if err != nil {
		w.log.Error("review held watches", "err", err)
		return
	}
	if r.Cancelled > 0 {
		w.log.Warn("cancelled held deliveries of disconnected watches", "cancelled", r.Cancelled)
	}
	if r.Notice != nil {
		w.log.Warn("notice queued: watches need a new test page", "delivery_key", r.Notice.Key())
	}
}
