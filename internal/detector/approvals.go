package detector

import (
	"context"
	"errors"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/notify"
)

// approvalCheckInterval is how often the detector asks the notifier whether the
// approval of each enabled watch is still current. Each check wakes the
// notifier Sprite, which then stays awake for at least 30 seconds, so every 10
// minutes would cost about 36 awake hours a month. The check is only an early
// warning: the notifier also refuses a page to changed recipients when it is
// sent.
const approvalCheckInterval = 6 * time.Hour

// checkApprovals asks the notifier about the page approval of every enabled
// watch and the case-file approval of every connected watch, and records
// each refusal, so the watch list and the coverage view show it before a
// match. Then it reviews the holds: it cancels what a disconnect left held,
// and queues one notice when a watch newly needs a new test page, also for
// a watch from before recipient versions. A notifier that does not answer
// changes nothing.
func (w *Detector) checkApprovals(ctx context.Context) {
	list, err := w.store.Watches(ctx)
	if err != nil {
		w.log.Error("read watches for the approval check", "err", err)
		return
	}
	checked := map[notify.Approval]error{}
	for _, wa := range list {
		if !wa.Connected() {
			continue
		}
		var approvals []notify.Approval
		if wa.Mode == cases.WatchEnabled && wa.PageHold() == "" {
			approvals = append(approvals, notify.Approval{Route: wa.ApprovedRoute, RecipientVersion: wa.ApprovedVersion})
		}
		if wa.FilesHold() == "" {
			approvals = append(approvals, notify.Approval{Route: cases.ExportRoute, RecipientVersion: wa.FilesVersion})
		}
		for _, a := range approvals {
			w.checkApproval(ctx, wa, a, checked)
		}
	}
	w.reviewHolds(ctx)
}

// checkApproval asks the notifier about a once per check and records a
// refusal for wa.
func (w *Detector) checkApproval(ctx context.Context, wa cases.Watch, a notify.Approval, checked map[notify.Approval]error) {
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
		return
	}
	recorded, err := w.store.RefuseApproval(ctx, wa.ID, a.Route, a.RecipientVersion, stale.Code, w.clock.Now())
	switch {
	case err != nil:
		w.log.Error("record the refused approval", "watch_id", wa.WatchID(), "err", err)
	case recorded:
		w.log.Warn("approval refused: the recipients changed after the test page; send a new test page and approve again",
			"watch_id", wa.WatchID(), "route", a.Route, "error_code", stale.Code)
	}
}

// reviewHolds runs the store's hold review and logs what it did.
func (w *Detector) reviewHolds(ctx context.Context) {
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
