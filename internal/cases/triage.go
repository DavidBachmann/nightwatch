package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// TriageHold is the state of a first page under the triage hold. The hold
// gives a late signed receipt time to arrive. While a page is held,
// the detector's fixed rule checks the receipts again and again, and in agent
// mode the investigator works on the case. The hold ends when the rule
// drops the page, at the deadline, or at once when the rule cannot decide,
// as for a case about one read or when no job history is connected.
type TriageHold string

const (
	// TriageHeld means the page waits in the outbox.
	TriageHeld TriageHold = "held"
	// TriageReleased means the page left the hold and goes out like any
	// other page.
	TriageReleased TriageHold = "released"
	// TriageDropped means the page never goes out: the detector found that
	// approved, signed work accounts for every request of the case.
	TriageDropped TriageHold = "dropped"
)

// The reasons that end a triage hold. Each is a fixed code with a fixed
// text from TriageText.
const (
	TriageExplained          = "explained"
	TriageRuleExplained      = "rule_explained"
	TriageRecheckExplained   = "recheck_explained"
	TriageDeadline           = "deadline"
	TriageNotExplained       = "not_explained"
	TriageRuleBased          = "rule_based"
	TriageRejected           = "rejected"
	TriageUnverified         = "unverified"
	TriageCheckShort         = "scheduler_check"
	TriageJobFailed          = "job_failed"
	TriageCheckFailed        = "check_failed"
	TriageResolvedByOperator = "resolved_by_operator"
	TriageCaseChanging       = "case_kept_changing"
	TriageAccessCase         = "access_case"
	TriageCounted            = "counted_window"
	TriageNoJobSource        = "no_job_source"
	TriageSignInCase         = "sign_in_case"
)

var triageTexts = map[string]string{
	TriageExplained: "Explained, no page sent: the checked report and the detector's own scheduler check agree " +
		"that approved, signed work accounts for every request.",
	TriageRuleExplained: "Explained, no page sent: the fixed rule found every case request accounted for by a response " +
		"receipt and a signed job receipt. No model ran.",
	TriageRecheckExplained: "Explained, no page sent: before the deadline, a later check of the fixed rule found every case " +
		"request accounted for by a response receipt and a signed job receipt.",
	TriageDeadline:           "The deadline passed before the detector's receipt check accounted for every request.",
	TriageNotExplained:       "The checked report does not attribute every request to an approved job.",
	TriageRuleBased:          "The model gave no usable answer, so the rule-based report took over.",
	TriageRejected:           "The detector did not accept the investigator's report.",
	TriageUnverified:         "The detector could not check the investigator's answer.",
	TriageCheckShort:         "The detector's own scheduler check does not account for every request.",
	TriageJobFailed:          "The investigator did not wake, or it gave no usable answer.",
	TriageCheckFailed:        "The detector could not run its rule check: the evidence service gave no usable answer.",
	TriageResolvedByOperator: "An operator resolved the case before the page went out.",
	TriageCaseChanging: "New windows kept joining the case while the detector checked it, so the detector could not confirm " +
		"every request before a drop.",
	TriageAccessCase: "The case is about one unexpected read. Receipts can show which job made a read, never why, " +
		"so the fixed rule never explains it away.",
	TriageCounted: "A window of this case held more rows than baseline.max_rows, so the detector counted it in SQL. No checked " +
		"case stands behind its members, so nothing explains the case away.",
	TriageNoJobSource: "No job history is connected, so no signed job receipt can explain the requests. The fixed rule " +
		"paged without waiting for the deadline.",
	TriageSignInCase: "The case is about failed sign-ins. No receipt can explain them, so the page went out at detection " +
		"without a hold.",
}

// TriageText returns the fixed text of a triage reason, or "" for an
// unknown code.
func TriageText(reason string) string { return triageTexts[reason] }

// The last errors of a page that the triage hold ended without a send. The
// page keeps status failed, and TriageHold tells it apart.
const (
	DroppedPageError  = "dropped: approved, signed work accounts for every request, so no page went out"
	ResolvedPageError = "dropped: an operator resolved the case before the page went out"
)

// ErrCaseChanged refuses a drop whose scheduler check saw an older version
// of the incident, such as before a later window joined the case. The detector
// checks again.
var ErrCaseChanged = errors.New("the case changed after the detector's scheduler check")

// PageDecision is the detector's decision about a page under the triage hold.
// Drop is set only when the detector's own check found that approved, signed
// work accounts for every request, and Evidence then names the evidence
// IDs behind it. Version is the incident version that the check saw. Every
// other decision releases the page. Reason is the fixed code of the
// decision.
type PageDecision struct {
	Drop     bool
	Reason   string
	Evidence []string
	Version  int
}

// queueTriagePage queues the first page of a built-in rule case under the
// triage hold, with the deadline that the options set. A later kind of
// rule case enters the hold through this function. A watch case pages at
// once: it never enters the hold. Without a deadline in the options, the
// page goes out at once.
func (s *Store) queueTriagePage(ctx context.Context, tx *sql.Tx, inc Incident, q queuedDelivery, now time.Time) error {
	if s.opts.TriageDeadline > 0 && inc.Fingerprint.WatchID == 0 {
		q.triageUntil = now.Add(s.opts.TriageDeadline)
	}
	return s.queueDelivery(ctx, tx, inc, q, now)
}

// ReleaseDueHolds releases every page whose triage deadline is not after
// now, as at startup after downtime. It returns how many it released.
func (s *Store) ReleaseDueHolds(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var err error
		n, err = s.releaseDueHolds(ctx, tx, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *Store) releaseDueHolds(ctx context.Context, tx *sql.Tx, now time.Time) (int, error) {
	rows, err := tx.QueryContext(ctx, `
		UPDATE deliveries SET triage_hold = 'released', triage_reason = ?, triage_decided_at = ?, updated_at = ?
		WHERE triage_hold = 'held' AND status = 'pending' AND triage_until <= ?
		RETURNING incident_id, update_no, kind, destination, triage_until`,
		TriageDeadline, formatTime(now), formatTime(now), formatTime(now))
	if err != nil {
		return 0, fmt.Errorf("release triage holds: %w", err)
	}
	type released struct {
		d     Delivery
		until string
	}
	var list []released
	for rows.Next() {
		r := released{d: Delivery{InstallationID: s.installationID}}
		var kind string
		if err := rows.Scan(&r.d.IncidentID, &r.d.UpdateNo, &kind, &r.d.Destination, &r.until); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan released page: %w", err)
		}
		r.d.Kind = DeliveryKind(kind)
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("release triage holds: %w", err)
	}
	for _, r := range list {
		if err := appendAudit(ctx, tx, now, AuditPageTriage, r.d.Key(),
			fmt.Sprintf("released at the deadline %s: %s", r.until, TriageText(TriageDeadline))); err != nil {
			return 0, err
		}
	}
	return len(list), nil
}
