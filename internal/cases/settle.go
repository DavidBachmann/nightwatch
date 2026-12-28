package cases

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// settled says what settleHeldPage did: held reports that the incident had
// a page under the triage hold, which took the decision, and dropped that
// the decision dropped it.
type settled struct{ held, dropped bool }

// settleHeldPage applies d to the page of the incident that waits under the
// triage hold, if there is one. A drop ends the page: it never goes out. A
// drop also needs the incident to keep the version that the check saw;
// otherwise settleHeldPage returns ErrCaseChanged. A baseline case with a
// window that Watchman counted in SQL is never dropped: its page is
// released with TriageCounted instead. A release lets the page
// go out at once. When symptom is not empty, the released page carries it
// after the fixed sentence of the signal, so one email says what happened
// and what Watchman found. A held page has never had an attempt, so the new
// text reaches the notifier under the page's own key for the first time.
func (s *Store) settleHeldPage(ctx context.Context, tx *sql.Tx, incidentID int64, signal detect.Signal, d PageDecision,
	symptom string, now time.Time) (settled, error) {
	if _, err := s.releaseDueHolds(ctx, tx, now); err != nil {
		return settled{}, err
	}
	held, err := s.queryDeliveries(ctx, tx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE incident_id = ? AND status = 'pending' AND triage_hold = 'held' ORDER BY id`, incidentID)
	if err != nil || len(held) == 0 {
		return settled{}, err
	}
	reason := d.Reason
	if reason == "" {
		reason = TriageNotExplained
	}
	if d.Drop {
		var (
			version int
			counted bool
		)
		if err := tx.QueryRowContext(ctx, `SELECT version, EXISTS (SELECT 1 FROM baseline_findings f
			WHERE f.incident_id = incidents.id AND f.counted = 1) FROM incidents WHERE id = ?`, incidentID).
			Scan(&version, &counted); err != nil {
			return settled{}, fmt.Errorf("read the version of %s: %w", CaseID(incidentID), err)
		}
		if version != d.Version {
			return settled{}, ErrCaseChanged
		}
		if counted {
			// No checked case stands behind the members of a counted window,
			// so nothing may explain the case away.
			reason = TriageCounted
		} else {
			if reason != TriageRuleExplained {
				reason = TriageExplained
			}
			for _, p := range held {
				if err := dropHeldPage(ctx, tx, p, reason, DroppedPageError, d.Evidence, now); err != nil {
					return settled{}, err
				}
			}
			return settled{held: true, dropped: true}, nil
		}
	}
	for _, p := range held {
		text := p.Symptom
		if symptom != "" {
			text = signalText(signal) + " " + symptom
		}
		if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET symptom = CASE WHEN attempts = 0 THEN ? ELSE symptom END,
			triage_hold = 'released', triage_reason = ?, triage_decided_at = ?, updated_at = ?
			WHERE id = ?`, text, reason, formatTime(now), formatTime(now), p.ID); err != nil {
			return settled{}, fmt.Errorf("release page %s: %w", p.Key(), err)
		}
		if err := appendAudit(ctx, tx, now, AuditPageTriage, p.Key(), "released at once: "+TriageText(reason)); err != nil {
			return settled{}, err
		}
	}
	return settled{held: true}, nil
}

// dropHeldPage ends a page under the triage hold without a send.
func dropHeldPage(ctx context.Context, tx *sql.Tx, p Delivery, reason, lastError string, evidence []string, now time.Time) error {
	ids, err := json.Marshal(append([]string{}, evidence...))
	if err != nil {
		return fmt.Errorf("encode triage evidence: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE deliveries SET status = 'failed', last_error = ?, triage_hold = 'dropped',
		triage_reason = ?, triage_decided_at = ?, triage_evidence = ?, updated_at = ? WHERE id = ?`,
		lastError, reason, formatTime(now), string(ids), formatTime(now), p.ID); err != nil {
		return fmt.Errorf("drop page %s: %w", p.Key(), err)
	}
	result := "dropped: " + TriageText(reason)
	if len(evidence) > 0 {
		result += " Evidence: " + strings.Join(evidence, ", ") + "."
	}
	return appendAudit(ctx, tx, now, AuditPageTriage, p.Key(), result)
}

// dropOperatorHeld drops the held page of an incident that an operator
// resolved, so it never goes out at the deadline.
func (s *Store) dropOperatorHeld(ctx context.Context, tx *sql.Tx, incidentID int64, now time.Time) error {
	held, err := s.queryDeliveries(ctx, tx, `SELECT `+deliveryColumns+` FROM deliveries
		WHERE incident_id = ? AND status = 'pending' AND triage_hold = 'held'`, incidentID)
	if err != nil {
		return err
	}
	for _, p := range held {
		if err := dropHeldPage(ctx, tx, p, TriageResolvedByOperator, ResolvedPageError, nil, now); err != nil {
			return err
		}
	}
	return nil
}

// resolveExplained closes an incident whose page a drop ended, with a fixed
// reason that names the evidence. Its fingerprint is free again, so a later
// firing, a late event in the same window included, opens a new case that
// goes through triage again.
func resolveExplained(ctx context.Context, tx *sql.Tx, incidentID int64, reason string, evidence []string, now time.Time) error {
	text := "Explained by approved, signed work: every case request has a response receipt and a signed job receipt"
	if reason == TriageRuleExplained {
		text = "Explained by the fixed rule: every case request has a response receipt and a signed job receipt, and no model ran"
	}
	text += " (evidence " + strings.Join(evidence, ", ") + "). No page went out."
	if _, err := tx.ExecContext(ctx, `UPDATE incidents SET state = 'resolved', resolved_at = ?, resolved_by = ?, resolution = ?,
		version = version + 1, updated_at = ? WHERE id = ? AND state <> 'resolved'`,
		formatTime(now), actorWatchman, text, formatTime(now), incidentID); err != nil {
		return fmt.Errorf("resolve %s: %w", CaseID(incidentID), err)
	}
	return appendAudit(ctx, tx, now, AuditIncidentResolved, CaseID(incidentID), text)
}

// FinishRuleJob ends a job that the fixed rule decided in rules-only mode,
// where no investigator runs. In one transaction the job is done without a
// result, the decision check is stored, the held page takes the decision
// with its first text, and the incident moves to state. A drop resolves the
// incident as explained. A drop whose check saw an older incident version
// returns ErrCaseChanged, and nothing is stored.
func (s *Store) FinishRuleJob(ctx context.Context, c JobClaim, d PageDecision, check SchedulerCheck, state State, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := finishJob(ctx, tx, c, JobDone, "", now); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, now, AuditRuleDecision, c.CaseID(), ruleDecisionText(d)); err != nil {
			return err
		}
		if err := recordSchedulerCheck(ctx, tx, c.IncidentID, check, now); err != nil {
			return err
		}
		st, err := s.settleHeldPage(ctx, tx, c.IncidentID, c.Signal.Signal, d, "", now)
		if err != nil {
			return err
		}
		if err := s.reportIncident(ctx, tx, c, state, "", "", now); err != nil {
			return err
		}
		if st.dropped {
			return resolveExplained(ctx, tx, c.IncidentID, TriageRuleExplained, d.Evidence, now)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("finish rule job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

func ruleDecisionText(d PageDecision) string {
	switch {
	case d.Drop:
		return "the fixed rule found every case request accounted for, and no model ran"
	case d.Reason == TriageAccessCase:
		return "the case is about one unexpected read, which the fixed rule never explains away, and no model ran"
	}
	return "the fixed rule could not account for every case request before the deadline, and no model ran"
}

// RecheckRuleJob returns a job that the fixed rule must check again in
// rules-only mode, without counting the attempt. The job is due again at
// dueAt. The audit row says what the check found.
func (s *Store) RecheckRuleJob(ctx context.Context, c JobClaim, check SchedulerCheck, dueAt, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET attempts = attempts - 1, leased = 0, lease_until = ?,
			updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
			formatTime(dueAt), formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		return appendAudit(ctx, tx, now, AuditRuleRecheck, c.CaseID(),
			fmt.Sprintf("%s; checks again at %s", checkSummary(check), formatTime(dueAt)))
	})
	if err != nil {
		return fmt.Errorf("recheck rule job %d: %w", c.ID, err)
	}
	return nil
}
