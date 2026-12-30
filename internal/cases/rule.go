package cases

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ruleJob is what the store knows about a job whose held page the fixed
// rule decides: whether the investigator's attempt for the held page ended
// (rule_decides), and whether the job has a recorded answer.
type ruleJob struct{ ruleDecides, answered bool }

func readRuleJob(ctx context.Context, tx *sql.Tx, jobID int64) (ruleJob, error) {
	var j ruleJob
	if err := tx.QueryRowContext(ctx, `SELECT rule_decides, EXISTS (SELECT 1 FROM job_results r WHERE r.job_id = jobs.id)
		FROM jobs WHERE id = ?`, jobID).Scan(&j.ruleDecides, &j.answered); err != nil {
		return ruleJob{}, fmt.Errorf("read job %d: %w", jobID, err)
	}
	return j, nil
}

// after says what ran before the fixed rule's decision, for the audit row.
func (j ruleJob) after() string {
	switch {
	case j.answered:
		return ", after the investigator's report"
	case j.ruleDecides:
		return ", after the investigator's attempt failed"
	}
	return ", and no model ran"
}

// FinishRuleJob records the fixed rule's last decision about a job's held
// page: in rules-only mode, where no investigator runs, or after the
// investigator's attempt for the held page ended. In one transaction the
// decision check is stored, when there is one, the held page takes the
// decision, and the incident moves to state. The incident keeps the
// assessment of a recorded answer. A drop resolves the incident as
// explained, with d.Reason. The job is done, except after a failed
// investigation: then the job is due again at once for the next attempt,
// which runs without a held page. A drop whose check saw an older incident
// version returns ErrCaseChanged, and nothing is stored.
func (s *Store) FinishRuleJob(ctx context.Context, c JobClaim, d PageDecision, check *SchedulerCheck, state State, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		j, err := readRuleJob(ctx, tx, c.ID)
		if err != nil {
			return err
		}
		if j.ruleDecides && !j.answered {
			err = updateFenced(ctx, tx, c, `UPDATE jobs SET rule_decides = 0, attempts = attempts - ?, leased = 0,
				lease_until = ?, updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
				uncounted(c), formatTime(now), formatTime(now), c.ID, c.Fence)
		} else {
			err = updateFenced(ctx, tx, c, `UPDATE jobs SET status = 'done', attempts = attempts - ?, leased = 0, last_error = '',
				updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
				uncounted(c), formatTime(now), c.ID, c.Fence)
		}
		if err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, now, AuditRuleDecision, c.CaseID(), ruleDecisionText(d)+j.after()); err != nil {
			return err
		}
		if check != nil {
			if err := recordSchedulerCheck(ctx, tx, c.IncidentID, *check, now); err != nil {
				return err
			}
		}
		st, err := s.settleHeldPage(ctx, tx, c.IncidentID, c.Signal.Signal, d, "", now)
		if err != nil {
			return err
		}
		if err := s.reportIncident(ctx, tx, c, state, "", "", now); err != nil {
			return err
		}
		if st.dropped {
			return resolveExplained(ctx, tx, c.IncidentID, d.Reason, d.Evidence, now)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("finish rule job %d attempt %d: %w", c.ID, c.Attempt, err)
	}
	return nil
}

// SettleAtDetection applies the fixed rule's decision at detection in agent
// mode, before the investigator wakes: a drop when the detector's own check
// accounts for every request, or a release at once for a case about one
// read or when no job history is connected. A drop finishes the job,
// stores the check as the decision check and resolves the incident as
// explained, so no investigator runs. A release, and a drop that the store
// turns into a release for a counted baseline window, keep the job pending
// for the investigation, which then updates the case. It reports whether the page left the hold, and whether it was
// dropped. A drop whose check saw an older incident version returns
// ErrCaseChanged, and nothing is stored.
func (s *Store) SettleAtDetection(ctx context.Context, c JobClaim, d PageDecision, check SchedulerCheck,
	now time.Time) (settledPage, dropped bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
			formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		st, err := s.settleHeldPage(ctx, tx, c.IncidentID, c.Signal.Signal, d, "", now)
		if err != nil || !st.held {
			return err
		}
		settledPage = true
		after := "; the investigation follows"
		if st.dropped {
			after = ", and no model ran"
		}
		if err := appendAudit(ctx, tx, now, AuditRuleDecision, c.CaseID(), ruleDecisionText(d)+after); err != nil {
			return err
		}
		if err := recordSchedulerCheck(ctx, tx, c.IncidentID, check, now); err != nil {
			return err
		}
		if !st.dropped {
			return nil
		}
		dropped = true
		if err := finishJob(ctx, tx, c, JobDone, "", now); err != nil {
			return err
		}
		if err := s.reportIncident(ctx, tx, c, StateReported, "", "", now); err != nil {
			return err
		}
		return resolveExplained(ctx, tx, c.IncidentID, d.Reason, d.Evidence, now)
	})
	if err != nil {
		return false, false, fmt.Errorf("settle the page of job %d at detection: %w", c.ID, err)
	}
	return settledPage, dropped, nil
}

func ruleDecisionText(d PageDecision) string {
	switch {
	case d.Drop:
		return "the fixed rule found every case request accounted for"
	case d.Reason == TriageAccessCase:
		return "the case is about one unexpected read, which the fixed rule never explains away"
	case d.Reason == TriageNoJobSource:
		return "no job history is connected, so the fixed rule pages without waiting for the deadline"
	case d.Reason == TriageSignInCase:
		return "the case is about failed sign-ins, which no receipt can explain, so its page went out at detection"
	}
	return "the fixed rule could not account for every case request before the deadline"
}

// uncounted is how many attempts a claim takes back: one for a claim that
// ran only the fixed rule, which never counts as an attempt.
func uncounted(c JobClaim) int {
	if c.RuleClaim {
		return 1
	}
	return 0
}

// RuleWait is a step of the fixed rule that leaves the held page waiting.
// Check is the rule's check, or nil when the job only waits for the rule's
// next check, as after the investigator's attempt. Final marks the rule's
// final check before the deadline: the store keeps it as the decision
// check. When Symptom is not empty, the held page carries it from then on.
// The job is due again at DueAt.
type RuleWait struct {
	Check   *SchedulerCheck
	Final   bool
	Symptom string
	DueAt   time.Time
}

// RecheckRuleJob returns a job whose held page the fixed rule decides
// later, and takes back the attempt of a claim that ran only the rule. The
// audit row says what the check found and when the rule checks again.
func (s *Store) RecheckRuleJob(ctx context.Context, c JobClaim, w RuleWait, now time.Time) error {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if err := updateFenced(ctx, tx, c, `UPDATE jobs SET attempts = attempts - ?, leased = 0, lease_until = ?,
			updated_at = ? WHERE id = ? AND status = 'pending' AND fence = ?`,
			uncounted(c), formatTime(w.DueAt), formatTime(now), c.ID, c.Fence); err != nil {
			return err
		}
		if _, err := s.setHeldText(ctx, tx, c.IncidentID, c.Signal.Signal, w.Symptom, now); err != nil {
			return err
		}
		text := "scheduled for " + formatTime(w.DueAt) + ", after the investigator's attempt"
		switch {
		case w.Check != nil && w.Final:
			if err := recordSchedulerCheck(ctx, tx, c.IncidentID, *w.Check, now); err != nil {
				return err
			}
			text = fmt.Sprintf("(final) %s; the page goes out at %s", checkSummary(*w.Check), formatTime(w.DueAt))
		case w.Check != nil:
			text = fmt.Sprintf("%s; checks again at %s", checkSummary(*w.Check), formatTime(w.DueAt))
		}
		return appendAudit(ctx, tx, now, AuditRuleRecheck, c.CaseID(), text)
	})
	if err != nil {
		return fmt.Errorf("recheck rule job %d: %w", c.ID, err)
	}
	return nil
}
