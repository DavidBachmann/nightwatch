package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// ContainmentState is where the containment action of a case stands.
type ContainmentState string

// The containment states. None means that the detector evaluated the case and
// offered nothing.
const (
	ContainmentNone      ContainmentState = "none"
	ContainmentProposed  ContainmentState = "proposed"
	ContainmentApproved  ContainmentState = "approved"
	ContainmentCancelled ContainmentState = "cancelled"
	ContainmentRunning   ContainmentState = "running"
	ContainmentDone      ContainmentState = "done"
	ContainmentFailed    ContainmentState = "failed"
)

// The audit actions of containment.
const (
	AuditContainmentProposed  = "containment.proposed"
	AuditContainmentApproved  = "containment.approved"
	AuditContainmentCancelled = "containment.cancelled"
	AuditContainmentExecuted  = "containment.executed"
	AuditContainmentFailed    = "containment.failed"
)

// The results of a containment action. Accepted, refused and unknown come
// from the responder; the others are the detector's own.
const (
	ContainmentAccepted = "accepted"
	ContainmentRefused  = "refused"
	ContainmentUnknown  = "unknown"
	// ContainmentNotRun: the detector's check at execution stopped the action,
	// so nothing went out.
	ContainmentNotRun = "not_run"
	// ContainmentNoAnswer: the responder gave no usable answer.
	ContainmentNoAnswer = "no_answer"
)

// The codes of the detector's own checks at execution.
const (
	CodeCaseClosed      = "case_closed"
	CodeTargetChanged   = "target_changed"
	CodeApprovalExpired = "approval_expired"
	// CodeInterrupted: the detector stopped while the action ran, so it does
	// not know the outcome.
	CodeInterrupted = "interrupted"
)

// Errors of the containment actions.
var (
	// ErrContainmentState means the action is not possible in the
	// containment's current state.
	ErrContainmentState = errors.New("the containment action is not in a state that allows this")
	// ErrTargetChanged means the request names another target than the
	// case and its proposal.
	ErrTargetChanged = errors.New("the target is not the one that the case names")
)

// Containment is the containment action of one case. Kind is
// actionsig.KindRevokeCredential, actionsig.KindInvalidateSession or
// actionsig.KindResetAccount. CredentialRef is the target: the credential
// ref, the session ref or the account ref. AccountRef and Operation are set
// for a session and for an account: the account, and the operation that
// was new for that account. SessionRef is set for an account: the session
// that the case's checked report names.
type Containment struct {
	IncidentID    int64
	State         ContainmentState
	Kind          string
	App           string
	CredentialRef string
	TargetName    string
	AccountRef    string
	Operation     string
	SessionRef    string
	// ProposedBy is model or rule: who wrote the checked report that
	// recommended the action. Model is the model's name, or empty.
	ProposedBy  string
	Model       string
	ProposedAt  time.Time
	ApprovalID  string
	ApprovedBy  string
	ApprovedAt  time.Time
	CaseVersion int
	ExpiresAt   time.Time
	CancelledBy string
	CancelledAt time.Time
	ExecutedAt  time.Time
	FinishedAt  time.Time
	Result      string
	AppStatus   int
	Outcome     string
	ErrorCode   string
	RevokedAt   time.Time
	StateRead   bool
	Attempts    int
}

// ContainmentProposal is an action that the detector offers, with the fields
// of Containment. The proposal names the target that the detector built from
// the case and its config; the report only decides that an offer is due.
type ContainmentProposal struct {
	Kind          string
	App           string
	CredentialRef string
	TargetName    string
	AccountRef    string
	Operation     string
	SessionRef    string
	ProposedBy    string
	Model         string
}

// ContainmentApproval is a person's approval of the proposed action.
// CredentialRef is the target that the person saw: the credential ref, the
// session ref or the account ref.
type ContainmentApproval struct {
	ApprovalID    string
	Actor         string
	CredentialRef string
	ExpiresAt     time.Time
}

// ContainmentResult is the outcome of one run.
type ContainmentResult struct {
	Result    string
	AppStatus int
	Outcome   string
	ErrorCode string
	RevokedAt time.Time
	StateRead bool
	Attempts  int
}

// ContainmentCandidate is an open case with a job result that the detector has
// not evaluated for containment yet.
type ContainmentCandidate struct {
	IncidentID int64
	ResultID   int64
}

const containmentColumns = `incident_id, state, kind, app, credential_ref, target_name, account_ref, operation, proposed_by, model,
	proposed_at, approval_id, approved_by, approved_at, case_version, expires_at, cancelled_by, cancelled_at, executed_at,
	finished_at, result, app_status, outcome, error_code, revoked_at, state_read, attempts, session_ref`

func scanContainment(row rowScanner) (Containment, error) {
	var (
		c                                                      Containment
		state                                                  string
		approval                                               sql.NullString
		proposed, approved, expires, cancelled, executed, done sql.NullString
		revoked                                                sql.NullString
	)
	if err := row.Scan(&c.IncidentID, &state, &c.Kind, &c.App, &c.CredentialRef, &c.TargetName, &c.AccountRef, &c.Operation,
		&c.ProposedBy, &c.Model, &proposed, &approval, &c.ApprovedBy, &approved, &c.CaseVersion, &expires, &c.CancelledBy,
		&cancelled, &executed, &done, &c.Result, &c.AppStatus, &c.Outcome, &c.ErrorCode, &revoked, &c.StateRead,
		&c.Attempts, &c.SessionRef); err != nil {
		return Containment{}, err
	}
	c.State, c.ApprovalID = ContainmentState(state), approval.String
	for _, f := range []struct {
		from sql.NullString
		to   *time.Time
	}{
		{proposed, &c.ProposedAt}, {approved, &c.ApprovedAt}, {expires, &c.ExpiresAt}, {cancelled, &c.CancelledAt},
		{executed, &c.ExecutedAt}, {done, &c.FinishedAt}, {revoked, &c.RevokedAt},
	} {
		if !f.from.Valid {
			continue
		}
		t, err := parseTime(f.from.String)
		if err != nil {
			return Containment{}, err
		}
		*f.to = t
	}
	return c, nil
}

// containmentOf returns the containment of a case, or nil without one.
func containmentOf(ctx context.Context, q querier, id int64) (*Containment, error) {
	c, err := scanContainment(q.QueryRowContext(ctx, `SELECT `+containmentColumns+` FROM containment WHERE incident_id = ?`, id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("read the containment of %s: %w", CaseID(id), err)
	}
	return &c, nil
}

// ContainmentCandidates returns the open cases that name a credential, and
// the open sign-in failure cases, that hold a job result newer than the
// one the detector last evaluated for containment, while their containment is
// still none.
func (s *Store) ContainmentCandidates(ctx context.Context, limit int) ([]ContainmentCandidate, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT i.id, MAX(r.id) FROM incidents i
		JOIN jobs j ON j.incident_id = i.id
		JOIN job_results r ON r.job_id = j.id
		LEFT JOIN containment c ON c.incident_id = i.id
		WHERE i.state <> 'resolved' AND (i.credential_ref <> '' OR i.signal = ?) AND (c.incident_id IS NULL OR c.state = 'none')
		GROUP BY i.id
		HAVING MAX(r.id) > COALESCE(MAX(c.basis_result), 0)
		ORDER BY i.id LIMIT ?`, string(detect.BaselineSignInFailures), limit)
	if err != nil {
		return nil, fmt.Errorf("list containment candidates: %w", err)
	}
	defer rows.Close()
	var out []ContainmentCandidate
	for rows.Next() {
		var c ContainmentCandidate
		if err := rows.Scan(&c.IncidentID, &c.ResultID); err != nil {
			return nil, fmt.Errorf("list containment candidates: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list containment candidates: %w", err)
	}
	return out, nil
}

// OfferContainment records the detector's evaluation of a case up to job
// result resultID. A nil proposal offers nothing. A proposal moves the
// containment to proposed and writes its audit row. It changes nothing
// once the containment left none, so offered reports whether this call
// proposed the action.
func (s *Store) OfferContainment(ctx context.Context, id, resultID int64, p *ContainmentProposal, now time.Time) (offered bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		inc, err := incidentByID(ctx, tx, id)
		if err != nil {
			return err
		}
		cur, err := containmentOf(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur != nil && cur.State != ContainmentNone {
			return nil
		}
		if p == nil || inc.State == StateResolved {
			_, err := tx.ExecContext(ctx, `INSERT INTO containment (incident_id, state, basis_result) VALUES (?, 'none', ?)
				ON CONFLICT (incident_id) DO UPDATE SET basis_result = MAX(basis_result, excluded.basis_result)`, id, resultID)
			if err != nil {
				return fmt.Errorf("record the containment evaluation of %s: %w", inc.CaseID(), err)
			}
			return nil
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO containment (incident_id, state, basis_result, kind, app, credential_ref,
				target_name, account_ref, operation, session_ref, proposed_by, model, proposed_at)
				VALUES (?, 'proposed', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (incident_id) DO UPDATE SET state = 'proposed', basis_result = excluded.basis_result, kind = excluded.kind,
				app = excluded.app, credential_ref = excluded.credential_ref, target_name = excluded.target_name,
				account_ref = excluded.account_ref, operation = excluded.operation, session_ref = excluded.session_ref,
				proposed_by = excluded.proposed_by, model = excluded.model, proposed_at = excluded.proposed_at`,
			id, resultID, p.Kind, p.App, p.CredentialRef, p.TargetName, p.AccountRef, p.Operation, p.SessionRef, p.ProposedBy, p.Model,
			formatTime(now)); err != nil {
			return fmt.Errorf("propose containment for %s: %w", inc.CaseID(), err)
		}
		offered = true
		by := p.ProposedBy
		if p.Model != "" {
			by += " " + p.Model
		}
		text := actionText(p.Kind, p.CredentialRef, p.App, false)
		switch p.Kind {
		case actionsig.KindInvalidateSession:
			text += fmt.Sprintf(", account %s, new operation %s", p.AccountRef, p.Operation)
		case actionsig.KindResetAccount:
			text += fmt.Sprintf(", session %s, new operation %s", p.SessionRef, p.Operation)
		}
		return appendAudit(ctx, tx, now, AuditContainmentProposed, inc.CaseID(), text+", proposed by "+by)
	})
	return offered, err
}

// actionText names an action for the audit log, such as "revoke cred-17
// on nightwatch-demo", "end session sess-0123456789abcdef on
// nightwatch-demo" or "end all sessions of acct-0006 and require a password
// reset on nightwatch-demo". applied words a session or account action
// after the application accepted it.
func actionText(kind, target, app string, applied bool) string {
	switch kind {
	case actionsig.KindInvalidateSession:
		if applied {
			return fmt.Sprintf("ended session %s on %s", target, app)
		}
		return fmt.Sprintf("end session %s on %s", target, app)
	case actionsig.KindResetAccount:
		if applied {
			return fmt.Sprintf("ended all sessions of %s and required a password reset on %s", target, app)
		}
		return fmt.Sprintf("end all sessions of %s and require a password reset on %s", target, app)
	}
	return fmt.Sprintf("revoke %s on %s", target, app)
}

// OutcomeWord returns the words that a reader sees for an outcome whose
// code names the action otherwise, such as ended for invalidated. It
// reports false for every other outcome.
func OutcomeWord(outcome string) (string, bool) {
	switch outcome {
	case actionsig.OutcomeInvalidated:
		return "ended", true
	case actionsig.OutcomeAlreadyInvalidated:
		return "already ended", true
	case actionsig.OutcomeReset:
		return "all sessions ended and a password reset required", true
	case actionsig.OutcomeAlreadyReset:
		return "already reset", true
	}
	return "", false
}

// targetHolds reports whether the case still allows the target of c: its
// own credential for a revoke, and for a session or an account a sign-in
// failure case, which names no credential. The detector checks the session
// and its account against the case's checked report.
func targetHolds(inc Incident, c Containment) bool {
	if c.Kind == actionsig.KindInvalidateSession || c.Kind == actionsig.KindResetAccount {
		return inc.Fingerprint.Signal == detect.BaselineSignInFailures && inc.Fingerprint.Key.CredentialRef == ""
	}
	return inc.Fingerprint.Key.CredentialRef == c.CredentialRef
}

// ApproveContainment records a person's approval of the proposed action,
// with the case version at that time. The case must be open, the
// containment proposed or failed, and the approval must name the target of
// the proposal. For a revoke, that target must still be the credential of
// the case.
func (s *Store) ApproveContainment(ctx context.Context, id int64, a ContainmentApproval, now time.Time) (Containment, error) {
	var out Containment
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		inc, err := incidentByID(ctx, tx, id)
		if err != nil {
			return err
		}
		if inc.State == StateResolved {
			return ErrResolved
		}
		cur, err := containmentOf(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur == nil || (cur.State != ContainmentProposed && cur.State != ContainmentFailed) {
			return ErrContainmentState
		}
		if a.CredentialRef != cur.CredentialRef || !targetHolds(inc, *cur) {
			return ErrTargetChanged
		}
		if _, err := tx.ExecContext(ctx, `UPDATE containment SET state = 'approved', approval_id = ?, approved_by = ?,
				approved_at = ?, case_version = ?, expires_at = ?, executed_at = NULL, finished_at = NULL, result = '',
				app_status = 0, outcome = '', error_code = '', revoked_at = NULL, state_read = 0, attempts = 0
			WHERE incident_id = ?`, a.ApprovalID, a.Actor, formatTime(now), inc.Version, formatTime(a.ExpiresAt), id); err != nil {
			return fmt.Errorf("approve containment for %s: %w", inc.CaseID(), err)
		}
		if err := appendAuditAs(ctx, tx, now, a.Actor, AuditContainmentApproved, inc.CaseID(),
			fmt.Sprintf("%s, approval %s, case version %d, expires %s", actionText(cur.Kind, cur.CredentialRef, cur.App, false),
				a.ApprovalID, inc.Version, formatTime(a.ExpiresAt))); err != nil {
			return err
		}
		c, err := containmentOf(ctx, tx, id)
		if err != nil {
			return err
		}
		out = *c
		return nil
	})
	return out, err
}

// CancelContainment withdraws a proposed or approved action. The case
// then offers it no more.
func (s *Store) CancelContainment(ctx context.Context, id int64, actor string, now time.Time) (Containment, error) {
	var out Containment
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		inc, err := incidentByID(ctx, tx, id)
		if err != nil {
			return err
		}
		cur, err := containmentOf(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur == nil || (cur.State != ContainmentProposed && cur.State != ContainmentApproved && cur.State != ContainmentFailed) {
			return ErrContainmentState
		}
		if _, err := tx.ExecContext(ctx, `UPDATE containment SET state = 'cancelled', cancelled_by = ?, cancelled_at = ?
			WHERE incident_id = ?`, actor, formatTime(now), id); err != nil {
			return fmt.Errorf("cancel containment for %s: %w", inc.CaseID(), err)
		}
		result := "cancelled the revoke of " + cur.CredentialRef
		switch cur.Kind {
		case actionsig.KindInvalidateSession:
			result = "cancelled ending session " + cur.CredentialRef
		case actionsig.KindResetAccount:
			result = "cancelled the reset of account " + cur.CredentialRef
		}
		if cur.ApprovalID != "" && cur.State == ContainmentApproved {
			result += ", approval " + cur.ApprovalID
		}
		if err := appendAuditAs(ctx, tx, now, actor, AuditContainmentCancelled, inc.CaseID(), result); err != nil {
			return err
		}
		c, err := containmentOf(ctx, tx, id)
		if err != nil {
			return err
		}
		out = *c
		return nil
	})
	return out, err
}

// ClaimContainment takes the oldest approved action and checks it again:
// the case is open, still allows the target, and the approval has not
// expired. An action that passes moves to running, which also
// marks its approval as used. One that fails moves to failed, with the
// reason and its audit row, and nothing goes out. found is false when no
// action passed.
func (s *Store) ClaimContainment(ctx context.Context, now time.Time) (c Containment, found bool, err error) {
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		for {
			cur, err := scanContainment(tx.QueryRowContext(ctx, `SELECT `+containmentColumns+` FROM containment
				WHERE state = 'approved' ORDER BY approved_at, incident_id LIMIT 1`))
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("claim containment: %w", err)
			}
			inc, err := incidentByID(ctx, tx, cur.IncidentID)
			if err != nil {
				return err
			}
			code := ""
			switch {
			case inc.State == StateResolved:
				code = CodeCaseClosed
			case !targetHolds(inc, cur):
				code = CodeTargetChanged
			case !now.Before(cur.ExpiresAt):
				code = CodeApprovalExpired
			}
			if code != "" {
				if err := finishContainment(ctx, tx, inc, cur, ContainmentResult{Result: ContainmentNotRun, ErrorCode: code}, now); err != nil {
					return err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE containment SET state = 'running', executed_at = ? WHERE incident_id = ?`,
				formatTime(now), cur.IncidentID); err != nil {
				return fmt.Errorf("claim containment for %s: %w", inc.CaseID(), err)
			}
			cur.State, cur.ExecutedAt = ContainmentRunning, now.UTC().Truncate(time.Millisecond)
			c, found = cur, true
			return nil
		}
	})
	return c, found, err
}

// FinishContainment records the outcome of a running action. An accepted
// result moves it to done; any other result to failed.
func (s *Store) FinishContainment(ctx context.Context, id int64, approvalID string, r ContainmentResult, now time.Time) (Containment, error) {
	var out Containment
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		inc, err := incidentByID(ctx, tx, id)
		if err != nil {
			return err
		}
		cur, err := containmentOf(ctx, tx, id)
		if err != nil {
			return err
		}
		if cur == nil || cur.State != ContainmentRunning || cur.ApprovalID != approvalID {
			return ErrContainmentState
		}
		if err := finishContainment(ctx, tx, inc, *cur, r, now); err != nil {
			return err
		}
		c, err := containmentOf(ctx, tx, id)
		if err != nil {
			return err
		}
		out = *c
		return nil
	})
	return out, err
}

func finishContainment(ctx context.Context, tx *sql.Tx, inc Incident, cur Containment, r ContainmentResult, now time.Time) error {
	state, action := ContainmentFailed, AuditContainmentFailed
	if r.Result == ContainmentAccepted {
		state, action = ContainmentDone, AuditContainmentExecuted
	}
	if _, err := tx.ExecContext(ctx, `UPDATE containment SET state = ?, finished_at = ?, result = ?, app_status = ?, outcome = ?,
			error_code = ?, revoked_at = ?, state_read = ?, attempts = ?
		WHERE incident_id = ?`, state, formatTime(now), r.Result, r.AppStatus, r.Outcome, r.ErrorCode, nullTime(r.RevokedAt),
		r.StateRead, r.Attempts, inc.ID); err != nil {
		return fmt.Errorf("finish containment for %s: %w", inc.CaseID(), err)
	}
	result := fmt.Sprintf("%s, approval %s: %s", actionText(cur.Kind, cur.CredentialRef, cur.App, state == ContainmentDone),
		cur.ApprovalID, r.Result)
	if r.AppStatus != 0 {
		result += fmt.Sprintf(", HTTP %d", r.AppStatus)
	}
	outcome := r.Outcome
	if word, ok := OutcomeWord(outcome); ok {
		outcome = word
	}
	for _, part := range []string{outcome, r.ErrorCode} {
		if part != "" {
			result += ", " + part
		}
	}
	return appendAudit(ctx, tx, now, action, inc.CaseID(), result)
}

// ReleaseContainments ends the actions that a previous process left
// running. The detector is the only writer, so none of them still runs, and
// nobody knows whether its action landed. Each one fails with the code
// interrupted, and a person may approve the action again: the application
// treats a repeated revoke of a revoked credential, a repeated
// invalidation of an invalidated session, and a repeated reset of a reset
// account, as done.
func (s *Store) ReleaseContainments(ctx context.Context, now time.Time) (int, error) {
	n := 0
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+containmentColumns+` FROM containment WHERE state = 'running'`)
		if err != nil {
			return fmt.Errorf("list running containment: %w", err)
		}
		var running []Containment
		for rows.Next() {
			c, err := scanContainment(rows)
			if err != nil {
				rows.Close()
				return err
			}
			running = append(running, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range running {
			inc, err := incidentByID(ctx, tx, c.IncidentID)
			if err != nil {
				return err
			}
			if err := finishContainment(ctx, tx, inc, c, ContainmentResult{Result: ContainmentUnknown, ErrorCode: CodeInterrupted}, now); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// ContainmentEffect is what the paired feed shows after an action: the
// live requests of the target that got 401 or 403 (Refused) or a 2xx
// (Succeeded), and the 2xx requests of every other credential (OthersOK).
// After a revoke, the other credentials leave out the sessions; after an
// invalidation, they include the other sessions and the keys.
// FirstRefused and FirstSucceeded are zero without such a request.
type ContainmentEffect struct {
	Refused        int64
	Succeeded      int64
	OthersOK       int64
	FirstRefused   time.Time
	FirstSucceeded time.Time
}

// CountContainmentEffect counts the live observations of the feed that
// completed from since up to until. credential is the target: a credential
// ref or a session ref. History and conflicted observations do not count,
// and neither do requests without a credential. With a non-empty
// sessionPrefix, a request whose credential ref starts with it is a
// session's, so it is not another credential's. The effect of an
// invalidation passes an empty sessionPrefix, so the other sessions count
// beside the keys.
func (s *Store) CountContainmentEffect(ctx context.Context, feed, credential, sessionPrefix string, since,
	until time.Time) (ContainmentEffect, error) {
	var (
		e                  ContainmentEffect
		refused, succeeded sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(credential_ref = ? AND status IN (401, 403)), 0),
			COALESCE(SUM(credential_ref = ? AND outcome = 'success'), 0),
			COALESCE(SUM(credential_ref <> ? AND credential_ref <> '' AND (? = '' OR substr(credential_ref, 1, length(?)) <> ?)
				AND outcome = 'success'), 0),
			MIN(CASE WHEN credential_ref = ? AND status IN (401, 403) THEN completed_at END),
			MIN(CASE WHEN credential_ref = ? AND outcome = 'success' THEN completed_at END)
		FROM observations WHERE feed = ? AND completed_at >= ? AND completed_at <= ? AND conflict = 0 AND history_id IS NULL`,
		credential, credential, credential, sessionPrefix, sessionPrefix, sessionPrefix, credential, credential, feed,
		formatTime(since), formatTime(until)).Scan(
		&e.Refused, &e.Succeeded, &e.OthersOK, &refused, &succeeded)
	if err != nil {
		return ContainmentEffect{}, fmt.Errorf("count the effect of a revoke: %w", err)
	}
	for _, f := range []struct {
		from sql.NullString
		to   *time.Time
	}{{refused, &e.FirstRefused}, {succeeded, &e.FirstSucceeded}} {
		if !f.from.Valid {
			continue
		}
		if *f.to, err = parseTime(f.from.String); err != nil {
			return ContainmentEffect{}, err
		}
	}
	return e, nil
}

// AccountEffect is what the paired feed shows after an account reset. The
// feed's tenant_ref names the account of a request. SessionRefused and
// SessionSucceeded count the account's requests on every operation but the
// sign-in that got 401 or 403, or a 2xx. SignInRefused counts the
// account's sign-ins that got 403, which is the answer to the old
// password, and SignInSucceeded those with a 2xx. OthersOK counts the 2xx
// requests of every other credential or session, of another account or of
// none. FirstRefused and FirstSucceeded are zero without such a request.
type AccountEffect struct {
	SessionRefused   int64
	SessionSucceeded int64
	SignInRefused    int64
	SignInSucceeded  int64
	OthersOK         int64
	FirstRefused     time.Time
	FirstSucceeded   time.Time
}

// CountAccountEffect counts the live observations of the feed that
// completed from since up to until, for the account and the feed's sign-in
// operation signIn. History and conflicted observations do not count.
func (s *Store) CountAccountEffect(ctx context.Context, feed, account, signIn string, since, until time.Time) (AccountEffect, error) {
	var (
		e                  AccountEffect
		refused, succeeded sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `SELECT
			COALESCE(SUM(tenant_ref = ?1 AND operation <> ?2 AND status IN (401, 403)), 0),
			COALESCE(SUM(tenant_ref = ?1 AND operation <> ?2 AND outcome = 'success'), 0),
			COALESCE(SUM(tenant_ref = ?1 AND operation = ?2 AND status = 403), 0),
			COALESCE(SUM(tenant_ref = ?1 AND operation = ?2 AND outcome = 'success'), 0),
			COALESCE(SUM(tenant_ref <> ?1 AND credential_ref <> '' AND outcome = 'success'), 0),
			MIN(CASE WHEN tenant_ref = ?1 AND (status = 403 OR (operation <> ?2 AND status = 401)) THEN completed_at END),
			MIN(CASE WHEN tenant_ref = ?1 AND outcome = 'success' THEN completed_at END)
		FROM observations WHERE feed = ?3 AND completed_at >= ?4 AND completed_at <= ?5 AND conflict = 0 AND history_id IS NULL`,
		account, signIn, feed, formatTime(since), formatTime(until)).Scan(
		&e.SessionRefused, &e.SessionSucceeded, &e.SignInRefused, &e.SignInSucceeded, &e.OthersOK, &refused, &succeeded)
	if err != nil {
		return AccountEffect{}, fmt.Errorf("count the effect of an account reset: %w", err)
	}
	for _, f := range []struct {
		from sql.NullString
		to   *time.Time
	}{{refused, &e.FirstRefused}, {succeeded, &e.FirstSucceeded}} {
		if !f.from.Valid {
			continue
		}
		if *f.to, err = parseTime(f.from.String); err != nil {
			return AccountEffect{}, err
		}
	}
	return e, nil
}
