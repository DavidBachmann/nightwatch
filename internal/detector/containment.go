package detector

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// containmentScript fills the containment card on the case page and the
// live view. Their scripts load it before their own.
//
//go:embed assets/containment.js
var containmentScript []byte

const (
	// approvalLifetime is how long a person's approval may wait for its
	// execution.
	approvalLifetime = 5 * time.Minute
	// actionLifetime is the lifetime of the signed action: the responder
	// and the application refuse it later.
	actionLifetime = 2 * time.Minute
	// effectGrace separates the requests that were already under way when
	// the application took the revoke from the ones after it.
	effectGrace = 5 * time.Second
	// maxProposalsPerTick bounds the cases that one tick evaluates.
	maxProposalsPerTick = 20
	maxResponderAnswer  = 16 << 10
)

// The states of a containment card, as data-containment shows them.
const (
	ContainmentNone     = "none"
	ContainmentProposed = "proposed"
	ContainmentApproved = "approved"
	ContainmentRunning  = "running"
	ContainmentDone     = "done"
	ContainmentFailed   = "failed"
)

// The states of the effect, as data-effect shows them.
const (
	EffectPending    = "pending"
	EffectVerified   = "verified"
	EffectUnverified = "unverified"
	EffectFailed     = "failed"
)

// Who proposed the action, as data-proposed-by shows it.
const (
	ProposedByModel = "model"
	ProposedByRule  = "rule"
)

// The fixed texts of the card.
const (
	containmentAffects   = "One integration key. Every client that uses it."
	containmentOtherKeys = "No change"
	containmentNote      = "This does not undo what was already read."
	effectNoRequest      = "Effect unverified: no request with this key since the revoke"
	sessionAffects       = "Every request with this session's token."
	sessionReversal      = "The account can sign in again."
)

// actionWords are the words of the card, the effect and the thread for one
// kind of action. target is what the action changes, noun names the action
// that the application accepts or refuses, approval is what a person
// approves, and applied is the past participle of the action. others
// names the other clients that must keep working, another one of them,
// and approve is the approve button. noRequest is the effect while no
// request used the target.
type actionWords struct {
	target, noun, approval, applied, others, another, approve, noRequest string
}

var (
	revokeWords = actionWords{target: "key", noun: "revoke", approval: "the revoke", applied: "revoked", others: "Other keys",
		another: "another key", approve: "Revoke this key", noRequest: effectNoRequest}
	sessionWords = actionWords{target: "session", noun: "instruction to end the session", approval: "ending the session",
		applied: "ended", others: "Other sessions and keys", another: "another session or key", approve: "End this session",
		noRequest: "Effect unverified: no request with this session since the application ended it"}
)

// wordsOf returns the words of an action of kind.
func wordsOf(kind string) actionWords {
	switch kind {
	case actionsig.KindInvalidateSession:
		return sessionWords
	case actionsig.KindResetAccount:
		return accountWords
	}
	return revokeWords
}

// sessionReviewTarget finds the session that a sign-in failure case offers
// to invalidate, or whose account it offers to reset. Tests replace it.
var sessionReviewTarget = signInReviewTarget

// codeCheckFailed: the detector could not read the case to check the target
// again, so nothing went out.
const codeCheckFailed = "check_failed"

// Responder runs one approved action on the responder Sprite. Any error
// means that the detector has no usable answer, so the outcome is unknown.
type Responder interface {
	Run(ctx context.Context, env actionsig.Envelope) (actionsig.Result, error)
}

// responderError is a responder answer other than 200. Code is the
// responder's error code when it sent a safe one.
type responderError struct {
	status int
	code   string
}

func (e *responderError) Error() string {
	return fmt.Sprintf("responder returned status %d, error code %q", e.status, e.code)
}

// responderClient wakes the responder Sprite with a signed action.
type responderClient struct {
	url     string
	token   string
	signer  requestSigner
	http    *http.Client
	timeout time.Duration
}

func newResponderClient(baseURL, token string, signer requestSigner, timeout time.Duration) (*responderClient, error) {
	endpoint, err := url.JoinPath(baseURL, "v1", "actions", "run")
	if err != nil {
		return nil, fmt.Errorf("responder URL: %w", err)
	}
	return &responderClient{url: endpoint, token: token, signer: signer, timeout: timeout, http: &http.Client{
		// A redirect could carry the bearer token to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *responderClient) Run(ctx context.Context, env actionsig.Envelope) (actionsig.Result, error) {
	body, err := json.Marshal(env)
	if err != nil {
		return actionsig.Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return actionsig.Result{}, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if err := c.signer.Sign(req, body); err != nil {
		return actionsig.Result{}, fmt.Errorf("sign request: %w", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return actionsig.Result{}, fmt.Errorf("post to the responder: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponderAnswer))
	if err != nil {
		return actionsig.Result{}, fmt.Errorf("read the responder's answer: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			ErrorCode string `json:"error_code"`
		}
		re := &responderError{status: resp.StatusCode}
		if json.Unmarshal(raw, &e) == nil && actionsig.ValidCode(e.ErrorCode) {
			re.code = e.ErrorCode
		}
		return actionsig.Result{}, re
	}
	var res actionsig.Result
	if err := json.Unmarshal(raw, &res); err != nil || !res.Valid() {
		return actionsig.Result{}, errors.New("the responder's answer is not a valid result")
	}
	return res, nil
}

// runContainment offers the action on cases whose checked report asks for
// it, then carries out one approved action.
func (w *Detector) runContainment(ctx context.Context) {
	w.proposeContainment(ctx)
	w.executeContainment(ctx)
}

// proposeContainment evaluates the open cases with a new job result.
func (w *Detector) proposeContainment(ctx context.Context) {
	cands, err := w.store.ContainmentCandidates(ctx, maxProposalsPerTick)
	if err != nil {
		w.log.Error("list containment candidates", "err", err)
		return
	}
	for _, c := range cands {
		rec, err := w.store.CaseRecord(ctx, c.IncidentID)
		if err != nil {
			w.log.Error("read case for containment", "case_id", cases.CaseID(c.IncidentID), "err", err)
			continue
		}
		p := proposalFor(rec, w.containment, w.feeds)
		offered, err := w.store.OfferContainment(ctx, c.IncidentID, c.ResultID, p, w.clock.Now())
		if err != nil {
			w.log.Error("offer containment", "case_id", cases.CaseID(c.IncidentID), "err", err)
			continue
		}
		if offered {
			w.log.Warn("containment proposed", "case_id", cases.CaseID(c.IncidentID), "kind", p.Kind, "app", p.App,
				"credential_ref", p.CredentialRef, "proposed_by", p.ProposedBy, "model", p.Model)
		}
	}
}

// proposalFor decides whether a case offers its containment action. A
// sign-in failure case offers the invalidation of one session, or the
// reset of its account; see sessionProposal. Any other case offers the
// revoke of its credential only when the case is open and names exactly
// one credential, an application of the containment section lists that
// credential, and the checked report that a view shows recommends a review
// of suspension and rotation, or to preserve the evidence and escalate.
// The detector builds the target, the application and the reversal from the
// case and its config; the report decides only that an offer is due, and
// never names a target.
func proposalFor(rec cases.CaseRecord, ct config.Containment, feeds []config.Feed) *cases.ContainmentProposal {
	inc := rec.Incident
	fp := inc.Fingerprint
	if !ct.Enabled() || inc.State == cases.StateResolved || fp.WatchID != 0 {
		return nil
	}
	if fp.Signal == detect.BaselineSignInFailures {
		return sessionProposal(rec, ct, feeds)
	}
	if fp.Key.CredentialRef == "" || fp.NoCredential {
		return nil
	}
	app, cred, ok := ct.App(fp.Key.CredentialRef)
	if !ok || (fp.BaselineFeed != "" && app.Feed != "" && fp.BaselineFeed != app.Feed) {
		return nil
	}
	// Without evidence rows, only an answer that the detector checked when it
	// arrived shows a report, so no unchecked text can make an offer.
	v := buildCaseView(rec, nil, true)
	if v.Report == nil || v.Access != nil {
		return nil
	}
	switch v.Report.RecommendedAction.Type {
	case report.ActionReviewSuspension, report.ActionPreserveAndEscalate:
	default:
		return nil
	}
	p := &cases.ContainmentProposal{Kind: actionsig.KindRevokeCredential, App: app.App, CredentialRef: cred.CredentialRef,
		TargetName: cred.Name, ProposedBy: ProposedByRule}
	credit(p, rec, v)
	return p
}

// sessionProposal offers the invalidation of the session that the sign-in
// case's verified report names for review, on the application that lists
// the sessions of the case's feed. The session's source must be the one
// that the evidence service binds to the case's service and environment,
// and that service must be the application; see sessionSourceFits. The
// proposal names the session, its account and the operation that was new
// for that account. On an application with account_reset, the proposal
// resets that account instead: it ends every session of the account and
// requires a new password, and the account is the target. A case without
// such a session offers nothing; the check of the report noted the
// reason as an unknown.
func sessionProposal(rec cases.CaseRecord, ct config.Containment, feeds []config.Feed) *cases.ContainmentProposal {
	r, ok := sessionReviewTarget(rec)
	if !ok || !observe.ValidRef(r.AccountRef) || !actionsig.ValidRef(r.AccountRef) || !observe.ValidOperation(r.Operation) {
		return nil
	}
	app, ok := ct.SessionApp(feeds, rec.Incident.Fingerprint.BaselineFeed, r.SessionRef)
	if !ok || !sessionSourceFits(r, rec.Incident, app, feeds) {
		return nil
	}
	p := &cases.ContainmentProposal{Kind: actionsig.KindInvalidateSession, App: app.App, CredentialRef: r.SessionRef, TargetName: r.SessionRef,
		AccountRef: r.AccountRef, Operation: r.Operation, ProposedBy: ProposedByRule}
	if app.AccountReset {
		p.Kind, p.CredentialRef, p.TargetName, p.SessionRef = actionsig.KindResetAccount, r.AccountRef, r.AccountRef, r.SessionRef
	}
	credit(p, rec, buildCaseView(rec, nil, true))
	return p
}

// credit names who proposed the action: the model, with its name, when the
// view shows the model's report and the detector verified it, and else the
// rule-based report.
func credit(p *cases.ContainmentProposal, rec cases.CaseRecord, v CaseView) {
	if v.Report == nil || v.Report.Source != report.SourceModel || v.Verification != string(cases.Verified) {
		return
	}
	p.ProposedBy = ProposedByModel
	for _, j := range rec.Jobs {
		if j.Result != nil {
			p.Model = creditedModel(j.Result.ResponseModel)
		}
	}
}

// executeContainment claims one approved action, signs it and wakes the
// responder. The store's claim checks the case, the target and the
// approval again first.
func (w *Detector) executeContainment(ctx context.Context) {
	c, found, err := w.store.ClaimContainment(ctx, w.clock.Now())
	if err != nil {
		w.log.Error("claim containment", "err", err)
		return
	}
	if !found {
		return
	}
	attrs := []any{"case_id", cases.CaseID(c.IncidentID), "kind", c.Kind, "app", c.App, "credential_ref", c.CredentialRef,
		"approval_id", c.ApprovalID}
	finish := func(r cases.ContainmentResult) {
		done, err := w.store.FinishContainment(context.WithoutCancel(ctx), c.IncidentID, c.ApprovalID, r, w.clock.Now())
		if err != nil {
			w.log.Error("record the containment result", append(attrs, "err", err)...)
			return
		}
		level := w.log.Warn
		if done.State == cases.ContainmentDone {
			level = w.log.Info
		}
		level("containment finished", append(attrs, "state", done.State, "result", r.Result, "app_status", r.AppStatus,
			"error_code", r.ErrorCode)...)
	}
	// The config, and for a session the case's checked report, may have
	// changed since the approval.
	switch listed, err := w.targetListed(ctx, c); {
	case err != nil:
		w.log.Error("check the containment target", append(attrs, "err", err)...)
		finish(cases.ContainmentResult{Result: cases.ContainmentNotRun, ErrorCode: codeCheckFailed})
		return
	case !listed:
		finish(cases.ContainmentResult{Result: cases.ContainmentNotRun, ErrorCode: cases.CodeTargetChanged})
		return
	}
	now := w.clock.Now()
	env, err := actionsig.Sign(w.wakeKeyID, w.wakeKey, actionsig.Action{Version: 1, Kind: c.Kind,
		App: c.App, CredentialRef: c.CredentialRef, CaseID: cases.CaseID(c.IncidentID), ApprovalID: c.ApprovalID,
		IssuedAt: now, ExpiresAt: now.Add(actionLifetime)})
	if err != nil {
		w.log.Error("sign the containment action", append(attrs, "err", err)...)
		finish(cases.ContainmentResult{Result: cases.ContainmentNotRun, ErrorCode: "sign_failed"})
		return
	}
	w.log.Warn("containment running: waking the responder", attrs...)
	res, err := w.responder.Run(ctx, env)
	if ctx.Err() != nil {
		// The detector stops. The next start marks the action interrupted.
		return
	}
	if err != nil {
		var re *responderError
		r := cases.ContainmentResult{Result: cases.ContainmentNoAnswer, ErrorCode: "no_answer"}
		if errors.As(err, &re) {
			r.ErrorCode = re.code
			if r.ErrorCode == "" {
				r.ErrorCode = fmt.Sprintf("http_%d", re.status)
			}
			// The responder refused before it called the application.
			if re.status >= 400 && re.status < 500 {
				r.Result = cases.ContainmentRefused
			}
		}
		w.log.Warn("the responder gave no result", append(attrs, "err", err)...)
		finish(r)
		return
	}
	if !res.ValidFor(c.Kind) {
		// An outcome of the other kind never reads as this action's.
		w.log.Warn("the responder's result does not fit the action", append(attrs, "outcome", res.Outcome)...)
		finish(cases.ContainmentResult{Result: cases.ContainmentNoAnswer, ErrorCode: "wrong_kind"})
		return
	}
	r := cases.ContainmentResult{Result: res.Result, AppStatus: res.AppStatus, Outcome: res.Outcome, ErrorCode: res.ErrorCode,
		StateRead: res.StateRead, Attempts: res.Attempts}
	if at := res.AppliedAt(c.Kind); at != nil {
		r.RevokedAt = *at
	}
	finish(r)
}

// targetListed checks the target of an approved action again before it
// goes out. A key must still be listed under the action's application. A
// session must still be the one that the case's checked report names, and
// an account must still be the account of that session. The application
// must still list the sessions of the case's feed, and still offer the
// reset for an account. The session's source must still belong to that
// application.
func (w *Detector) targetListed(ctx context.Context, c cases.Containment) (bool, error) {
	if c.Kind != actionsig.KindInvalidateSession && c.Kind != actionsig.KindResetAccount {
		app, _, ok := w.containment.App(c.CredentialRef)
		return ok && app.App == c.App, nil
	}
	rec, err := w.store.CaseRecord(ctx, c.IncidentID)
	if err != nil {
		return false, err
	}
	r, ok := sessionReviewTarget(rec)
	reset := c.Kind == actionsig.KindResetAccount
	if !ok || (!reset && r.SessionRef != c.CredentialRef) || (reset && r.AccountRef != c.CredentialRef) {
		return false, nil
	}
	app, ok := w.containment.SessionApp(w.feeds, rec.Incident.Fingerprint.BaselineFeed, r.SessionRef)
	return ok && app.App == c.App && (!reset || app.AccountReset) && sessionSourceFits(r, rec.Incident, app, w.feeds), nil
}

// releaseContainments ends the actions that a previous process left
// running.
func (w *Detector) releaseContainments(ctx context.Context) {
	n, err := w.store.ReleaseContainments(ctx, w.clock.Now())
	switch {
	case err != nil:
		w.log.Error("release running containment at startup", "err", err)
	case n > 0:
		w.log.Warn("containment actions of a previous process have an unknown outcome", "actions", n)
	}
}

// errContainmentOff refuses an approval while the config offers no
// containment.
var errContainmentOff = errors.New("containment is off")

// approveContainment records a person's approval for the API and the case
// page alike. credential is the target that the person saw.
func (w *Detector) approveContainment(ctx context.Context, id int64, actor, credential string) (cases.Containment, error) {
	if !w.containment.Enabled() {
		return cases.Containment{}, errContainmentOff
	}
	now := w.clock.Now()
	c, err := w.store.ApproveContainment(ctx, id, cases.ContainmentApproval{ApprovalID: actionsig.NewApprovalID(), Actor: actor,
		CredentialRef: credential, ExpiresAt: now.Add(approvalLifetime)}, now)
	if err == nil {
		w.log.Warn("containment approved", "case_id", cases.CaseID(id), "actor", actor, "kind", c.Kind, "credential_ref", c.CredentialRef,
			"approval_id", c.ApprovalID, "case_version", c.CaseVersion)
	}
	return c, err
}

// cancelContainment withdraws the action for the API and the case page.
func (w *Detector) cancelContainment(ctx context.Context, id int64, actor string) (cases.Containment, error) {
	c, err := w.store.CancelContainment(ctx, id, actor, w.clock.Now())
	if err == nil {
		w.log.Info("containment cancelled", "case_id", cases.CaseID(id), "actor", actor)
	}
	return c, err
}

// ContainmentView is the containment card of a case, and case.containment
// in /live.json. State is proposed, approved, running, done or failed; a
// case without a card has no view. Action is revoke_credential,
// invalidate_session or reset_account. CredentialRef is the target that an
// approval names: the credential ref, the session ref or the account ref.
// SessionRef, AccountRef and Operation are set for a session and for an
// account: the session that the checked report names, its account and the
// operation that was new for that account. OthersLabel names the fact of
// OtherKeys, and ApproveText is the approve button. AppStatus is the HTTP
// status of the application's last answer, once the responder reported
// one. Model is the credited model, or nil.
type ContainmentView struct {
	State         string            `json:"state"`
	Action        string            `json:"action"`
	ActionText    string            `json:"action_text"`
	Title         string            `json:"title"`
	TargetName    string            `json:"target_name"`
	CredentialRef string            `json:"credential_ref"`
	SessionRef    string            `json:"session_ref"`
	AccountRef    string            `json:"account_ref"`
	Operation     string            `json:"operation"`
	Application   string            `json:"application"`
	Affects       string            `json:"affects"`
	OthersLabel   string            `json:"others_label"`
	OtherKeys     string            `json:"other_keys"`
	Reversal      string            `json:"reversal"`
	ApproveText   string            `json:"approve_text"`
	Note          string            `json:"note"`
	ProposedBy    string            `json:"proposed_by"`
	Model         *string           `json:"model"`
	ProposedText  string            `json:"proposed_text"`
	ApprovedBy    *string           `json:"approved_by"`
	ApprovedAt    *time.Time        `json:"approved_at"`
	ExpiresAt     *time.Time        `json:"expires_at"`
	ExecutedAt    *time.Time        `json:"executed_at"`
	AppStatus     *int              `json:"app_status"`
	Result        string            `json:"result"`
	ErrorCode     string            `json:"error_code"`
	StatusText    string            `json:"status_text"`
	CanApprove    bool              `json:"can_approve"`
	CanCancel     bool              `json:"can_cancel"`
	Effect        ContainmentEffect `json:"effect"`
	// Steps are the steps of an approved action in order, or empty.
	Steps []ContainmentStep `json:"steps"`
}

// ContainmentEffect is the detector's own count of the paired feed after an
// action, from Since on: the requests with the key, the session or the
// account that got 401 or 403 (Refused), those that still succeeded
// (SucceededAfter), and the successful requests of other keys, and after
// an invalidation or a reset also of other sessions (OthersOK). After a
// reset, Refused and SucceededAfter hold the account's session requests
// and its sign-ins together. State is pending until the grace after the
// application's answer is over.
type ContainmentEffect struct {
	State          string     `json:"state"`
	Refused        int64      `json:"refused"`
	SucceededAfter int64      `json:"succeeded_after"`
	OthersOK       int64      `json:"others_ok"`
	Since          *time.Time `json:"since"`
	Text           string     `json:"text"`
	// At is when the effect showed: the first refusal or the first
	// success after the action.
	At *time.Time `json:"at,omitempty"`
	// SignInsRefused and SignInsSucceeded are the sign-ins of a reset
	// account, within Refused and SucceededAfter.
	SignInsRefused   int64 `json:"sign_ins_refused,omitempty"`
	SignInsSucceeded int64 `json:"sign_ins_succeeded,omitempty"`
}

// containmentCard builds the card of a case from its stored containment,
// or returns nil when the case shows none. A resolved case keeps a card
// that ran, and drops one that was only proposed or approved.
func containmentCard(rec cases.CaseRecord, ct config.Containment) *ContainmentView {
	c := rec.Containment
	if c == nil {
		return nil
	}
	resolved := rec.Incident.State == cases.StateResolved
	switch c.State {
	case cases.ContainmentRunning, cases.ContainmentDone, cases.ContainmentFailed:
	case cases.ContainmentProposed, cases.ContainmentApproved:
		// A closed case, or a config without containment, offers nothing.
		if resolved || !ct.Enabled() {
			return nil
		}
	default:
		return nil
	}
	words := wordsOf(c.Kind)
	v := &ContainmentView{State: string(c.State), Action: actionsig.KindRevokeCredential, ActionText: "Revoke key " + c.TargetName,
		TargetName: c.TargetName, CredentialRef: c.CredentialRef, Application: c.App, Affects: containmentAffects,
		OthersLabel: words.others, OtherKeys: containmentOtherKeys, ApproveText: words.approve, Note: containmentNote,
		ProposedBy: c.ProposedBy, Result: c.Result, ErrorCode: c.ErrorCode, Effect: ContainmentEffect{State: EffectPending}}
	switch c.Kind {
	case actionsig.KindInvalidateSession:
		v.Action, v.ActionText, v.Affects, v.Reversal = c.Kind, "End one session", sessionAffects, sessionReversal
		v.SessionRef, v.AccountRef, v.Operation = c.CredentialRef, c.AccountRef, c.Operation
	case actionsig.KindResetAccount:
		v.Action, v.ActionText, v.Affects, v.Reversal = c.Kind, accountAction, accountAffects, accountReversal
		v.SessionRef, v.AccountRef, v.Operation = c.SessionRef, c.AccountRef, c.Operation
	default:
		if app, _, ok := ct.App(c.CredentialRef); ok && app.App == c.App {
			v.Application, v.Reversal = app.Name, app.Reversal
		}
	}
	if app, ok := ct.AppNamed(c.App); ok && app.Sessions && v.Action != actionsig.KindRevokeCredential {
		v.Application = app.Name
	}
	switch {
	case c.ProposedBy == ProposedByModel && c.Model != "":
		m := c.Model
		v.Model = &m
		name := c.Model
		if n, ok := modelNames[c.Model]; ok {
			name = n
		}
		v.ProposedText = "Proposed by the AI investigator (" + name + ")"
	case c.ProposedBy == ProposedByModel:
		v.ProposedText = "Proposed by the AI investigator"
	default:
		v.ProposedText = "Proposed by the rule-based report"
	}
	if c.ApprovedBy != "" && !c.ApprovedAt.IsZero() {
		by, at := c.ApprovedBy, c.ApprovedAt
		v.ApprovedBy, v.ApprovedAt = &by, &at
	}
	if !c.ExpiresAt.IsZero() && c.State == cases.ContainmentApproved {
		at := c.ExpiresAt
		v.ExpiresAt = &at
	}
	if !c.ExecutedAt.IsZero() {
		at := c.ExecutedAt
		v.ExecutedAt = &at
	}
	if c.AppStatus != 0 {
		st := c.AppStatus
		v.AppStatus = &st
	}
	open := !resolved
	v.CanApprove = open && (c.State == cases.ContainmentProposed || c.State == cases.ContainmentFailed)
	v.CanCancel = open && (c.State == cases.ContainmentProposed || c.State == cases.ContainmentApproved || c.State == cases.ContainmentFailed)
	v.Title, v.StatusText = containmentStatus(*c)
	v.Steps = containmentSteps(*c, v)
	return v
}

// containmentStatus is the card's title and its line about the action's
// progress. A failed or uncertain result never reads as success.
func containmentStatus(c cases.Containment) (title, text string) {
	approved := ""
	if c.ApprovedBy != "" {
		approved = fmt.Sprintf("Approved by %s at %s UTC. ", c.ApprovedBy, clockSecond(c.ApprovedAt))
	}
	result := containmentResult(c)
	switch c.State {
	case cases.ContainmentProposed:
		return "Action to approve", ""
	case cases.ContainmentApproved:
		return "Action approved", approved + result
	case cases.ContainmentRunning:
		return "Action running", approved + result
	case cases.ContainmentDone:
		return "Action accepted", approved + result + " Acceptance does not prove the effect. The detector counts the effect below."
	}
	return "Action failed", approved + result
}

// containmentResult says what became of an approved action, without the
// approval: the wait for the responder, the run, the application's
// acceptance, or why the action failed.
func containmentResult(c cases.Containment) string {
	words := wordsOf(c.Kind)
	status := ""
	if c.AppStatus != 0 {
		status = fmt.Sprintf(" (HTTP %d)", c.AppStatus)
	}
	var text string
	switch c.State {
	case cases.ContainmentProposed:
		return ""
	case cases.ContainmentApproved:
		return "Waiting for the responder."
	case cases.ContainmentRunning:
		return "The responder is carrying out the " + words.noun + "."
	case cases.ContainmentDone:
		switch {
		case c.Outcome == actionsig.OutcomeAlreadyRevoked || c.Outcome == actionsig.OutcomeAlreadyInvalidated ||
			c.Outcome == actionsig.OutcomeAlreadyReset:
			text = fmt.Sprintf("The application accepted the %s: the %s was already %s%s.", words.noun, words.target, words.applied,
				status)
		case !c.RevokedAt.IsZero():
			text = fmt.Sprintf("The application accepted the %s at %s UTC%s.", words.noun, clockSecond(c.RevokedAt), status)
		default:
			text = "The application accepted the " + words.noun + status + "."
		}
		if c.StateRead {
			text += " The responder read the " + words.target + "'s state because the first answer did not settle it."
		}
		return text
	}
	switch {
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeCaseClosed:
		text += "Not carried out: the case closed before the action ran. Nothing went out."
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeTargetChanged && c.Kind == actionsig.KindInvalidateSession:
		text += "Not carried out: the target is no longer the session that the case's checked report names on this application. " +
			"Nothing went out."
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeTargetChanged && c.Kind == actionsig.KindResetAccount:
		text += "Not carried out: the target is no longer the account of the session that the case's checked report names, " +
			"or this application no longer offers the reset. Nothing went out."
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeTargetChanged:
		text += "Not carried out: the target is no longer the case's key on this application. Nothing went out."
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeApprovalExpired:
		text += "Not carried out: the approval expired before the action ran. Nothing went out."
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == codeCheckFailed:
		text += "Not carried out: the detector could not read the case to check the target. Nothing went out."
	case c.Result == cases.ContainmentNotRun:
		text += "Not carried out: the detector could not sign the action. Nothing went out."
	case c.Result == cases.ContainmentRefused:
		text += fmt.Sprintf("Failed: the %s was refused%s with %s. The %s is unchanged.", words.noun, status, c.ErrorCode,
			words.target)
	case c.ErrorCode == cases.CodeInterrupted:
		text += "Outcome unknown: the detector restarted while the action ran. Check the " + words.target + " before you approve again."
	case c.Result == cases.ContainmentNoAnswer:
		text += fmt.Sprintf("Outcome unknown: the responder gave the detector no usable answer (%s). Check the %s before you approve again.",
			c.ErrorCode, words.target)
	default:
		text += fmt.Sprintf("Outcome unknown: the responder could not learn whether the application %s the %s%s. "+
			"Check the %s before you approve again.", words.applied, words.target, status, words.target)
	}
	return text
}

// ContainmentStep is one step of an approved action, in order: approved,
// accepted, check and others. Check is the detector's own count of the
// target's requests after the action, and others its count of the other
// clients. State is done, active, pending or failed, and Icon its symbol.
// Label is a few words for the live view, and Text the whole step.
type ContainmentStep struct {
	Name  string     `json:"name"`
	State string     `json:"state"`
	Icon  string     `json:"icon"`
	Label string     `json:"label"`
	Text  string     `json:"text"`
	At    *time.Time `json:"at,omitempty"`
}

// The states of a ContainmentStep.
const (
	StepDone    = "done"
	StepActive  = "active"
	StepPending = "pending"
	StepFailed  = "failed"
)

var stepIcons = map[string]string{StepDone: "check-circle", StepActive: "working", StepPending: "circle", StepFailed: "x-circle"}

// othersLabel is the label of the step that counts the other clients. They
// count as one figure, which holds the keys too, so the label never says
// that a session made the requests.
const othersLabel = "Other requests"

// containmentSteps lists the steps of an approved action, with the effect
// that containmentEffect counted into v. A proposal has none.
func containmentSteps(c cases.Containment, v *ContainmentView) []ContainmentStep {
	steps := []ContainmentStep{}
	if c.ApprovedBy == "" || c.ApprovedAt.IsZero() {
		return steps
	}
	words := wordsOf(c.Kind)
	step := func(name, state, label, text string, at *time.Time) {
		steps = append(steps, ContainmentStep{Name: name, State: state, Icon: stepIcons[state], Label: label, Text: text, At: at})
	}
	step("approved", StepDone, "Approved by "+c.ApprovedBy, fmt.Sprintf("%s approved %s at %s UTC.", c.ApprovedBy, words.approval,
		clockSecond(c.ApprovedAt)), optionalTime(c.ApprovedAt))
	result := containmentResult(c)
	switch c.State {
	case cases.ContainmentApproved:
		step("accepted", StepActive, "Waiting for the responder", result, nil)
	case cases.ContainmentRunning:
		step("accepted", StepActive, "Sending the instruction", result, nil)
	case cases.ContainmentDone:
		step("accepted", StepDone, "Application accepted", result, optionalTime(appliedTime(c)))
	default:
		step("accepted", StepFailed, "Not accepted", result, nil)
		return steps
	}
	if c.State != cases.ContainmentDone {
		return steps
	}
	e := v.Effect
	noFeed := e.State == EffectUnverified && e.Refused == 0 && e.OthersOK == 0 && !strings.HasPrefix(e.Text, words.noRequest)
	state, label, text, account := "", "", "", c.Kind == actionsig.KindResetAccount
	if account {
		state, label, text, account = accountCheckStep(e)
	}
	switch {
	case account:
		step("check", state, label, text, e.At)
	case e.State == EffectVerified:
		step("check", StepDone, "This "+words.target+" refused", fmt.Sprintf("This %s's next request was refused at %s UTC. "+
			"Since then %s with it got refused, and none succeeded.", words.target, clockSecond(*e.At), countOf(int(e.Refused), "request")),
			e.At)
	case e.State == EffectFailed:
		step("check", StepFailed, "This "+words.target+" still works", fmt.Sprintf("A request with this %s still succeeded at %s UTC.",
			words.target, clockSecond(*e.At)), e.At)
	case e.State == EffectUnverified:
		step("check", StepPending, "Not verified yet", e.Text, nil)
	default:
		step("check", StepActive, "The detector counts", e.Text, nil)
	}
	switch {
	case e.State == EffectPending || e.Since == nil:
		step("others", StepPending, othersLabel, "The detector counts them once the grace is over.", nil)
	case noFeed && strings.HasPrefix(e.Text, effectUncounted):
		step("others", StepPending, othersLabel, "Not counted: the detector cannot count this account in the paired feed, so it "+
			"counts no other client either.", nil)
	case noFeed:
		step("others", StepPending, othersLabel, "Not counted: the detector reads no paired feed of this application.", nil)
	case e.OthersOK > 0:
		step("others", StepDone, countOf(int(e.OthersOK), "other request")+" succeeded",
			fmt.Sprintf("Requests of %s still succeed: %s since %s UTC.", strings.ToLower(words.others), countOf(int(e.OthersOK), "request"),
				clockSecond(*e.Since)), nil)
	default:
		step("others", StepPending, othersLabel, "No request by "+words.another+" since then.", nil)
	}
	return steps
}

// containmentEffect counts the effect of a done action on the paired feed:
// the application's own feed, or else the case's. After a revoke, the
// session requests of the feed are no other key's. After an invalidation,
// the other sessions count beside the keys. A reset counts the account's
// session requests and sign-ins; see accountEffect.
func (w *Detector) containmentEffect(ctx context.Context, rec cases.CaseRecord, v *ContainmentView, now time.Time) error {
	c := rec.Containment
	if v == nil || c == nil || c.State != cases.ContainmentDone {
		return nil
	}
	words := wordsOf(c.Kind)
	since := c.FinishedAt.Add(effectGrace)
	v.Effect.Since = &since
	if c.Kind == actionsig.KindResetAccount {
		return w.accountEffect(ctx, rec, v, since, now)
	}
	feed := rec.Incident.Fingerprint.BaselineFeed
	session := c.Kind == actionsig.KindInvalidateSession
	if session {
		if app, ok := w.containment.AppNamed(c.App); ok && app.Feed != "" {
			feed = app.Feed
		}
	} else if app, _, ok := w.containment.App(c.CredentialRef); ok && app.Feed != "" {
		feed = app.Feed
	}
	if feed == "" {
		v.Effect.State = EffectUnverified
		v.Effect.Text = "Effect unverified: the detector reads no paired feed of this application, so it cannot count requests after the " +
			words.noun + "."
		return nil
	}
	if now.Before(since) {
		v.Effect.Text = fmt.Sprintf("The detector counts the requests with this %s from %s UTC on.", words.target, clockSecond(since))
		return nil
	}
	prefix := w.sessionPrefix(feed)
	if session {
		prefix = ""
	}
	e, err := w.store.CountContainmentEffect(ctx, feed, c.CredentialRef, prefix, since, now)
	if err != nil {
		return err
	}
	v.Effect = effectOf(e, since, words)
	return nil
}

// effectOf words the counts of the paired feed.
func effectOf(e cases.ContainmentEffect, since time.Time, words actionWords) ContainmentEffect {
	out := ContainmentEffect{Refused: e.Refused, SucceededAfter: e.Succeeded, OthersOK: e.OthersOK, Since: &since}
	others := " No request by " + words.another + " since then."
	if e.OthersOK > 0 {
		others = fmt.Sprintf(" %s: %s succeeded.", words.others, countOf(int(e.OthersOK), "request"))
	}
	switch {
	case e.Succeeded > 0:
		at := e.FirstSucceeded
		out.State, out.At = EffectFailed, &at
		out.Text = fmt.Sprintf("Effect failed: %s with this %s still succeeded after %s UTC.", countOf(int(e.Succeeded), "request"),
			words.target, clockSecond(since))
	case e.Refused > 0:
		at := e.FirstRefused
		out.State, out.At = EffectVerified, &at
		out.Text = fmt.Sprintf("Effect verified: %s with this %s refused since %s UTC, and none succeeded.%s",
			countOf(int(e.Refused), "request"), words.target, clockSecond(since), others)
	default:
		out.State, out.Text = EffectUnverified, words.noRequest+"."+others
	}
	return out
}

// containmentCardData is what the containment card template needs. View
// is nil while the case offers no action; the live view renders the card
// that way and fills it from /live.json. FormToken is empty for a reader
// who may not act. Return is "live" for the live view's forms.
type containmentCardData struct {
	View      *ContainmentView
	CaseID    string
	FormToken string
	Return    string
}

// ContainmentCard is the containment card of the case page. A resolved
// case shows no forms.
func (p casePage) ContainmentCard() containmentCardData {
	d := containmentCardData{View: p.Containment, CaseID: p.CaseID}
	if p.Resolved == nil {
		d.FormToken = p.FormToken
	}
	return d
}

// appliedTime is when the action took effect: the application's time when
// it reported one, else when the detector got the answer.
func appliedTime(c cases.Containment) time.Time {
	if !c.RevokedAt.IsZero() {
		return c.RevokedAt
	}
	return c.FinishedAt
}

// containedThreadText is the case thread's follow-up after an action that
// the application accepted. It names the time of the action and words
// the detector's own counts of the paired feed as the effect, never the
// application's answer.
func containedThreadText(c *ContainmentView, appliedAt time.Time) string {
	if c.Action == actionsig.KindResetAccount {
		return accountThreadText(c, appliedAt)
	}
	words := wordsOf(c.Action)
	text := fmt.Sprintf("The %s key was revoked at %s UTC", c.TargetName, clockSecond(appliedAt))
	if c.Action == actionsig.KindInvalidateSession {
		text = fmt.Sprintf("The application ended session %s of %s at %s UTC", c.SessionRef, c.AccountRef, clockSecond(appliedAt))
	}
	if c.ApprovedBy != nil {
		text += ", on the approval of " + *c.ApprovedBy
	}
	text += "."
	e := c.Effect
	if e.Since == nil {
		return text
	}
	from := clockSecond(*e.Since)
	switch e.State {
	case EffectPending:
		return text + fmt.Sprintf(" I count the requests with that %s from %s UTC on.", words.target, from)
	case EffectFailed:
		return text + fmt.Sprintf(" But %s using that %s still succeeded after %s UTC, so the %s did not take effect.",
			countOf(int(e.SucceededAfter), "request"), words.target, from, words.noun)
	case EffectVerified:
		text += fmt.Sprintf(" From %s UTC, %s using that %s got refused, and none succeeded.", from, countOf(int(e.Refused), "request"),
			words.target)
	case EffectUnverified:
		if e.Refused == 0 && e.OthersOK == 0 && !strings.HasPrefix(e.Text, words.noRequest) {
			// No paired feed: nothing was counted.
			return text + " " + e.Text
		}
		text += fmt.Sprintf(" No request has used that %s since %s UTC, so the effect is not verified yet.", words.target, from)
	}
	if e.OthersOK > 0 {
		return text + fmt.Sprintf(" Requests with %s still succeed: %s since then.", strings.ToLower(words.others),
			countOf(int(e.OthersOK), "request"))
	}
	return text + " No request with " + words.another + " since then, so I cannot say yet whether other clients still succeed."
}

// containmentTimeline is the timeline entry of the effect, once it shows.
func containmentTimeline(v *ContainmentView) []TimelineEntry {
	if v == nil || v.Effect.At == nil {
		return nil
	}
	return []TimelineEntry{{At: *v.Effect.At, Source: "Detector", Text: v.Effect.Text}}
}
