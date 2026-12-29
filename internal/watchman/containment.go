package watchman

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
	containmentNote      = "This does not undo the reads that already happened."
	effectNoRequest      = "Effect unverified: no request with this key since the revoke"
)

// Responder runs one approved action on the responder Sprite. Any error
// means that Watchman has no usable answer, so the outcome is unknown.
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
func (w *Watchman) runContainment(ctx context.Context) {
	w.proposeContainment(ctx)
	w.executeContainment(ctx)
}

// proposeContainment evaluates the open cases with a new job result.
func (w *Watchman) proposeContainment(ctx context.Context) {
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
		p := proposalFor(rec, w.containment)
		offered, err := w.store.OfferContainment(ctx, c.IncidentID, c.ResultID, p, w.clock.Now())
		if err != nil {
			w.log.Error("offer containment", "case_id", cases.CaseID(c.IncidentID), "err", err)
			continue
		}
		if offered {
			w.log.Warn("containment proposed", "case_id", cases.CaseID(c.IncidentID), "app", p.App,
				"credential_ref", p.CredentialRef, "proposed_by", p.ProposedBy, "model", p.Model)
		}
	}
}

// proposalFor decides whether a case offers its containment action. It
// offers one only when the case is open and names exactly one credential,
// an application of the containment section lists that credential, and the
// checked report that a view shows recommends a review of suspension and
// rotation, or to preserve the evidence and escalate. Watchman builds the
// target, the application and the reversal from the case and its config;
// the report decides only that an offer is due, and never names a target.
func proposalFor(rec cases.CaseRecord, ct config.Containment) *cases.ContainmentProposal {
	inc := rec.Incident
	fp := inc.Fingerprint
	if !ct.Enabled() || inc.State == cases.StateResolved || fp.Key.CredentialRef == "" || fp.NoCredential || fp.WatchID != 0 {
		return nil
	}
	app, cred, ok := ct.App(fp.Key.CredentialRef)
	if !ok || (fp.BaselineFeed != "" && app.Feed != "" && fp.BaselineFeed != app.Feed) {
		return nil
	}
	// Without evidence rows, only an answer that Watchman checked when it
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
	p := &cases.ContainmentProposal{App: app.App, CredentialRef: cred.CredentialRef, TargetName: cred.Name, ProposedBy: ProposedByRule}
	if v.Report.Source == report.SourceModel && v.Verification == string(cases.Verified) {
		p.ProposedBy = ProposedByModel
		for _, j := range rec.Jobs {
			if j.Result != nil {
				p.Model = creditedModel(j.Result.ResponseModel)
			}
		}
	}
	return p
}

// executeContainment claims one approved action, signs it and wakes the
// responder. The store's claim checks the case, the target and the
// approval again first.
func (w *Watchman) executeContainment(ctx context.Context) {
	c, found, err := w.store.ClaimContainment(ctx, w.clock.Now())
	if err != nil {
		w.log.Error("claim containment", "err", err)
		return
	}
	if !found {
		return
	}
	attrs := []any{"case_id", cases.CaseID(c.IncidentID), "app", c.App, "credential_ref", c.CredentialRef, "approval_id", c.ApprovalID}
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
	// The config may have changed since the approval.
	if app, _, ok := w.containment.App(c.CredentialRef); !ok || app.App != c.App {
		finish(cases.ContainmentResult{Result: cases.ContainmentNotRun, ErrorCode: cases.CodeTargetChanged})
		return
	}
	now := w.clock.Now()
	env, err := actionsig.Sign(w.wakeKeyID, w.wakeKey, actionsig.Action{Version: 1, Kind: actionsig.KindRevokeCredential,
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
		// Watchman stops. The next start marks the action interrupted.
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
	r := cases.ContainmentResult{Result: res.Result, AppStatus: res.AppStatus, Outcome: res.Outcome, ErrorCode: res.ErrorCode,
		StateRead: res.StateRead, Attempts: res.Attempts}
	if res.RevokedAt != nil {
		r.RevokedAt = *res.RevokedAt
	}
	finish(r)
}

// releaseContainments ends the actions that a previous process left
// running.
func (w *Watchman) releaseContainments(ctx context.Context) {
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
func (w *Watchman) approveContainment(ctx context.Context, id int64, actor, credential string) (cases.Containment, error) {
	if !w.containment.Enabled() {
		return cases.Containment{}, errContainmentOff
	}
	now := w.clock.Now()
	c, err := w.store.ApproveContainment(ctx, id, cases.ContainmentApproval{ApprovalID: actionsig.NewApprovalID(), Actor: actor,
		CredentialRef: credential, ExpiresAt: now.Add(approvalLifetime)}, now)
	if err == nil {
		w.log.Warn("containment approved", "case_id", cases.CaseID(id), "actor", actor, "credential_ref", c.CredentialRef,
			"approval_id", c.ApprovalID, "case_version", c.CaseVersion)
	}
	return c, err
}

// cancelContainment withdraws the action for the API and the case page.
func (w *Watchman) cancelContainment(ctx context.Context, id int64, actor string) (cases.Containment, error) {
	c, err := w.store.CancelContainment(ctx, id, actor, w.clock.Now())
	if err == nil {
		w.log.Info("containment cancelled", "case_id", cases.CaseID(id), "actor", actor)
	}
	return c, err
}

// ContainmentView is the containment card of a case, and case.containment
// in /live.json. State is proposed, approved, running, done or failed; a
// case without a card has no view. Action is revoke_credential. AppStatus
// is the HTTP status of the application's last answer, once the responder
// reported one. Model is the credited model, or nil.
type ContainmentView struct {
	State         string            `json:"state"`
	Action        string            `json:"action"`
	ActionText    string            `json:"action_text"`
	Title         string            `json:"title"`
	TargetName    string            `json:"target_name"`
	CredentialRef string            `json:"credential_ref"`
	Application   string            `json:"application"`
	Affects       string            `json:"affects"`
	OtherKeys     string            `json:"other_keys"`
	Reversal      string            `json:"reversal"`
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
}

// ContainmentEffect is Watchman's own count of the paired feed after a
// revoke, from Since on: the requests with the key that got 401 or 403
// (Refused), those that still succeeded (SucceededAfter), and the
// successful requests of other keys (OthersOK). State is pending until the
// grace after the application's answer is over.
type ContainmentEffect struct {
	State          string     `json:"state"`
	Refused        int64      `json:"refused"`
	SucceededAfter int64      `json:"succeeded_after"`
	OthersOK       int64      `json:"others_ok"`
	Since          *time.Time `json:"since"`
	Text           string     `json:"text"`
	// At is when the effect showed: the first refusal or the first
	// success after the revoke.
	At *time.Time `json:"at,omitempty"`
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
	v := &ContainmentView{State: string(c.State), Action: actionsig.KindRevokeCredential, ActionText: "Revoke key " + c.TargetName,
		TargetName: c.TargetName, CredentialRef: c.CredentialRef, Application: c.App, Affects: containmentAffects,
		OtherKeys: containmentOtherKeys, Note: containmentNote, ProposedBy: c.ProposedBy, Result: c.Result, ErrorCode: c.ErrorCode,
		Effect: ContainmentEffect{State: EffectPending}}
	if app, _, ok := ct.App(c.CredentialRef); ok && app.App == c.App {
		v.Application, v.Reversal = app.Name, app.Reversal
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
	return v
}

// containmentStatus is the card's title and its line about the action's
// progress. A failed or uncertain result never reads as success.
func containmentStatus(c cases.Containment) (title, text string) {
	approved := ""
	if c.ApprovedBy != "" {
		approved = fmt.Sprintf("Approved by %s at %s UTC. ", c.ApprovedBy, clockSecond(c.ApprovedAt))
	}
	status := ""
	if c.AppStatus != 0 {
		status = fmt.Sprintf(" (HTTP %d)", c.AppStatus)
	}
	switch c.State {
	case cases.ContainmentProposed:
		return "Review containment", ""
	case cases.ContainmentApproved:
		return "Review containment", approved + "Waiting for the responder."
	case cases.ContainmentRunning:
		return "Containment running", approved + "The responder is carrying out the revoke."
	case cases.ContainmentDone:
		text = approved
		switch {
		case c.Outcome == actionsig.OutcomeAlreadyRevoked:
			text += "The application accepted the revoke: the key was already revoked" + status + "."
		case !c.RevokedAt.IsZero():
			text += fmt.Sprintf("The application accepted the revoke at %s UTC%s.", clockSecond(c.RevokedAt), status)
		default:
			text += "The application accepted the revoke" + status + "."
		}
		if c.StateRead {
			text += " The responder read the key's state because the first answer did not settle it."
		}
		return "Containment accepted", text + " Acceptance does not prove the effect. Watchman counts the effect below."
	}
	text = approved
	switch {
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeCaseClosed:
		text += "Not carried out: the case closed before the action ran. Nothing went out."
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeTargetChanged:
		text += "Not carried out: the target is no longer the case's key on this application. Nothing went out."
	case c.Result == cases.ContainmentNotRun && c.ErrorCode == cases.CodeApprovalExpired:
		text += "Not carried out: the approval expired before the action ran. Nothing went out."
	case c.Result == cases.ContainmentNotRun:
		text += "Not carried out: Watchman could not sign the action. Nothing went out."
	case c.Result == cases.ContainmentRefused:
		text += fmt.Sprintf("Failed: the revoke was refused%s with %s. The key is unchanged.", status, c.ErrorCode)
	case c.ErrorCode == cases.CodeInterrupted:
		text += "Outcome unknown: Watchman restarted while the action ran. Check the key before you approve again."
	case c.Result == cases.ContainmentNoAnswer:
		text += fmt.Sprintf("Outcome unknown: the responder gave Watchman no usable answer (%s). Check the key before you approve again.",
			c.ErrorCode)
	default:
		text += "Outcome unknown: the responder could not learn whether the application revoked the key" + status +
			". Check the key before you approve again."
	}
	return "Containment failed", text
}

// containmentEffect counts the effect of a done revoke on the paired feed:
// the application's own feed, or else the case's.
func (w *Watchman) containmentEffect(ctx context.Context, rec cases.CaseRecord, v *ContainmentView, now time.Time) error {
	c := rec.Containment
	if v == nil || c == nil || c.State != cases.ContainmentDone {
		return nil
	}
	since := c.FinishedAt.Add(effectGrace)
	v.Effect.Since = &since
	feed := rec.Incident.Fingerprint.BaselineFeed
	if app, _, ok := w.containment.App(c.CredentialRef); ok && app.Feed != "" {
		feed = app.Feed
	}
	if feed == "" {
		v.Effect.State = EffectUnverified
		v.Effect.Text = "Effect unverified: Watchman reads no paired feed of this application, so it cannot count requests after the revoke."
		return nil
	}
	if now.Before(since) {
		v.Effect.Text = fmt.Sprintf("Watchman counts the requests with this key from %s UTC on.", clockSecond(since))
		return nil
	}
	e, err := w.store.CountContainmentEffect(ctx, feed, c.CredentialRef, w.sessionPrefix(feed), since, now)
	if err != nil {
		return err
	}
	v.Effect = effectOf(e, since)
	return nil
}

// effectOf words the counts of the paired feed.
func effectOf(e cases.ContainmentEffect, since time.Time) ContainmentEffect {
	out := ContainmentEffect{Refused: e.Refused, SucceededAfter: e.Succeeded, OthersOK: e.OthersOK, Since: &since}
	others := " No request by another key since then."
	if e.OthersOK > 0 {
		others = fmt.Sprintf(" Other keys: %s succeeded.", countOf(int(e.OthersOK), "request"))
	}
	switch {
	case e.Succeeded > 0:
		at := e.FirstSucceeded
		out.State, out.At = EffectFailed, &at
		out.Text = fmt.Sprintf("Effect failed: %s with this key still succeeded after %s UTC.", countOf(int(e.Succeeded), "request"),
			clockSecond(since))
	case e.Refused > 0:
		at := e.FirstRefused
		out.State, out.At = EffectVerified, &at
		out.Text = fmt.Sprintf("Effect verified: %s with this key refused since %s UTC, and none succeeded.%s",
			countOf(int(e.Refused), "request"), clockSecond(since), others)
	default:
		out.State, out.Text = EffectUnverified, effectNoRequest+"."+others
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

// revokeTime is when the revoke took effect: the application's time when
// it reported one, else when Watchman got the answer.
func revokeTime(c cases.Containment) time.Time {
	if !c.RevokedAt.IsZero() {
		return c.RevokedAt
	}
	return c.FinishedAt
}

// containedThreadText is the case thread's follow-up after a revoke that
// the application accepted. It names the revoke time and words Watchman's
// own counts of the paired feed as the effect, never the application's
// answer.
func containedThreadText(c *ContainmentView, revokedAt time.Time) string {
	text := fmt.Sprintf("The %s key was revoked at %s UTC", c.TargetName, clockSecond(revokedAt))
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
		return text + fmt.Sprintf(" I count the requests with that key from %s UTC on.", from)
	case EffectFailed:
		return text + fmt.Sprintf(" But %s using that key still succeeded after %s UTC, so the revoke did not take effect.",
			countOf(int(e.SucceededAfter), "request"), from)
	case EffectVerified:
		text += fmt.Sprintf(" From %s UTC, %s using that key got refused, and none succeeded.", from, countOf(int(e.Refused), "request"))
	case EffectUnverified:
		if e.Refused == 0 && e.OthersOK == 0 && !strings.HasPrefix(e.Text, effectNoRequest) {
			// No paired feed: nothing was counted.
			return text + " " + e.Text
		}
		text += fmt.Sprintf(" No request has used that key since %s UTC, so the effect is not verified yet.", from)
	}
	if e.OthersOK > 0 {
		return text + fmt.Sprintf(" Requests with other keys still succeed: %s since then.", countOf(int(e.OthersOK), "request"))
	}
	return text + " No request with another key since then, so I cannot say yet whether other clients still succeed."
}

// containmentTimeline is the timeline entry of the effect, once it shows.
func containmentTimeline(v *ContainmentView) []TimelineEntry {
	if v == nil || v.Effect.At == nil {
		return nil
	}
	return []TimelineEntry{{At: *v.Effect.At, Source: "Watchman", Text: v.Effect.Text}}
}
