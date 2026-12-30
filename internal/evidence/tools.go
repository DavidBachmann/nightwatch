package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
)

// Tool statuses.
const (
	statusOK        = "ok"
	statusMissing   = "missing"
	statusDenied    = "denied"
	statusAmbiguous = "ambiguous"
	statusTimeout   = "timeout"
	statusInvalid   = "invalid"
)

// Coverage values.
const (
	coverageComplete      = "complete"
	coveragePartial       = "partial"
	coverageNone          = "none"
	coverageNotApplicable = "not_applicable"
)

// roleInvestigator is the only grant role that may call tools.
const roleInvestigator = "investigator"

// maxStrictRefs bounds every list of opaque refs in a strict projection.
// Refs are minted only for these entries.
const maxStrictRefs = 20

// maxOperatorRows bounds every list in an operator projection, so one
// evidence row stays small.
const maxOperatorRows = 100

var toolNamePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)

// toolFunc answers one tool call for a case. It must not write; record
// stores its result.
type toolFunc func(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult

func lookupTool(name string) (toolFunc, bool) {
	switch name {
	case "get_identity_history":
		return runIdentityHistory, true
	case "compare_activity":
		return runCompareActivity, true
	case "get_deployment":
		return runGetDeployment, true
	case "match_jobs":
		return runMatchJobs, true
	case "summarize_exposure":
		return runSummarizeExposure, true
	case "check_advisory":
		return runCheckAdvisory, true
	case "link_request":
		return runLinkRequest, true
	case "job_activity":
		return runJobActivity, true
	case toolOwnershipHistory:
		return runOwnershipHistory, true
	case toolCompareResponseShape:
		return runCompareResponseShape, true
	case toolSessionsStarted:
		return runSessionsStarted, true
	case toolSessionActivity:
		return runSessionActivity, true
	case toolSummarizeRequests:
		return runSummarizeRequests, true
	case toolComparePeriods:
		return runComparePeriods, true
	}
	return nil, false
}

// needsCredential reports whether a tool scopes its queries by the case
// credential or integration. A case without a credential refuses such a
// tool before it runs, so no query can match rows by an empty credential.
// A tool that is not listed here needs one.
func needsCredential(tool string) bool {
	switch tool {
	case "get_deployment", toolSessionsStarted, toolSessionActivity, toolSummarizeRequests, toolComparePeriods:
		return false
	}
	return true
}

// envelope is the response to every tool call.
type envelope struct {
	Status      string          `json:"status"`
	EvidenceID  string          `json:"evidence_id"`
	CollectedAt time.Time       `json:"collected_at"`
	Coverage    string          `json:"coverage"`
	Truncated   bool            `json:"truncated"`
	Data        json.RawMessage `json:"data"`
	Gaps        []gap           `json:"gaps"`
	ErrorCode   string          `json:"error_code"`
}

// gap names evidence that a result lacks. Build it with gapFor, so its
// detail is the fixed text for its code.
type gap struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type toolRequest struct {
	CaseID string          `json:"case_id"`
	Args   json.RawMessage `json:"args"`
	// Origin is optional, so an older investigator still works.
	Origin *callOrigin `json:"origin"`
}

type toolCall struct {
	caseID string
	tool   string
	claims grant.Claims
	args   json.RawMessage
	origin *callOrigin
	now    time.Time
}

func (c toolCall) grantWindow() window {
	return window{Start: c.claims.WindowStart, End: c.claims.WindowEnd}
}

// projectFunc builds the two projections of a result. It runs inside the
// transaction that records the evidence row, so new opaque refs commit with
// it.
type projectFunc func(ctx context.Context, refs *refMinter) (strict, operator any, err error)

// toolResult is a tool's answer before it gets an evidence ID.
type toolResult struct {
	httpStatus int
	status     string
	coverage   string
	truncated  bool
	errorCode  string
	gaps       []gap
	// effective records the arguments the tool used after clamping.
	effective any
	project   projectFunc
}

func refusal(httpStatus int, status, code string) toolResult {
	return toolResult{
		httpStatus: httpStatus,
		status:     status,
		coverage:   coverageNotApplicable,
		errorCode:  code,
		gaps:       []gap{gapFor(code)},
		project: func(context.Context, *refMinter) (any, any, error) {
			return struct{}{}, map[string]string{"reason": gapDetail(code)}, nil
		},
	}
}

func denied(code string) toolResult { return refusal(http.StatusForbidden, statusDenied, code) }

func invalid(code string) toolResult {
	return refusal(http.StatusUnprocessableEntity, statusInvalid, code)
}

func missing(code string) toolResult {
	r := refusal(http.StatusOK, statusMissing, code)
	r.coverage = coverageNone
	return r
}

// answered is a successful tool result.
func answered(coverage string, gaps []gap, effective any, project projectFunc) toolResult {
	return toolResult{
		httpStatus: http.StatusOK,
		status:     statusOK,
		coverage:   coverage,
		gaps:       gaps,
		effective:  effective,
		project:    project,
	}
}

// unavailable turns a query failure into a result. It never exposes err to
// the caller.
func (s *service) unavailable(c toolCall, err error) toolResult {
	s.log.Error("tool query failed", "case_id", c.caseID, "tool", c.tool, "err", err)
	if errors.Is(err, context.DeadlineExceeded) {
		r := refusal(http.StatusGatewayTimeout, statusTimeout, codeToolTimeout)
		r.coverage = coverageNone
		return r
	}
	r := refusal(http.StatusServiceUnavailable, statusMissing, codeEvidenceUnavailable)
	r.coverage = coverageNone
	return r
}

func (s *service) handleTool(w http.ResponseWriter, r *http.Request) {
	now := s.clock.Now()
	tool := r.PathValue("tool")

	claims, err := grant.Verify(s.grantKey, bearer(r), now, grant.WithMaxLifetime(time.Duration(s.cfg.MaxGrantLifetime)))
	if err != nil {
		code := codeGrantInvalid
		switch {
		case errors.Is(err, grant.ErrExpired):
			code = codeGrantExpired
		case errors.Is(err, grant.ErrLifetimeTooLong):
			code = codeGrantLifetimeTooLong
		}
		s.refuse(w, r, now, nil, refusal(http.StatusForbidden, statusDenied, code))
		return
	}
	if !toolNamePattern.MatchString(tool) {
		s.refuse(w, r, now, &claims, refusal(http.StatusNotFound, statusInvalid, codeUnknownTool))
		return
	}
	var req toolRequest
	if e := decodeBody(r, &req); e != nil {
		s.refuse(w, r, now, &claims, refusal(e.Status, statusInvalid, codeInvalidBody))
		return
	}
	if req.Origin != nil && !req.Origin.valid() {
		s.refuse(w, r, now, &claims, refusal(http.StatusUnprocessableEntity, statusInvalid, codeInvalidBody))
		return
	}
	// Until the case is known to exist, nothing is written under it: one
	// grant must not add rows to another case, and a case's signal must be
	// its E1.
	if req.CaseID != claims.CaseID {
		s.refuse(w, r, now, &claims, denied(codeCaseMismatch))
		return
	}
	timeout := toolTimeout
	if tool == toolOwnershipHistory {
		timeout += time.Duration(s.cfg.HistoryWait)
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	cs, found, err := s.loadCase(ctx, req.CaseID)
	if err != nil {
		s.log.Error("load case", "case_id", req.CaseID, "err", err)
		s.refuse(w, r, now, &claims, refusal(http.StatusServiceUnavailable, statusMissing, codeEvidenceUnavailable))
		return
	}
	if !found {
		s.refuse(w, r, now, &claims, denied(codeCaseNotFound))
		return
	}

	c := toolCall{caseID: req.CaseID, tool: tool, claims: claims, args: req.Args, origin: req.Origin, now: now}
	res := s.decide(ctx, c, cs)
	cancel()
	s.record(r.Context(), w, c, res)
}

// decide runs the policy checks and then the tool. Every outcome from here
// on gets an evidence row.
func (s *service) decide(ctx context.Context, c toolCall, cs caseScope) toolResult {
	if c.claims.Role != roleInvestigator {
		return denied(codeRoleNotAllowed)
	}
	if !slices.Contains(c.claims.Tools, c.tool) {
		return denied(codeToolNotGranted)
	}
	run, ok := lookupTool(c.tool)
	if !ok {
		r := invalid(codeUnknownTool)
		r.httpStatus = http.StatusNotFound
		return r
	}
	switch watch := readsRequestSet(c.tool); {
	case watch && !cs.Watch:
		return denied(codeCaseNotWatch)
	case cs.Watch && !watch:
		return denied(codeCaseIsWatch)
	}
	if cs.CredentialRef == "" && needsCredential(c.tool) {
		return denied(codeCaseWithoutCredential)
	}
	// record repeats this check in its write transaction. This early check
	// only saves the work of running the tool.
	used, err := grantCalls(ctx, s.store.read, c.claims.JTI)
	if err != nil {
		return s.unavailable(c, err)
	}
	if used >= s.cfg.GrantCallBudget {
		return denied(codeBudgetExhausted)
	}
	return run(ctx, s, c, cs)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// grantCalls counts the calls a grant has made. Calls refused for the budget
// do not count.
func grantCalls(ctx context.Context, q rowQuerier, jti string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE grant_jti = ? AND error_code != ?`,
		jti, codeBudgetExhausted).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count grant calls: %w", err)
	}
	return n, nil
}

// record stores the evidence row and its audit row in one transaction, then
// writes the response. The write outlives a caller that hangs up, so the
// decision is never lost.
func (s *service) record(reqCtx context.Context, w http.ResponseWriter, c toolCall, res toolResult) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), writeTimeout)
	defer cancel()

	var body []byte
	var id string
	err := s.store.inWrite(ctx, func(tx *sql.Tx) error {
		if res.errorCode != codeBudgetExhausted {
			used, err := grantCalls(ctx, tx, c.claims.JTI)
			if err != nil {
				return err
			}
			if used >= s.cfg.GrantCallBudget {
				res = denied(codeBudgetExhausted)
			}
		}
		seq, err := nextSeq(ctx, tx, c.caseID)
		if err != nil {
			return err
		}
		id = evidenceID(seq)
		strict, operator, err := res.project(ctx, &refMinter{tx: tx, caseID: c.caseID})
		if err != nil {
			return err
		}
		strictJSON, err := json.Marshal(strict)
		if err != nil {
			return err
		}
		operatorJSON, err := json.Marshal(operator)
		if err != nil {
			return err
		}
		gaps := res.gaps
		if gaps == nil {
			gaps = []gap{}
		}
		body, err = json.Marshal(envelope{
			Status:      res.status,
			EvidenceID:  id,
			CollectedAt: c.now,
			Coverage:    res.coverage,
			Truncated:   res.truncated,
			Data:        strictJSON,
			Gaps:        gaps,
			ErrorCode:   res.errorCode,
		})
		if err != nil {
			return err
		}
		requestJSON, err := json.Marshal(struct {
			Args      json.RawMessage `json:"args"`
			Effective any             `json:"effective"`
		}{boundedArgs(c.args), res.effective})
		if err != nil {
			return err
		}
		if err := insertEvidence(ctx, tx, evidenceRow{
			CaseID: c.caseID, Seq: seq, Kind: kindTool, Tool: c.tool,
			Status: res.status, Coverage: res.coverage, Truncated: res.truncated, ErrorCode: res.errorCode,
			Gaps: gaps, Request: requestJSON, Strict: strictJSON, Operator: operatorJSON,
			GrantJTI: c.claims.JTI, CollectedAt: c.now, Origin: c.origin,
		}); err != nil {
			return err
		}
		return insertAudit(ctx, tx, auditEntry{
			At: c.now, Action: actionToolCall, Actor: c.claims.Role, CaseID: c.caseID, Tool: c.tool,
			Role: c.claims.Role, Status: res.status, EvidenceID: id, Fields: fieldNames(strictJSON),
			ResponseBytes: len(body), GrantJTI: c.claims.JTI,
			Detail: map[string]any{"error_code": res.errorCode},
		})
	})
	if err != nil {
		// Without an evidence row and an audit row, no data leaves. The
		// decision still gets an audit row of its own when the store allows.
		s.log.Error("record tool call", "case_id", c.caseID, "tool", c.tool, "err", err)
		env := refusalEnvelope(c.now, statusMissing, codeEvidenceUnavailable)
		auditCtx, auditCancel := context.WithTimeout(context.WithoutCancel(reqCtx), writeTimeout)
		defer auditCancel()
		if auditErr := s.audit(auditCtx, auditEntry{
			At: c.now, Action: actionToolCall, Actor: c.claims.Role, CaseID: c.caseID, Tool: c.tool,
			Role: c.claims.Role, Status: env.Status, GrantJTI: c.claims.JTI,
			Detail: map[string]any{"error_code": codeEvidenceUnavailable, "decided_status": res.status, "decided_error_code": res.errorCode},
		}); auditErr != nil {
			s.log.Error("audit unrecorded tool call", "case_id", c.caseID, "err", auditErr)
		}
		writeJSON(w, http.StatusServiceUnavailable, env)
		return
	}
	s.log.Info("tool call", "case_id", c.caseID, "tool", c.tool, "status", res.status,
		"evidence_id", id, "error_code", res.errorCode, "grant_jti", c.claims.JTI)
	writeBody(w, res.httpStatus, body)
}

// refuse answers a call that cannot be tied to an existing case. It writes
// no evidence row, and it counts the call for a refusal summary instead of
// writing an audit row per call.
func (s *service) refuse(w http.ResponseWriter, r *http.Request, now time.Time, claims *grant.Claims, res toolResult) {
	key := refusalKey{route: r.Pattern, code: res.errorCode}
	if claims != nil {
		key.actor, key.jti = claims.Role, claims.JTI
	}
	s.refusals.add(key)
	writeJSON(w, res.httpStatus, refusalEnvelope(now, res.status, res.errorCode))
}

func refusalEnvelope(now time.Time, status, code string) envelope {
	return envelope{
		Status:      status,
		CollectedAt: now,
		Coverage:    coverageNotApplicable,
		Data:        json.RawMessage(`{}`),
		Gaps:        []gap{gapFor(code)},
		ErrorCode:   code,
	}
}

// maxStoredArgsBytes bounds the investigator's raw args kept in an evidence
// row.
const maxStoredArgsBytes = 4 << 10

func boundedArgs(args json.RawMessage) json.RawMessage {
	switch {
	case len(args) == 0:
		return json.RawMessage(`{}`)
	case len(args) > maxStoredArgsBytes:
		return json.RawMessage(fmt.Sprintf(`{"omitted":"args exceed %d bytes"}`, maxStoredArgsBytes))
	}
	return args
}

// fieldNames lists the top-level keys of a strict projection for the audit
// row.
func fieldNames(strictJSON []byte) []string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(strictJSON, &m); err != nil {
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// decodeArgs decodes a tool's args strictly. Missing args decode as {}. The
// decoder's message quotes the caller's input, so it is dropped.
func decodeArgs(raw json.RawMessage, dst any) *toolResult {
	if len(raw) == 0 || string(raw) == "null" {
		raw = json.RawMessage(`{}`)
	}
	if e := decodeStrict(raw, dst); e != nil {
		r := invalid(codeInvalidArgs)
		return &r
	}
	return nil
}

// scopedWindow is a requested window after clamping to the grant window.
type scopedWindow struct {
	Requested window `json:"requested"`
	Window    window `json:"window"`
	Clamped   bool   `json:"clamped"`
}

func (sw scopedWindow) gaps() []gap {
	if !sw.Clamped {
		return nil
	}
	return []gap{gapFor(codeWindowClamped)}
}

// scopeWindow validates a requested window and clamps it to the grant
// window. A window with nothing inside the grant window is denied.
func (c toolCall) scopeWindow(start, end time.Time) (scopedWindow, *toolResult) {
	if start.IsZero() || end.IsZero() || !end.After(start) {
		r := invalid(codeInvalidArgs)
		return scopedWindow{}, &r
	}
	req := window{Start: start.UTC(), End: end.UTC()}
	eff, clamped, ok := req.clampTo(c.grantWindow())
	if !ok {
		r := denied(codeWindowOutsideGrant)
		return scopedWindow{}, &r
	}
	return scopedWindow{Requested: req, Window: eff, Clamped: clamped}, nil
}

// window is the half-open interval [Start, End).
type window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

func (w window) contains(t time.Time) bool { return !t.Before(w.Start) && t.Before(w.End) }

func (w window) overlap(o window) time.Duration {
	start, end := w.Start, w.End
	if o.Start.After(start) {
		start = o.Start
	}
	if o.End.Before(end) {
		end = o.End
	}
	if !end.After(start) {
		return 0
	}
	return end.Sub(start)
}

// clampTo returns the part of w inside g. ok is false when nothing is left.
func (w window) clampTo(g window) (eff window, clamped, ok bool) {
	eff = w
	if eff.Start.Before(g.Start) {
		eff.Start, clamped = g.Start, true
	}
	if eff.End.After(g.End) {
		eff.End, clamped = g.End, true
	}
	return eff, clamped, eff.End.After(eff.Start)
}
