package replay

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Names are the display names that the public frames use in place of the
// names in the detector's config. App names the application whose key the
// live view follows, and Vendor the vendor who holds the key. The
// publisher passes them in.
type Names struct {
	App    string
	Vendor string
}

// displayName is the form of a display name: plain words of at most 48
// characters.
var displayName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .&'-]{0,47}$`)

// Check reports names that a public frame cannot show.
func (n Names) Check() error {
	switch {
	case !displayName.MatchString(n.App):
		return errors.New("the app name must be 1 to 48 letters, digits, spaces or . & ' -, and start with a letter or digit")
	case !displayName.MatchString(n.Vendor):
		return errors.New("the vendor name must be 1 to 48 letters, digits, spaces or . & ' -, and start with a letter or digit")
	}
	return nil
}

// Scope is what each converter needs beside the view: the display names,
// the allowlist of the operations that a frame may name, and the span that
// each time must fall in.
type Scope struct {
	Names    Names
	Routes   Routes
	From, To time.Time
	// refs maps the session and account references of a capture to
	// replay-local names. Nil gives each conversion a mapping of its own.
	refs *Refs
	// local is set when the views hold replay-local names already: the
	// site renderer converts the public frames again to check them.
	local bool
}

// FieldError names the field of a view that a converter could not prove
// safe, and why. It never holds the value.
type FieldError struct {
	Field   string
	Problem string
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Problem }

var (
	caseIDPattern     = regexp.MustCompile(`^NW-[1-9][0-9]{0,17}$`)
	evidenceIDPattern = regexp.MustCompile(`^E[1-9][0-9]{0,8}$`)
	clockPattern      = regexp.MustCompile(`^[0-2][0-9]:[0-5][0-9]:[0-5][0-9]$`)
	leadValuePattern  = regexp.MustCompile(`^(-|[0-9]{1,3}(,[0-9]{3}){0,5})$`)
	distinctRecords   = regexp.MustCompile(`^[0-9]{1,3}(,[0-9]{3}){0,5} distinct records?$`)
	// The session and account references of the demo app. A converter
	// refuses any other form, and never copies even these: a public frame
	// names a session or an account only by its replay-local name.
	sessionRefPattern = regexp.MustCompile(`^sess-[0-9a-f]{16}$`)
	accountRefPattern = regexp.MustCompile(`^acct-[0-9]{4}$`)
	// The replay-local names of sessions and accounts.
	localSessionPattern = regexp.MustCompile(`^Session [1-9][0-9]{0,4}$`)
	localAccountPattern = regexp.MustCompile(`^Account [1-9][0-9]{0,4}$`)
)

const (
	// maxCount bounds a count, and maxList the length of a list.
	maxCount = 1 << 40
	maxList  = 10000
)

// The signals of the cases that a replay can tell. Every other kind of
// case stops the conversion: the templates know only these two stories.
const (
	volumeSignal = "baseline_volume_surge"
	signInSignal = "baseline_sign_in_failures"
)

var signals = []string{volumeSignal, signInSignal}

// conv converts one view. It keeps the first problem that it finds.
type conv struct {
	s    Scope
	refs *Refs
	err  *FieldError
}

func newConv(s Scope) (*conv, error) {
	if err := s.Names.Check(); err != nil {
		return nil, err
	}
	if s.From.IsZero() || s.To.IsZero() || !s.From.Before(s.To) {
		return nil, errors.New("the time span of the replay is empty")
	}
	c := &conv{s: s, refs: s.refs}
	if c.refs == nil {
		c.refs = newRefs()
	}
	return c, nil
}

func (c *conv) done() error {
	if c.err != nil {
		return c.err
	}
	return nil
}

func (c *conv) fail(field, problem string, args ...any) {
	if c.err == nil {
		c.err = &FieldError{Field: field, Problem: fmt.Sprintf(problem, args...)}
	}
}

// oneOf returns v when set holds it. The problem lists the known values,
// never v itself.
func (c *conv) oneOf(field, v string, set []string) string {
	if slices.Contains(set, v) {
		return v
	}
	c.fail(field, "not a known value (want one of %s)", strings.Join(shownValues(set), ", "))
	return ""
}

// shownValues writes the empty value of a set as "".
func shownValues(set []string) []string {
	out := make([]string, len(set))
	for i, s := range set {
		if s == "" {
			s = `""`
		}
		out[i] = s
	}
	return out
}

func (c *conv) match(field, v string, p *regexp.Regexp, want string) string {
	if p.MatchString(v) {
		return v
	}
	c.fail(field, "does not look like %s", want)
	return ""
}

func (c *conv) caseID(field, v string) string { return c.match(field, v, caseIDPattern, "NW-42") }

func (c *conv) evidenceID(field, v string) string { return c.match(field, v, evidenceIDPattern, "E12") }

// optionalEvidenceID allows an empty ID.
func (c *conv) optionalEvidenceID(field, v string) string {
	if v == "" {
		return ""
	}
	return c.evidenceID(field, v)
}

func (c *conv) evidenceIDs(field string, ids []string) []string {
	out := make([]string, 0, len(ids))
	for i, id := range c.list(field, ids) {
		out = append(out, c.evidenceID(fmt.Sprintf("%s[%d]", field, i), id))
	}
	return out
}

// at returns t in UTC when it falls in the replay's span.
func (c *conv) at(field string, t time.Time) time.Time {
	if t.Before(c.s.From) || t.After(c.s.To) {
		c.fail(field, "not a time within the replay")
		return time.Time{}
	}
	return t.UTC()
}

func (c *conv) atPtr(field string, t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := c.at(field, *t)
	return &u
}

func (c *conv) count(field string, n int64) int64 {
	if n < 0 || n > maxCount {
		c.fail(field, "not a count")
		return 0
	}
	return n
}

func (c *conv) countInt(field string, n int) int { return int(c.count(field, int64(n))) }

func (c *conv) countPtr(field string, n *int) *int {
	if n == nil {
		return nil
	}
	v := c.countInt(field, *n)
	return &v
}

func (c *conv) count64Ptr(field string, n *int64) *int64 {
	if n == nil {
		return nil
	}
	v := c.count(field, *n)
	return &v
}

// list returns l when it is not longer than maxList.
func list[T any](c *conv, field string, l []T) []T {
	if len(l) > maxList {
		c.fail(field, "holds more than %d items", maxList)
		return nil
	}
	return l
}

func (c *conv) list(field string, l []string) []string { return list(c, field, l) }

// The fixed sets of the detector's states, kinds and labels.
var (
	caseStates      = []string{"detected", "triaging", "investigating", "reported", "needs_human", "resolved"}
	windowStates    = []string{"open", "closed", "case"}
	baselineStates  = []string{"learning", "ready"}
	feedStates      = []string{"coverage_impaired", "missing_required_fields", "waiting_for_first_request", "connected_activity_unverified", "receiving_requests"}
	refusedWindows  = []string{"current", "last"}
	pageStates      = []string{"held", "sending", "accepted", "failed", "not_sent", "none"}
	jobStates       = []string{"none", "queued", "running", "waiting", "done", "failed", "cancelled"}
	verifications   = []string{"", "verified", "rejected", "unverified"}
	queriesFrom     = []string{"", "evidence_service", "investigator_trace"}
	checkStages     = []string{"detection", "decision"}
	coverages       = []string{"", "complete", "partial", "none", "not_applicable"}
	stepNames       = []string{"surge", "hold", "investigator", "evidence", "check", "page", "resolution"}
	stepStates      = []string{"pending", "active", "done", "failed"}
	tones           = []string{"plain", "neutral", "healthy", "explained", "unexplained", "gap"}
	invStates       = []string{"none", "dispatched", "running", "waiting", "reported", "fallback", "unchecked", "failed"}
	holdStates      = []string{"none", "checking", "held", "released", "dropped", "not_held"}
	ruleStates      = []string{"held", "checking", "released", "dropped", "detection", "no_job_source"}
	batchKinds      = []string{"turn", "fallback", "checks"}
	callResults     = []string{"ok", "partial", "missing", "failed", "other"}
	callOrigins     = []string{"first", "required", "chosen", "further", "fallback", "unknown"}
	callNeeds       = []string{"", "required", "named by the recipe", "chosen by the investigator", "optional", "not recorded"}
	callInitiators  = []string{"", "investigator", "fixed rule", "not recorded"}
	pendingIcons    = []string{"", "working", "circle", "clock"}
	awaitings       = []string{"", "next", "assessment"}
	sources         = []string{"", "model", "deterministic"}
	handoffStates   = []string{"waiting", "report", "ready", "paged"}
	hypothesisState = []string{"supported", "contradicted", "open"}
	countIDs        = []string{"handoff-requests", "handoff-matched", "handoff-unexplained", "handoff-failed", "handoff-sessions", "handoff-followed", "handoff-review"}
	topicIDs        = []string{"topic-backfill", "topic-activity", "topic-pattern", "topic-deployment", "topic-permissions", "topic-records", "topic-notice"}
	evidenceKinds   = []string{"tool", "signal", "check"}
	evidenceStates  = []string{"ok", "missing", "denied", "ambiguous", "timeout", "invalid", "no_answer", "not_connected"}
	actionKinds     = []string{"revoke_credential", "invalidate_session", resetKind}
	containStates   = []string{"proposed", "approved", "running", "done", "failed"}
	containResults  = []string{"", "accepted", "refused", "unknown", "not_run", "no_answer"}
	proposers       = []string{"model", "rule"}
	effectStates    = []string{"pending", "verified", "unverified", "failed"}
	cstepNames      = []string{"approved", "accepted", "check", "others"}
	cstepStates     = []string{"done", "active", "pending", "failed"}
	severities      = []string{"critical", "moderate"}
	confidences     = []string{"", "high", "medium", "low"}
	decisions       = []string{"observe", "escalate", "insufficient_evidence"}
	pageHoldStates  = []string{"held", "released", "dropped"}
	outcomes        = []string{"page", "no_page"}
	holdOutcomes    = []string{"", "page", "no_page"}
	windowKinds     = []string{"", "focus", "watch", "new_operation", "volume_surge", "breadth_change", "new_caller", "caller_change",
		"observed_counts", "sign_in_failures"}

	// tools are the evidence tools and the detector's own checks.
	tools = []string{"get_identity_history", "compare_activity", "get_deployment", "match_jobs", "summarize_exposure", "check_advisory",
		"link_request", "job_activity", "ownership_history", "compare_response_shape", "sessions_started", "session_activity",
		"link_check", "match_requests"}

	assessments = []string{"suspected_misuse", "attributed_to_approved_job", "insufficient_evidence", "no_issue_observed",
		"linked_unexpected_access", "unlinked_unexpected_access", "possible_account_takeover", "no_unusual_session_activity",
		"session_activity_unknown"}
	actionTypes = []string{"review_suspension_and_rotation", "review_provider_guidance", "preserve_evidence_and_escalate", "observe",
		"review_permissions_and_job_access", "investigate_credential_use", "review_session_invalidation", "review_sign_in_activity"}
)
