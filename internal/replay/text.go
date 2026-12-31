package replay

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
)

// Every sentence of a public frame comes from this file. A template uses
// only typed values that a converter checked, and display names.

func clock(t time.Time) string       { return t.UTC().Format("15:04:05") }
func clockMinute(t time.Time) string { return t.UTC().Format("15:04") }

// thousands writes n with a comma between groups of three digits, such as
// 2,844.
func thousands[T int | int64](n T) string {
	s := strconv.FormatInt(int64(n), 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// countOf writes a count with its noun, such as "1 request" or "3
// requests".
func countOf[T int | int64](n T, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return thousands(n) + " " + noun + "s"
}

const (
	setupText     = "The detector follows no key yet."
	impairedText  = "the feed did not observe all of it"
	signInName    = "Failed sign-ins"
	operatorWord  = "an operator"
	reasonPrivate = "The reason stays private in the replay."
	evidenceDown  = "The evidence service did not answer, so this view holds no evidence."
)

func updatedText(t time.Time) string { return "Updated " + clock(t) + " UTC" }

var feedLabels = map[string]string{
	"coverage_impaired":             "Coverage impaired",
	"missing_required_fields":       "Watch missing required fields",
	"waiting_for_first_request":     "Waiting for first verified request",
	"connected_activity_unverified": "Connected, activity unverified",
	"receiving_requests":            "Receiving requests",
}

func feedText(f Feed) string {
	s := "Feed: " + f.StateLabel + "."
	if f.Verified {
		s = "Feed: " + f.StateLabel + ", verified by read-back."
	}
	switch g := f.Gap; {
	case g == nil:
	case g.End == nil:
		s += " Open gap since " + clock(g.Start) + " UTC."
	default:
		s += " Gap from " + clock(g.Start) + " to " + clock(*g.End) + " UTC."
	}
	return s
}

func windowLabel(w Window) string {
	span := clockMinute(w.Start) + " to " + clockMinute(w.End) + " UTC"
	switch {
	case w.State == "closed":
		return "requests " + span + ", closed"
	case w.State == "case" && w.SignIn:
		return "failed sign-ins, case window " + span
	case w.State == "case":
		return "successful, case window " + span
	}
	return "requests " + span + ", so far"
}

func successText(requests, successful int64) string {
	switch {
	case requests == 0:
		return "No requests yet."
	case requests == successful:
		return "All " + thousands(requests) + " got a 2xx answer."
	}
	return thousands(successful) + " of " + thousands(requests) + " got a 2xx answer."
}

func evaluatesText(at time.Time) string {
	return "The detector compares this window at " + clock(at) + " UTC."
}

// barLabel names a window by its start: the clock time, or the date when
// the periods are a day or longer.
func barLabel(start time.Time, period time.Duration) string {
	if period >= 24*time.Hour {
		return start.UTC().Format("Jan 2")
	}
	return clockMinute(start)
}

func baselineText(b Baseline) string {
	if b.State == "learning" {
		return fmt.Sprintf("Baseline learning: %d of the %d ordinary earlier windows it needs. A surge needs %s.", b.Ordinary, b.Needed,
			thousands(b.Threshold))
	}
	return fmt.Sprintf("Baseline ready: %d of %d earlier windows are ordinary. A surge needs %s.", b.Ordinary, b.Priors,
		thousands(b.Threshold))
}

func usualText(usual *int64) string {
	if usual == nil {
		return "The usual count is not known yet."
	}
	return "Usually " + thousands(*usual) + " in this window."
}

func refusedText(r Refused) string {
	which := "this window"
	if r.Window == "last" {
		which = "the last window"
	}
	where := fmt.Sprintf("in %s, %s to %s UTC", which, clockMinute(r.Start), clockMinute(r.End))
	if len(r.Statuses) == 1 {
		return fmt.Sprintf("%s got %d %s.", countOf(r.Requests, "request"), r.Statuses[0].Status, where)
	}
	parts := make([]string, len(r.Statuses))
	for i, s := range r.Statuses {
		parts[i] = fmt.Sprintf("%s got %d", thousands(s.Requests), s.Status)
	}
	return fmt.Sprintf("%s got no 2xx answer %s: %s.", countOf(r.Requests, "request"), where, strings.Join(parts, ", "))
}

// caseTitle names a case by its kind, with the display names.
func caseTitle(signIn bool, n Names) string {
	if signIn {
		return "Surge of failed sign-ins on " + n.App
	}
	return "Request surge by the " + n.Vendor + " key"
}

func caseCountText(usual *int) string {
	if usual == nil {
		return "Usually: not known, because the baseline was still learning."
	}
	return "Usually " + thousands(*usual) + " in this window."
}

// caseStateWords are the label, tone and icon of each case state, as the
// pages name them.
var caseStateWords = map[string][3]string{
	"detected":      {"Detected", "neutral", "progress"},
	"triaging":      {"Triaging", "neutral", "progress"},
	"investigating": {"Investigating", "neutral", "progress"},
	"reported":      {"Reported", "explained", "check-circle"},
	"needs_human":   {"Human review", "unexplained", "alert"},
	"resolved":      {"Resolved", "neutral", "check"},
}

const investigatorDispatched = "Investigator starting"

// The words of a starting investigator, as the detector words them: queuedText
// while its job waits in the queue, and wokenText once the detector woke
// it and it has made no evidence call yet.
const (
	queuedText = "Starting. The job waits in the queue."
	wokenText  = "Starting. The investigator has not asked for evidence yet."
)

func livePageText(p LivePage) string {
	switch p.State {
	case "held":
		if p.Deadline != nil {
			return "Held until " + clock(*p.Deadline) + " UTC, so a late receipt can still explain the requests."
		}
		return "Held while the detector checks whether job history is connected."
	case "not_sent":
		return "Not sent. The detector's check found no reason to send it."
	case "accepted":
		return "Sent. The notifier's provider accepted the alert."
	case "failed":
		return "The alert failed. No person got it."
	case "sending":
		return "Released. The notifier is sending the alert."
	}
	return "No alert is queued."
}

func investigatorText(li LiveInvestigator) string {
	switch li.State {
	case "done":
		if li.Since != nil && li.Verification != "" {
			return "Answered at " + clock(*li.Since) + " UTC. The detector's check of the answer: " + li.Verification + "."
		}
		return "Done without an answer from the investigator."
	case "failed":
		return "Failed. The investigation could not finish."
	case "cancelled":
		return "Cancelled, because the case was resolved."
	case "queued":
		return queuedText
	case "running":
		switch {
		case li.Since != nil && jobStarting(li):
			return "Woken at " + clock(*li.Since) + " UTC. The investigator has not asked for evidence yet."
		case li.Since != nil:
			return "Working since " + clock(*li.Since) + " UTC."
		}
		return "Working."
	case "waiting":
		return "No answer yet. The detector runs the next attempt when it is due."
	}
	return "No investigation runs for this case."
}

// toolLabels name each evidence tool by the source that it reads.
var toolLabels = map[string]string{
	"get_identity_history":   "Identity audit",
	"compare_activity":       "Activity",
	"get_deployment":         "Deployment history",
	"match_jobs":             "Scheduler",
	"summarize_exposure":     "Access ledger",
	"check_advisory":         "Provider notice",
	"link_request":           "Gateway and scheduler",
	"job_activity":           "Job activity",
	"ownership_history":      "Change source",
	"compare_response_shape": "Response pattern",
	"sessions_started":       "Session records",
	"session_activity":       "Session records",
	"link_check":             "The detector's link check",
	"match_requests":         "The detector's scheduler check",
}

func evidenceLabel(kind, tool string) string {
	if kind == "signal" {
		return "Signal"
	}
	if l, ok := toolLabels[tool]; ok {
		return l
	}
	return "Evidence query"
}

func checkText(c LiveCheck) string {
	stage := "At detection"
	if c.Stage == "decision" {
		stage = "At the decision"
	}
	switch {
	case c.NotConnected:
		return stage + ": no job history is connected, so approval of the requests is unknown."
	case !c.Answered:
		return stage + ", the detector's check got no answer."
	}
	matched := thousands(c.Matched) + " match signed scheduler receipts."
	if c.Matched == 1 {
		matched = "1 matches a signed scheduler receipt."
	}
	unexplained := thousands(c.Unexplained) + " are unexplained."
	if c.Unexplained == 1 {
		unexplained = "1 is unexplained."
	}
	s := stage + ": " + matched + " " + unexplained
	if c.Unchecked > 0 {
		s += " The detector could not check " + thousands(c.Unchecked) + " of them by request ID."
	}
	return s
}

// stepWords are the text and the short words of a step in one state, for
// the steps whose words need no count.
var stepWords = map[string]map[string][2]string{
	"hold": {
		"pending": {"", "-"}, "active": {"Held while the detector checks.", "held"},
		"done": {"The hold ended.", "ended"}, "failed": {"The hold ended without a decision.", "ended"},
	},
	"investigator": {
		"pending": {"", "-"}, "active": {"The investigator works on the case.", "working"},
		"done": {"The investigator answered.", "answered"}, "failed": {"The investigation could not finish.", "failed"},
	},
	"page": {
		"pending": {"", "-"}, "active": {"The alert goes out.", "sending"},
		"done": {"The alert is decided.", "decided"}, "failed": {"The alert failed. No person got it.", "failed"},
	},
	"resolution": {
		"pending": {"", "-"}, "active": {"The case waits for a person.", "open"},
		"done": {"The case is resolved.", "resolved"}, "failed": {"", "-"},
	},
	"check": {
		"pending": {"", "-"}, "active": {"The detector checks the requests against signed receipts.", "checking"},
		"done": {"The detector checked the requests.", "checked"}, "failed": {"The detector's check got no answer.", "no answer"},
	},
}

// statusWords are the label and tone of each investigation state.
var statusWords = map[string][2]string{
	"none":       {"", ""},
	"dispatched": {"Starting", "neutral"},
	"running":    {"Investigating", "neutral"},
	"waiting":    {"Next attempt due", "gap"},
	"reported":   {"Reported", "healthy"},
	"fallback":   {"Rule-based", "gap"},
	"unchecked":  {"Not checked", "gap"},
	"failed":     {"Failed", "unexplained"},
}

// runnerWords say what the job does in each investigation state.
var runnerWords = map[string]string{
	"none": "", "dispatched": "Woken", "running": "Working", "waiting": "Next attempt due", "reported": "Model report",
	"fallback": "No model report", "unchecked": "Answer not checked", "failed": "Could not finish",
}

// The fixed labels of the investigation region that a frame may copy.
var (
	questions = []string{"Can a scheduled job account for this request?", signInQuestion,
		"Could a scheduled backfill explain the surge?", "Could approved work explain this activity?"}
	holdLabels = []string{"No page is queued", "The detector checks for job history", "The detector holds the page",
		"The detector released the page", "The detector dropped the page", "The page was not held"}
	runners       = []string{"LLM investigator on Fly Sprite"}
	handoffTitles = []string{"Investigator assessment", "Rule-based assessment", "Unusual use of an integration key"}
	assessLabels  = []string{"Needs review", "Suspected misuse", "Approved job explains it", "Evidence cannot settle it", "Not explained",
		"No issue observed", "Linked to a job, cause unknown", "No verified link to a job", "Possible account takeover",
		"No unusual session activity", "Session activity unknown"}
	countLabels  = []string{"requests", "matched", "unexplained", "failed sign-ins", "sessions started", "followed", "to review"}
	checkedTexts = []string{"The detector independently verified the findings.",
		"The detector rejected the model's answer. This report comes from the evidence alone.",
		"The detector could not check the findings.", "The detector verified the request counts and the findings."}
	verdicts = []string{"Unknown", "No requests to explain", "Explains every request", "Not settled", "Does not explain the surge",
		"Does not explain the activity", "Only partly explains the surge", "Only partly explains the activity", "Above the usual",
		"Within the usual", "No release near the window", "Released near the window", "No change recorded",
		"Changed near the window", "Not fully known", "No new response size", "Nothing earlier to compare",
		"A second pattern beside the usual reads", "New reads without the usual ones", "Several may apply", "A notice applies",
		"None applies"}
)

// verifiedChecks are the checks of a handoff that verified the findings.
var verifiedChecks = []string{checkedTexts[0], checkedTexts[3]}

// currentWords gives a fixed label of an older capture in the words of the
// current pages. The pages once named the detector Watchman, as in
// "Watchman holds the page", so a frame of an older capture holds that
// label. The replay shows "The detector holds the page".
func currentWords(label string) string {
	if rest, ok := strings.CutPrefix(label, "Watchman "); ok {
		return "The detector " + rest
	}
	return label
}

const signInQuestion = "What did the successful sign-ins during the surge do next?"

var topicLabels = map[string]string{
	"topic-backfill": "Scheduled backfill", "topic-activity": "Usual activity", "topic-pattern": "Response pattern",
	"topic-deployment": "Recent deployment", "topic-permissions": "Credential permissions", "topic-records": "Data returned",
	"topic-notice": "Provider notice",
}

var hypothesisLabels = map[string]string{"supported": "Supported", "contradicted": "Contradicted", "open": "Open"}

// resetActionLabel names the recommendation of a sign-in report when the
// case's card offers the account reset, as the detector does.
const resetActionLabel = "End all sessions of the account and require a password reset."

// recommendation names the recommended action of a case with the
// containment cont: a sign-in report that asks to review ending the
// session names the reset of its account when the card offers that.
func recommendation(action string, cont *Containment) string {
	if action == "review_session_invalidation" && cont != nil && cont.Action == resetKind {
		return resetActionLabel
	}
	return actionLabels[action]
}

// actionLabels name each recommended action.
var actionLabels = map[string]string{
	"review_suspension_and_rotation":    "Review suspending and rotating the credential.",
	"review_provider_guidance":          "Review the provider's guidance for the credential.",
	"preserve_evidence_and_escalate":    "Preserve the evidence and escalate the case.",
	"observe":                           "Keep watching the credential. No action is needed now.",
	"review_permissions_and_job_access": "Review the job's permissions and access.",
	"investigate_credential_use":        "Investigate the use of the credential.",
	"review_session_invalidation":       "End the session, then reset the account's password.",
	"review_sign_in_activity":           "Review the sign-ins of the case window.",
}

func headText(observed int, signIn bool) string {
	if signIn {
		if observed == 1 {
			return "failed sign-in"
		}
		return "failed sign-ins"
	}
	if observed == 1 {
		return "successful request"
	}
	return "successful requests"
}

func headUsualText(usual *int) string {
	if usual == nil {
		return "Usual not known"
	}
	return "Usual " + thousands(*usual)
}

func detectorText(h Head) string {
	return "The detector found " + thousands(h.Observed) + " " + h.Text + "."
}

func holdText(h Hold) string {
	switch h.State {
	case "checking":
		return "in progress"
	case "held":
		if h.Until != nil {
			return "until " + clock(*h.Until) + " UTC"
		}
	case "released", "dropped":
		if h.At != nil {
			return "at " + clock(*h.At) + " UTC"
		}
	case "not_held":
		return "sent at once"
	}
	return ""
}

func ruleText(r Rule) string {
	switch r.State {
	case "held":
		if r.Until != nil {
			return "The detector holds the page until " + clock(*r.Until) + " UTC, so a late signed receipt can still explain the requests."
		}
		return "The detector holds the page, so a late signed receipt can still explain the requests."
	case "checking":
		return "The detector holds the page while it checks whether job history is connected."
	case "released":
		return "The page went out with the detector's counts."
	case "dropped":
		return "The detector's receipt check explained every request. No page went out."
	case "detection":
		return "The detector's receipt check explains every request, so no investigation ran."
	}
	return "No job history is connected, so the page went out at once."
}

func sourceText(source string) string {
	switch source {
	case "deterministic":
		return "Rule-based report: the detector built it from the evidence alone."
	case "model":
		return "The model's report shows."
	}
	return "No model report shows. The detector's fixed rule decided."
}

func pendingText(inv Investigation) string {
	switch {
	case inv.Awaiting == "next":
		return checksCompleted(inv.Calls) + " - Waiting for the investigator's next step"
	case inv.Awaiting == "assessment":
		return checksCompleted(inv.Calls) + " - Awaiting investigator assessment"
	case inv.State == "dispatched" && inv.PendingIcon == "circle":
		return queuedText
	case inv.State == "dispatched":
		return wokenText
	case inv.State == "waiting":
		return "Waiting for the next attempt."
	}
	return "Working."
}

func checksCompleted(n int) string {
	if n == 1 {
		return "1 check completed"
	}
	return thousands(n) + " checks completed"
}

func batchHeading(b Batch) string {
	chosen := 0
	for _, c := range b.Calls {
		if c.Origin == "chosen" {
			chosen++
		}
	}
	h := "Further checks"
	switch {
	case b.Kind == "fallback":
		h = "Checks by the fixed rule"
	case b.Kind != "turn":
		h = "Checks"
	case b.Turn == 1:
		h = "First checks"
	case chosen > 0:
		h = fmt.Sprintf("Follow-up - %d chosen by the investigator", chosen)
	}
	if b.Earlier {
		return "Earlier attempt - " + h
	}
	return h
}

// callWords are the plain words of a tool: when it answered, and when it
// answered without the evidence.
var callWords = map[string][2]string{
	"get_identity_history":   {"Checked credential history", "No credential history available"},
	"compare_activity":       {"Compared recent activity", "No earlier activity to compare"},
	"get_deployment":         {"Checked deployment history", "No deployment history available"},
	"match_jobs":             {"Matched requests to scheduled jobs", "No job history is connected"},
	"summarize_exposure":     {"Checked what the requests returned", "No access ledger available"},
	"check_advisory":         {"Checked provider notices", "No provider notice available"},
	"link_request":           {"Linked the request to a job", "No gateway or scheduler record available"},
	"job_activity":           {"Checked the job's activity", "No job activity available"},
	"ownership_history":      {"Checked who changed the code", "No change history available"},
	"compare_response_shape": {"Compared the timing and size of responses", "No responses to compare"},
	"sessions_started":       {"Listed the sessions that started", "No session records available"},
	"session_activity":       {"Followed one session", "No session records available"},
}

func callLabel(tool, result string) string {
	w, ok := callWords[tool]
	if !ok {
		w = [2]string{"Ran an evidence query", "An evidence query found no evidence"}
	}
	switch result {
	case "ok", "partial", "other":
		return w[0]
	case "missing":
		return w[1]
	}
	return evidenceLabel("tool", tool) + ": no usable answer"
}

var callQuestions = map[string]string{
	"compare_activity":       "How unusual is this?",
	"get_deployment":         "Could a deployment explain the change?",
	"get_identity_history":   "Did the credential's permissions change?",
	"summarize_exposure":     "What did the responses return?",
	"check_advisory":         "Does a provider notice apply?",
	"link_request":           "Which job, if any, sent the request?",
	"job_activity":           "What else did the job do?",
	"ownership_history":      "Who changed the job's code?",
	"compare_response_shape": "Did the usual reads stop, or did a second pattern appear beside them?",
	"sessions_started":       "Which sessions started during the surge?",
	"session_activity":       "What did this session do, and is it new for its account?",
}

func callQuestion(tool string, observed int) string {
	switch {
	case tool == "match_jobs" && observed == 1:
		return "Could an approved job explain the request?"
	case tool == "match_jobs" && observed > 1:
		return "Could approved jobs explain all " + thousands(observed) + " requests?"
	case tool == "match_jobs":
		return "Could approved jobs explain the requests?"
	}
	if q, ok := callQuestions[tool]; ok {
		return q
	}
	return "Ran an evidence query"
}

func patternText(p Pattern) string {
	c := p.Counts
	if c.NewResponses == 0 {
		return fmt.Sprintf("%s in the window. None has a new size.", countOf(c.Responses, "response"))
	}
	return fmt.Sprintf("%s in the window: %s of the usual size, and %s of a new size within %s.", countOf(c.Responses, "response"),
		thousands(c.RegularCurrent), thousands(c.NewResponses), countOf(c.NewSpanSeconds, "second"))
}

const patternPartial = "The comparison covers only part of the window."

func invPageText(p InvestigationPage) string {
	switch p.State {
	case "held":
		return "Paging on-call when the hold ends."
	case "not_sent":
		return "No page sent."
	case "accepted":
		if p.At != nil {
			return "Page accepted " + clock(*p.At) + " UTC"
		}
		return "Page accepted"
	case "failed":
		return "The page failed. No person got it."
	case "sending":
		return "Sending page"
	}
	return "No page is queued."
}

// handoffSentence words the detector's own counts of a handoff.
func handoffSentence(counts []Count) string {
	by := map[string]int{}
	for _, c := range counts {
		by[c.ID] = c.Value
	}
	requests, okR := by["handoff-requests"]
	matched, okM := by["handoff-matched"]
	unexplained, okU := by["handoff-unexplained"]
	if !okR || !okM || !okU {
		return ""
	}
	return fmt.Sprintf("The detector's own check: %s of %s requests match signed scheduler receipts, and %s remain unexplained.",
		thousands(matched), thousands(requests), thousands(unexplained))
}

const differsText = "The detector's fixed rule dropped the page, while the shown report asks for a person. No page went out."

// containWords are the words of one kind of action. target is what the
// action changes, noun names the action that the application accepts or
// refuses, approval is what an operator approves, and since and ended name
// the moment after the action. approvedOn and actOn hold %s for the name
// of the target, as in "approved ending Session 3", and so does visitorOn
// in the visitor's words, as in "You approved revoking the Acme key".
// others names the other clients, and another one of them. reversal is the
// fixed Reversal line of the card.
type containWords struct {
	target, noun, approval, since, ended, approvedOn, actOn, visitorOn, others, another, reversal string
}

// resetKind is the action that ends every session of an account and
// requires a password reset. Its effect counts the account's sign-ins
// apart from the requests with its sessions.
const resetKind = "reset_account"

var containKinds = map[string]containWords{
	"revoke_credential": {target: "key", noun: "revoke", approval: "the revoke", since: "the revoke", ended: "the revoke",
		approvedOn: "the proposed revoke of %s", actOn: "the revoke of %s", visitorOn: "revoking %s", others: "Other keys",
		another: "another key", reversal: "Issue a new key."},
	"invalidate_session": {target: "session", noun: "instruction to end the session", approval: "ending the session",
		since: "the application ended it", ended: "the session ended", approvedOn: "ending %s", actOn: "the instruction to end %s",
		visitorOn: "ending %s", others: "Other sessions and keys", another: "another session or key",
		reversal: "The account can sign in again."},
	resetKind: {target: "account", noun: "instruction to end all sessions and require a password reset",
		approval: "ending all sessions and requiring a password reset", since: "the application reset it", ended: "the reset",
		approvedOn: "ending all sessions of %s and requiring a password reset",
		actOn:      "the instruction to end all sessions of %s and require a password reset",
		visitorOn:  "ending all sessions of %s and requiring a password reset", others: "Other sessions and keys",
		another: "another session or key", reversal: "The account owner sets a new password."},
}

// moreRequests says that n more requests came with the target of an
// action after it, such as "Session 3 made another request". After a
// reset, the requests came with the sessions of the account.
func moreRequests(action, target string, n int64) string {
	switch {
	case action == "invalidate_session" && n == 1:
		return target + " made another request"
	case action == "invalidate_session":
		return target + " made " + thousands(n) + " more requests"
	case action == resetKind && n == 1:
		return "A session of " + target + " made another request"
	case action == resetKind:
		return "The sessions of " + target + " made " + thousands(n) + " more requests"
	case n == 1:
		return "Another request came with " + target
	}
	return thousands(n) + " more requests came with " + target
}

// accountCounts names the session requests and the sign-ins of an
// account, such as "2 requests with its sessions and 1 sign-in with the
// old password", as the detector's card does. sessions names whose sessions
// they are, and signIn follows the sign-ins. A zero count is left out,
// unless both are zero.
func accountCounts(requests, signIns int64, sessions, signIn string) string {
	var parts []string
	if requests > 0 || signIns == 0 {
		parts = append(parts, countOf(requests, "request")+" with "+sessions)
	}
	if signIns > 0 {
		parts = append(parts, countOf(signIns, "sign-in")+signIn)
	}
	return strings.Join(parts, " and ")
}

// refusedSignIns says that n more sign-ins to an account with its old
// password were refused after a reset. It never says who signed in: the
// replay cannot know.
func refusedSignIns(account string, n int64) string {
	if n == 1 {
		return "A sign-in to " + account + " with the old password was refused: the password must be reset."
	}
	return thousands(n) + " sign-ins to " + account + " with the old password were refused: the password must be reset."
}

// succeededSignIns says that n more sign-ins to an account succeeded
// after a reset.
func succeededSignIns(account string, n int64) string {
	if n == 1 {
		return "A sign-in to " + account + " succeeded after the reset."
	}
	return thousands(n) + " sign-ins to " + account + " succeeded after the reset."
}

// resetTrue says what is true after the detector verified that the
// application reset an account: its sessions ended, the refused requests
// and sign-ins in total, and that the action does not undo what was read
// before it.
func resetTrue(account string, requests, signIns int64) string {
	return "Every session of " + account + " ended. In total, the application refused " +
		accountCounts(requests, signIns, "its sessions", " with the old password") +
		" after the reset. The reset does not undo what was already read. The case stays open for review."
}

// resetOpenText is the last step of the live view after a verified reset
// of an account: the short form of resetTrue.
const resetOpenText = "The old password no longer works. The case stays open for review."

// stillTrue says what stays true after the detector verified that the
// application ended a session: the session's refused requests, and that
// its password still works. Ending a session changes no password. The
// count is the total since the session ended, which the Activity entries
// before it already told, so the words never say "more".
func stillTrue(session string, refused int64) string {
	const rest = "The password still works. Reset it, then tell the account owner. The case stays open for review."
	var them string
	switch {
	case refused <= 0:
		return rest
	case refused == 1:
		them = "it"
	case refused == 2:
		them = "both"
	default:
		them = "all " + countWord(refused)
	}
	noun := "requests"
	if refused == 1 {
		noun = "request"
	}
	return session + " made " + countWord(refused) + " " + noun + " after it ended. The application refused " + them + ". " + rest
}

// sessionOpenText is the last step of the live view after an approved
// session action: the short form of stillTrue.
const sessionOpenText = "The password still works. The case stays open for review."

var smallCounts = []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"}

// countWord writes a count from 0 to 9 as a word, and a larger one in
// digits.
func countWord(n int64) string {
	if n >= 0 && n < int64(len(smallCounts)) {
		return smallCounts[n]
	}
	return thousands(n)
}

// elapsed writes a span in whole seconds, such as "22 s" or "3 min 5 s".
func elapsed(d time.Duration) string {
	s := int64(d.Round(time.Second) / time.Second)
	switch {
	case s < 60:
		return strconv.FormatInt(s, 10) + " s"
	case s%60 == 0:
		return strconv.FormatInt(s/60, 10) + " min"
	}
	return strconv.FormatInt(s/60, 10) + " min " + strconv.FormatInt(s%60, 10) + " s"
}

// The fixed labels of the containment card that a frame may copy. An
// older capture holds the titles and the note that the detector showed before,
// so a frame may hold those too; the replay shows the current words: see
// containTitle and containNote.
var (
	containTitles = []string{"Action to approve", "Action approved", "Action running", "Action accepted", "Action failed",
		"Review containment", "Containment running", "Containment accepted", "Containment failed"}
	containAffects = []string{"One integration key. Every client that uses it.", "Every request with this session's token.",
		"Every session of this account, and its password."}
	othersLabels = []string{"Other keys", "Other sessions and keys"}
	otherKeys    = []string{"No change"}
	containNotes = []string{containNote, "This does not undo the reads that already happened."}
)

// containNote is the note of the card, as the detector shows it.
const containNote = "This does not undo what was already read."

// containTitle is the title of the card in the state, as the detector names
// it.
func containTitle(state string) string {
	switch state {
	case "proposed":
		return "Action to approve"
	case "approved":
		return "Action approved"
	case "running":
		return "Action running"
	case "done":
		return "Action accepted"
	}
	return "Action failed"
}

// resetText is the approve button and the action of a reset of an
// account.
const resetText = "End all sessions and require a password reset"

// approveTexts are the approve buttons that a frame may hold. The detector
// once labelled the session button "Invalidate this session", so a frame
// of an older capture holds that label. The replay shows the label of
// the action's kind: see approveText.
var approveTexts = []string{"Revoke this key", "End this session", "Invalidate this session", resetText}

func approveText(kind string) string {
	switch kind {
	case "invalidate_session":
		return "End this session"
	case resetKind:
		return resetText
	}
	return "Revoke this key"
}

func actionText(kind string, n Names) string {
	switch kind {
	case "invalidate_session":
		return "End one session"
	case resetKind:
		return resetText
	}
	return "Revoke the " + n.Vendor + " key"
}

func proposedText(by string) string {
	if by == "model" {
		return "Proposed by the AI investigator"
	}
	return "Proposed by the rule-based report"
}

func containStatusText(c Containment) string {
	w := containKinds[c.Action]
	approved := ""
	if c.ApprovedAt != nil {
		approved = "Approved at " + clock(*c.ApprovedAt) + " UTC. "
	}
	switch c.State {
	case "proposed":
		return ""
	case "approved":
		return approved + "Waiting for the responder."
	case "running":
		return approved + "The responder is carrying out the " + w.noun + "."
	case "done":
		return approved + "The application accepted the " + w.noun + ". Acceptance does not prove the effect. " +
			"The detector counts the effect below."
	}
	switch c.Result {
	case "not_run":
		return approved + "Not carried out. Nothing went out."
	case "refused":
		return approved + "Failed: the " + w.noun + " was refused. The " + w.target + " is unchanged."
	}
	return approved + "Outcome unknown. Check the " + w.target + " before you approve again."
}

func effectText(c Containment) string {
	if c.Action == resetKind {
		return resetEffectText(c)
	}
	w, e := containKinds[c.Action], c.Effect
	switch e.State {
	case "verified":
		return "Effect verified: " + countOf(e.Refused, "request") + " with this " + w.target + " got refused since " + w.since +
			", and none succeeded."
	case "failed":
		return "Effect failed: " + countOf(e.SucceededAfter, "request") + " with this " + w.target + " still succeeded."
	case "unverified":
		return "Effect unverified: no request with this " + w.target + " since " + w.since + "."
	}
	if c.State == "done" {
		return "The detector counts the effect once the grace is over."
	}
	return ""
}

// resetEffectText is effectText for a reset of an account. Its counts
// name the requests with the account's sessions and its sign-ins apart,
// as the detector's card does.
func resetEffectText(c Containment) string {
	w, e := containKinds[resetKind], c.Effect
	switch e.State {
	case "verified":
		return "Effect verified: " + accountCounts(e.Refused-e.SignInsRefused, e.SignInsRefused, "this account's sessions",
			" with the old password") + " got refused since " + w.since + ", and none succeeded."
	case "failed":
		return "Effect failed: " + accountCounts(e.SucceededAfter-e.SignInsSucceeded, e.SignInsSucceeded, "this account's sessions",
			" to this account") + " still succeeded."
	case "unverified":
		return "Effect unverified: no request or sign-in of this account since " + w.since + "."
	}
	if c.State == "done" {
		return "The detector counts the effect once the grace is over."
	}
	return ""
}

var cstepIcons = map[string]string{"done": "check-circle", "active": "working", "pending": "circle", "failed": "x-circle"}

func containStepWords(c Containment, s ContainmentStep) (label, text string) {
	w := containKinds[c.Action]
	switch s.Name {
	case "approved":
		if s.At != nil {
			return "Approved", "An operator approved " + w.approval + " at " + clock(*s.At) + " UTC."
		}
		return "Approved", "An operator approved " + w.approval + "."
	case "accepted":
		switch s.State {
		case "done":
			return "Application accepted", "The application accepted the " + w.noun + "."
		case "failed":
			return "Not accepted", containStatusText(Containment{Action: c.Action, State: "failed", Result: c.Result})
		}
		if c.State == "running" {
			return "Sending the instruction", "The responder is carrying out the " + w.noun + "."
		}
		return "Waiting for the responder", "Waiting for the responder."
	case "check":
		switch s.State {
		case "done":
			return "This " + w.target + " refused", effectText(c)
		case "failed":
			return "This " + w.target + " still works", effectText(c)
		case "pending":
			return "Not verified yet", effectText(c)
		}
		if c.Action == resetKind {
			return "The detector counts", "The detector counts the requests and sign-ins of this account."
		}
		return "The detector counts", "The detector counts the requests with this " + w.target + "."
	}
	switch {
	case s.State == "done" && c.Effect.OthersOK > 0:
		return countOf(c.Effect.OthersOK, "other request") + " succeeded",
			fmt.Sprintf("Requests of %s still succeed: %s.", strings.ToLower(w.others), countOf(c.Effect.OthersOK, "request"))
	case c.Effect.State == "pending":
		return othersStepLabel, "The detector counts them once the grace is over."
	}
	return othersStepLabel, "No request by " + w.another + " since then."
}

// othersStepLabel is the label of the step that counts the other clients,
// as the detector's card names it.
const othersStepLabel = "Other requests"

// recipientText names whom an email of a case goes to. The replay shows
// no address.
const recipientText = "The on-call address"

// deliveryLabel names an email of a case: the first page by the case's
// severity, a later page as an update of it, and the case file.
func deliveryLabel(kind string, update int, severity string) string {
	if kind == string(cases.KindExport) {
		return "Case file"
	}
	label := "Alert"
	if severity != "" {
		label = strings.ToUpper(severity[:1]) + severity[1:] + " alert"
	}
	if update > 1 {
		label += " update"
	}
	return label
}

// deliveryStatusText says how far an email got. The email provider's
// acceptance is not arrival in an inbox, so the words stop at accepted.
func deliveryStatusText(d Delivery) string {
	switch {
	case d.Status == string(cases.DeliveryAccepted):
		return "Accepted by the email provider."
	case d.Status == string(cases.DeliveryFailed):
		return "Failed. No person got it."
	case d.Status == string(cases.TriageDropped):
		return "Not sent. The detector's check found no reason to page."
	case len(d.Holds) > 0:
		return "Held. No email went out yet."
	}
	return "Sending. No answer from the email provider yet."
}

// pageWords are the label and tone of each state of a case's first page.
var pageWords = map[string][2]string{
	"none": {"No page", "neutral"}, "held": {"Held", "neutral"}, "sending": {"Sending", "neutral"},
	"accepted": {"Sent", "healthy"}, "failed": {"Failed", "unexplained"}, "not_sent": {"Not sent", "explained"},
}

// leadLabels name each lead count of a case page.
var leadLabels = map[string]string{
	"count-requests": "requests in the case", "count-matched": "match signed scheduler receipts", "count-unexplained": "unexplained",
	"count-coverage": "scheduler coverage", "count-matches": "matches", "count-failed": "failed sign-ins", "count-usual": "usual",
	"count-succeeded": "successful sign-ins", "count-attempts": "sign-in attempts", "count-approval": "approval",
	"count-none": "no count yet",
}

// leadWords are the values of a lead count that are words, not numbers.
var leadWords = []string{"unknown", "complete", "partial", "none", "not_applicable"}

const (
	rejectedLabel = "Rejected."
	rejectedText  = "The detector rejected the investigator's answer, because it does not match the evidence. " +
		"This page shows the deterministic report, built from the evidence alone."
	leadSourceText = "The detector's own counts."
)

func caseKind(signal string) string {
	switch {
	case signal == "watch_match":
		return "Watch case"
	case strings.HasPrefix(signal, "baseline_"):
		return "Unusual activity"
	}
	return "Rule case"
}

func writtenBy(source string) string {
	if source == "deterministic" {
		return "Written by the deterministic fallback, from the evidence alone."
	}
	return "Written by the investigator. The detector checked it against the evidence."
}

func pageHoldText(p PageHold) string {
	switch p.State {
	case "held":
		return "The page waits so that a late receipt can still explain the requests, until " + clock(p.Deadline) + " UTC at the latest."
	case "released":
		return "The detector released the page."
	}
	return "The detector dropped the page: its check found no reason to page."
}

func ruleCheckText(r RuleCheck, stage string) string {
	switch {
	case r.Outcome == "no_page":
		return fmt.Sprintf("%s, a fixed rule would not page: all %s case requests have a response receipt and a signed job receipt, "+
			"with complete scheduler coverage.", stage, thousands(r.Requests))
	case r.Status == "not_connected":
		return stage + ", a fixed rule would page: no job history is connected, so approval of the case requests is unknown."
	case r.Status != "ok":
		return stage + ", a fixed rule would page: the detector's check got no answer."
	case r.Coverage != "complete":
		return stage + ", a fixed rule would page: scheduler coverage is " + r.Coverage + "."
	case r.WithReceipt < r.Requests:
		return fmt.Sprintf("%s, a fixed rule would page: %s of %s case requests have no response receipt.", stage,
			thousands(r.Requests-r.WithReceipt), thousands(r.Requests))
	}
	return fmt.Sprintf("%s, a fixed rule would page: %s of %s case requests have no signed job receipt.", stage,
		thousands(r.Requests-r.Signed), thousands(r.Requests))
}

// ruleNoteText explains the fixed rule's checks on a case page, as
// the detector does.
const ruleNoteText = "The fixed rule is the detector's rule, and it decides the held page. The investigator's report never decides it. " +
	"The check at the decision is the rule's last check before the page went out or was dropped."

// texts are the texts of the checks, at detection first. A nil comparison
// has none.
func (r *RuleComparison) texts() []string {
	out := []string{}
	if r == nil {
		return out
	}
	for _, c := range []*RuleCheck{r.AtDetection, r.AtDecision} {
		if c != nil {
			out = append(out, c.Text)
		}
	}
	return out
}

func caseBaselineText(b CaseBaseline) string {
	if b.SignIn {
		return "Failed sign-ins passed the surge line in " + countOf(len(b.Windows), "window") + "."
	}
	return "The key's successful requests passed the surge line in " + countOf(len(b.Windows), "window") + "."
}
