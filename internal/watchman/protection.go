package watchman

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The intents of a protection: what it is set to do.
const (
	IntentPage    = "page"
	IntentObserve = "observe"
	IntentOff     = "off"
)

// The evidence states of a protection: whether its inputs support it.
// Unavailable means that nobody connected a source it needs, which is no
// failure. Degraded means that a connected source lost something the
// protection needs. Unknown means that Watchman cannot tell from its own
// records.
const (
	EvidenceSufficient  = "sufficient"
	EvidenceLearning    = "learning"
	EvidenceDegraded    = "degraded"
	EvidenceUnavailable = "unavailable"
	EvidenceUnknown     = "unknown"
)

// codeSourceNotConfigured is the evidence service's error code for a tool
// whose source nobody connected, such as link_request without a gateway.
const codeSourceNotConfigured = "source_not_configured"

// The states of one input of a protection.
const (
	inputOK      = "ok"
	inputMissing = "missing"
	inputUnknown = "unknown"
)

// noJobHistory is the reason of the approved-work protection without a
// scheduler. The evidence service answers job_source_not_connected then.
const noJobHistory = "No job history is connected. Connect a scheduler that signs receipts to let Watchman drop a page for " +
	"approved work."

// ProtectionResponse answers GET /protection.json: each question that
// Watchman keeps asking about the app, what it is set to do and whether
// its evidence supports it.
type ProtectionResponse struct {
	Summary  ProtectionSummary   `json:"summary"`
	Sections []ProtectionSection `json:"sections"`
}

// ProtectionSummary counts the protections that are not off. Active and
// Observing count the ones with sufficient evidence that page or observe.
// NeedsEvidence counts the rest: learning, degraded, unavailable or unknown.
type ProtectionSummary struct {
	Active        int `json:"active"`
	Observing     int `json:"observing"`
	NeedsEvidence int `json:"needs_evidence"`
}

// ProtectionSection is one group of protections.
type ProtectionSection struct {
	ID          string       `json:"id"`
	Title       string       `json:"title"`
	Protections []Protection `json:"protections"`
}

// Protection is one question that Watchman keeps asking about the app.
// Intent is page, observe or off, and Evidence is sufficient, learning,
// degraded, unavailable or unknown; Reason says why in one line. Route is
// the notifier route that receives its page, or "" when it cannot page.
// LastEvaluated is null when Watchman never evaluated it. For a built-in
// rule it is the end of the newest window that the rules evaluated.
type Protection struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Question      string            `json:"question"`
	Intent        string            `json:"intent"`
	Evidence      string            `json:"evidence"`
	Reason        string            `json:"reason"`
	LastEvaluated *time.Time        `json:"last_evaluated"`
	CanPage       bool              `json:"can_page"`
	Route         string            `json:"route"`
	ImprovesWith  []string          `json:"improves_with"`
	Inputs        []ProtectionInput `json:"inputs"`
	// StillWorks says what the protection still does without its
	// missing parts, or is empty when nothing is missing.
	StillWorks string `json:"still_works"`
	// LastCase is the newest case that the protection opened, for a
	// protection that names it.
	LastCase *ProtectionCase `json:"last_case,omitempty"`
}

// ProtectionCase is a case that a protection opened.
type ProtectionCase struct {
	CaseID   string    `json:"case_id"`
	Title    string    `json:"title"`
	OpenedAt time.Time `json:"opened_at"`
}

// ProtectionInput is one piece of evidence that a protection uses. State
// is ok, missing or unknown.
type ProtectionInput struct {
	Name  string `json:"name"`
	State string `json:"state"`
	Text  string `json:"text"`
}

// protectionFacts are Watchman's own records that the protections read.
// Every field comes from the config or the store, except shape, which
// reads one evidence row of one case.
type protectionFacts struct {
	rulesOnly bool
	// route is the notifier route of every case page.
	route string
	// eventSources are the collectors that may send read events.
	eventSources []string
	lastEvent    time.Time
	lastWindow   time.Time
	// fixedBaselines and regionBaselines count the fixed baselines, and
	// those that list expected regions. uncovered counts the credentials
	// with windows but no fixed baseline.
	fixedBaselines, regionBaselines, uncovered int
	feeds                                      []protectionFeed
	watches                                    []protectionWatch
	scheduler                                  *cases.LastCheck
	link                                       *cases.ToolCall
	shape                                      *shapeCheck
	// containment is the containment section of the config, and responder
	// whether Watchman can wake the responder Sprite.
	containment config.Containment
	responder   bool
	// signIns are the feeds with a sign-in operation, and prefixes the
	// session prefix of each feed that names one.
	signIns  []protectionSignIn
	prefixes map[string]string
}

// protectionSignIn is the sign-in rule of one feed: how it saw the last
// evaluated window, and the newest case of failed sign-ins on the feed.
// evaluated is false before the baseline evaluated a window.
type protectionSignIn struct {
	feed, operation string
	coverage        FeedCoverage
	evaluated       bool
	learning        bool
	ordinary        int64
	median          int64
	threshold       int64
	evaluatedAt     time.Time
	lastCase        *ProtectionCase
}

// protectionFeed is one paired feed: its coverage, its mapped fields and
// when its baseline last evaluated a window.
type protectionFeed struct {
	coverage    FeedCoverage
	fields      observe.Fields
	newRoutes   bool
	evaluatedAt time.Time
}

// protectionWatch is one connected watch, with its evidence report while
// it is in observe-only or enabled mode.
type protectionWatch struct {
	watch    cases.Watch
	evidence *WatchEvidenceReport
	warning  *DeliveryWarning
}

// shapeCheck is the newest compare_response_shape call of any case. When
// Watchman could read its evidence row, responses counts the responses of
// both windows and withoutRows those without a row count.
type shapeCheck struct {
	call                   cases.ToolCall
	read, down             bool
	responses, withoutRows int
}

// protectionConfig is the part of the config that only the protections
// read.
type protectionConfig struct {
	route        string
	eventSources []string
}

func newProtectionConfig(cfg config.Config) protectionConfig {
	p := protectionConfig{route: cfg.Notifier.Destination}
	for _, s := range cfg.Sources {
		if slices.Contains(s.Kinds, ingest.KindReadCompleted) {
			p.eventSources = append(p.eventSources, s.Name)
		}
	}
	return p
}

// protectionSections are the sections of fixed protections, in page order.
// A new protection adds its evaluator to a section here. The watches
// follow as their own section, one row per watch.
var protectionSections = []struct {
	id, title string
	rows      []func(protectionFacts) Protection
	// optional rows follow the others, only for an installation that has
	// what they need.
	optional []func(protectionFacts) (Protection, bool)
}{
	{"access", "Access security", []func(protectionFacts) Protection{
		credentialSurgeProtection, newOperationProtection, newCallerProtection, newRegionProtection, workerAccessProtection},
		[]func(protectionFacts) (Protection, bool){signInProtection}},
	{"data", "Data protection", []func(protectionFacts) Protection{scrapingProtection, secondPatternProtection}, nil},
	{"evidence_health", "Evidence health", []func(protectionFacts) Protection{callerIdentityProtection, feedCoverageProtection}, nil},
	{"approved_work", "Approved work", []func(protectionFacts) Protection{approvedJobsProtection}, nil},
	{"response", "Response", []func(protectionFacts) Protection{revokeKeyProtection},
		[]func(protectionFacts) (Protection, bool){invalidateSessionProtection}},
}

// protections evaluates every protection from facts.
func protections(f protectionFacts) ProtectionResponse {
	resp := ProtectionResponse{Sections: []ProtectionSection{}}
	for _, s := range protectionSections {
		sec := ProtectionSection{ID: s.id, Title: s.title, Protections: []Protection{}}
		for _, eval := range s.rows {
			sec.Protections = append(sec.Protections, finish(eval(f)))
		}
		for _, eval := range s.optional {
			if p, ok := eval(f); ok {
				sec.Protections = append(sec.Protections, finish(p))
			}
		}
		resp.Sections = append(resp.Sections, sec)
	}
	watches := ProtectionSection{ID: "watches", Title: "Watches", Protections: []Protection{}}
	for _, wa := range f.watches {
		watches.Protections = append(watches.Protections, finish(watchProtection(wa)))
	}
	resp.Sections = append(resp.Sections, watches)
	for _, s := range resp.Sections {
		for _, p := range s.Protections {
			switch {
			case p.Intent == IntentOff:
			case p.Evidence != EvidenceSufficient:
				resp.Summary.NeedsEvidence++
			case p.Intent == IntentPage:
				resp.Summary.Active++
			default:
				resp.Summary.Observing++
			}
		}
	}
	return resp
}

// finish gives a protection empty lists in place of nil, so the JSON
// always holds arrays.
func finish(p Protection) Protection {
	if p.ImprovesWith == nil {
		p.ImprovesWith = []string{}
	}
	if p.Inputs == nil {
		p.Inputs = []ProtectionInput{}
	}
	if !p.CanPage {
		p.Route = ""
	}
	return p
}

// evidenceRank orders the evidence states from best to worst. A protection
// that needs several inputs takes the worst of them.
var evidenceRank = map[string]int{
	EvidenceSufficient: 0, EvidenceLearning: 1, EvidenceUnknown: 2, EvidenceDegraded: 3, EvidenceUnavailable: 4,
}

// assessment is an evidence state with its reason.
type assessment struct {
	state, reason string
}

// worst returns the first of the worst assessments.
func worst(as ...assessment) assessment {
	out := assessment{state: EvidenceSufficient}
	for i, a := range as {
		if i == 0 || evidenceRank[a.state] > evidenceRank[out.state] {
			out = a
		}
	}
	return out
}

func latest(ts ...time.Time) *time.Time {
	var out time.Time
	for _, t := range ts {
		if t.After(out) {
			out = t
		}
	}
	return optionalTime(out)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// baselineAssessment is whether one feed's baseline can compare windows.
// A broken feed or a window that Watchman could not check degrades it.
func baselineAssessment(pf protectionFeed) assessment {
	fc, b := pf.coverage, pf.coverage.Baseline
	switch {
	case fc.State == string(feed.StateImpaired):
		return assessment{EvidenceDegraded, fmt.Sprintf("Feed %s is impaired: %s.", fc.Name, codeText(fc.Reason))}
	case fc.State == string(feed.StateMissingFields):
		return assessment{EvidenceDegraded, fmt.Sprintf("Feed %s gets lines that lack mapped fields.", fc.Name)}
	case b.State == BaselineImpaired:
		return assessment{EvidenceDegraded, fmt.Sprintf("Feed %s: Watchman could not fully check the last window (%s).", fc.Name,
			codeText(b.Reason))}
	case b.State == BaselineComparing:
		return assessment{EvidenceSufficient, fmt.Sprintf("Feed %s compares each window with %d ordinary earlier windows.", fc.Name,
			b.OrdinaryPriors)}
	}
	return assessment{EvidenceLearning, fmt.Sprintf("Feed %s has %d of the %d ordinary earlier windows it needs.", fc.Name,
		b.OrdinaryPriors, b.NeededPriors)}
}

func baselineInput(pf protectionFeed) ProtectionInput {
	a := baselineAssessment(pf)
	in := ProtectionInput{Name: "History of feed " + pf.coverage.Name, State: inputOK, Text: a.reason}
	if a.state != EvidenceSufficient {
		in.State = inputMissing
	}
	return in
}

// feedsAssessment is the worst baseline of feeds that pass keep, or
// unavailable with missing when no feed passes.
func feedsAssessment(f protectionFacts, keep func(protectionFeed) bool, missing string) assessment {
	var as []assessment
	for _, pf := range f.feeds {
		if keep(pf) {
			as = append(as, baselineAssessment(pf))
		}
	}
	if len(as) == 0 {
		return assessment{EvidenceUnavailable, missing}
	}
	return worst(as...)
}

func anyFeed(protectionFeed) bool { return true }

func feedEvaluated(f protectionFacts) *time.Time {
	var ts []time.Time
	for _, pf := range f.feeds {
		ts = append(ts, pf.evaluatedAt)
	}
	return latest(ts...)
}

const (
	noFeed       = "No feed is paired."
	pairFeed     = "Pair a feed with nightwatch pair-feed, so the baseline compares each window with its history."
	importOlder  = "Import earlier logs with nightwatch history, so the baseline has its earlier windows sooner."
	noEventsYet  = "No access event has arrived yet."
	sendEvents   = "Send access events from a collector, so the built-in rules see each credential's reads."
	addBaselines = "Add a fixed baseline with expected regions for each credential that sends reads."
)

// eventsInput is whether a collector sends read events.
func eventsInput(f protectionFacts) (ProtectionInput, assessment) {
	in := ProtectionInput{Name: "Access events"}
	switch {
	case len(f.eventSources) == 0:
		in.State, in.Text = inputMissing, "No collector may send read events."
		return in, assessment{EvidenceUnavailable, "No collector sends access events."}
	case f.lastEvent.IsZero():
		in.State, in.Text = inputUnknown, "Collector "+strings.Join(f.eventSources, ", ")+" may send reads. "+noEventsYet
		return in, assessment{EvidenceUnknown, noEventsYet}
	}
	in.State, in.Text = inputOK, "Last event received "+shortTime(f.lastEvent)+"."
	return in, assessment{EvidenceSufficient, "Access events arrive."}
}

func uncoveredText(n int) string {
	return plural(n, "credential sends", "credentials send") + " reads without a fixed baseline"
}

func credentialSurgeProtection(f protectionFacts) Protection {
	p := Protection{ID: "credential_surge", Name: "Unusual credential activity", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Does a credential make far more requests than usual?"}
	events, rule := eventsInput(f)
	baselines := ProtectionInput{Name: "Fixed baselines", State: inputOK,
		Text: fmt.Sprintf("%s. A surge is %d times the baseline and at least %d reads a minute.",
			plural(f.fixedBaselines, "credential has a fixed baseline", "credentials have a fixed baseline"), detect.SurgeMultiplier,
			detect.SurgeMinReads)}
	if f.uncovered > 0 {
		baselines.State = inputMissing
		baselines.Text = fmt.Sprintf("%s, so only the floor of %d reads a minute applies to them.", uncoveredText(f.uncovered),
			detect.SurgeMinReads)
	}
	p.Inputs = append(p.Inputs, events)
	if len(f.eventSources) > 0 {
		p.Inputs = append(p.Inputs, baselines)
	}
	surge := feedsAssessment(f, anyFeed, noFeed)
	for _, pf := range f.feeds {
		p.Inputs = append(p.Inputs, baselineInput(pf))
	}
	if len(f.feeds) == 0 {
		p.Inputs = append(p.Inputs, ProtectionInput{Name: "Paired feed", State: inputMissing, Text: noFeed})
	}
	// Either detector alone catches a surge, so a source that nobody
	// connected, or a collector that never sent an event, does not count
	// against the other.
	ruleWorks, surgeWorks := hasEvidence(rule), hasEvidence(surge)
	switch {
	case ruleWorks && surgeWorks:
		a := worst(rule, surge)
		p.Evidence, p.Reason = a.state, a.reason
		if a.state == EvidenceSufficient {
			p.Reason = "Access events arrive, and the paired feed's baseline compares each window with its history."
		}
	case surgeWorks:
		p.Evidence, p.Reason = surge.state, surge.reason
		p.StillWorks = "The baseline of the paired feed catches a surge on its own."
	case ruleWorks:
		p.Evidence, p.Reason = rule.state, rule.reason
		if rule.state == EvidenceSufficient {
			p.Reason = "Access events arrive, and the built-in rule checks every minute of each credential."
		}
		p.StillWorks = "The built-in rule catches a surge of each credential that sends access events."
	case rule.state == EvidenceUnknown:
		p.Evidence, p.Reason = rule.state, rule.reason
	default:
		p.Evidence, p.Reason = EvidenceUnavailable, "No collector sends access events, and no feed is paired."
	}
	if len(f.eventSources) == 0 {
		p.ImprovesWith = append(p.ImprovesWith, sendEvents)
	}
	if f.uncovered > 0 {
		p.ImprovesWith = append(p.ImprovesWith, "Add a fixed baseline for each credential that sends reads.")
	}
	p.ImprovesWith = append(p.ImprovesWith, feedImprovements(f)...)
	p.LastEvaluated = latest(f.lastWindow, derefTime(feedEvaluated(f)))
	return detector(p)
}

// hasEvidence reports whether an assessment rests on evidence that
// arrived: it is neither unavailable nor unknown.
func hasEvidence(a assessment) bool {
	return a.state != EvidenceUnavailable && a.state != EvidenceUnknown
}

// detector clears the page of a protection that detects on its own when
// it has no evidence: it cannot find anything to page about.
func detector(p Protection) Protection {
	if p.Evidence == EvidenceUnavailable {
		p.CanPage = false
	}
	return p
}

// feedImprovements says what would help the feed baselines.
func feedImprovements(f protectionFacts) []string {
	if len(f.feeds) == 0 {
		return []string{pairFeed}
	}
	for _, pf := range f.feeds {
		if pf.coverage.Baseline.State == BaselineLearning {
			return []string{importOlder}
		}
	}
	return nil
}

func derefTime(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func newOperationProtection(f protectionFacts) Protection {
	p := Protection{ID: "new_operation", Name: "New operation", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Does the app serve an operation it never served before?"}
	a := feedsAssessment(f, anyFeed, noFeed)
	p.Evidence, p.Reason = a.state, a.reason
	if len(f.feeds) == 0 {
		p.Inputs = []ProtectionInput{{Name: "Paired feed", State: inputMissing, Text: noFeed}}
	}
	for _, pf := range f.feeds {
		p.Inputs = append(p.Inputs, baselineInput(pf))
		routes := ProtectionInput{Name: "New routes of feed " + pf.coverage.Name, State: inputOK,
			Text: "Watchman stores requests on routes outside the approved list, marked as unapproved."}
		if !pf.newRoutes {
			routes.State = inputMissing
			routes.Text = fmt.Sprintf("Watchman drops requests on routes outside the approved list (%d so far), so only an approved "+
				"route can count as new.", pf.coverage.Counts.Excluded)
			p.ImprovesWith = append(p.ImprovesWith, "Turn on detect_new_routes for feed "+pf.coverage.Name+
				", so a request on an unknown route counts.")
			p.StillWorks = "An approved route that the history never shows still counts as new."
		}
		p.Inputs = append(p.Inputs, routes)
	}
	p.ImprovesWith = append(p.ImprovesWith, feedImprovements(f)...)
	p.LastEvaluated = feedEvaluated(f)
	return detector(p)
}

const triageNote = "A triage runs first. Watchman pages unless a checked triage finds approved work."

func newCallerProtection(f protectionFacts) Protection {
	p := Protection{ID: "new_caller", Name: "New caller", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Does a caller use an operation for the first time?"}
	hasCaller := func(pf protectionFeed) bool { return pf.fields.CredentialRef != "" }
	missing := noFeed
	if len(f.feeds) > 0 {
		missing = "The feed's mapping names no caller field."
	}
	a := feedsAssessment(f, hasCaller, missing)
	p.Evidence, p.Reason = a.state, a.reason
	if len(f.feeds) == 0 {
		p.Inputs = []ProtectionInput{{Name: "Paired feed", State: inputMissing, Text: noFeed}}
	}
	for _, pf := range f.feeds {
		in := ProtectionInput{Name: "Caller field of feed " + pf.coverage.Name, State: inputOK,
			Text: "The mapping reads the caller from a trusted field."}
		if !hasCaller(pf) {
			in.State, in.Text = inputMissing, "The mapping names no caller field."
			p.ImprovesWith = append(p.ImprovesWith, "Map the caller of each request in the mapping of feed "+pf.coverage.Name+".")
		}
		p.Inputs = append(p.Inputs, in, baselineInput(pf))
	}
	if a.state != EvidenceUnavailable {
		p.StillWorks = "When an earlier request names no caller, Watchman opens a weaker caller-change case. " + triageNote
	}
	p.ImprovesWith = append(p.ImprovesWith, feedImprovements(f)...)
	p.LastEvaluated = feedEvaluated(f)
	return detector(p)
}

func newRegionProtection(f protectionFacts) Protection {
	p := Protection{ID: "new_region", Name: "New region", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Does a credential read from an unexpected region?"}
	events, a := eventsInput(f)
	regions := ProtectionInput{Name: "Expected regions", State: inputOK,
		Text: plural(f.regionBaselines, "fixed baseline lists", "fixed baselines list") + " expected regions."}
	switch {
	case f.regionBaselines == 0:
		regions.State, regions.Text = inputMissing, "No fixed baseline lists expected regions."
		if a.state != EvidenceUnavailable {
			a = assessment{EvidenceUnavailable, "No fixed baseline lists the regions that a credential may read from."}
		}
	case f.uncovered > 0:
		regions.State = inputMissing
		regions.Text = uncoveredText(f.uncovered) + ", so no region counts as new for them."
		if a.state == EvidenceSufficient {
			a = assessment{EvidenceDegraded, uncoveredText(f.uncovered) + ", so no region counts as new for them."}
			p.StillWorks = "Credentials with a fixed baseline are still checked."
		}
	case a.state == EvidenceSufficient:
		a.reason = "Access events arrive, and each fixed baseline lists its expected regions."
	}
	p.Evidence, p.Reason = a.state, a.reason
	p.Inputs = []ProtectionInput{events, regions}
	if len(f.eventSources) == 0 {
		p.ImprovesWith = append(p.ImprovesWith, sendEvents)
	}
	if f.regionBaselines == 0 || f.uncovered > 0 {
		p.ImprovesWith = append(p.ImprovesWith, addBaselines)
	}
	p.LastEvaluated = optionalTime(f.lastWindow)
	return detector(p)
}

// toolStatusText names the status of an evidence call for a person.
func toolStatusText(status string) string {
	switch status {
	case statusOK:
		return "answered"
	case "missing":
		return "found nothing to answer with"
	case "timeout", "error":
		return "did not answer"
	}
	return "could not answer"
}

// schedulerInput is whether the evidence service holds signed job
// receipts, from Watchman's newest definite scheduler check.
func schedulerInput(f protectionFacts) ProtectionInput {
	in := ProtectionInput{Name: "Signed job receipts"}
	c := f.scheduler
	switch {
	case c == nil:
		in.State, in.Text = inputUnknown, "No case has asked the evidence service yet."
	case c.Status == cases.CheckNotConnected:
		in.State, in.Text = inputMissing, "No job history is connected."
	default:
		in.State, in.Text = inputOK, fmt.Sprintf("The check on %s, %s, found scheduler coverage %s.", c.CaseID, shortTime(c.CheckedAt),
			c.Coverage)
	}
	return in
}

func workerAccessProtection(f protectionFacts) Protection {
	p := Protection{ID: "worker_access", Name: "Unexpected worker access", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Did a worker read a record that no job explains?"}
	request := ProtectionInput{Name: "The request of a one-read case", State: inputMissing,
		Text: "No paired feed logs request IDs, and no collector sends access events."}
	for _, pf := range f.feeds {
		if pf.fields.RequestID != "" {
			request.State, request.Text = inputOK, "Feed "+pf.coverage.Name+" logs the request ID and the operation of each request."
			break
		}
	}
	if request.State != inputOK && len(f.eventSources) > 0 {
		request.State, request.Text = inputUnknown, "Access events name the operation only when the collector sends it."
	}
	gateway := ProtectionInput{Name: "Gateway records", State: inputUnknown, Text: "No access investigation has run yet."}
	if c := f.link; c != nil {
		switch {
		case c.Status == "missing" && c.ErrorCode == codeSourceNotConfigured:
			gateway.State, gateway.Text = inputMissing, "No gateway is connected. The last link check, on "+c.CaseID()+", found none."
		case c.Status == statusOK:
			gateway.State, gateway.Text = inputOK, fmt.Sprintf("The last link check, on %s, %s, answered.", c.CaseID(),
				shortTime(c.ReceivedAt))
		default:
			gateway.Text = fmt.Sprintf("The last link check, on %s, %s.", c.CaseID(), toolStatusText(c.Status))
		}
	}
	scheduler := schedulerInput(f)
	p.Inputs = []ProtectionInput{request, gateway, scheduler}
	switch {
	case request.State == inputMissing:
		p.Evidence, p.Reason = EvidenceUnavailable, "Watchman cannot name the one request of a case."
	case gateway.State == inputMissing:
		p.Evidence, p.Reason = EvidenceUnavailable, "No gateway is connected, so no read can link to a job."
	case scheduler.State == inputMissing:
		p.Evidence, p.Reason = EvidenceUnavailable, "No job history is connected, so no read can link to a job."
	case gateway.State == inputUnknown:
		p.Evidence, p.Reason = EvidenceUnknown, "Watchman does not know whether a gateway is connected. "+gateway.Text
	case scheduler.State == inputUnknown:
		p.Evidence, p.Reason = EvidenceUnknown, "Watchman does not know whether a scheduler is connected. "+scheduler.Text
	case request.State == inputUnknown:
		p.Evidence, p.Reason = EvidenceUnknown, request.Text
	default:
		p.Evidence, p.Reason = EvidenceSufficient, "Gateway records and signed job receipts can link the read to a job."
	}
	if p.Evidence != EvidenceSufficient {
		p.StillWorks = "A case about one read still pages at once. The investigation then says whether a verified link ties " +
			"the read to a job."
	}
	if gateway.State != inputOK {
		p.ImprovesWith = append(p.ImprovesWith, "Connect the API gateway, so the evidence service records the principal and the "+
			"job of each request.")
	}
	if scheduler.State != inputOK {
		p.ImprovesWith = append(p.ImprovesWith, "Connect a scheduler that signs job records and receipts.")
	}
	if f.link != nil {
		p.LastEvaluated = optionalTime(f.link.ReceivedAt)
	}
	return p
}

func scrapingProtection(f protectionFacts) Protection {
	p := Protection{ID: "scraping", Name: "Possible scraping", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Does a caller read far more distinct records than usual?"}
	hasRefs := func(pf protectionFeed) bool { return pf.fields.RecordRefs != "" }
	missing := noFeed
	if len(f.feeds) > 0 {
		missing = "The feed's mapping names no record field."
	}
	a := feedsAssessment(f, hasRefs, missing)
	if len(f.feeds) == 0 {
		p.Inputs = []ProtectionInput{{Name: "Paired feed", State: inputMissing, Text: noFeed}}
	}
	for _, pf := range f.feeds {
		refs := ProtectionInput{Name: "Record refs of feed " + pf.coverage.Name, State: inputOK,
			Text: "Every request of the last window carried record refs."}
		b := pf.coverage.Baseline
		u := b.BreadthUnknown
		switch {
		case !hasRefs(pf):
			refs.State, refs.Text = inputMissing, "The mapping names no record field."
			p.ImprovesWith = append(p.ImprovesWith, "Map the records of each response in the mapping of feed "+pf.coverage.Name+".")
		case u != nil && b.LastWindowEnd != nil && u.WindowEnd.Equal(*b.LastWindowEnd):
			refs.State = inputMissing
			refs.Text = fmt.Sprintf("In the last window, %s on %s carried no record refs.", plural(int(u.WithoutRefs), "request",
				"requests"), u.Operation)
			if evidenceRank[a.state] < evidenceRank[EvidenceDegraded] {
				a = assessment{EvidenceDegraded, fmt.Sprintf("Feed %s: %s", pf.coverage.Name, lowerFirst(refs.Text))}
			}
			p.StillWorks = "Breadth is compared for every operation whose requests all carry record refs."
			p.ImprovesWith = append(p.ImprovesWith, "Log the record refs of every successful response on "+u.Operation+".")
		case u != nil:
			refs.Text = fmt.Sprintf("Every request of the last window carried record refs. The last window without them ended %s.",
				shortTime(u.WindowEnd))
		case b.LastWindowEnd == nil:
			refs.State, refs.Text = inputUnknown, "No window has been evaluated yet."
		}
		p.Inputs = append(p.Inputs, refs, baselineInput(pf))
	}
	p.Evidence, p.Reason = a.state, a.reason
	p.ImprovesWith = append(p.ImprovesWith, feedImprovements(f)...)
	p.LastEvaluated = feedEvaluated(f)
	return detector(p)
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func secondPatternProtection(f protectionFacts) Protection {
	p := Protection{ID: "second_pattern", Name: "Second pattern on the same key", Intent: IntentObserve,
		Question: "Did a second pattern start beside a key's usual reads?"}
	if f.rulesOnly {
		p.Intent = IntentOff
	}
	rows := ProtectionInput{Name: "Row counts per response", State: inputUnknown}
	s := f.shape
	switch {
	case s == nil:
		rows.Text = "No investigation has run this check yet."
	case s.call.Status != statusOK:
		rows.Text = fmt.Sprintf("The last check, on %s, %s.", s.call.CaseID(), toolStatusText(s.call.Status))
	case s.down:
		rows.Text = "The evidence service did not answer, so Watchman could not read the last check, on " + s.call.CaseID() + "."
	case !s.read:
		rows.Text = "Watchman could not find the result of the last check, on " + s.call.CaseID() + "."
	case s.responses == 0:
		rows.Text = "The last check, on " + s.call.CaseID() + ", found no responses."
	case s.withoutRows == s.responses:
		rows.State, rows.Text = inputMissing, "No response in the last check, on "+s.call.CaseID()+", carried a row count."
	case s.withoutRows > 0:
		rows.State = inputMissing
		rows.Text = fmt.Sprintf("%d of %d responses in the last check, on %s, carried no row count.", s.withoutRows, s.responses,
			s.call.CaseID())
	default:
		rows.State, rows.Text = inputOK, fmt.Sprintf("All %d responses in the last check, on %s, carried a row count.", s.responses,
			s.call.CaseID())
	}
	p.Inputs = []ProtectionInput{rows,
		{Name: "Response receipts", State: inputUnknown, Text: "Watchman keeps no copy. The check reads them in the evidence service."}}
	switch {
	case rows.State == inputOK:
		p.Evidence, p.Reason = EvidenceSufficient, rows.Text
	case s != nil && s.read && s.withoutRows == s.responses && s.responses > 0:
		p.Evidence, p.Reason = EvidenceUnavailable, "Response receipts carry no row counts."
	case rows.State == inputMissing:
		p.Evidence, p.Reason = EvidenceDegraded, rows.Text
		p.StillWorks = "The check still groups the responses that carry a row count."
	default:
		p.Evidence, p.Reason = EvidenceUnknown, rows.Text
	}
	if p.Evidence != EvidenceSufficient {
		p.ImprovesWith = append(p.ImprovesWith, "Send a response receipt with the row count of every response.")
	}
	if f.rulesOnly {
		p.ImprovesWith = append(p.ImprovesWith, "Set notifier.triage_mode to agent, so the investigator can run this check.")
	}
	if s != nil {
		p.LastEvaluated = optionalTime(s.call.ReceivedAt)
	}
	return p
}

func callerIdentityProtection(f protectionFacts) Protection {
	p := Protection{ID: "caller_identity", Name: "Missing caller identity", Intent: IntentOff,
		Question: "Do the watched requests still name their caller?"}
	var (
		as     []assessment
		routes []string
		since  []time.Time
	)
	for _, wa := range f.watches {
		e := wa.evidence
		if e == nil {
			continue
		}
		switch {
		case e.Status == WatchStatusEnabled:
			p.Intent = IntentPage
			if wa.watch.PageHold() == "" && wa.watch.ApprovedRoute != "" && !slices.Contains(routes, wa.watch.ApprovedRoute) {
				routes = append(routes, wa.watch.ApprovedRoute)
			}
		case p.Intent == IntentOff:
			p.Intent = IntentObserve
		}
		in := ProtectionInput{Name: e.WatchID + " on " + e.Operation, State: inputOK}
		a := assessment{EvidenceSufficient, "Every watched request names its caller."}
		var c *EvidenceCheckReport
		if len(e.Checks) > 0 {
			c = &e.Checks[0]
			since = append(since, derefTime(c.Since))
		}
		switch cases.EvidenceState(e.State) {
		case cases.EvidenceOK:
			in.Text = "No request of the last ones lacks caller identity."
			if c != nil && c.Window > 0 {
				in.Text = fmt.Sprintf("0 of the last %d requests lack caller identity.", c.Window)
			}
		case cases.EvidenceGap, cases.EvidenceDegraded:
			in.State = inputMissing
			in.Text = "Some requests lack caller identity."
			if c != nil {
				in.Text = fmt.Sprintf("%d of the last %d requests lack caller identity. Watchman sends a notice at %d.", c.Missing,
					c.Window, c.DegradedMissing)
			}
			a = assessment{EvidenceDegraded, e.WatchID + ": " + lowerFirst(in.Text)}
		default:
			in.State, in.Text = inputUnknown, "No request of the operation has arrived since the watch started."
			a = assessment{EvidenceLearning, "No request of a watched operation has arrived yet."}
		}
		p.Inputs = append(p.Inputs, in)
		as = append(as, a)
	}
	if len(as) == 0 {
		p.Evidence, p.Reason = EvidenceUnavailable, "No watch is in observe-only or enabled mode, so there is nothing to check."
		p.ImprovesWith = []string{"Add a watch with nightwatch watch, so Watchman checks that its requests name their caller."}
		return p
	}
	a := worst(as...)
	p.Evidence, p.Reason = a.state, a.reason
	p.CanPage, p.Route = len(routes) > 0, strings.Join(routes, ", ")
	if a.state == EvidenceDegraded {
		p.ImprovesWith = []string{"Log the caller of every request of the watched operations."}
	}
	p.LastEvaluated = latest(since...)
	return p
}

func feedCoverageProtection(f protectionFacts) Protection {
	p := Protection{ID: "feed_coverage", Name: "Feed coverage", Intent: IntentObserve,
		Question: "Does Watchman see every request of the paired app?"}
	if len(f.feeds) == 0 {
		p.Evidence, p.Reason = EvidenceUnavailable, noFeed+" Watchman sees no request of the app."
		p.Inputs = []ProtectionInput{{Name: "Paired feed", State: inputMissing, Text: noFeed}}
		p.ImprovesWith = []string{pairFeed}
		return p
	}
	var (
		as     []assessment
		checks []time.Time
	)
	for _, pf := range f.feeds {
		fc := pf.coverage
		in := ProtectionInput{Name: "Feed " + fc.Name, State: inputOK, Text: fc.StateLabel + ". " + gapText(fc.Gaps)}
		a := assessment{EvidenceSufficient, fmt.Sprintf("Feed %s receives requests, and Watchman verified one by read-back.", fc.Name)}
		switch feed.State(fc.State) {
		case feed.StateImpaired, feed.StateMissingFields:
			in.State = inputMissing
			a = assessment{EvidenceDegraded, fmt.Sprintf("Feed %s: %s (%s).", fc.Name, lowerFirst(fc.StateLabel), codeText(fc.Reason))}
		case feed.StateWaiting:
			in.State = inputUnknown
			a = assessment{EvidenceLearning, fmt.Sprintf("Feed %s waits for its first verified request.", fc.Name)}
		case feed.StateUnverified:
			in.State = inputUnknown
			a = assessment{EvidenceUnknown, fmt.Sprintf("Feed %s got no valid request in the last %d minutes. The app may be quiet.",
				fc.Name, int(feed.IdleAfter/time.Minute))}
		}
		p.Inputs = append(p.Inputs, in)
		as = append(as, a)
		checks = append(checks, derefTime(fc.LastSubscriptionCheck))
	}
	a := worst(as...)
	p.Evidence, p.Reason = a.state, a.reason
	if a.state == EvidenceDegraded {
		p.StillWorks = "Watchman still checks the requests that it receives. During a gap, an empty case list proves nothing."
	}
	p.LastEvaluated = latest(checks...)
	return p
}

func approvedJobsProtection(f protectionFacts) Protection {
	p := Protection{ID: "approved_jobs", Name: "Approved job verification", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Do signed job receipts explain every request of a surge?"}
	in := schedulerInput(f)
	p.Inputs = []ProtectionInput{in}
	c := f.scheduler
	switch {
	case c == nil:
		p.Evidence = EvidenceUnknown
		p.Reason = "No case has asked the evidence service yet, so Watchman does not know whether a scheduler is connected."
	case c.Status == cases.CheckNotConnected:
		p.Evidence, p.Reason = EvidenceUnavailable, noJobHistory
		p.StillWorks = "Watchman pages a critical surge at detection and says that approval is unknown."
		p.ImprovesWith = []string{"Connect a scheduler that signs receipts."}
	case c.Coverage == string(report.CoverageComplete):
		p.Evidence, p.Reason = EvidenceSufficient, fmt.Sprintf("The last check, on %s, found complete scheduler coverage.", c.CaseID)
	default:
		p.Evidence = EvidenceDegraded
		p.Reason = fmt.Sprintf("The last check, on %s, found scheduler coverage %s. A late receipt may not count.", c.CaseID, c.Coverage)
		p.StillWorks = "The page still waits under the triage hold, and a receipt that arrives in time still counts."
	}
	if c != nil {
		p.LastEvaluated = optionalTime(c.CheckedAt)
	}
	return p
}

// revokeKeyProtection is assisted containment. It never acts alone: it
// offers the revoke to a person, so its intent is observe. Its evidence is
// whether Watchman can check the effect of a revoke in a paired feed.
func revokeKeyProtection(f protectionFacts) Protection {
	p := Protection{ID: "revoke_key", Name: "Revoke an integration key",
		Question: "Can a person stop a key from the case, and see that it stopped?"}
	c := f.containment
	if !c.Enabled() {
		p.Intent, p.Evidence = IntentOff, EvidenceUnavailable
		p.Reason = "Containment is off. A case only recommends what a person should do."
		p.ImprovesWith = []string{"Turn on containment with nightwatch setup -containment."}
		return p
	}
	p.Intent = IntentObserve
	var withFeed, withoutFeed []string
	for _, a := range c.Apps {
		if a.Feed != "" {
			withFeed = append(withFeed, a.Name)
		} else {
			withoutFeed = append(withoutFeed, a.Name)
		}
	}
	p.Inputs = []ProtectionInput{{Name: "Responder Sprite", State: "ok", Text: "Watchman can wake the responder."}}
	if !f.responder {
		p.Inputs[0] = ProtectionInput{Name: "Responder Sprite", State: "missing", Text: "Watchman has no responder to wake."}
	}
	switch {
	case !f.responder:
		p.Evidence = EvidenceUnavailable
		p.Reason = "No responder Sprite is configured, so an approved revoke cannot run."
		p.ImprovesWith = []string{"Rerun nightwatch setup -containment to create the responder Sprite."}
	case len(withoutFeed) > 0:
		p.Evidence = EvidenceDegraded
		p.Reason = fmt.Sprintf("No paired feed for %s, so Watchman cannot check that a revoked key is refused there.", strings.Join(withoutFeed, ", "))
		p.StillWorks = "A person can still approve the revoke, and the case shows the application's answer."
		p.ImprovesWith = []string{"Pair the application's log stream, so Watchman can check the effect."}
	default:
		p.Evidence = EvidenceSufficient
		p.Reason = fmt.Sprintf("A person can approve the revoke in the case. Watchman checks the effect in the paired feed of %s.", strings.Join(withFeed, ", "))
	}
	return p
}

// signInProtection is the rule of failed sign-ins, for an installation
// whose feeds name a sign-in operation. Its evidence is whether the rule
// of each such feed compares its windows with enough ordinary earlier
// ones.
func signInProtection(f protectionFacts) (Protection, bool) {
	if len(f.signIns) == 0 {
		return Protection{}, false
	}
	op := "the sign-in operation"
	if len(f.signIns) == 1 {
		op = f.signIns[0].operation
	}
	p := Protection{ID: "sign_in_failures", Name: "Failed sign-ins", Intent: IntentPage, CanPage: true, Route: f.route,
		Question: "Do failed sign-ins on " + op + " surge?"}
	var as []assessment
	var evaluated []time.Time
	for _, si := range f.signIns {
		p.Inputs = append(p.Inputs, ProtectionInput{Name: "Sign-in route of feed " + si.feed, State: inputOK,
			Text: "Watchman counts every attempt on " + si.operation + ". A 401 or 403 is a failed sign-in, and a 2xx answer " +
				"a successful one."})
		a := signInRuleAssessment(si)
		in := ProtectionInput{Name: "Failed sign-ins of feed " + si.feed, State: inputOK, Text: a.reason}
		if a.state != EvidenceSufficient {
			in.State = inputMissing
		}
		if a.state == EvidenceLearning && !slices.Contains(p.ImprovesWith, importOlder) {
			p.ImprovesWith = append(p.ImprovesWith, importOlder)
		}
		p.Inputs = append(p.Inputs, in)
		as = append(as, a)
		evaluated = append(evaluated, si.evaluatedAt)
		if c := si.lastCase; c != nil && (p.LastCase == nil || c.OpenedAt.After(p.LastCase.OpenedAt)) {
			p.LastCase = c
		}
	}
	a := worst(as...)
	p.Evidence, p.Reason = a.state, a.reason
	if a.state == EvidenceLearning {
		p.StillWorks = "Until then, a surge of failed sign-ins opens no case."
	}
	p.LastEvaluated = latest(evaluated...)
	return p, true
}

// signInRuleAssessment is whether one feed's rule of failed sign-ins can
// compare its windows.
func signInRuleAssessment(si protectionSignIn) assessment {
	fc := si.coverage
	switch {
	case fc.State == string(feed.StateImpaired):
		return assessment{EvidenceDegraded, fmt.Sprintf("Feed %s is impaired: %s.", fc.Name, codeText(fc.Reason))}
	case fc.State == string(feed.StateMissingFields):
		return assessment{EvidenceDegraded, fmt.Sprintf("Feed %s gets lines that lack mapped fields.", fc.Name)}
	case !si.evaluated:
		return assessment{EvidenceLearning, fmt.Sprintf("Feed %s has evaluated no window yet.", si.feed)}
	case si.learning:
		return assessment{EvidenceLearning, fmt.Sprintf("Feed %s has %d of the %d ordinary earlier windows that failed sign-ins need.",
			si.feed, si.ordinary, inquiry.MinPriorWindows)}
	}
	return assessment{EvidenceSufficient, fmt.Sprintf("Feed %s compares the failed sign-ins of each window with %d ordinary earlier "+
		"windows. Usually %s; a case needs %d.", si.feed, si.ordinary, countOf(int(si.median), "failed sign-in"), si.threshold)}
}

// invalidateSessionProtection is assisted containment of a session, for an
// installation whose containment section lists the sessions of an
// application. Like the revoke, it never acts alone, so its intent is
// observe. Its evidence is whether a sign-in case can name a session of
// each such application, and whether Watchman can check the effect.
func invalidateSessionProtection(f protectionFacts) (Protection, bool) {
	var apps []config.ContainmentApp
	for _, a := range f.containment.Apps {
		if a.Sessions {
			apps = append(apps, a)
		}
	}
	if len(apps) == 0 {
		return Protection{}, false
	}
	p := Protection{ID: "invalidate_session", Name: "Invalidate a session", Intent: IntentObserve,
		Question: "Can a person end a session from a sign-in case, and see that it ended?"}
	p.Inputs = []ProtectionInput{{Name: "Responder Sprite", State: inputOK, Text: "Watchman can wake the responder."}}
	if !f.responder {
		p.Inputs[0] = ProtectionInput{Name: "Responder Sprite", State: inputMissing, Text: "Watchman has no responder to wake."}
	}
	var ready, missing []string
	for _, a := range apps {
		in := ProtectionInput{Name: "Sessions of " + a.Name, State: inputOK}
		switch prefix := f.prefixes[a.Feed]; {
		case a.Feed == "":
			in.State, in.Text = inputMissing, "No paired feed names the sessions of this application."
		case prefix == "":
			in.State, in.Text = inputMissing, "Feed "+a.Feed+" names no session_prefix in its sign_in section, so no session matches."
		default:
			in.Text = "A sign-in case of feed " + a.Feed + " can name a session whose ref starts with " + prefix + "."
		}
		if in.State == inputOK {
			ready = append(ready, a.Name)
		} else {
			missing = append(missing, a.Name)
		}
		p.Inputs = append(p.Inputs, in)
	}
	switch {
	case !f.responder:
		p.Evidence, p.Reason = EvidenceUnavailable, "No responder Sprite is configured, so an approved invalidation cannot run."
		p.ImprovesWith = []string{"Rerun nightwatch setup -containment to create the responder Sprite."}
	case len(missing) > 0:
		p.Evidence = EvidenceDegraded
		p.Reason = fmt.Sprintf("No sign-in case can name a session of %s.", strings.Join(missing, ", "))
		p.ImprovesWith = []string{"Name the session_prefix in the sign_in section of the application's paired feed."}
		if len(ready) > 0 {
			p.StillWorks = "A sign-in case can still offer to invalidate a session of " + strings.Join(ready, ", ") + "."
		}
	default:
		p.Evidence = EvidenceSufficient
		p.Reason = fmt.Sprintf("A person can approve the invalidation in a sign-in case. Watchman checks the effect in the paired "+
			"feed of %s.", strings.Join(ready, ", "))
	}
	return p, true
}

// watchQuestion asks what a watch matches, without its credential.
func watchQuestion(w cases.Watch) string {
	who := "the watched credential"
	if w.Rule.RouteOnly() {
		who = "any caller"
	}
	return fmt.Sprintf("Does %s successfully call %s again?", who, w.Rule.Operation)
}

func watchProtection(wa protectionWatch) Protection {
	w := wa.watch
	p := Protection{ID: "watch_" + w.WatchID(), Name: "Watch " + w.WatchID(), Question: watchQuestion(w)}
	switch w.Mode {
	case cases.WatchEnabled:
		p.Intent = IntentPage
		if w.PageHold() == "" && w.ApprovedRoute != "" {
			p.CanPage, p.Route = true, w.ApprovedRoute
		}
	case cases.WatchObserveOnly:
		p.Intent = IntentObserve
		p.ImprovesWith = []string{"Send a test page for the watch and enable it, so a match pages."}
	default:
		p.Intent = IntentOff
	}
	if dw := wa.warning; dw != nil {
		p.Inputs = append(p.Inputs, ProtectionInput{Name: "Page approval", State: inputMissing, Text: dw.Text})
	}
	e := wa.evidence
	if e == nil {
		p.Evidence, p.Reason = EvidenceUnknown, "The watch is paused, so Watchman neither evaluates it nor checks its evidence."
		return p
	}
	in := ProtectionInput{Name: "Caller identity", State: inputOK, Text: "Not needed: the watch matches any caller."}
	var c *EvidenceCheckReport
	if len(e.Checks) > 0 {
		c = &e.Checks[0]
		p.LastEvaluated = c.Since
	}
	switch cases.EvidenceState(e.State) {
	case cases.EvidenceOK:
		p.Evidence, p.Reason = EvidenceSufficient, "The watch sees every request of "+e.Operation+"."
		if c != nil && c.NeedsIdentity {
			in.Text = fmt.Sprintf("0 of the last %d requests lack caller identity.", c.Window)
			p.Reason = "Every recent request of " + e.Operation + " names its caller."
		}
	case cases.EvidenceGap, cases.EvidenceDegraded:
		p.Evidence = EvidenceDegraded
		in.State, in.Text = inputMissing, "Some requests lack caller identity."
		if c != nil {
			in.Text = fmt.Sprintf("%d of the last %d requests lack caller identity, so they cannot match.", c.Missing, c.Window)
		}
		p.Reason = in.Text
		p.StillWorks = "A request that names its caller still matches."
		p.ImprovesWith = append(p.ImprovesWith, "Log the caller of every request of "+e.Operation+".")
	default:
		p.Evidence, p.Reason = EvidenceLearning, "No request of "+e.Operation+" has arrived since the watch started."
		in.State, in.Text = inputUnknown, "No request yet."
	}
	p.Inputs = append(p.Inputs, in)
	if p.LastEvaluated == nil {
		p.LastEvaluated = optionalTime(w.LastInScopeAt)
	}
	return p
}

// protectionFacts reads the records that the protections need. Only the
// response-shape row reads the evidence service, through the case pages'
// cache, so a reload does not add an audited read.
func (w *Watchman) protectionFacts(ctx context.Context) (protectionFacts, error) {
	now := w.clock.Now().UTC()
	f := protectionFacts{rulesOnly: w.rulesOnly, route: w.protection.route, eventSources: w.protection.eventSources,
		containment: w.containment, responder: w.responder != nil}
	for _, b := range w.baselines {
		f.fixedBaselines++
		if len(b.ExpectedRegions) > 0 {
			f.regionBaselines++
		}
	}
	health, err := w.store.Health(ctx)
	if err != nil {
		return f, err
	}
	f.lastEvent, f.uncovered = health.LastEventAt, health.CoverageWarnings
	if f.lastWindow, err = w.store.LastEvaluatedWindow(ctx); err != nil {
		return f, err
	}
	cov, err := w.coverage(ctx)
	if err != nil {
		return f, err
	}
	cursors, err := w.store.BaselineCursors(ctx)
	if err != nil {
		return f, err
	}
	f.prefixes = map[string]string{}
	var incs []cases.Incident
	for i, fc := range cov.Feeds {
		cfg := w.feeds[i]
		pf := protectionFeed{coverage: fc, fields: cfg.Mapping.Fields, newRoutes: cfg.DetectNewRoutes}
		j := slices.IndexFunc(cursors, func(c cases.BaselineCursor) bool { return c.Feed == fc.Name })
		if j >= 0 {
			pf.evaluatedAt = cursors[j].EvaluatedAt
		}
		f.feeds = append(f.feeds, pf)
		if cfg.SignIn.SessionPrefix != "" {
			f.prefixes[cfg.Name] = cfg.SignIn.SessionPrefix
		}
		if cfg.SignIn.Operation == "" {
			continue
		}
		if incs == nil {
			if incs, err = w.store.Incidents(ctx); err != nil {
				return f, err
			}
		}
		var cursor *cases.BaselineCursor
		if j >= 0 {
			cursor = &cursors[j]
		}
		si, err := w.protectionSignIn(ctx, cfg, fc, cursor, incs, now)
		if err != nil {
			return f, err
		}
		f.signIns = append(f.signIns, si)
	}
	watches, err := w.store.Watches(ctx)
	if err != nil {
		return f, err
	}
	for _, wa := range watches {
		if !wa.Connected() {
			continue
		}
		pw := protectionWatch{watch: wa,
			warning: deliveryWarning(wa, wa.DeliveryWarning(), heldCounts{wa.PendingPages, wa.PendingCaseFiles, wa.HeldNotices})}
		if i := slices.IndexFunc(cov.WatchEvidence, func(e WatchEvidenceReport) bool { return e.WatchID == wa.WatchID() }); i >= 0 {
			pw.evidence = &cov.WatchEvidence[i]
		}
		f.watches = append(f.watches, pw)
	}
	if c, found, err := w.store.LastSchedulerCheck(ctx); err != nil {
		return f, err
	} else if found {
		f.scheduler = &c
	}
	if c, found, err := w.store.LastToolCall(ctx, report.ToolLinkRequest); err != nil {
		return f, err
	} else if found {
		f.link = &c
	}
	if f.shape, err = w.lastShapeCheck(ctx, now); err != nil {
		return f, err
	}
	return f, nil
}

// protectionSignIn reads how the sign-in rule of feed cfg saw the last
// window that the baseline evaluated, and the newest case of failed
// sign-ins on the feed among incs.
func (w *Watchman) protectionSignIn(ctx context.Context, cfg config.Feed, fc FeedCoverage, cursor *cases.BaselineCursor,
	incs []cases.Incident, now time.Time) (protectionSignIn, error) {
	si := protectionSignIn{feed: cfg.Name, operation: cfg.SignIn.Operation, coverage: fc}
	for _, inc := range slices.Backward(incs) {
		if inc.Fingerprint.Signal == detect.BaselineSignInFailures && inc.Fingerprint.BaselineFeed == cfg.Name {
			si.lastCase = &ProtectionCase{CaseID: inc.CaseID(), Title: title(inc.Assessment, inc.Fingerprint.Signal), OpenedAt: inc.OpenedAt}
			break
		}
	}
	if cursor == nil || cursor.EvaluatedAt.IsZero() {
		return si, nil
	}
	p, err := w.readPairing(ctx, cfg, false)
	if err != nil {
		return si, err
	}
	win := inquiry.Interval{From: cursor.Next.Add(-w.baseline.window), To: cursor.Next}
	c, _, err := w.signInCounts(ctx, p, cfg.SignIn.Operation, win, now)
	if err != nil {
		return si, err
	}
	si.evaluated, si.learning, si.evaluatedAt = true, c.learning, cursor.EvaluatedAt
	si.ordinary, si.median, si.threshold = c.Ordinary, c.Median, c.Threshold
	return si, nil
}

// lastShapeCheck finds the newest compare_response_shape call and counts
// the responses of its evidence row that carry no row count.
func (w *Watchman) lastShapeCheck(ctx context.Context, now time.Time) (*shapeCheck, error) {
	call, found, err := w.store.LastToolCall(ctx, report.ToolCompareResponseShape)
	if err != nil || !found {
		return nil, err
	}
	s := &shapeCheck{call: call}
	if call.Status != statusOK || !evidenceIDPattern.MatchString(call.EvidenceID) {
		return s, nil
	}
	rec, err := w.store.CaseRecord(ctx, call.IncidentID)
	if err != nil {
		return nil, err
	}
	rows, down := w.refreshEvidence(ctx, rec, now)
	s.down = down
	i := slices.IndexFunc(rows, func(r client.OperatorEvidence) bool {
		return r.CaseID == call.CaseID() && r.EvidenceID == call.EvidenceID && r.Tool == report.ToolCompareResponseShape &&
			r.Status == statusOK
	})
	if i < 0 {
		return s, nil
	}
	var d struct {
		Earlier shapeCounts `json:"earlier"`
		Current shapeCounts `json:"current"`
	}
	if json.Unmarshal(rows[i].Strict, &d) != nil {
		return s, nil
	}
	s.read = true
	for _, win := range []shapeCounts{d.Earlier, d.Current} {
		s.responses += win.Responses
		for _, g := range win.Groups {
			if g.Kind == "unknown" {
				s.withoutRows += g.Responses
			}
		}
	}
	s.withoutRows = min(s.withoutRows, s.responses)
	return s, nil
}

// shapeCounts is what the protections read of one window of a
// compare_response_shape result: its responses, and its groups by kind.
// The unknown group holds the responses without a row count.
type shapeCounts struct {
	Responses int `json:"responses"`
	Groups    []struct {
		Kind      string `json:"kind"`
		Responses int    `json:"responses"`
	} `json:"groups"`
}

// protectionBaselineNote names the comparison of the feed baselines for
// the page's footnote.
func (w *Watchman) protectionBaselineNote() string {
	return fmt.Sprintf("A baseline compares each %s window with the same window in the %d earlier %s, and needs %d ordinary ones.",
		durationText(w.baseline.window), inquiry.PriorDays, periodsText(w.baseline.period), inquiry.MinPriorWindows)
}
