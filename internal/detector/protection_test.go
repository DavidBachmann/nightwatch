package detector

import (
	"encoding/json"
	"html"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

var protectionNow = time.Date(2026, 12, 29, 14, 0, 0, 0, time.UTC)

// receivingFeed is a paired feed that receives requests, with a baseline
// in state and a mapping that names every field the protections read.
func receivingFeed(state string) protectionFeed {
	last := protectionNow.Add(-10 * time.Minute)
	return protectionFeed{
		coverage: FeedCoverage{Name: "api", State: string(feed.StateReceiving), StateLabel: feed.StateReceiving.Label(),
			Reason: feed.ReasonRecent, LastSubscriptionCheck: &protectionNow,
			Baseline: BaselineReport{State: state, OrdinaryPriors: 3, NeededPriors: 3, PriorWindows: 7, LastWindowEnd: &last}},
		fields:      observe.Fields{RequestID: "reqId", CredentialRef: "accountKeyId", RecordRefs: "recordIds"},
		newRoutes:   true,
		evaluatedAt: protectionNow.Add(-time.Minute),
	}
}

// eventFacts are the facts of an installation with a collector that sent
// a read and one fixed baseline with expected regions.
func eventFacts() protectionFacts {
	return protectionFacts{route: "primary", eventSources: []string{"access-audit"},
		lastEvent: protectionNow.Add(-time.Minute), lastWindow: protectionNow.Add(-time.Minute), fixedBaselines: 1, regionBaselines: 1}
}

func requireState(t *testing.T, name string, p Protection, intent, evidence string, reason ...string) {
	t.Helper()
	if p.Intent != intent || p.Evidence != evidence {
		t.Errorf("%s: %s = intent %s, evidence %s (%s); want %s, %s", name, p.ID, p.Intent, p.Evidence, p.Reason, intent, evidence)
	}
	for _, r := range reason {
		if !strings.Contains(p.Reason, r) {
			t.Errorf("%s: %s reason %q lacks %q", name, p.ID, p.Reason, r)
		}
	}
}

// Each built-in rule needs access events, and the new-region rule also
// needs a fixed baseline that lists regions. A source that nobody
// connected makes a protection unavailable, a collector that sent nothing
// yet leaves it unknown, and a credential without a fixed baseline
// degrades the region rule.
func TestProtectionEventRules(t *testing.T) {
	none := protectionFacts{route: "primary"}
	requireState(t, "nothing connected", credentialSurgeProtection(none), IntentPage, EvidenceUnavailable, "no feed is paired")
	requireState(t, "nothing connected", newRegionProtection(none), IntentPage, EvidenceUnavailable, "No collector")

	quiet := eventFacts()
	quiet.lastEvent = time.Time{}
	requireState(t, "no event yet", credentialSurgeProtection(quiet), IntentPage, EvidenceUnknown, noEventsYet)
	requireState(t, "no event yet", newRegionProtection(quiet), IntentPage, EvidenceUnknown, noEventsYet)

	f := eventFacts()
	surge := credentialSurgeProtection(f)
	requireState(t, "events", surge, IntentPage, EvidenceSufficient, "built-in rule")
	if !surge.CanPage || surge.Route != "primary" || surge.LastEvaluated == nil || !surge.LastEvaluated.Equal(f.lastWindow) {
		t.Errorf("surge = %+v, want it to page route primary, evaluated at the last window", surge)
	}
	requireState(t, "events", newRegionProtection(f), IntentPage, EvidenceSufficient)

	f.regionBaselines = 0
	region := newRegionProtection(f)
	requireState(t, "no regions", region, IntentPage, EvidenceUnavailable, "No fixed baseline lists")
	if !slices.Contains(region.ImprovesWith, addBaselines) {
		t.Errorf("improves with %q, want the fixed baselines", region.ImprovesWith)
	}

	f = eventFacts()
	f.uncovered = 2
	region = newRegionProtection(f)
	requireState(t, "uncovered", region, IntentPage, EvidenceDegraded, "2 credentials send reads without a fixed baseline")
	if region.StillWorks == "" {
		t.Error("a degraded region rule says nothing about what still works")
	}
	// The surge rule keeps its floor for such a credential, so it stays
	// sufficient and lists the gap.
	surge = credentialSurgeProtection(f)
	requireState(t, "uncovered", surge, IntentPage, EvidenceSufficient)
	if i := slices.IndexFunc(surge.Inputs, func(in ProtectionInput) bool { return in.Name == "Fixed baselines" }); i < 0 ||
		surge.Inputs[i].State != inputMissing || !strings.Contains(surge.Inputs[i].Text, "only the floor of 500") {
		t.Errorf("inputs = %+v, want the fixed baselines marked as a gap", surge.Inputs)
	}
}

// The baseline protections read each feed's coverage and baseline: a
// comparing baseline is sufficient, a learning one learning, and a feed
// that lost fields or a window that the detector could not check is degraded.
// Either surge detector alone is enough.
func TestProtectionBaselineRules(t *testing.T) {
	f := protectionFacts{route: "primary", feeds: []protectionFeed{receivingFeed(BaselineComparing)}}
	for _, p := range []Protection{credentialSurgeProtection(f), newOperationProtection(f), newCallerProtection(f), scrapingProtection(f)} {
		requireState(t, "comparing", p, IntentPage, EvidenceSufficient)
		if p.LastEvaluated == nil || !p.LastEvaluated.Equal(protectionNow.Add(-time.Minute)) {
			t.Errorf("%s last evaluated %v, want the baseline's last evaluation", p.ID, p.LastEvaluated)
		}
	}
	if s := credentialSurgeProtection(f); s.StillWorks == "" || !strings.Contains(s.StillWorks, "baseline") {
		t.Errorf("surge still works %q, want the baseline named without access events", s.StillWorks)
	}

	f.feeds[0] = receivingFeed(BaselineLearning)
	f.feeds[0].coverage.Baseline.OrdinaryPriors = 1
	for _, p := range []Protection{credentialSurgeProtection(f), newOperationProtection(f), newCallerProtection(f), scrapingProtection(f)} {
		requireState(t, "learning", p, IntentPage, EvidenceLearning, "1 of the 3 ordinary earlier windows")
		if !slices.Contains(p.ImprovesWith, importOlder) {
			t.Errorf("%s improves with %q, want the history import", p.ID, p.ImprovesWith)
		}
	}

	f.feeds[0] = receivingFeed(BaselineComparing)
	f.feeds[0].coverage.State = string(feed.StateMissingFields)
	requireState(t, "missing fields", newOperationProtection(f), IntentPage, EvidenceDegraded, "lack mapped fields")

	f.feeds[0] = receivingFeed(BaselineImpaired)
	f.feeds[0].coverage.Baseline.Reason = cases.BaselineTooManyRows
	requireState(t, "impaired baseline", newCallerProtection(f), IntentPage, EvidenceDegraded, "could not fully check")

	// With access events, the surge row takes the worse of the two
	// connected detectors.
	f = eventFacts()
	f.feeds = []protectionFeed{receivingFeed(BaselineLearning)}
	requireState(t, "events and learning", credentialSurgeProtection(f), IntentPage, EvidenceLearning)

	// A collector that never sent an event does not hide a working feed
	// baseline.
	f.lastEvent, f.feeds = time.Time{}, []protectionFeed{receivingFeed(BaselineComparing)}
	surge := credentialSurgeProtection(f)
	requireState(t, "silent collector", surge, IntentPage, EvidenceSufficient, "Feed api compares")
	if surge.StillWorks == "" || surge.Inputs[0].State != inputUnknown {
		t.Errorf("surge = %+v, want the silent collector as an unknown input and the baseline named", surge)
	}

	f = protectionFacts{route: "primary", feeds: []protectionFeed{receivingFeed(BaselineComparing)}}
	f.feeds[0].fields.CredentialRef = ""
	f.feeds[0].fields.RecordRefs = ""
	requireState(t, "no caller field", newCallerProtection(f), IntentPage, EvidenceUnavailable, "no caller field")
	requireState(t, "no record field", scrapingProtection(f), IntentPage, EvidenceUnavailable, "no record field")

	f.feeds[0].newRoutes = false
	f.feeds[0].coverage.Counts.Excluded = 7
	op := newOperationProtection(f)
	requireState(t, "new routes off", op, IntentPage, EvidenceSufficient)
	if i := slices.IndexFunc(op.Inputs, func(in ProtectionInput) bool { return strings.HasPrefix(in.Name, "New routes") }); i < 0 ||
		op.Inputs[i].State != inputMissing || !strings.Contains(op.Inputs[i].Text, "(7 so far)") || op.StillWorks == "" {
		t.Errorf("new operation = %+v, want the dropped routes as a gap", op)
	}
}

// Scraping needs record refs on every request. A last window with a pair
// that lacked them degrades it; an older one only shows in the input.
func TestProtectionScrapingRecordRefs(t *testing.T) {
	f := protectionFacts{route: "primary", feeds: []protectionFeed{receivingFeed(BaselineComparing)}}
	last := *f.feeds[0].coverage.Baseline.LastWindowEnd
	f.feeds[0].coverage.Baseline.BreadthUnknown = &cases.BaselineUnknownBreadth{WindowStart: last.Add(-10 * time.Minute),
		WindowEnd: last, Operation: "GET /v1/records", WithoutRefs: 4}
	requireState(t, "refs missing now", scrapingProtection(f), IntentPage, EvidenceDegraded,
		"4 requests on GET /v1/records carried no record refs")

	f.feeds[0].coverage.Baseline.BreadthUnknown.WindowEnd = last.Add(-time.Hour)
	p := scrapingProtection(f)
	requireState(t, "refs missing before", p, IntentPage, EvidenceSufficient)
	if !strings.Contains(p.Inputs[0].Text, "The last window without them ended") {
		t.Errorf("record refs input = %+v, want the older window named", p.Inputs[0])
	}
}

// The response-shape check observes in agent mode and is off in rules-only
// mode. Its evidence comes from the newest check's row: every response with
// a row count is sufficient, some without one degraded, none with one
// unavailable, and anything the detector could not read unknown.
func TestProtectionSecondPattern(t *testing.T) {
	call := cases.ToolCall{IncidentID: 44, Tool: report.ToolCompareResponseShape, Status: "ok", EvidenceID: "E7",
		ReceivedAt: protectionNow.Add(-time.Hour)}
	tests := []struct {
		name     string
		shape    *shapeCheck
		evidence string
		reason   string
	}{
		{"never ran", nil, EvidenceUnknown, "No investigation has run this check yet."},
		{"tool failed", &shapeCheck{call: cases.ToolCall{IncidentID: 44, Status: "timeout"}}, EvidenceUnknown, "did not answer"},
		{"evidence down", &shapeCheck{call: call, down: true}, EvidenceUnknown, "did not answer"},
		{"row lost", &shapeCheck{call: call}, EvidenceUnknown, "could not find"},
		{"no responses", &shapeCheck{call: call, read: true}, EvidenceUnknown, "found no responses"},
		{"no row counts", &shapeCheck{call: call, read: true, responses: 30, withoutRows: 30}, EvidenceUnavailable, "no row counts"},
		{"some without", &shapeCheck{call: call, read: true, responses: 30, withoutRows: 3}, EvidenceDegraded,
			"3 of 30 responses in the last check, on NW-44, carried no row count."},
		{"all counted", &shapeCheck{call: call, read: true, responses: 30}, EvidenceSufficient,
			"All 30 responses in the last check, on NW-44, carried a row count."},
	}
	for _, c := range tests {
		p := secondPatternProtection(protectionFacts{shape: c.shape})
		requireState(t, c.name, p, IntentObserve, c.evidence, c.reason)
		if p.CanPage {
			t.Errorf("%s: the response-shape check can page", c.name)
		}
	}
	p := secondPatternProtection(protectionFacts{rulesOnly: true})
	requireState(t, "rules only", p, IntentOff, EvidenceUnknown)
}

// The revoke row is off without containment. With it, it observes: it
// never acts alone. Its evidence is whether the detector can check the effect.
func TestProtectionRevokeKey(t *testing.T) {
	app := func(feed string) config.ContainmentApp {
		return config.ContainmentApp{App: "demo-api", Name: "Demo API", Feed: feed, Reversal: "Issue a new key",
			Credentials: []config.ContainmentCredential{{CredentialRef: "cred-17"}}}
	}
	on := func(a config.ContainmentApp) config.Containment {
		return config.Containment{Apps: []config.ContainmentApp{a}}
	}
	tests := []struct {
		name     string
		facts    protectionFacts
		intent   string
		evidence string
		reason   string
	}{
		{"off", protectionFacts{}, IntentOff, EvidenceUnavailable, "Containment is off."},
		{"no responder", protectionFacts{containment: on(app("demo"))}, IntentObserve, EvidenceUnavailable, "No responder Sprite"},
		{"no feed", protectionFacts{containment: on(app("")), responder: true}, IntentObserve, EvidenceDegraded, "No paired feed for Demo API"},
		{"ready", protectionFacts{containment: on(app("demo")), responder: true}, IntentObserve, EvidenceSufficient, "paired feed of Demo API"},
	}
	for _, c := range tests {
		p := revokeKeyProtection(c.facts)
		requireState(t, c.name, p, c.intent, c.evidence, c.reason)
		if p.CanPage {
			t.Errorf("%s: the revoke row can page", c.name)
		}
	}
}

// The feed coverage protection observes each feed's state.
func TestProtectionFeedCoverage(t *testing.T) {
	requireState(t, "no feed", feedCoverageProtection(protectionFacts{}), IntentObserve, EvidenceUnavailable, noFeed)
	for state, want := range map[feed.State]string{
		feed.StateReceiving:     EvidenceSufficient,
		feed.StateWaiting:       EvidenceLearning,
		feed.StateUnverified:    EvidenceUnknown,
		feed.StateImpaired:      EvidenceDegraded,
		feed.StateMissingFields: EvidenceDegraded,
	} {
		pf := receivingFeed(BaselineComparing)
		pf.coverage.State, pf.coverage.StateLabel = string(state), state.Label()
		p := feedCoverageProtection(protectionFacts{feeds: []protectionFeed{pf}})
		requireState(t, string(state), p, IntentObserve, want)
		if p.CanPage || p.LastEvaluated == nil {
			t.Errorf("%s: feed coverage = %+v, want no page and the last subscription check", state, p)
		}
	}
}

// Approved job verification reads the detector's newest definite scheduler
// check. Without one it is unknown; without a scheduler it is unavailable
// and says how to connect one.
func TestProtectionApprovedJobsStates(t *testing.T) {
	p := approvedJobsProtection(protectionFacts{route: "primary"})
	requireState(t, "no check", p, IntentPage, EvidenceUnknown, "does not know whether a scheduler is connected")

	check := cases.LastCheck{CaseID: "NW-42", SchedulerCheck: cases.SchedulerCheck{Status: cases.CheckNotConnected,
		CheckedAt: protectionNow, Coverage: "none"}}
	p = approvedJobsProtection(protectionFacts{route: "primary", scheduler: &check})
	requireState(t, "no scheduler", p, IntentPage, EvidenceUnavailable)
	if p.Reason != "No job history is connected. Connect a scheduler that signs receipts to let the detector drop a page for approved work." {
		t.Errorf("reason = %q", p.Reason)
	}
	if !p.CanPage || p.Route != "primary" || p.StillWorks == "" || len(p.ImprovesWith) != 1 || !p.LastEvaluated.Equal(protectionNow) {
		t.Errorf("approved jobs = %+v, want it to page route primary, say what still works and how to connect a scheduler", p)
	}

	check.Status, check.Coverage = statusOK, "complete"
	requireState(t, "complete", approvedJobsProtection(protectionFacts{scheduler: &check}), IntentPage, EvidenceSufficient,
		"complete scheduler coverage")
	check.Coverage = "partial"
	requireState(t, "partial", approvedJobsProtection(protectionFacts{scheduler: &check}), IntentPage, EvidenceDegraded,
		"coverage partial")
}

// Worker access needs the request, gateway records and job receipts. A
// missing gateway or scheduler makes it unavailable, and an investigation
// that never ran leaves it unknown.
func TestProtectionWorkerAccess(t *testing.T) {
	f := protectionFacts{route: "primary", feeds: []protectionFeed{receivingFeed(BaselineComparing)}}
	requireState(t, "nothing ran", workerAccessProtection(f), IntentPage, EvidenceUnknown, "gateway")

	f.link = &cases.ToolCall{IncidentID: 45, Tool: report.ToolLinkRequest, Status: "missing", ErrorCode: codeSourceNotConfigured}
	p := workerAccessProtection(f)
	requireState(t, "no gateway", p, IntentPage, EvidenceUnavailable, "No gateway is connected")
	if p.StillWorks == "" || !p.CanPage {
		t.Errorf("worker access = %+v, want it to page and say what still works", p)
	}

	f.link = &cases.ToolCall{IncidentID: 45, Tool: report.ToolLinkRequest, Status: "ok", ReceivedAt: protectionNow}
	f.scheduler = &cases.LastCheck{CaseID: "NW-45", SchedulerCheck: cases.SchedulerCheck{Status: cases.CheckNotConnected}}
	requireState(t, "no scheduler", workerAccessProtection(f), IntentPage, EvidenceUnavailable, "No job history")

	f.scheduler.Status, f.scheduler.Coverage = statusOK, "complete"
	requireState(t, "both", workerAccessProtection(f), IntentPage, EvidenceSufficient)

	f.feeds = nil
	requireState(t, "no request", workerAccessProtection(f), IntentPage, EvidenceUnavailable, "cannot name")
}

func enabledWatch(id int64, mode cases.WatchMode, route string) cases.Watch {
	w := cases.Watch{ID: id, Mode: mode, Rule: detect.Watch{Operation: "GET /v1/exports", CredentialRef: "cred-x"}}
	if mode == cases.WatchEnabled {
		w.EnabledAt, w.ApprovedRoute, w.ApprovedVersion = protectionNow, route, "v1"
	}
	return w
}

func watchEvidenceOf(w cases.Watch, state cases.EvidenceState, missing int) *WatchEvidenceReport {
	since := protectionNow.Add(-time.Minute)
	return &WatchEvidenceReport{WatchID: w.WatchID(), Status: watchStatus(w), Operation: w.Rule.Operation, State: string(state),
		Checks: []EvidenceCheckReport{{Condition: "caller_identity", State: string(state), Missing: missing, Window: 20,
			NeedsIdentity: true, DegradedMissing: 5, Since: &since}}}
}

// A watch observes until an operator tests and enables it; then it pages
// through its approved route. A paused watch is off. Its evidence is its
// caller identity health. The caller-identity protection takes the
// strongest intent of the watches it checks.
func TestProtectionWatches(t *testing.T) {
	observing := enabledWatch(1, cases.WatchObserveOnly, "")
	p := watchProtection(protectionWatch{watch: observing, evidence: watchEvidenceOf(observing, cases.EvidenceUnknown, 0)})
	requireState(t, "observe only", p, IntentObserve, EvidenceLearning)
	if p.ID != "watch_W-1" || p.CanPage || len(p.ImprovesWith) != 1 || strings.Contains(p.Question, "cred-x") {
		t.Errorf("observe-only watch = %+v, want no page, the enable step and no credential in the question", p)
	}

	enabled := enabledWatch(1, cases.WatchEnabled, "primary")
	p = watchProtection(protectionWatch{watch: enabled, evidence: watchEvidenceOf(enabled, cases.EvidenceOK, 0)})
	requireState(t, "enabled", p, IntentPage, EvidenceSufficient)
	if !p.CanPage || p.Route != "primary" || len(p.ImprovesWith) != 0 {
		t.Errorf("enabled watch = %+v, want a page through route primary", p)
	}

	p = watchProtection(protectionWatch{watch: enabled, evidence: watchEvidenceOf(enabled, cases.EvidenceGap, 3)})
	requireState(t, "gap", p, IntentPage, EvidenceDegraded, "3 of the last 20 requests lack caller identity")

	refused := enabled
	refused.ApprovalRefused = cases.WarningRecipientsChanged
	p = watchProtection(protectionWatch{watch: refused, evidence: watchEvidenceOf(refused, cases.EvidenceOK, 0),
		warning: &DeliveryWarning{Code: cases.WarningRecipientsChanged, Text: "The recipients changed."}})
	if p.CanPage || p.Route != "" || pagesText(p) != "Not now: no current approval covers its page." {
		t.Errorf("held watch = %+v, want no page while the approval is refused", p)
	}

	paused := enabledWatch(2, cases.WatchPaused, "")
	requireState(t, "paused", watchProtection(protectionWatch{watch: paused}), IntentOff, EvidenceUnknown, "paused")

	ci := callerIdentityProtection(protectionFacts{})
	requireState(t, "no watches", ci, IntentOff, EvidenceUnavailable)
	ci = callerIdentityProtection(protectionFacts{watches: []protectionWatch{
		{watch: observing, evidence: watchEvidenceOf(observing, cases.EvidenceOK, 0)}}})
	requireState(t, "observing watch", ci, IntentObserve, EvidenceSufficient)
	ci = callerIdentityProtection(protectionFacts{watches: []protectionWatch{
		{watch: observing, evidence: watchEvidenceOf(observing, cases.EvidenceOK, 0)},
		{watch: enabled, evidence: watchEvidenceOf(enabled, cases.EvidenceDegraded, 6)},
		{watch: paused}}})
	requireState(t, "enabled watch", ci, IntentPage, EvidenceDegraded, "W-1: 6 of the last 20 requests lack caller identity")
	if !ci.CanPage || ci.Route != "primary" || len(ci.Inputs) != 2 {
		t.Errorf("caller identity = %+v, want a notice through route primary and one input per checked watch", ci)
	}
}

// The summary counts only protections that are not off. A protection with
// sufficient evidence is active or observing by its intent; any other
// evidence state, learning included, needs evidence.
func TestProtectionSummary(t *testing.T) {
	observing := enabledWatch(1, cases.WatchObserveOnly, "")
	paused := enabledWatch(2, cases.WatchPaused, "")
	f := eventFacts()
	f.feeds = []protectionFeed{receivingFeed(BaselineLearning)}
	f.watches = []protectionWatch{{watch: observing, evidence: watchEvidenceOf(observing, cases.EvidenceOK, 0)}, {watch: paused}}
	r := protections(f)
	want := ProtectionSummary{}
	ids := []string{}
	for _, s := range r.Sections {
		for _, p := range s.Protections {
			ids = append(ids, p.ID)
			switch {
			case p.Intent == IntentOff:
			case p.Evidence != EvidenceSufficient:
				want.NeedsEvidence++
			case p.Intent == IntentPage:
				want.Active++
			default:
				want.Observing++
			}
		}
	}
	// Six rows are off: the four sign-in stages that nobody set up, one
	// watch, and the revoke row without containment.
	if r.Summary != want || r.Summary.Active+r.Summary.Observing+r.Summary.NeedsEvidence != len(ids)-6 {
		t.Errorf("summary = %+v, want %+v over %d rows with six off", r.Summary, want, len(ids))
	}
	wantIDs := []string{"sign_in_failures", "sign_in_sessions", "sign_in_impact", "invalidate_session", "credential_surge", "new_operation", "new_caller", "new_region", "worker_access", "scraping",
		"second_pattern", "caller_identity", "feed_coverage", "approved_jobs", "revoke_key", "watch_W-1", "watch_W-2"}
	if !slices.Equal(ids, wantIDs) {
		t.Errorf("rows = %q, want %q", ids, wantIDs)
	}
	// The learning baseline counts as needing evidence, never as active.
	if p := r.Sections[1].Protections[1]; p.ID != "new_operation" || p.Evidence != EvidenceLearning {
		t.Errorf("new operation = %+v, want it learning", p)
	}
}

func (h *harness) protectionJSON() (ProtectionResponse, map[string]any) {
	h.t.Helper()
	status, header, body := h.operatorCall(http.MethodGet, "/protection.json", "basic "+operatorToken, "")
	if status != http.StatusOK || !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
		h.t.Fatalf("GET /protection.json = %d %s %s", status, header.Get("Content-Type"), body)
	}
	var r ProtectionResponse
	var raw map[string]any
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		h.t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		h.t.Fatal(err)
	}
	return r, raw
}

func findProtection(t *testing.T, r ProtectionResponse, id string) Protection {
	t.Helper()
	for _, s := range r.Sections {
		for _, p := range s.Protections {
			if p.ID == id {
				return p
			}
		}
	}
	t.Fatalf("no protection %q in %+v", id, r.Sections)
	return Protection{}
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// /protection.json takes the page session or the token as the HTTP Basic
// password, refuses other methods, and holds the summary and the sections
// with the fixed keys of each protection.
func TestProtectionJSON(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	if status, _, _ := h.operatorCall(http.MethodGet, "/protection.json", "", ""); status != http.StatusUnauthorized {
		t.Errorf("GET /protection.json without the token = %d, want 401", status)
	}
	if status, _, _ := h.operatorCall(http.MethodPost, "/protection.json", "basic "+operatorToken, ""); status != http.StatusMethodNotAllowed {
		t.Errorf("POST /protection.json = %d, want 405", status)
	}
	r, raw := h.protectionJSON()
	if got := keysOf(raw); !slices.Equal(got, []string{"sections", "summary"}) {
		t.Errorf("keys = %q", got)
	}
	if got := keysOf(raw["summary"].(map[string]any)); !slices.Equal(got, []string{"active", "needs_evidence", "observing"}) {
		t.Errorf("summary keys = %q", got)
	}
	sections := raw["sections"].([]any)
	var sectionIDs []string
	for _, s := range sections {
		sm := s.(map[string]any)
		sectionIDs = append(sectionIDs, sm["id"].(string))
		if got := keysOf(sm); !slices.Equal(got, []string{"id", "protections", "title"}) {
			t.Errorf("section keys = %q", got)
		}
		for _, p := range sm["protections"].([]any) {
			pm := p.(map[string]any)
			for _, k := range []string{"id", "name", "question", "intent", "evidence", "reason", "last_evaluated", "can_page", "improves_with"} {
				if _, ok := pm[k]; !ok {
					t.Errorf("protection %v lacks %q", pm["id"], k)
				}
			}
			if _, ok := pm["improves_with"].([]any); !ok {
				t.Errorf("protection %v: improves_with = %v, want a list", pm["id"], pm["improves_with"])
			}
		}
	}
	if want := []string{"sign_in", "access", "data", "evidence_health", "approved_work", "response", "watches"}; !slices.Equal(sectionIDs, want) {
		t.Errorf("sections = %q, want %q", sectionIDs, want)
	}

	// The harness has a collector and a fixed baseline, but no feed, no
	// scheduler check and no watch yet.
	requireState(t, "harness", findProtection(t, r, "approved_jobs"), IntentPage, EvidenceUnknown,
		"does not know whether a scheduler is connected")
	requireState(t, "harness", findProtection(t, r, "new_operation"), IntentPage, EvidenceUnavailable, noFeed)
	requireState(t, "harness", findProtection(t, r, "credential_surge"), IntentPage, EvidenceUnknown, noEventsYet)
	requireState(t, "harness", findProtection(t, r, "caller_identity"), IntentOff, EvidenceUnavailable)
	if n := len(r.Sections[len(r.Sections)-1].Protections); n != 0 {
		t.Errorf("watches = %d, want none", n)
	}
	if p := findProtection(t, r, "approved_jobs"); p.Route != "primary" || p.LastEvaluated != nil {
		t.Errorf("approved jobs = %+v, want route primary and no evaluation yet", p)
	}
}

// Without a scheduler, the evidence service answers that no job source is
// connected, and the approved-work row turns unavailable with the text
// that says how to connect one. With signed receipts and complete
// coverage it is sufficient.
func TestProtectionApprovedJobsFromChecks(t *testing.T) {
	h := noJobSourceHarness(t, func(t *testing.T) *harness { return heldHarness(t, false) })
	h.investigator.setRespond(answer(modelAnswer("needs_human", noJobSourceReport(t))))
	h.dispatch()
	r, _ := h.protectionJSON()
	p := findProtection(t, r, "approved_jobs")
	requireState(t, "no scheduler", p, IntentPage, EvidenceUnavailable)
	if p.Reason != noJobHistory || p.LastEvaluated == nil || !p.LastEvaluated.Equal(complete) {
		t.Errorf("approved jobs = %+v, want the no-job-history text, evaluated at detection", p)
	}
	requireState(t, "no scheduler", findProtection(t, r, "worker_access"), IntentPage, EvidenceUnavailable, "No job history")

	h = heldHarness(t, true)
	h.dispatch()
	r, _ = h.protectionJSON()
	requireState(t, "receipts", findProtection(t, r, "approved_jobs"), IntentPage, EvidenceSufficient, "on NW-42")
}

// shapeTrace is the demo trace with a compare_response_shape call whose
// row is E20.
func shapeTrace() []map[string]any {
	trace := demoTrace()
	last := trace[len(trace)-1]
	call := map[string]any{"at": collectedAt.Add(8 * time.Second), "kind": "tool", "name": report.ToolCompareResponseShape,
		"status": "ok", "evidence_id": "E20", "detail": ""}
	return append(trace[:len(trace)-1:len(trace)-1], call, last)
}

// The response-shape row reads the newest check's evidence row: here 3 of
// its responses carry no row count, so it is degraded. A reload reads the
// evidence service no more often than the case page does.
func TestProtectionReadsTheLastShapeCheck(t *testing.T) {
	h := heldHarness(t, false)
	shape := shapeAnswer(evenly(0, 59, 12), 500, 0)
	current := shape["current"].(map[string]any)
	current["groups"] = append(current["groups"].([]any), map[string]any{"kind": "unknown", "rows": nil, "responses": 3,
		"first_at": sigStart, "last_at": sigEnd, "per_second": [][2]int{{30, 3}}})
	current["responses"] = current["responses"].(int) + 3
	h.evidence.setRows(append(demoRows(false), row(20, report.ToolCompareResponseShape, "ok", "partial",
		windowRequest(minute, signalEnd), shape, map[string]any{})))
	result := modelAnswer("reported", attackReport())
	result["trace"] = shapeTrace()
	h.investigator.setRespond(answer(result))
	h.dispatch()

	reads := h.countEvidenceReads()
	r, _ := h.protectionJSON()
	p := findProtection(t, r, "second_pattern")
	requireState(t, "partial", p, IntentObserve, EvidenceDegraded, "3 of 527 responses in the last check, on NW-42, carried no row count.")
	if p.LastEvaluated == nil || p.StillWorks == "" {
		t.Errorf("second pattern = %+v, want its last check time and what still works", p)
	}
	h.protectionJSON()
	if n := reads.Load(); n != 1 {
		t.Errorf("two reloads read the evidence %d times, want once", n)
	}
}

// A watch row observes until the watch is tested and enabled, and then
// pages through the route of its accepted test page.
func TestProtectionWatchBeforeAndAfterEnable(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)
	r, _ := h.protectionJSON()
	p := findProtection(t, r, "watch_W-1")
	requireState(t, "added", p, IntentObserve, EvidenceLearning)
	if p.CanPage || strings.Contains(p.Question, vendorKey) {
		t.Errorf("added watch = %+v, want no page and no credential", p)
	}
	h.testAndEnable()
	r, _ = h.protectionJSON()
	p = findProtection(t, r, "watch_W-1")
	if p.Intent != IntentPage || !p.CanPage || p.Route == "" {
		t.Errorf("enabled watch = %+v, want it to page through its approved route", p)
	}
	if ci := findProtection(t, r, "caller_identity"); ci.Intent != IntentPage {
		t.Errorf("caller identity = %+v, want it to page with an enabled watch", ci)
	}
}

var (
	protectionRowPattern = regexp.MustCompile(`<details id="protection-[^"]+" class="prot[^"]*" data-protection-id="([^"]+)" ` +
		`data-intent="([a-z]+)" data-evidence="([a-z]+)"[^>]*>`)
	protectionSummaryPattern = regexp.MustCompile(`<p id="protection-summary" class="prot-summary" data-active="(\d+)" ` +
		`data-observing="(\d+)" data-needs-evidence="(\d+)">(.*?)</p>`)
	tagPattern = regexp.MustCompile(`<[^>]+>`)
)

// The page sits in the sidebar between Cases and Coverage, behind the
// same session as the other pages. Its hooks carry the same states as
// the JSON, and its summary line uses hyphens.
func TestProtectionPage(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(), http.StatusCreated)

	if resp, _ := h.pageCall(http.MethodGet, "/protection", navigate(), nil); resp.StatusCode != http.StatusSeeOther ||
		resp.Header.Get("Location") != "/sign-in?next=%2Fprotection" {
		t.Errorf("GET /protection without a session = %d %s, want the sign-in page", resp.StatusCode, resp.Header.Get("Location"))
	}
	_, cookie := h.signIn("/protection")
	status, page := h.sessionPage("/protection", cookie)
	if status != http.StatusOK {
		t.Fatalf("GET /protection = %d\n%s", status, page)
	}
	casesAt, protection, coverage := strings.Index(page, `id="nav-cases"`), strings.Index(page, `id="nav-protection"`),
		strings.Index(page, `id="nav-coverage"`)
	if casesAt < 0 || protection < casesAt || coverage < protection {
		t.Errorf("sidebar order: cases %d, protection %d, coverage %d; want Protection between Cases and Coverage", casesAt,
			protection, coverage)
	}
	for _, want := range []string{`<a id="nav-protection" href="/protection" aria-current="page">`,
		`<span aria-current="page">Protection</span>`, "<title>Protection - Nightwatch</title>", "<h1>Protection</h1>"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(page, "\u00b7") {
		t.Error("the page holds a middle dot")
	}

	r, _ := h.protectionJSON()
	m := protectionSummaryPattern.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no summary hook:\n%s", page)
	}
	if m[1] != strconv.Itoa(r.Summary.Active) || m[2] != strconv.Itoa(r.Summary.Observing) ||
		m[3] != strconv.Itoa(r.Summary.NeedsEvidence) {
		t.Errorf("summary hook %q, want %+v", m[1:4], r.Summary)
	}
	text := strings.Join(strings.Fields(tagPattern.ReplaceAllString(m[4], "")), " ")
	need := "need"
	if r.Summary.NeedsEvidence == 1 {
		need = "needs"
	}
	if want := strconv.Itoa(r.Summary.Active) + " active - " + strconv.Itoa(r.Summary.Observing) + " observing - " +
		strconv.Itoa(r.Summary.NeedsEvidence) + " " + need + " evidence"; text != want {
		t.Errorf("summary line %q, want %q", text, want)
	}

	rows := map[string][2]string{}
	for _, m := range protectionRowPattern.FindAllStringSubmatch(page, -1) {
		rows[m[1]] = [2]string{m[2], m[3]}
	}
	n := 0
	for _, s := range r.Sections {
		for _, p := range s.Protections {
			n++
			if got := rows[p.ID]; got != [2]string{p.Intent, p.Evidence} {
				t.Errorf("row %s hooks %q, want %s and %s", p.ID, got, p.Intent, p.Evidence)
			}
			if !strings.Contains(page, ">"+html.EscapeString(p.Question)+"<") {
				t.Errorf("row %s lacks its question %q", p.ID, p.Question)
			}
		}
	}
	if len(rows) != n || rows["approved_jobs"] == ([2]string{}) || rows["watch_W-1"] == ([2]string{}) {
		t.Errorf("page rows %v, want the %d rows of the JSON", rows, n)
	}
	for _, want := range []string{"Evidence it uses", "Can page", "Yes, through route primary.", "Improves with",
		"<span class=\"visually-hidden\">Intent: </span>Page", "<span class=\"visually-hidden\">Evidence: </span>Unknown"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
}
