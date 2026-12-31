package detector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

var watchIDPath = regexp.MustCompile(`^W-([1-9][0-9]{0,17})$`)

// watchID parses a watch ID such as W-3 from the path.
func watchID(r *http.Request) (int64, bool) {
	m := watchIDPath.FindStringSubmatch(r.PathValue("id"))
	if m == nil {
		return 0, false
	}
	id, err := strconv.ParseInt(m[1], 10, 64)
	return id, err == nil
}

// Watch statuses. A disconnected watch keeps its last mode in the store,
// but operators see it as disconnected.
const (
	WatchStatusObserveOnly  = string(cases.WatchObserveOnly)
	WatchStatusEnabled      = string(cases.WatchEnabled)
	WatchStatusPaused       = string(cases.WatchPaused)
	WatchStatusDisconnected = "disconnected"
)

func watchStatus(w cases.Watch) string {
	if !w.Connected() {
		return WatchStatusDisconnected
	}
	return string(w.Mode)
}

// WatchView is one watch as operators see it.
type WatchView struct {
	WatchID string `json:"watch_id"`
	// Name is the operator's name for the watch, or "". Question is what
	// the investigator answers when the watch opens a case, or "" for a
	// watch without an investigation, and QuestionBy who last set the
	// watch's words. Notify is the notifier route of a test page when the
	// operator names none, or "" for the primary route.
	Name       string `json:"name,omitempty"`
	Question   string `json:"question,omitempty"`
	QuestionBy string `json:"question_by,omitempty"`
	Notify     string `json:"notify,omitempty"`
	// Status is observe_only, enabled, paused or disconnected.
	Status        string `json:"status"`
	Source        string `json:"source"`
	Service       string `json:"service"`
	Environment   string `json:"environment"`
	Operation     string `json:"operation"`
	CredentialRef string `json:"credential_ref"`
	RouteOnly     bool   `json:"route_only"`
	Outcome       string `json:"outcome"`
	// Count is how many matches within Within open a case. Both are missing
	// for a watch that one match opens a case of.
	Count          *int               `json:"count,omitempty"`
	Within         requestset.Minutes `json:"within,omitzero"`
	MappingVersion int                `json:"mapping_version"`
	AddedBy        string             `json:"added_by"`
	AddedAt        time.Time          `json:"added_at"`
	TestPage       int64              `json:"test_page_id,omitempty"`
	EnabledBy      string             `json:"enabled_by,omitempty"`
	EnabledAt      *time.Time         `json:"enabled_at,omitempty"`
	// TestPageRoute is the notifier route that the receipt of the latest
	// test page named, or "" before a receipt. An enabling with that test
	// page approves this route.
	TestPageRoute string `json:"test_page_route,omitempty"`
	// EnabledTestPage is the accepted test page that allowed enabling.
	EnabledTestPage int64 `json:"enabled_test_page_id,omitempty"`
	// LastInScopeAt is the completion time of the latest observation from
	// the watch's app and environment, of any operation. It is null while
	// none has arrived since the watch was added.
	LastInScopeAt  *time.Time    `json:"last_in_scope_at"`
	DisconnectedBy string        `json:"disconnected_by,omitempty"`
	DisconnectedAt *time.Time    `json:"disconnected_at,omitempty"`
	OpenCase       *WatchCaseRef `json:"open_case"`
	// Conflicts counts the observations since the watch started, in its
	// app and environment, whose key another delivery used with different
	// values, when either copy has the watched operation. They never match.
	Conflicts int `json:"conflicts"`
	// ApprovedRoute is the notifier route of the test page that allowed the
	// latest enabling, and RecipientVersion the private version of that
	// route's recipients. The notifier sends the watch's pages only to
	// them. Neither names a recipient.
	ApprovedRoute    string `json:"approved_route,omitempty"`
	RecipientVersion string `json:"recipient_version,omitempty"`
	// CaseFileVersion is the private version of the Resend recipients that
	// the watch's case-file approval covers. Without it, the case files of
	// the watch's cases stay private.
	CaseFileVersion string `json:"case_file_version,omitempty"`
	// DeliveryWarning says why the watch does not page or the outbox holds
	// its pages or case files, and the next step. It is null while nothing
	// waits.
	DeliveryWarning *DeliveryWarning `json:"delivery_warning"`
}

// DeliveryWarning says why a watch does not page or the outbox holds pages
// or case files, and what the operator does next.
type DeliveryWarning struct {
	// Code is recipients_changed, route_not_configured,
	// no_recipient_version, case_files_unapproved, case_files_refused or
	// held_backlog.
	Code string `json:"code"`
	Text string `json:"text"`
	// HeldPages, HeldCaseFiles and HeldNotices count the pages, case files
	// and evidence notices that wait, private, for an operator. An evidence
	// notice names the operation and counts of requests without caller
	// identity.
	HeldPages     int `json:"held_pages"`
	HeldCaseFiles int `json:"held_case_files"`
	HeldNotices   int `json:"held_notices"`
	// PageRelease, CaseFileRelease and NoticeRelease say where a release
	// sends the held pages, case files and evidence notices. Each is null
	// while none of its kind waits or no current approval covers them, so a
	// release leaves them held. Evidence notices go under the page approval.
	PageRelease     *ReleaseTarget `json:"page_release"`
	CaseFileRelease *ReleaseTarget `json:"case_file_release"`
	NoticeRelease   *ReleaseTarget `json:"notice_release"`
}

// ReleaseTarget is where a release sends held deliveries of one kind: the
// notifier route, and the test page whose receipt approved its recipients.
type ReleaseTarget struct {
	Route    string `json:"route"`
	TestPage int64  `json:"test_page_id"`
}

// heldCounts counts what of a watch waits, private, for an operator.
type heldCounts struct{ pages, caseFiles, notices int }

// releaseTargets returns where a release sends w's held pages, case files
// and evidence notices, or nil for each kind that none waits of or that a
// release leaves held.
func releaseTargets(w cases.Watch, held heldCounts) (pages, caseFiles, notices *ReleaseTarget) {
	if route := w.PageReleaseRoute(); route != "" {
		if held.pages > 0 {
			pages = &ReleaseTarget{Route: route, TestPage: w.EnabledTestPageID}
		}
		if held.notices > 0 {
			notices = &ReleaseTarget{Route: route, TestPage: w.EnabledTestPageID}
		}
	}
	if route := w.CaseFileReleaseRoute(); route != "" && held.caseFiles > 0 {
		caseFiles = &ReleaseTarget{Route: route, TestPage: w.FilesTestPageID}
	}
	return pages, caseFiles, notices
}

var warningReasons = map[string]string{
	cases.WarningRecipientsChanged: "The recipients of route %s changed after the accepted test page, " +
		"so the notifier refuses the pages of this watch.",
	cases.WarningRouteNotConfigured: "Route %s is no longer in the notifier config, so the notifier refuses the pages of this watch.",
	cases.WarningNoRecipientVersion: "The watch was enabled before the detector recorded which recipients a test page reached, " +
		"so it does not page.",
	cases.WarningCaseFilesUnapproved: "No email test page approved the recipients of this watch's case files, " +
		"so they stay private.",
	cases.WarningCaseFilesRefused: "The Resend recipients changed after the case-file test page, so the case files " +
		"of this watch stay private.",
	cases.WarningHeldBacklog: "Pages, case files and evidence notices that the detector queued before the watch's current approval " +
		"stay private.",
}

// deliveryWarning returns the fixed warning of w's code with what is held,
// or nil for "".
func deliveryWarning(w cases.Watch, code string, held heldCounts) *DeliveryWarning {
	if code == "" {
		return nil
	}
	reason, ok := warningReasons[code]
	if !ok {
		reason = "The notifier refuses the pages of this watch: " + code + "."
	} else if strings.Contains(reason, "%s") {
		reason = fmt.Sprintf(reason, w.ApprovedRoute)
	}
	id := w.WatchID()
	if code == cases.WarningCaseFilesRefused && w.FilesRefused == cases.WarningRouteNotConfigured {
		reason = "The notifier config has no resend section, so the case files of this watch stay private."
	}
	var next string
	switch code {
	case cases.WarningCaseFilesUnapproved, cases.WarningCaseFilesRefused:
		if w.FilesRefused == cases.WarningRouteNotConfigured {
			next = "Add the resend section to the notifier config first. "
		}
		next += fmt.Sprintf("To send case files by email, run nightwatch watch test %s -route resend, "+
			"then nightwatch watch case-files %s.", id, id)
	case cases.WarningHeldBacklog:
		next = fmt.Sprintf("To send them to the current recipients, run nightwatch watch release %s.", id)
	default:
		next = fmt.Sprintf("Send a new test page with nightwatch watch test %s, then enable the watch again with "+
			"nightwatch watch enable %s.", id, id)
		if held.pages+held.caseFiles+held.notices > 0 {
			next += " Enabling asks whether the waiting ones go to the new recipients too."
		}
	}
	if !w.Connected() {
		next = "The watch is disconnected, so the detector cancels what waits."
	}
	waiting := heldText(held)
	if code == cases.WarningHeldBacklog {
		reason, waiting = waiting, reason
	}
	dw := &DeliveryWarning{Code: code, HeldPages: held.pages, HeldCaseFiles: held.caseFiles, HeldNotices: held.notices,
		Text: reason + " " + waiting + " " + next}
	if w.Connected() {
		dw.PageRelease, dw.CaseFileRelease, dw.NoticeRelease = releaseTargets(w, held)
	}
	return dw
}

// heldText says what waits in the outbox.
func heldText(held heldCounts) string {
	var parts []string
	if held.pages > 0 {
		parts = append(parts, countText(held.pages, "page", "pages"))
	}
	if held.caseFiles > 0 {
		parts = append(parts, countText(held.caseFiles, "case file", "case files"))
	}
	if held.notices > 0 {
		parts = append(parts, countText(held.notices, "evidence notice", "evidence notices"))
	}
	switch {
	case len(parts) == 0:
		return "New pages of this watch wait in the outbox."
	case held.pages+held.caseFiles+held.notices == 1:
		return parts[0] + " waits in the outbox."
	case len(parts) == 3:
		return parts[0] + ", " + parts[1] + " and " + parts[2] + " wait in the outbox."
	}
	return strings.Join(parts, " and ") + " wait in the outbox."
}

func countText(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return thousands(n) + " " + many
}

// WatchCaseRef is one case of a watch. Matches leaves out the matches that
// later conflicted, which Conflicted counts.
type WatchCaseRef struct {
	CaseID     string `json:"case_id"`
	State      string `json:"state"`
	Matches    int    `json:"matches"`
	Conflicted int    `json:"later_conflicted"`
}

func watchCaseRef(c cases.WatchCase) WatchCaseRef {
	return WatchCaseRef{CaseID: c.CaseID(), State: string(c.State), Matches: c.Matches, Conflicted: c.Conflicted}
}

func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func watchView(w cases.Watch) WatchView {
	v := WatchView{
		WatchID:          w.WatchID(),
		Name:             w.Words.Name,
		Question:         w.Words.Question,
		Notify:           w.Words.Route,
		Status:           watchStatus(w),
		Source:           w.Rule.Source,
		Service:          w.Rule.Service,
		Environment:      w.Rule.Environment,
		Operation:        w.Rule.Operation,
		CredentialRef:    w.Rule.CredentialRef,
		RouteOnly:        w.Rule.RouteOnly(),
		MappingVersion:   w.MappingVersion,
		AddedBy:          w.CreatedBy,
		AddedAt:          w.CreatedAt,
		TestPage:         w.TestPageID,
		TestPageRoute:    w.TestPageRoute,
		EnabledBy:        w.EnabledBy,
		EnabledAt:        optionalTime(w.EnabledAt),
		EnabledTestPage:  w.EnabledTestPageID,
		LastInScopeAt:    optionalTime(w.LastInScopeAt),
		DisconnectedBy:   w.DisconnectedBy,
		DisconnectedAt:   optionalTime(w.DisconnectedAt),
		Conflicts:        w.Conflicts,
		ApprovedRoute:    w.ApprovedRoute,
		RecipientVersion: w.ApprovedVersion,
		CaseFileVersion:  w.FilesVersion,
		DeliveryWarning:  deliveryWarning(w, w.DeliveryWarning(), heldCounts{w.HeldPages, w.HeldCaseFiles, w.HeldNotices}),
	}
	v.Outcome, v.Count, v.Within = w.Rule.Fields()
	if v.Question != "" {
		v.QuestionBy = w.Words.UpdatedBy
	}
	if c := w.OpenCase; c != nil {
		ref := watchCaseRef(*c)
		v.OpenCase = &ref
	}
	return v
}

// RuleView is one of the detector's fixed alert rules, which are always on.
type RuleView struct {
	Signal string `json:"signal"`
	// Paging says when the rule pages.
	Paging string `json:"paging"`
	// When says what makes the rule fire.
	When string `json:"when"`
}

// WatchList is the answer of GET /v1/watches.
type WatchList struct {
	Watches []WatchView `json:"watches"`
	// Rules are the other alert rules that are on.
	Rules []RuleView `json:"rules"`
	// EvaluatedThrough is the ID of the last observation that the watch
	// evaluation read, and LatestObservation the ID of the latest stored
	// one. A gap between them is a backlog.
	EvaluatedThrough  int64 `json:"evaluated_through"`
	LatestObservation int64 `json:"latest_observation"`
}

// fixedRules describes the two fixed rules with this config's baselines.
func (w *Detector) fixedRules() []RuleView {
	n := len(w.baselines)
	credentials := fmt.Sprintf("%d credentials", n)
	if n == 1 {
		credentials = "1 credential"
	}
	return []RuleView{
		{
			Signal: string(detect.ReadSurge),
			Paging: "pages at once",
			When: fmt.Sprintf("%d or more successful reads by one credential in a minute; for the %s with a baseline, also %d times the baseline",
				detect.SurgeMinReads, credentials, detect.SurgeMultiplier),
		},
		{
			Signal: string(detect.UnusualActivity),
			Paging: "pages when the triage needs a person",
			When:   fmt.Sprintf("a read from a region outside the baseline, for the %s with a baseline", credentials),
		},
	}
}

func (w *Detector) handleListWatches(rw http.ResponseWriter, r *http.Request) {
	list, err := w.store.Watches(r.Context())
	if err != nil {
		w.log.Error("read watches", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "watches could not be read")
		return
	}
	p, err := w.store.WatchProgress(r.Context())
	if err != nil {
		w.log.Error("read the watch cursor", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "watches could not be read")
		return
	}
	out := WatchList{Watches: []WatchView{}, Rules: w.fixedRules(), EvaluatedThrough: p.Cursor, LatestObservation: p.Latest}
	for _, wa := range list {
		out.Watches = append(out.Watches, watchView(wa))
	}
	writeJSON(rw, http.StatusOK, out)
}

// AddWatchRequest is the body of POST /v1/watches and POST
// /v1/watches/preview: the rule from a saved watch file and the operator
// who adds it. Source, Service and Environment are the app and environment
// as the live feed names them in the observations, not the import label of
// an offline investigation.
type AddWatchRequest struct {
	Actor       string `json:"actor"`
	Source      string `json:"source"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	Operation   string `json:"operation"`
	// CredentialRef is empty for a route-only rule. RouteOnly must say so,
	// so a lost credential never widens a rule unnoticed.
	CredentialRef string `json:"credential_ref"`
	RouteOnly     bool   `json:"route_only"`
	// Outcome is success, denied, client_error, server_error or any, and
	// success when it is missing. Count is how many matches within Within,
	// such as 10m, open a case. A count of 1 needs no Within.
	Outcome        string             `json:"outcome,omitempty"`
	Count          *int               `json:"count,omitempty"`
	Within         requestset.Minutes `json:"within,omitzero"`
	MappingVersion int                `json:"mapping_version"`
	// Name, Question and Notify are the operator's words for the watch, and
	// each may be empty. Question goes to the model provider when the watch
	// opens a case. Notify names the notifier route of a test page.
	Name     string `json:"name,omitempty"`
	Question string `json:"question,omitempty"`
	Notify   string `json:"notify,omitempty"`
}

func (req AddWatchRequest) words() cases.WatchWords {
	return cases.WatchWords{Name: req.Name, Question: req.Question, Route: req.Notify}
}

// Problem returns why the rule is invalid, or "". A live watch names its
// environment, so a staging event never matches a production watch.
func (req AddWatchRequest) Problem() string {
	switch {
	case !observe.ValidRef(req.Source):
		return "source must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'"
	case !observe.ValidRef(req.Service):
		return "service must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'"
	case !observe.ValidRef(req.Environment):
		return "environment must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_', such as production"
	case !observe.ValidOperation(req.Operation):
		return "operation must be an upper-case method, one space and a route template, such as \"GET /items/:id\""
	case req.CredentialRef != "" && !observe.ValidRef(req.CredentialRef):
		return "credential_ref must be empty or 1 to 128 letters, digits, '.', ':', '/', '-' or '_'"
	case req.RouteOnly != (req.CredentialRef == ""):
		return "route_only must be true exactly when credential_ref is empty"
	case req.MappingVersion < 1:
		return "mapping_version must be 1 or more"
	case req.Notify != "" && !notify.ValidRoute(req.Notify):
		return "notify must be empty for the primary route, resend, slack or the name of a channel"
	}
	if err := cases.CheckWatchName(req.Name); err != nil {
		return err.Error()
	}
	if req.Question != "" {
		if err := requestset.CheckQuestion(req.Question); err != nil {
			return err.Error()
		}
	}
	return ""
}

// readAddWatch reads and checks the rule of an add or a preview. It
// answers the request itself and returns false when the rule is invalid.
func readAddWatch(rw http.ResponseWriter, r *http.Request) (detect.Watch, AddWatchRequest, bool) {
	var req AddWatchRequest
	if !readBody(rw, r, &req, "the body must be a JSON object with the fields of a watch rule") {
		return detect.Watch{}, req, false
	}
	var ok bool
	if req.Actor, ok = checkActor(rw, req.Actor); !ok {
		return detect.Watch{}, req, false
	}
	if msg := req.Problem(); msg != "" {
		writeError(rw, http.StatusUnprocessableEntity, msg)
		return detect.Watch{}, req, false
	}
	trigger, err := requestset.NewTrigger(req.Outcome, req.Count, req.Within)
	if err != nil {
		writeError(rw, http.StatusUnprocessableEntity, err.Error())
		return detect.Watch{}, req, false
	}
	return detect.Watch{Source: req.Source, Service: req.Service, Environment: req.Environment,
		Operation: req.Operation, CredentialRef: req.CredentialRef, Trigger: trigger}, req, true
}

// WatchPreviewResponse answers POST /v1/watches/preview: what the rule
// meets in the store. The preview stores nothing.
type WatchPreviewResponse struct {
	// Existing is the connected watch that matches the same requests.
	// ExistingCounts names the requests that it counts when its rule is not
	// the same one.
	Existing       string `json:"existing,omitempty"`
	ExistingCounts string `json:"existing_counts,omitempty"`
	// Scopes are the apps and environments that the feeds delivered, most
	// observations first, at most 20.
	Scopes []ScopeView `json:"scopes"`
	// InScope counts the stored observations of the rule's app and
	// environment. The watch starts after all of them.
	InScope int `json:"in_scope"`
	// WatchedSeen counts the stored observations of the watched operation
	// in scope, from any caller and with any outcome. None of them match.
	WatchedSeen int `json:"watched_seen"`
	// Excluded are the other operations in scope, most observations first,
	// at most 20. ExcludedTotal counts them all.
	Excluded      []OperationView `json:"excluded_operations"`
	ExcludedTotal int             `json:"excluded_total"`
	// Past are the stored observations that the rule would have matched.
	Past PastMatchesView `json:"past_matches"`
	// CallerWarning says that most requests without success that the rule
	// counts name no caller, so a watch for one credential misses them. It is
	// missing when most of them do.
	CallerWarning string `json:"caller_warning,omitempty"`
	// DailyLimit is how many investigations one watch may start in one UTC
	// day, or 0 when the detector runs in rules-only mode and starts none.
	DailyLimit int `json:"daily_investigations"`
	// DailyLimitAll is the same limit for all watches together.
	DailyLimitAll int `json:"daily_investigations_all"`
}

// PastMatchesView counts the matches of a rule before the watch exists,
// and the UTC days that hold one. Both times are null without a match.
// Reached is how often the matches reached a count of more than 1, when each
// one counts once.
type PastMatchesView struct {
	Matches int        `json:"matches"`
	Days    int        `json:"days"`
	Reached int        `json:"reached,omitempty"`
	FirstAt *time.Time `json:"first_at"`
	LastAt  *time.Time `json:"last_at"`
}

// ScopeView is one app and environment with its stored observations.
type ScopeView struct {
	Source       string `json:"source"`
	Service      string `json:"service"`
	Environment  string `json:"environment"`
	Observations int    `json:"observations"`
}

// OperationView is one operation with its stored observations.
type OperationView struct {
	Operation    string `json:"operation"`
	Observations int    `json:"observations"`
}

func (w *Detector) handlePreviewWatch(rw http.ResponseWriter, r *http.Request) {
	rule, _, ok := readAddWatch(rw, r)
	if !ok || !w.checkWatchRoute(rw, rule) {
		return
	}
	p, err := w.store.PreviewWatch(r.Context(), rule)
	if err != nil {
		w.log.Error("preview watch", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the preview could not be read")
		return
	}
	out := WatchPreviewResponse{Scopes: []ScopeView{}, InScope: p.InScope, WatchedSeen: p.WatchedSeen,
		Excluded: []OperationView{}, ExcludedTotal: p.ExcludedTotal,
		Past: PastMatchesView{Matches: p.Past.Matches, Days: p.Past.Days, Reached: p.Past.Reached, FirstAt: optionalTime(p.Past.First), LastAt: optionalTime(p.Past.Last)}}
	if !w.rulesOnly {
		out.DailyLimit, out.DailyLimitAll = cases.MaxWatchInvestigations, cases.MaxDailyInvestigations
	}
	if e := p.Existing; e != nil {
		out.Existing, out.ExistingCounts = cases.WatchID(e.ID), e.Counts
	}
	if 2*p.Unnamed > p.Failed {
		out.CallerWarning = fmt.Sprintf("So far, %s of %s that this rule counts and that did not succeed name no caller, and this watch "+
			"matches only requests that name its credential. To count them too, set route_only to true and leave credential_ref out.",
			thousands(p.Unnamed), countText(p.Failed, "request", "requests"))
	}
	for _, c := range p.Scopes {
		out.Scopes = append(out.Scopes, ScopeView{Source: c.Source, Service: c.Service, Environment: c.Environment, Observations: c.Observations})
	}
	for _, c := range p.Excluded {
		out.Excluded = append(out.Excluded, OperationView{Operation: c.Operation, Observations: c.Observations})
	}
	writeJSON(rw, http.StatusOK, out)
}

func (w *Detector) handleAddWatch(rw http.ResponseWriter, r *http.Request) {
	rule, req, ok := readAddWatch(rw, r)
	if !ok || !w.checkWatchRoute(rw, rule) {
		return
	}
	actor := req.Actor
	wa, err := w.store.AddWatchWithWords(r.Context(), rule, req.MappingVersion, req.words(), actor, w.clock.Now())
	if !w.watchError(rw, 0, err) {
		return
	}
	w.log.Info("watch added", "watch_id", wa.WatchID(), "mode", wa.Mode, "route_only", rule.RouteOnly(), "actor", actor)
	writeJSON(rw, http.StatusCreated, watchView(wa))
}

// checkWatchRoute refuses a rule on a route that the paired feed of its
// app and environment did not approve: the feed never stores a completion
// that could match it. It answers the request itself and returns false
// then.
func (w *Detector) checkWatchRoute(rw http.ResponseWriter, rule detect.Watch) bool {
	_, route, _ := strings.Cut(rule.Operation, " ")
	for _, f := range w.feeds {
		if f.FlyApp != rule.Source || f.Environment != rule.Environment {
			continue
		}
		bound, err := observe.Bind(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
		if err != nil || !slices.Contains(bound.AllowedRoutes, route) {
			writeError(rw, http.StatusUnprocessableEntity, fmt.Sprintf("the feed %s did not approve the route %s, so no completion can match "+
				"this watch; approve the route with nightwatch pair-feed first", f.Name, route))
			return false
		}
	}
	return true
}

// watchActionRequest is the body of a watch action. Mode is for a mode
// change. Route is for a test page: "" for the primary route, or the name
// of a notifier route. Release is for an enabling or a case-file approval:
// true sends what the new approval covers of the held pages, case files and
// evidence notices on under it, and false keeps them private. Pages,
// CaseFiles and Notices are for a release and name the kinds that it sends.
// Question is for a change of the watch's question, and "" removes it.
type watchActionRequest struct {
	Actor     string `json:"actor"`
	Mode      string `json:"mode"`
	Route     string `json:"route"`
	Release   bool   `json:"release"`
	Pages     bool   `json:"pages"`
	CaseFiles bool   `json:"case_files"`
	Notices   bool   `json:"notices"`
	Question  string `json:"question,omitempty"`
}

// readWatchAction reads the watch ID from the path and the optional body.
func readWatchAction(rw http.ResponseWriter, r *http.Request) (int64, watchActionRequest, bool) {
	id, ok := watchID(r)
	if !ok {
		writeError(rw, http.StatusNotFound, "no such watch")
		return 0, watchActionRequest{}, false
	}
	var req watchActionRequest
	if !readBody(rw, r, &req, "the body must be a JSON object with actor and, for a mode change, mode") {
		return 0, watchActionRequest{}, false
	}
	if req.Actor, ok = checkActor(rw, req.Actor); !ok {
		return 0, watchActionRequest{}, false
	}
	return id, req, true
}

// WatchTestPageResponse answers POST /v1/watches/{id}/test-page. The test
// page goes through the outbox like any test page, so GET
// /v1/test-page/{delivery_id} reads its receipt.
type WatchTestPageResponse struct {
	WatchID string `json:"watch_id"`
	TestPageResponse
}

func (w *Detector) handleWatchTestPage(rw http.ResponseWriter, r *http.Request) {
	id, req, ok := readWatchAction(rw, r)
	if !ok {
		return
	}
	// The notifier decides whether the route exists. When it does not, the
	// test page fails at its first attempt.
	if req.Route != "" && !notify.ValidRoute(req.Route) {
		writeError(rw, http.StatusUnprocessableEntity, "route must be empty for the primary route, resend, slack or the name of a channel")
		return
	}
	wa, d, err := w.store.QueueWatchTestPage(r.Context(), id, req.Route, req.Actor, w.clock.Now())
	if !w.watchError(rw, id, err) {
		return
	}
	w.log.Info("watch test page queued", "watch_id", wa.WatchID(), "delivery_id", d.ID, "status", d.Status)
	writeJSON(rw, http.StatusAccepted, WatchTestPageResponse{WatchID: wa.WatchID(), TestPageResponse: testPageResponse(d)})
}

// handleWatchQuestion sets, replaces or removes the question of a watch.
func (w *Detector) handleWatchQuestion(rw http.ResponseWriter, r *http.Request) {
	id, req, ok := readWatchAction(rw, r)
	if !ok {
		return
	}
	if req.Question != "" {
		if err := requestset.CheckQuestion(req.Question); err != nil {
			writeError(rw, http.StatusUnprocessableEntity, err.Error())
			return
		}
	}
	wa, err := w.store.SetWatchQuestion(r.Context(), id, req.Question, req.Actor, w.clock.Now())
	if !w.watchError(rw, id, err) {
		return
	}
	w.log.Info("watch question set", "watch_id", wa.WatchID(), "asks", wa.Words.Question != "", "actor", req.Actor)
	writeJSON(rw, http.StatusOK, watchView(wa))
}

// WatchReceipt answers a mode change or a disconnect: the watch after the
// action, what it had before and the data that stays.
type WatchReceipt struct {
	Watch        WatchView `json:"watch"`
	PreviousMode string    `json:"previous_mode"`
	// Changed is false when the watch was already in the asked state.
	Changed bool      `json:"changed"`
	By      string    `json:"by"`
	At      time.Time `json:"at"`
	// Cases are the watch's cases, oldest first. They stay.
	Cases []WatchCaseRef `json:"cases"`
	// PendingPages counts the watch's pages that wait in the outbox. They
	// still go out, unless the watch has a delivery warning.
	PendingPages int `json:"pending_pages"`
	// LateMatches counts the matches stored before the action that the
	// evaluation had not read yet. The action recorded them first, in the
	// mode the watch had.
	LateMatches int `json:"late_matches"`
	// TestPage is the accepted test page that allowed enabling or approved
	// case files.
	TestPage *TestPageResponse `json:"test_page,omitempty"`
	// Released counts the held pages, case files and evidence notices that
	// this action sent on under the current approvals.
	Released int `json:"released"`
	// Cancelled counts the held pages and case files that a disconnect
	// cancelled, because no approval can release them any more.
	Cancelled int `json:"cancelled"`
	// Recovery is set when an enabling ends a time without paging.
	Recovery *RecoveryView `json:"recovery,omitempty"`
	// Alerting is set by an enabling. It says what sends a message to the
	// approved recipients, and what only nightwatch coverage shows.
	Alerting *AlertingView `json:"alerting,omitempty"`
}

// AlertingView is what an enabled watch tells its recipients, with the
// configured counts. Wakes lists what sends a message, and Check what
// shows only in nightwatch coverage, or "" when nothing does.
type AlertingView struct {
	Wakes []string `json:"wakes"`
	Check string   `json:"check,omitempty"`
}

// alerting describes the messages of the enabled watch wa.
func (w *Detector) alerting(wa cases.Watch) *AlertingView {
	pages := "A match pages"
	if wa.Rule.Several() {
		pages = capitalized(wa.Rule.Reach()) + " page"
	}
	v := &AlertingView{Wakes: []string{pages + " the approved recipients once per case."}}
	if wa.Rule.RouteOnly() {
		v.Wakes = append(v.Wakes, "The watch matches any caller, so missing caller identity sends nothing.")
		return v
	}
	v.Wakes = append(v.Wakes, fmt.Sprintf("A notice goes to them when %d of the last %d %s to %s lack caller identity.",
		w.health.DegradedMissing, w.health.Window, wa.Rule.Noun(2), wa.Rule.Operation))
	v.Check = "A gap from the first " + wa.Rule.Noun(1) + " without caller identity sends no message. " +
		"Check nightwatch coverage for it."
	return v
}

// RecoveryView counts what a time without paging cost: how long the watch
// did not page and the recovery actions. The actions are the test pages
// since the watch stopped paging, this enabling, and the choice for the
// held backlog when one waited. BacklogChoice is release or keep_private,
// or "" when nothing waited.
type RecoveryView struct {
	HeldSince       time.Time `json:"held_since"`
	UnpagedSeconds  int64     `json:"unpaged_seconds"`
	TestPages       int       `json:"test_pages"`
	BacklogChoice   string    `json:"backlog_choice,omitempty"`
	RecoveryActions int       `json:"recovery_actions"`
}

func watchReceipt(c cases.WatchChange, by string, at time.Time) WatchReceipt {
	out := WatchReceipt{
		Watch: watchView(c.Watch), PreviousMode: string(c.Previous), Changed: c.Changed, By: by, At: at,
		Cases: []WatchCaseRef{}, PendingPages: c.PendingPages, LateMatches: c.LateMatches, Released: c.Released,
		Cancelled: c.Cancelled,
	}
	if rc := c.Recovery; rc != nil {
		out.Recovery = &RecoveryView{HeldSince: rc.HeldSince, UnpagedSeconds: int64(at.Sub(rc.HeldSince) / time.Second),
			TestPages: rc.TestPages, BacklogChoice: rc.BacklogChoice, RecoveryActions: rc.TestPages + 1}
		if rc.BacklogChoice != "" {
			out.Recovery.RecoveryActions++
		}
	}
	for _, wc := range c.Cases {
		ref := watchCaseRef(wc)
		out.Cases = append(out.Cases, ref)
		if wc.State != cases.StateResolved {
			out.Watch.OpenCase = &ref
		}
	}
	if c.TestPage != nil {
		tp := testPageResponse(*c.TestPage)
		out.TestPage = &tp
	}
	return out
}

func (w *Detector) handleWatchMode(rw http.ResponseWriter, r *http.Request) {
	id, req, ok := readWatchAction(rw, r)
	if !ok {
		return
	}
	mode := cases.WatchMode(req.Mode)
	switch mode {
	case cases.WatchObserveOnly, cases.WatchEnabled, cases.WatchPaused:
	default:
		writeError(rw, http.StatusUnprocessableEntity, "mode must be observe_only, enabled or paused")
		return
	}
	now := w.clock.Now()
	var (
		c   cases.WatchChange
		err error
	)
	if mode == cases.WatchEnabled {
		c, err = w.enableWatch(r.Context(), id, req.Release, req.Actor, now)
	} else {
		c, err = w.store.SetWatchMode(r.Context(), id, mode, req.Actor, now)
	}
	if !w.watchError(rw, id, err) {
		return
	}
	if c.Changed {
		w.log.Info("watch mode changed", "watch_id", c.Watch.WatchID(), "from", c.Previous, "to", mode, "actor", req.Actor)
	}
	receipt := watchReceipt(c, req.Actor, now)
	if mode == cases.WatchEnabled {
		receipt.Alerting = w.alerting(c.Watch)
	}
	writeJSON(rw, http.StatusOK, receipt)
}

func (w *Detector) handleDisconnectWatch(rw http.ResponseWriter, r *http.Request) {
	id, req, ok := readWatchAction(rw, r)
	if !ok {
		return
	}
	if req.Mode != "" {
		writeError(rw, http.StatusUnprocessableEntity, "a disconnect takes no mode")
		return
	}
	now := w.clock.Now()
	c, err := w.store.DisconnectWatch(r.Context(), id, req.Actor, now)
	if !w.watchError(rw, id, err) {
		return
	}
	by, at := req.Actor, now
	if !c.Changed {
		by, at = c.Watch.DisconnectedBy, c.Watch.DisconnectedAt
	} else {
		w.log.Info("watch disconnected", "watch_id", c.Watch.WatchID(), "actor", req.Actor)
	}
	writeJSON(rw, http.StatusOK, watchReceipt(c, by, at))
}

// staleTestPageError refuses an enabling whose test page the notifier no
// longer confirms.
type staleTestPageError struct {
	testPage int64
	stale    *notify.StaleApprovalError
}

func (e *staleTestPageError) Error() string {
	if e.stale.Code == notify.CodeRouteNotConfigured {
		return fmt.Sprintf("route %s of test page %d is no longer in the notifier config; send a new test page and try again",
			e.stale.Route, e.testPage)
	}
	return fmt.Sprintf("the recipients of route %s changed after test page %d, so the test page does not cover them; "+
		"send a new test page and try again", e.stale.Route, e.testPage)
}

// errApprovalUnchecked refuses an approval when the notifier did not answer
// the approval check.
var errApprovalUnchecked = errors.New("the notifier did not confirm the tested recipients, so the watch stays as it was; try again")

// confirmApproval asks the notifier whether a is still current. No
// transaction is open during the check.
func (w *Detector) confirmApproval(ctx context.Context, id int64, a cases.Approval) error {
	err := w.notifier.CheckApproval(ctx, notify.Approval{Route: a.Route, RecipientVersion: a.RecipientVersion})
	var stale *notify.StaleApprovalError
	switch {
	case errors.As(err, &stale):
		return &staleTestPageError{testPage: a.TestPageID, stale: stale}
	case err != nil:
		w.log.Warn("approval check failed", "watch_id", cases.WatchID(id), "err", err)
		return errApprovalUnchecked
	}
	return nil
}

// enableWatch enables the watch with the approval of its latest test page,
// after the notifier confirms that the page's recipients are still the
// route's recipients. release also sends the held pages and case files on.
func (w *Detector) enableWatch(ctx context.Context, id int64, release bool, actor string, now time.Time) (cases.WatchChange, error) {
	a, err := w.store.WatchApproval(ctx, id)
	if err != nil {
		return cases.WatchChange{}, err
	}
	if err := w.confirmApproval(ctx, id, a); err != nil {
		return cases.WatchChange{}, err
	}
	return w.store.EnableWatch(ctx, id, a, release, actor, now)
}

// handleWatchCaseFiles approves the email recipients of the watch's case
// files with its latest test page, which must have gone to route resend,
// after the notifier confirms them. The watch's mode does not change.
func (w *Detector) handleWatchCaseFiles(rw http.ResponseWriter, r *http.Request) {
	id, req, ok := readWatchAction(rw, r)
	if !ok {
		return
	}
	now := w.clock.Now()
	a, err := w.store.CaseFilesApproval(r.Context(), id)
	if err == nil {
		err = w.confirmApproval(r.Context(), id, a)
	}
	var c cases.WatchChange
	if err == nil {
		c, err = w.store.ApproveCaseFiles(r.Context(), id, a, req.Release, req.Actor, now)
	}
	if !w.watchError(rw, id, err) {
		return
	}
	w.log.Info("watch case files approved", "watch_id", c.Watch.WatchID(), "released", c.Released, "actor", req.Actor)
	writeJSON(rw, http.StatusOK, watchReceipt(c, req.Actor, now))
}

// handleWatchRelease sends the watch's held deliveries of the asked kinds
// on under its current approvals.
func (w *Detector) handleWatchRelease(rw http.ResponseWriter, r *http.Request) {
	id, req, ok := readWatchAction(rw, r)
	if !ok {
		return
	}
	if !req.Pages && !req.CaseFiles && !req.Notices {
		writeError(rw, http.StatusUnprocessableEntity, "a release names pages, case_files, notices or a mix of them")
		return
	}
	now := w.clock.Now()
	kinds := cases.ReleaseKinds{Pages: req.Pages, CaseFiles: req.CaseFiles, Notices: req.Notices}
	c, err := w.store.ReleaseHeld(r.Context(), id, kinds, req.Actor, now)
	if !w.watchError(rw, id, err) {
		return
	}
	w.log.Info("watch held deliveries released", "watch_id", c.Watch.WatchID(), "pages", req.Pages,
		"case_files", req.CaseFiles, "notices", req.Notices, "released", c.Released, "actor", req.Actor)
	writeJSON(rw, http.StatusOK, watchReceipt(c, req.Actor, now))
}

// watchError answers a failed watch action and returns false. It returns
// true when err is nil. The store's messages name no credential or other
// data from the observations.
func (w *Detector) watchError(rw http.ResponseWriter, id int64, err error) bool {
	var (
		exists *cases.WatchExistsError
		stale  *staleTestPageError
	)
	switch {
	case err == nil:
		return true
	case errors.Is(err, cases.ErrWatchNotFound):
		writeError(rw, http.StatusNotFound, "no such watch")
	case errors.Is(err, cases.ErrWatchDisconnected):
		writeError(rw, http.StatusConflict, "the watch is disconnected; add the watch file again to watch this rule")
	case errors.Is(err, cases.ErrNoTestPage), errors.As(err, &exists), errors.As(err, &stale):
		writeError(rw, http.StatusConflict, err.Error())
	case errors.Is(err, errApprovalUnchecked):
		writeError(rw, http.StatusServiceUnavailable, err.Error())
	default:
		w.log.Error("watch action", "watch_id", cases.WatchID(id), "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the watch action was not stored")
	}
	return false
}
