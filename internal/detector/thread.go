package detector

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Thread is the chat thread of one case, as GET /v1/incidents/{id}/thread
// returns it. The detector builds it from the stored case alone, so every read
// gives the same messages in the same order, with the same IDs. Only the
// count of a follow-up changes, as more refused requests arrive. Every
// text is fixed text with counts and times from the detector's own records.
// A model's choice appears only as the fixed label of its enum. The one
// exception is the pattern follow-up: its counts come from the evidence
// service, as on the case page, so it shows only while that service
// answers. A watch case also shows the question that an operator wrote.
//
// A chat adapter posts a decision to the channel. Progress messages and
// the follow-up stay in the thread.
type Thread struct {
	CaseID   string          `json:"case_id"`
	Messages []ThreadMessage `json:"messages"`
}

// ThreadMessage is one message of a thread. Kind is progress, decision or
// follow_up. At is when the event behind the message happened. Link is
// the path of the private case page, or nil.
type ThreadMessage struct {
	ID     string      `json:"id"`
	Kind   string      `json:"kind"`
	At     time.Time   `json:"at"`
	Author string      `json:"author"`
	Text   string      `json:"text"`
	Link   *ThreadLink `json:"link"`
}

// ThreadLink is a link to a private page, which needs operator sign-in.
type ThreadLink struct {
	Text string `json:"text"`
	Path string `json:"path"`
}

// The kinds of a ThreadMessage.
const (
	ThreadProgress = "progress"
	ThreadDecision = "decision"
	ThreadFollowUp = "follow_up"
)

const threadAuthor = "Nightwatch"

// threadSlots name the messages that a thread can hold, in the order of
// messages with the same time. A slot is the last part of a message ID.
var threadSlots = []string{"investigating", "receipts", "no-page", "decision", "finding", "pattern", "refused", "contained"}

// recommendations are the fixed labels of the recommended actions.
var recommendations = map[report.ActionType]string{
	report.ActionReviewSuspension:          "reviewing suspension and rotation with the integration owner",
	report.ActionReviewProviderGuidance:    "reviewing the provider guidance for this credential",
	report.ActionPreserveAndEscalate:       "preserving the evidence and escalating to the integration owner",
	report.ActionObserve:                   "observing. Nothing needs to change now",
	report.ActionReviewJobAccess:           "reviewing the worker's permissions and the job's other accesses",
	report.ActionInvestigateCredentialUse:  "investigating the other uses of the credential",
	report.ActionReviewSessionInvalidation: "ending the session, then resetting the account's password",
	report.ActionReviewSignIns:             "reviewing the sign-ins of the case window",
}

// triageLabels are the fixed labels of the triage decisions.
var triageLabels = map[report.Decision]string{
	report.DecisionObserve:              "The triage found approved work.",
	report.DecisionEscalate:             "The triage asks for a closer look.",
	report.DecisionInsufficientEvidence: "The triage could not settle the case.",
}

func (w *Detector) handleGetThread(rw http.ResponseWriter, r *http.Request) {
	id, ok := incidentID(r)
	if !ok {
		writeError(rw, http.StatusNotFound, "no such incident")
		return
	}
	t, err := w.thread(r.Context(), id)
	switch {
	case errors.Is(err, cases.ErrNotFound):
		writeError(rw, http.StatusNotFound, "no such incident")
	case err != nil:
		w.log.Error("read case thread", "case_id", cases.CaseID(id), "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the thread could not be read")
	default:
		writeJSON(rw, http.StatusOK, t)
	}
}

// thread reads the case and the refused requests of its credential since
// the paging decision, and builds the thread.
func (w *Detector) thread(ctx context.Context, id int64) (Thread, error) {
	rec, err := w.store.CaseRecord(ctx, id)
	if err != nil {
		return Thread{}, err
	}
	var refused cases.Refusals
	fp := rec.Incident.Fingerprint
	if at, ok := decisionTime(rec); ok && rec.Incident.Baseline() && fp.Key.CredentialRef != "" {
		if refused, err = w.store.CredentialRefusals(ctx, fp.BaselineFeed, fp.Key.CredentialRef, at); err != nil {
			return Thread{}, err
		}
	}
	opts := threadOptions{progress: w.threadProgress, keyName: w.keyName(rec.Incident), pattern: w.threadPattern(ctx, rec)}
	if c := containmentCard(rec, w.containment); c != nil && c.State == ContainmentDone {
		if err := w.containmentEffect(ctx, rec, c, w.clock.Now()); err != nil {
			return Thread{}, err
		}
		opts.contained, opts.appliedAt, opts.containedAt = c, appliedTime(*rec.Containment), rec.Containment.FinishedAt
	}
	return buildThread(rec, refused, opts), nil
}

// threadPattern is the case's response pattern, as the case page shows
// it, or nil. It needs the case's evidence, so while the evidence service
// does not answer, the thread has no pattern message.
func (w *Detector) threadPattern(ctx context.Context, rec cases.CaseRecord) *InvestigationPattern {
	if !readsEvidence(rec) || len(rec.Jobs) == 0 {
		return nil
	}
	rows, down := w.refreshEvidence(ctx, rec, w.clock.Now())
	if down {
		return nil
	}
	if inv := investigationOf(rec, buildCaseView(rec, rows, false), rows, caseHead(rec), w.sprites); inv != nil {
		return inv.Pattern
	}
	return nil
}

// keyName names the case's credential: the live view's display name when
// the live section follows it, else its ref.
func (w *Detector) keyName(inc cases.Incident) string {
	fp := inc.Fingerprint
	if l := w.live; l.Enabled() && l.CredentialRef == fp.Key.CredentialRef && l.Feed == fp.BaselineFeed {
		return l.Name()
	}
	return fp.Key.CredentialRef
}

type threadOptions struct {
	// progress adds the progress messages.
	progress bool
	keyName  string
	// pattern is the case's response pattern from its evidence, or nil.
	pattern *InvestigationPattern
	// contained is the card of a revoke or an invalidation that the
	// application accepted, with its counted effect, and appliedAt its
	// time. The follow-up then reports the action in place of the refusals
	// since the decision.
	contained *ContainmentView
	appliedAt time.Time
	// containedAt is when the detector got the application's answer, on its
	// own clock, so the follow-up never sorts before the decision.
	containedAt time.Time
}

// buildThread builds the thread of a case from its record and the refused
// requests of its credential since the paging decision.
func buildThread(rec cases.CaseRecord, refused cases.Refusals, opts threadOptions) Thread {
	caseID := rec.Incident.CaseID()
	t := Thread{CaseID: caseID, Messages: []ThreadMessage{}}
	add := func(slot, kind string, at time.Time, text string, link *ThreadLink) {
		t.Messages = append(t.Messages, ThreadMessage{ID: caseID + "/" + slot, Kind: kind, At: at.UTC(), Author: threadAuthor,
			Text: text, Link: link})
	}

	decidedAt, decided := decisionTime(rec)
	page, hasPage := firstCasePage(rec.Deliveries)
	counted := noun(rec)
	check, checkText := receiptCheck(rec, counted)
	// The receipt result joins the decision when it was the decision's own
	// check, so the channel gets one message.
	joined := decided && check != nil && (check.Stage == cases.StageDecision || !check.CheckedAt.Before(decidedAt))

	if opts.progress {
		if len(rec.Jobs) > 0 {
			j := rec.Jobs[0]
			text := investigatingText(opts.keyName, j.Signal, counted)
			if rec.Watch != nil {
				text = fmt.Sprintf("I'm investigating a match of watch %s. %s: %s", rec.Watch.WatchID(), watchAsked, askedQuestion(rec))
			}
			add("investigating", ThreadProgress, j.CreatedAt, text, nil)
		}
		if check != nil && !joined {
			add("receipts", ThreadProgress, check.CheckedAt, checkText, nil)
		}
		if hasPage && page.TriageHold == cases.TriageDropped {
			text := "No page went out. " + cases.TriageText(page.TriageReason)
			if explainedDrop(page) {
				text = "Approved, signed work accounts for every request, so I did not page anyone."
			}
			add("no-page", ThreadProgress, page.TriageDecidedAt, text, nil)
		}
	}
	if decided {
		text := decisionText(rec, page, decidedAt)
		// The channel gets only the decision, so without a job source the
		// decision itself says that approval is unknown.
		noSource := check != nil && check.Status == cases.CheckNotConnected
		if (joined && opts.progress || noSource) && !strings.Contains(text, checkText) {
			text += " " + checkText
		}
		add("decision", ThreadDecision, decidedAt, text, &ThreadLink{Text: "View investigation " + caseID, Path: "/cases/" + caseID})
		if at, finding, ok := signInFinding(rec, decidedAt); ok {
			add("finding", ThreadFollowUp, at, finding, nil)
		}
		if at, finding, ok := watchFinding(rec); ok {
			add("finding", ThreadFollowUp, laterTime(at, decidedAt), finding, nil)
		}
		if at, ok := patternCheckedAt(rec, opts.pattern); ok && !at.Before(decidedAt) {
			add("pattern", ThreadFollowUp, at, patternThreadText(*opts.pattern), nil)
		}
		switch {
		case opts.contained != nil:
			add("contained", ThreadFollowUp, opts.containedAt, containedThreadText(opts.contained, opts.appliedAt), nil)
		case refused.Requests > 0:
			add("refused", ThreadFollowUp, refused.First, refusedThreadText(refused), nil)
		}
	}
	if at, finding, ok := watchFinding(rec); ok && !decided && opts.progress {
		// A case that paged nobody has no decision to follow.
		add("finding", ThreadProgress, at, finding, nil)
	}
	slices.SortStableFunc(t.Messages, func(a, b ThreadMessage) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		return slices.Index(threadSlots, slotOf(a.ID)) - slices.Index(threadSlots, slotOf(b.ID))
	})
	return t
}

func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func slotOf(id string) string {
	_, slot, _ := strings.Cut(id, "/")
	return slot
}

// firstCasePage returns the case's first page.
func firstCasePage(ds []cases.Delivery) (cases.Delivery, bool) {
	i := slices.IndexFunc(ds, func(d cases.Delivery) bool { return d.Kind == cases.KindPage })
	if i < 0 {
		return cases.Delivery{}, false
	}
	return ds[i], true
}

// decisionTime returns when the detector decided to page: when the triage hold
// released the first page, or when the detector queued a page that never
// entered the hold. A watch's page waits for its approval, so its decision
// is the notifier's acceptance. A held or dropped page has no decision.
func decisionTime(rec cases.CaseRecord) (time.Time, bool) {
	d, ok := firstCasePage(rec.Deliveries)
	if !ok {
		return time.Time{}, false
	}
	switch d.TriageHold {
	case cases.TriageHeld, cases.TriageDropped:
		return time.Time{}, false
	case cases.TriageReleased:
		return d.TriageDecidedAt, true
	}
	if rec.Watch != nil {
		if d.Status != cases.DeliveryAccepted {
			return time.Time{}, false
		}
		return firstAuditAt(rec, cases.AuditDeliveryResult, d.Key(), "accepted")
	}
	if at, ok := firstAuditAt(rec, cases.AuditPageQueued, d.Key(), ""); ok {
		return at, true
	}
	return rec.Incident.OpenedAt, true
}

// firstAuditAt returns the time of the first audit row with action on
// target whose result starts with prefix.
func firstAuditAt(rec cases.CaseRecord, action, target, prefix string) (time.Time, bool) {
	for _, a := range rec.Audit {
		if a.Action == action && a.Target == target && strings.HasPrefix(a.Result, prefix) {
			return a.At, true
		}
	}
	return time.Time{}, false
}

// noun is what the case counts: reads for a read rule or an operation that
// reads, requests otherwise.
func noun(rec cases.CaseRecord) string {
	if rec.Incident.Fingerprint.Signal == detect.ReadSurge {
		return "read"
	}
	op := rec.Incident.Fingerprint.Operation
	if len(rec.Jobs) > 0 && rec.Jobs[0].Signal != nil && rec.Jobs[0].Signal.Operation != "" {
		op = rec.Jobs[0].Signal.Operation
	}
	if strings.HasPrefix(op, "GET ") {
		return "read"
	}
	return "request"
}

func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return thousands(n) + " " + noun + "s"
}

// thousands writes a count for a person, with a comma between groups of
// three digits, such as 2,844. JSON fields keep their numbers.
func thousands(n int) string { return cases.Thousands(int64(n)) }

// spanText says how long a window is, such as "one minute" or
// "5 minutes".
func spanText(d time.Duration) string {
	switch {
	case d == time.Minute:
		return "one minute"
	case d == time.Hour:
		return "one hour"
	case d%time.Hour == 0:
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	return fmt.Sprintf("%d minutes", d/time.Minute)
}

// wholeSpan names all of a window, such as "the full minute".
func wholeSpan(d time.Duration) string {
	switch d {
	case time.Minute:
		return "the full minute"
	case time.Hour:
		return "the full hour"
	}
	return "all " + spanText(d)
}

// investigatingText names the credential and the counts that the job froze.
// A display name such as "Report sync key" already says key.
func investigatingText(name string, s *cases.JobSignal, noun string) string {
	if !strings.HasSuffix(strings.ToLower(name), " key") {
		name += " key"
	}
	text := "I'm investigating the " + name + "."
	if s != nil && s.Signal == detect.BaselineSignInFailures {
		text = "I'm investigating the failed sign-ins on " + s.Operation + "."
	}
	if s == nil {
		return text
	}
	return text + " " + signalCount(s, noun)
}

// signalCount says the count that a job froze and the usual count, such as
// "512 successful reads in one minute. Usually 12." A sign-in failure case
// counts failed sign-ins. A signal without a window length has the
// one-minute window of WindowEnd.
func signalCount(s *cases.JobSignal, noun string) string {
	counted := "successful " + noun
	if s.Signal == detect.BaselineSignInFailures {
		counted = "failed sign-in"
	}
	return fmt.Sprintf("%s in %s. Usually %s.", countOf(s.Reads, counted), spanText(s.WindowEnd().Sub(s.WindowStart)),
		thousands(s.ExpectedRequests))
}

// patternCheckedAt returns when the detector's check passed the model report
// that rests on the pattern p: the time of the latest answer. It reports
// false without a pattern, or for one that no checked report rests on.
func patternCheckedAt(rec cases.CaseRecord, p *InvestigationPattern) (time.Time, bool) {
	if p == nil || !p.Verified {
		return time.Time{}, false
	}
	var at time.Time
	for _, j := range rec.Jobs {
		if j.Result != nil && j.Result.ReceivedAt.After(at) {
			at = j.Result.ReceivedAt
		}
	}
	return at, !at.IsZero()
}

// patternThreadText words a checked response pattern. Its fixed text holds
// only measured counts.
func patternThreadText(p InvestigationPattern) string {
	before := "the window before"
	if p.IntervalSeconds == 60 {
		before = "the minute before"
	}
	return "I compared the responses with " + before + ". " + p.Text
}

// receiptCheck returns the first of the detector's own scheduler checks that
// got an answer, and what it found. The check is nil when none answered.
// Without a job source, every request is observed and approval is
// unknown, so the text gives no count of unexplained requests.
func receiptCheck(rec cases.CaseRecord, noun string) (*cases.SchedulerCheck, string) {
	var c *cases.SchedulerCheck
	for _, k := range []*cases.SchedulerCheck{rec.DetectionCheck, rec.DecisionCheck} {
		if k != nil && (k.Status == statusOK || k.Status == cases.CheckNotConnected) {
			c = k
			break
		}
	}
	if c == nil {
		return nil, ""
	}
	if c.Status == cases.CheckNotConnected {
		return c, report.ApprovalUnknown
	}
	members := max(c.Requests, c.Reads)
	unexplained := members - c.Signed
	complete := c.Coverage == string(report.CoverageComplete)
	var text string
	switch {
	case c.Signed == 0:
		text = fmt.Sprintf("Signed job receipts account for none of the %s.", countOf(members, noun))
	case unexplained <= 0:
		text = fmt.Sprintf("Signed job receipts account for all %s.", countOf(members, noun))
	default:
		text = fmt.Sprintf("Signed job receipts account for %s.", countOf(c.Signed, noun))
		switch {
		case !complete:
		case unexplained == 1:
			text += " 1 remains unexplained."
		default:
			text += fmt.Sprintf(" %s remain unexplained.", thousands(unexplained))
		}
	}
	// With partial coverage, the requests without a receipt are not known
	// to be unapproved, so the text does not call them unexplained.
	if !complete {
		text += " The scheduler hasn't reported " + wholeSpan(checkWindow(rec)) + " yet."
	}
	if n := members - c.Requests; n > 0 {
		text += fmt.Sprintf(" I couldn't check %s of them by request ID.", thousands(n))
	}
	return c, text
}

// checkWindow is the length of the case's signal window.
func checkWindow(rec cases.CaseRecord) time.Duration {
	if len(rec.Jobs) > 0 && rec.Jobs[0].Signal != nil {
		return rec.Jobs[0].Signal.Window
	}
	return time.Minute
}

// decisionText is the paging decision: the finding of the checked answer
// that the detector held when it decided, and the recommended action. Without a
// checked answer it names the signal and why the page went out.
func decisionText(rec cases.CaseRecord, page cases.Delivery, decidedAt time.Time) string {
	var shown shownAnswer
	for _, j := range rec.Jobs {
		if j.Result != nil && !j.Result.ReceivedAt.After(decidedAt) {
			shown = answerToShow(j, nil)
		}
	}
	assessment := ""
	if shown.report != nil {
		assessment = string(shown.report.Assessment)
	}
	text := title(assessment, rec.Incident.Fingerprint.Signal) + "."
	switch {
	case shown.report != nil && recommendationText(rec, shown.report.RecommendedAction.Type) != "":
		return text + " I recommend " + recommendationText(rec, shown.report.RecommendedAction.Type) + "."
	case shown.triage != nil && triageLabels[shown.triage.Decision] != "":
		return text + " " + triageLabels[shown.triage.Decision]
	case page.TriageHold == cases.TriageReleased && page.TriageReason == cases.TriageNoJobSource:
		return text + " " + report.ApprovalUnknown + " I paged at once, because no signed job receipt can arrive."
	case page.TriageHold == cases.TriageReleased && cases.TriageText(page.TriageReason) != "":
		return text + " " + cases.TriageText(page.TriageReason)
	case signInCaseRecord(rec) && len(rec.Jobs) > 0 && rec.Jobs[0].Signal != nil:
		return text + " " + signalCount(rec.Jobs[0].Signal, "") + " I paged at once, because no signed job receipt can explain a failed sign-in."
	}
	return text
}

// signInFinding is the follow-up of a sign-in case whose checked report
// arrived after the page, which never waits for it: what the report found
// and the recommended action, in fixed words. It reports false for any
// other case, and while no such report shows.
func signInFinding(rec cases.CaseRecord, decidedAt time.Time) (time.Time, string, bool) {
	if !signInCaseRecord(rec) {
		return time.Time{}, "", false
	}
	var latest *cases.JobRecord
	for i, j := range rec.Jobs {
		if j.Result != nil {
			latest = &rec.Jobs[i]
		}
	}
	if latest == nil || !latest.Result.ReceivedAt.After(decidedAt) {
		return time.Time{}, "", false
	}
	shown := answerToShow(*latest, nil)
	if shown.signIn == nil || shown.report == nil {
		return time.Time{}, "", false
	}
	text := "The investigation finished. "
	if shown.verification != cases.Verified {
		text += "The detector rejected the investigator's report, so this comes from the evidence alone. "
	}
	text += shown.signIn.Finding()
	if r := recommendationText(rec, shown.report.RecommendedAction.Type); r != "" {
		text += " I recommend " + r + "."
	}
	return latest.Result.ReceivedAt, text, true
}

// refusedThreadText counts the requests of the case's credential that got
// 401 since the paging decision. The detector does not know who revoked the
// key, or when, so the text gives the time of the first refusal.
func refusedThreadText(r cases.Refusals) string {
	verb := "have"
	if r.Requests == 1 {
		verb = "has"
	}
	return fmt.Sprintf("%s using that key %s been refused since %s UTC.", countOf(int(r.Requests), "request"), verb,
		r.First.UTC().Format("15:04:05"))
}
