package detector

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
)

// webActor is the actor that the audit log records for an action on the
// case page. The operator token has one holder, so the name says where the
// action came from.
const webActor = "web-ui"

// The outcomes that the case page confirms after an action. The redirect
// names one of them, so the page never shows text from the request.
var caseDone = map[string]string{
	"acknowledged":           "You acknowledged the case.",
	"resolved":               "You resolved the case.",
	doneContainmentApproved:  "You approved the revoke. The responder carries it out now.",
	doneSessionApproved:      "You approved ending the session. The responder carries it out now.",
	doneAccountApproved:      "You approved ending all sessions and requiring a password reset. The responder carries it out now.",
	doneContainmentCancelled: "You cancelled the containment review.",
}

// casePage is the data of the case page: the case, and the state of its
// forms. The forms show only for a session; HTTP Basic stays read-only.
type casePage struct {
	CaseView
	Lead caseLead
	// Counts are the lead counts, or one placeholder while there is none,
	// so the counts keep their place on the page.
	Counts []leadCount
	Page   string
	Check  caseCheck
	Events []caseEvent
	// FormToken is the session's form token, or empty for HTTP Basic.
	FormToken string
	// Done confirms an action, and Problem says why an action failed.
	Done    string
	Problem string
	// Reason and ReasonError keep a refused resolution, so the form opens
	// again with the text and says what to change.
	Reason      string
	ReasonError string
	// Investigation is the investigator's work on the case, or nil.
	Investigation *Investigation
	// SignInStory leads a sign-in case page in place of the report, and
	// is nil for any other case.
	SignInStory *signInStory
	// Saved, Emails and Work show only on a case page of a public replay
	// site: the span from detection to the checked findings, the emails of
	// the case, and the evidence behind a sign-in report.
	Saved  string
	Emails []DemoEmail
	Work   *DemoWork
	// replay marks a page of a public replay site, whose script keeps
	// refreshing until the replay reaches the end of the run. updated is
	// the detector's time of the moment that such a page shows.
	replay  bool
	updated time.Time
}

// Refresh reports whether the page loads its script and refreshes: an open
// case does, and so does every case page of a public replay site.
func (p casePage) Refresh() bool { return p.Resolved == nil || p.replay }

// UpdatedText is the line beside the refresh mark. A replay shows a run
// that has ended, so its page names the time of its moment and promises
// no refresh.
func (p casePage) UpdatedText() string {
	if p.replay {
		return "Updated " + p.updated.UTC().Format("15:04:05") + " UTC"
	}
	return "Updates every 2 seconds"
}

// casePageOf is the case page of a case, its view and its evidence rows,
// with the investigation of its job.
func casePageOf(rec cases.CaseRecord, v CaseView, rows []client.OperatorEvidence, sprites spriteNames) casePage {
	p := newCasePage(v, rec)
	p.Investigation = investigationOf(rec, v, rows, caseHead(rec), sprites)
	if signInCaseRecord(rec) {
		p.SignInStory = signInStoryOf(v, p.Investigation)
	}
	return p
}

// Badge is the state badge of the case page. An investigating case whose
// job has made no call in its current attempt reads as dispatched, so the
// badge never says more than the investigation shows.
func (p casePage) Badge() caseState {
	s := caseStateOf(p.State)
	if p.State == string(cases.StateInvestigating) && p.Investigation != nil && p.Investigation.State == InvestigationDispatched {
		s.Label = investigatorDispatched
	}
	return s
}

// Summary is the plain line under the title of a sign-in case page, from
// its lead counts and its first window, such as "2,845 failed sign-ins in
// one minute. Usually 1." It is empty for any other case, and while the
// page has no count of failed sign-ins.
func (p casePage) Summary() string {
	b := p.Baseline
	if b == nil || !b.SignIn || len(b.Windows) == 0 {
		return ""
	}
	first := slices.MinFunc(b.Windows, func(x, y BaselineWindowView) int { return x.Start.Compare(y.Start) })
	failed, usual := "", ""
	for _, c := range p.Counts {
		switch c.ID {
		case "count-failed":
			failed = c.Value
		case "count-usual":
			usual = c.Value
		}
	}
	if !countValue.MatchString(failed) || !first.End.After(first.Start) {
		return ""
	}
	noun := " failed sign-ins in "
	if failed == "1" {
		noun = " failed sign-in in "
	}
	text := failed + noun + spanText(first.End.Sub(first.Start)) + "."
	if countValue.MatchString(usual) {
		text += " Usually " + usual + "."
	}
	return text
}

// countValue matches a lead count written for a person, such as 2,845.
var countValue = regexp.MustCompile(`^[0-9]{1,3}(,[0-9]{3})*$`)

// investigatorDispatched labels an investigating case before the first
// evidence call of its current attempt.
const investigatorDispatched = "Investigator starting"

// The words of a starting investigator: queuedText while its job waits in
// the queue, and wokenText once the detector woke it and it has made no
// evidence call yet.
const (
	queuedText = "Starting. The job waits in the queue."
	wokenText  = "Starting. The investigator has not asked for evidence yet."
)

// MaxReason is the limit of the resolution reason, for the form.
func (casePage) MaxReason() int { return maxReasonRunes }

func newCasePage(v CaseView, rec cases.CaseRecord) casePage {
	p := casePage{CaseView: v, Lead: caseLeadOf(v, rec), Page: casePageState(v), Check: caseCheckOf(v), Events: caseEventsOf(v.Timeline)}
	p.Counts = p.Lead.Counts
	if len(p.Counts) == 0 {
		p.Counts = []leadCount{{ID: "count-none", Value: "-", Label: "no count yet", Tone: "plain"}}
	}
	return p
}

// acknowledge records the acknowledgement of a case for the API and the
// case page alike, so both write the same audit row.
func (w *Detector) acknowledge(ctx context.Context, id int64, actor string) (cases.Incident, bool, error) {
	inc, created, err := w.store.Acknowledge(ctx, id, actor, w.clock.Now())
	if err == nil && created {
		w.log.Info("incident acknowledged", "case_id", inc.CaseID(), "actor", actor)
	}
	return inc, created, err
}

// resolve records the resolution of a case for the API and the case page
// alike. reason must have passed checkReason.
func (w *Detector) resolve(ctx context.Context, id int64, actor, reason string) (cases.Incident, error) {
	inc, err := w.store.Resolve(ctx, id, actor, strings.TrimSpace(reason), w.exportTo, w.clock.Now())
	if err == nil {
		w.log.Info("incident resolved", "case_id", inc.CaseID(), "actor", actor, "export", w.exportTo)
	}
	return inc, err
}

func (w *Detector) handleCasePage(rw http.ResponseWriter, r *http.Request, s *session) {
	id, ok := incidentID(r)
	if !ok {
		w.writeCaseMissing(rw, s, r.PathValue("id"))
		return
	}
	p, err := w.casePageView(r.Context(), id)
	switch {
	case errors.Is(err, cases.ErrNotFound):
		w.writeCaseMissing(rw, s, r.PathValue("id"))
		return
	case err != nil:
		w.log.Error("read case", "case_id", cases.CaseID(id), "err", err)
		http.Error(rw, "The case could not be read.", http.StatusServiceUnavailable)
		return
	}
	p.Done = caseDone[r.URL.Query().Get("done")]
	w.writeCasePage(rw, s, http.StatusOK, p)
}

func (w *Detector) handleAcknowledgeForm(rw http.ResponseWriter, r *http.Request, s *session) {
	id, ok := incidentID(r)
	if !ok {
		w.writeCaseMissing(rw, s, r.PathValue("id"))
		return
	}
	_, created, err := w.acknowledge(r.Context(), id, webActor)
	// A repeated acknowledgement keeps the first one, so it confirms
	// nothing.
	done := "acknowledged"
	if !created {
		done = ""
	}
	w.afterCaseForm(rw, r, s, id, err, done, casePage{})
}

func (w *Detector) handleResolveForm(rw http.ResponseWriter, r *http.Request, s *session) {
	id, ok := incidentID(r)
	if !ok {
		w.writeCaseMissing(rw, s, r.PathValue("id"))
		return
	}
	reason := r.PostFormValue("reason")
	if msg := checkReason(reason); msg != "" {
		w.writeCaseForm(rw, r, s, id, http.StatusUnprocessableEntity,
			casePage{Reason: reason, ReasonError: strings.ToUpper(msg[:1]) + msg[1:] + "."})
		return
	}
	_, err := w.resolve(r.Context(), id, webActor, reason)
	w.afterCaseForm(rw, r, s, id, err, "resolved", casePage{Reason: reason})
}

// afterCaseForm sends the browser back to the case page after an action,
// or shows the case page with what went wrong. keep holds the form input
// to show again.
func (w *Detector) afterCaseForm(rw http.ResponseWriter, r *http.Request, s *session, id int64, err error, done string, keep casePage) {
	switch {
	case err == nil && done == "":
		http.Redirect(rw, r, "/cases/"+cases.CaseID(id), http.StatusSeeOther)
	case err == nil:
		http.Redirect(rw, r, "/cases/"+cases.CaseID(id)+"?done="+done, http.StatusSeeOther)
	case errors.Is(err, cases.ErrNotFound):
		w.writeCaseMissing(rw, s, cases.CaseID(id))
	case errors.Is(err, cases.ErrResolved):
		w.writeCaseForm(rw, r, s, id, http.StatusConflict, casePage{Problem: "The case is already resolved. Nothing changed."})
	default:
		w.log.Error("operator action", "case_id", cases.CaseID(id), "err", err)
		keep.Problem = "Nightwatch could not store the action. Try again."
		w.writeCaseForm(rw, r, s, id, http.StatusServiceUnavailable, keep)
	}
}

// writeCaseForm shows the case page with the form state of keep.
func (w *Detector) writeCaseForm(rw http.ResponseWriter, r *http.Request, s *session, id int64, status int, keep casePage) {
	p, err := w.casePageView(r.Context(), id)
	switch {
	case errors.Is(err, cases.ErrNotFound):
		w.writeCaseMissing(rw, s, cases.CaseID(id))
		return
	case err != nil:
		w.log.Error("read case", "case_id", cases.CaseID(id), "err", err)
		http.Error(rw, "The case could not be read.", http.StatusServiceUnavailable)
		return
	}
	p.Problem, p.Reason, p.ReasonError = keep.Problem, keep.Reason, keep.ReasonError
	if p.Resolved != nil && p.ReasonError != "" {
		// A resolved case shows no form, so the page names the reason
		// for the refusal instead.
		p.Problem = "The case is already resolved. Nothing changed."
	}
	w.writeCasePage(rw, s, status, p)
}

func (w *Detector) writeCasePage(rw http.ResponseWriter, s *session, status int, p casePage) {
	sh := w.shell(s, "cases", pageTitle(p.CaseID, p.Title), crumb{Label: "Cases", Path: "/cases"}, crumb{Label: p.CaseID})
	p.FormToken = sh.FormToken
	setPageHeaders(rw)
	w.writePageStatus(rw, status, "case", sh, p)
}

// writeCaseMissing answers a case ID that names no case.
func (w *Detector) writeCaseMissing(rw http.ResponseWriter, s *session, id string) {
	setPageHeaders(rw)
	label := "Not found"
	if caseIDPath.MatchString(id) {
		label = id
	} else {
		id = ""
	}
	w.writePageStatus(rw, http.StatusNotFound, "case-missing", w.shell(s, "cases", "No such case",
		crumb{Label: "Cases", Path: "/cases"}, crumb{Label: label}), id)
}
