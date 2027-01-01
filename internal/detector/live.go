package detector

import (
	"context"
	_ "embed"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// liveScript refreshes the live page from GET /live.json.
//
//go:embed live.js
var liveScript []byte

const (
	liveSetup = `The detector follows no credential yet. Add a "live" section with feed, operation and credential_ref ` +
		`to the detector config, and restart the detector.`
	// liveResolvedHold is how long the view keeps showing a case after it
	// was resolved. The operator sees the resolution land, and the view is
	// soon back to watching the next window.
	liveResolvedHold = 5 * time.Minute
	// liveEvidenceEvery is how often the view reads the evidence of a
	// case whose job runs. The evidence service audits each read.
	liveEvidenceEvery   = 2 * time.Second
	liveEvidenceTimeout = 3 * time.Second
)

// The states of a LiveWindow.
const (
	LiveWindowOpen   = "open"
	LiveWindowClosed = "closed"
	LiveWindowCase   = "case"
)

// LiveView answers GET /live.json: the one credential that the live
// section of the config names, its current baseline window against the
// same window in the earlier periods, and its latest baseline case. Every
// count is the detector's own, from its store or its own checks, except the
// findings of the investigation: those word the evidence service's answers
// to the investigator's calls. No text of the investigator appears, apart
// from a report that the detector's check verified.
type LiveView struct {
	Configured bool `json:"configured"`
	// Setup says how to name a credential while none is configured.
	Setup         string `json:"setup,omitempty"`
	Name          string `json:"name"`
	Feed          string `json:"feed"`
	Operation     string `json:"operation"`
	CredentialRef string `json:"credential_ref"`
	// UpdatedAt is the detector's time when it built the view.
	UpdatedAt   time.Time `json:"updated_at"`
	UpdatedText string    `json:"updated_text"`
	FeedState   *LiveFeed `json:"feed_state"`
	// Window is the window that holds the current time. Closed is the
	// last window that has closed and still waits for the baseline, or
	// nil.
	Window *LiveWindow `json:"window"`
	Closed *LiveWindow `json:"closed"`
	// Case is the newest baseline case of the credential on the
	// operation, open or resolved within the last hour, or nil.
	Case *LiveCase `json:"case"`
	// Refused counts the requests of the credential on the operation that
	// got no 2xx answer in the current window, or else in the last one.
	// It is nil when both windows hold none.
	Refused *LiveRefused `json:"refused"`
}

// LiveRefused is the requests of one window that got no 2xx answer, by
// HTTP status, lowest first. Window is current or last.
type LiveRefused struct {
	Window   string       `json:"window"`
	Start    time.Time    `json:"start"`
	End      time.Time    `json:"end"`
	Requests int64        `json:"requests"`
	Statuses []LiveStatus `json:"statuses"`
	Text     string       `json:"text"`
}

// LiveStatus is how many requests got one HTTP status.
type LiveStatus struct {
	Status   int   `json:"status"`
	Requests int64 `json:"requests"`
}

// LiveFeed is the paired feed as coverage shows it. Verified is true only
// while the feed receives requests, after the detector stored one of them and
// read it back. Gap is the newest open gap, or else the newest closed gap
// that overlaps the shown windows, or nil.
type LiveFeed struct {
	State      string     `json:"state"`
	StateLabel string     `json:"state_label"`
	Reason     string     `json:"reason"`
	Verified   bool       `json:"verified"`
	Gap        *GapReport `json:"gap"`
	Text       string     `json:"text"`
}

// LiveBaseline is the surge baseline of the credential on the operation for
// one window, as the baseline rule sees it now. State is learning
// while fewer than Needed prior windows are ordinary, and ready after.
// Usual is the median successful count of the ordinary prior windows, and
// nil while learning. Threshold is the successful count at which the
// window surges. Impaired is the reason why the feed's last evaluated
// window is impaired, or empty. Text says the state, and UsualText the
// usual count.
type LiveBaseline struct {
	State     string `json:"state"`
	Ordinary  int64  `json:"ordinary_priors"`
	Needed    int    `json:"needed_priors"`
	Priors    int    `json:"prior_windows"`
	Usual     *int64 `json:"usual"`
	Threshold int64  `json:"surge_threshold"`
	Impaired  string `json:"impaired,omitempty"`
	Text      string `json:"text"`
	UsualText string `json:"usual_text"`
}

// The states of a LiveBaseline.
const (
	LiveBaselineLearning = "learning"
	LiveBaselineReady    = "ready"
)

// LiveWindow is one baseline window of the credential on the operation,
// with the same window in each earlier period. Requests counts every
// outcome, and Successful the 2xx answers, as the store holds them. A
// window of a sign-in failure case has SignIn set: it counts the sign-in
// attempts, Failed counts those with outcome denied, and its bars and
// baseline are about the failed ones.
type LiveWindow struct {
	State      string    `json:"state"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	Requests   int64     `json:"requests"`
	Successful int64     `json:"successful"`
	SignIn     bool      `json:"sign_in,omitempty"`
	Failed     int64     `json:"failed,omitempty"`
	// EvaluatesAt is when the baseline compares a closed window.
	EvaluatesAt *time.Time `json:"evaluates_at,omitempty"`
	// Bars hold the successful count of each earlier period, oldest
	// first, and of the window itself last.
	Bars          []LiveBar     `json:"bars"`
	Baseline      *LiveBaseline `json:"baseline"`
	Label         string        `json:"label"`
	SuccessText   string        `json:"success_text"`
	EvaluatesText string        `json:"evaluates_text,omitempty"`
}

// LiveBar is one window of a LiveWindow. PeriodsBack is 0 for the window
// itself. A prior window is ordinary when the feed observed all of it and
// no baseline case holds its successful completions: only ordinary
// windows set the usual count.
type LiveBar struct {
	Start       time.Time `json:"start"`
	End         time.Time `json:"end"`
	PeriodsBack int       `json:"periods_back"`
	Observed    bool      `json:"observed"`
	Partial     bool      `json:"partly_observed"`
	Ordinary    bool      `json:"ordinary"`
	Requests    int64     `json:"requests"`
	Successful  int64     `json:"successful"`
	Failed      int64     `json:"failed,omitempty"`
	Label       string    `json:"label"`
}

// LiveCase is the case of the live view. Observed and Usual are the counts
// that the case's job froze from the checked case: the successful
// completions of the case window and the median of its ordinary prior
// windows, or the failed sign-ins of a sign-in failure case. Usual is nil
// while that baseline was learning. Window counts
// the case window again from the store, with its earlier periods.
// Unexplained is the detector's own count of the case's requests without a
// signed scheduler receipt, once its check answered.
type LiveCase struct {
	CaseID       string           `json:"case_id"`
	Link         string           `json:"link"`
	Title        string           `json:"title"`
	State        string           `json:"state"`
	StatusLabel  string           `json:"status_label"`
	OpenedAt     time.Time        `json:"opened_at"`
	Observed     int              `json:"observed"`
	Usual        *int             `json:"usual"`
	CountText    string           `json:"count_text"`
	Window       *LiveWindow      `json:"window"`
	Page         LivePage         `json:"page"`
	Investigator LiveInvestigator `json:"investigator"`
	Check        *LiveCheck       `json:"check"`
	Unexplained  *int             `json:"unexplained"`
	// Steps are the case's steps from detection to resolution, in order,
	// pending ones included.
	Steps []LiveStep `json:"steps"`
	// Investigation is the investigator's work on the case, or nil for a
	// case without a job.
	Investigation *Investigation `json:"investigation"`
	// Containment is the case's containment card, or nil when the case
	// offers no action.
	Containment *ContainmentView `json:"containment"`
	// Name and Operation take the place of the live section's name and
	// operation in the head of the view while it shows a case of failed
	// sign-ins, which is not about the followed key. They are empty for
	// any other case.
	Name      string `json:"name,omitempty"`
	Operation string `json:"operation,omitempty"`
}

// LivePage is the first page of the case. State is held, sending,
// accepted, failed, not_sent after a drop, or none. Deadline is the triage
// deadline of a held page, and nil before the detector's first scheduler check
// of the case.
type LivePage struct {
	State    string     `json:"state"`
	Deadline *time.Time `json:"deadline,omitempty"`
	Text     string     `json:"text"`
}

// LiveInvestigator is the job of the case. State is none, queued,
// running, waiting for the next attempt, done, failed or cancelled.
// Queries are the evidence tool calls in the order the evidence service
// recorded them. QueriesFrom is evidence_service, or investigator_trace
// when the evidence service did not answer and the job's trace stands in.
type LiveInvestigator struct {
	State        string      `json:"state"`
	Since        *time.Time  `json:"since,omitempty"`
	Verification string      `json:"verification,omitempty"`
	Text         string      `json:"text"`
	Queries      []LiveQuery `json:"queries"`
	QueriesFrom  string      `json:"queries_from,omitempty"`
	// EvidenceAt is when the detector last read the case's evidence.
	EvidenceAt    *time.Time `json:"evidence_at,omitempty"`
	EvidenceError string     `json:"evidence_error,omitempty"`
}

// The states of a LiveInvestigator.
const (
	LiveJobNone      = "none"
	LiveJobQueued    = "queued"
	LiveJobRunning   = "running"
	LiveJobWaiting   = "waiting"
	LiveJobDone      = "done"
	LiveJobFailed    = "failed"
	LiveJobCancelled = "cancelled"
)

// LiveQuery is one evidence tool call, without its arguments or data.
type LiveQuery struct {
	At         time.Time `json:"at"`
	Tool       string    `json:"tool"`
	Label      string    `json:"label"`
	Status     string    `json:"status"`
	EvidenceID string    `json:"evidence_id"`
}

// LiveCheck is the detector's own scheduler check of the case: the one at the
// decision once it ran, else the one at detection. Requests counts the
// case's members, Matched those with a signed scheduler receipt, and
// Unexplained the others. Unchecked counts the members that the detector
// could not check by request ID.
type LiveCheck struct {
	Stage       string    `json:"stage"`
	CheckedAt   time.Time `json:"checked_at"`
	Answered    bool      `json:"answered"`
	EvidenceID  string    `json:"evidence_id,omitempty"`
	Coverage    string    `json:"coverage,omitempty"`
	Requests    int       `json:"requests"`
	Matched     int       `json:"matched"`
	Unexplained int       `json:"unexplained"`
	Unchecked   int       `json:"unchecked"`
	Text        string    `json:"text"`
	// NotConnected marks a check whose answer was that no job source is
	// connected. It holds no counts, because approval is unknown.
	NotConnected bool `json:"not_connected,omitempty"`
}

// liveEvidence holds the last evidence read of the live view's case, so
// polls of the page do not each ask the evidence service. final marks a
// read after the case's job ended: the tool calls cannot change then.
type liveEvidence struct {
	mu     sync.Mutex
	caseID string
	at     time.Time
	rows   []client.OperatorEvidence
	down   bool
	final  bool
}

func (w *Detector) handleLivePage(rw http.ResponseWriter, _ *http.Request, s *session) {
	w.writePage(rw, "live", w.shell(s, "live", pageTitle("Live", w.live.Name()), crumb{Label: "Live"}), liveStepNames)
}

func (w *Detector) handleLiveScript(rw http.ResponseWriter, _ *http.Request, _ *session) {
	rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	rw.Write(investigationScript)
	rw.Write(containmentScript)
	rw.Write(liveScript)
}

func (w *Detector) handleLiveJSON(rw http.ResponseWriter, r *http.Request, _ *session) {
	v, err := w.liveView(r.Context())
	if err != nil {
		w.log.Error("read the live view", "err", err)
		writeError(rw, http.StatusServiceUnavailable, "the live view could not be read")
		return
	}
	writeJSON(rw, http.StatusOK, v)
}

// liveView builds the live view at the current time.
func (w *Detector) liveView(ctx context.Context) (LiveView, error) {
	now := w.clock.Now().UTC()
	l := w.live
	v := LiveView{UpdatedAt: now, UpdatedText: "Updated " + now.Format("15:04:05") + " UTC"}
	if !l.Enabled() {
		v.Setup = liveSetup
		return v, nil
	}
	v.Name, v.Feed, v.Operation, v.CredentialRef = l.Name(), l.Feed, l.Operation, l.CredentialRef
	i := slices.IndexFunc(w.feeds, func(f config.Feed) bool { return f.Name == l.Feed })
	if i < 0 {
		v.Setup = "The live section names a feed that the detector does not pair. " + liveSetup
		return v, nil
	}
	v.Configured = true
	f := w.feeds[i]
	p, cur, win, err := w.liveOpenWindow(ctx, f, now)
	if err != nil {
		return v, err
	}
	v.Window = win
	b := w.baseline

	cursor, found, err := w.baselineCursor(ctx, f.Name)
	if err != nil {
		return v, err
	}
	if found {
		v.Window.Baseline.Impaired = w.baselineReport(cursor, true, now).Reason
	}
	if v.FeedState, err = w.liveFeed(ctx, f, cursor, found, cur.Prior(inquiry.PriorDays, b.period).From, now); err != nil {
		return v, err
	}
	if v.Closed, err = w.liveClosed(ctx, p, cursor, found, now); err != nil {
		return v, err
	}
	if v.Case, err = w.liveCase(ctx, p, now); err != nil {
		return v, err
	}
	if v.Refused, err = w.liveRefused(ctx, p, cur); err != nil {
		return v, err
	}
	if c := v.Case; c != nil && c.Investigation != nil {
		c.Investigation.Notes = append([]InvestigationNote{feedNote(v.FeedState)}, c.Investigation.Notes...)
	}
	return v, nil
}

// feedNote keeps the health of the paired feed beside the evidence.
func feedNote(f *LiveFeed) InvestigationNote {
	if f.Verified && f.Gap == nil {
		return InvestigationNote{Tone: toneHealthy, Text: f.Text}
	}
	return InvestigationNote{Tone: toneGap, Text: f.Text}
}

// liveRefused counts the requests of the credential on the operation that
// got no 2xx answer, in the current window cur or else in the window
// before it, so a refusal stays on screen for one more window.
func (w *Detector) liveRefused(ctx context.Context, p baselinePairing, cur inquiry.Interval) (*LiveRefused, error) {
	l := w.live
	sc := operationScope(p, l.Operation)
	last := inquiry.Interval{From: cur.From.Add(-w.baseline.window), To: cur.From}
	for i, win := range []inquiry.Interval{cur, last} {
		counts, err := w.store.BaselinePairStatuses(ctx, sc, l.Operation, l.CredentialRef, win.From, win.To, true)
		if err != nil {
			return nil, err
		}
		if len(counts) == 0 {
			continue
		}
		r := &LiveRefused{Window: "current", Start: win.From, End: win.To, Statuses: make([]LiveStatus, 0, len(counts))}
		if i == 1 {
			r.Window = "last"
		}
		for _, c := range counts {
			r.Requests += c.Requests
			r.Statuses = append(r.Statuses, LiveStatus{Status: c.Status, Requests: c.Requests})
		}
		r.Text = refusedText(r)
		return r, nil
	}
	return nil, nil
}

// refusedText says how many requests got which status, and in which
// window.
func refusedText(r *LiveRefused) string {
	which := "this window"
	if r.Window == "last" {
		which = "the last window"
	}
	where := fmt.Sprintf("in %s, %s to %s UTC", which, clockMinute(r.Start), clockMinute(r.End))
	if len(r.Statuses) == 1 {
		return fmt.Sprintf("%s got %d %s.", requestsText(r.Requests), r.Statuses[0].Status, where)
	}
	parts := make([]string, len(r.Statuses))
	for i, s := range r.Statuses {
		parts[i] = fmt.Sprintf("%s got %d", cases.Thousands(s.Requests), s.Status)
	}
	return fmt.Sprintf("%s got no 2xx answer %s: %s.", requestsText(r.Requests), where, strings.Join(parts, ", "))
}

func requestsText(n int64) string {
	if n == 1 {
		return "1 request"
	}
	return cases.Thousands(n) + " requests"
}

// liveOpenWindow counts the followed credential in the window that holds
// now, on the feed f that the live section names.
func (w *Detector) liveOpenWindow(ctx context.Context, f config.Feed, now time.Time) (baselinePairing, inquiry.Interval,
	*LiveWindow, error) {
	p, err := w.readPairing(ctx, f, false)
	if err != nil {
		return p, inquiry.Interval{}, nil, err
	}
	cur := inquiry.Interval{From: now.Truncate(w.baseline.window)}
	cur.To = cur.From.Add(w.baseline.window)
	win, err := w.liveWindow(ctx, p, cur, now)
	if err != nil {
		return p, cur, nil, err
	}
	win.State = LiveWindowOpen
	win.Label = fmt.Sprintf("requests %s to %s UTC, so far", clockMinute(cur.From), clockMinute(cur.To))
	return p, cur, win, nil
}

// baselineCursor returns the baseline cursor of the feed.
func (w *Detector) baselineCursor(ctx context.Context, name string) (cases.BaselineCursor, bool, error) {
	cursors, err := w.store.BaselineCursors(ctx)
	if err != nil {
		return cases.BaselineCursor{}, false, err
	}
	for _, c := range cursors {
		if c.Feed == name {
			return c, true, nil
		}
	}
	return cases.BaselineCursor{}, false, nil
}

// operationScope is the group of routes in which the baseline counts the
// operation: the group that approved its route, or the last group, which
// also takes the unapproved routes.
func operationScope(p baselinePairing, operation string) cases.BaselineScope {
	_, route, _ := strings.Cut(operation, " ")
	for _, g := range p.groups {
		if slices.Contains(g.Routes, route) {
			return g
		}
	}
	return p.groups[len(p.groups)-1]
}

// liveWindow counts the credential on the operation in win and in the same
// window of each earlier period, with the scope, the coverage and the
// surge rule of the baseline. The part of an open window that lies ahead
// does not make it partly observed.
func (w *Detector) liveWindow(ctx context.Context, p baselinePairing, win inquiry.Interval, now time.Time) (*LiveWindow, error) {
	l, b := w.live, w.baseline
	sc := operationScope(p, l.Operation)
	cov, err := w.store.BaselineCoverage(ctx, sc, win.Prior(inquiry.PriorDays, b.period).From, win.To)
	if err != nil {
		return nil, err
	}
	fc := feedCoverage(cov, staleSince(p.pairedAt, p.status, now), now, w.baseline.window)
	lw := &LiveWindow{Start: win.From, End: win.To, Bars: make([]LiveBar, inquiry.PriorDays+1)}
	var windows [inquiry.PriorDays + 1]inquiry.CountedWindow
	for k := 0; k <= inquiry.PriorDays; k++ {
		pw := win.Prior(k, b.period)
		c, err := w.store.BaselinePairCount(ctx, sc, l.Operation, l.CredentialRef, pw.From, pw.To, k == 0)
		if err != nil {
			return nil, err
		}
		seen := pw
		if seen.To.After(now) {
			seen.To = now
		}
		exceptions := c.Exceptions
		if k == 0 {
			exceptions = 0
		}
		cw := inquiry.CountedWindow{Observed: c.Observations > 0, Partial: c.Observations > 0 && fc.Partial(seen),
			Counts: []inquiry.Count{{Operation: l.Operation, Credential: l.CredentialRef, Successful: c.Successful,
				Exceptions: exceptions}}}
		windows[k] = cw
		lw.Bars[inquiry.PriorDays-k] = LiveBar{Start: pw.From, End: pw.To, PeriodsBack: k, Observed: cw.Observed,
			Partial: cw.Partial, Ordinary: k > 0 && cw.Observed && !cw.Partial && exceptions == 0, Requests: c.Requests,
			Successful: c.Successful, Label: w.barLabel(pw.From)}
		if k == 0 {
			lw.Requests, lw.Successful = c.Requests, c.Successful
		}
	}
	lw.SuccessText = successText(lw.Requests, lw.Successful)
	ordinary, median, threshold, learning := inquiry.CountedSurge(windows, b.surge,
		inquiry.Lead{Operation: l.Operation, Credential: l.CredentialRef})
	base := &LiveBaseline{State: LiveBaselineReady, Ordinary: ordinary, Needed: inquiry.MinPriorWindows,
		Priors: inquiry.PriorDays, Threshold: threshold}
	if learning {
		base.State, base.UsualText = LiveBaselineLearning, "The usual count is not known yet."
		base.Text = fmt.Sprintf("Baseline learning: %d of the %d ordinary earlier windows it needs. A surge needs %s.",
			ordinary, inquiry.MinPriorWindows, cases.Thousands(threshold))
	} else {
		base.Usual = &median
		base.UsualText = "Usually " + cases.Thousands(median) + " in this window."
		base.Text = fmt.Sprintf("Baseline ready: %d of %d earlier windows are ordinary. A surge needs %s.", ordinary,
			inquiry.PriorDays, cases.Thousands(threshold))
	}
	lw.Baseline = base
	return lw, nil
}

// barLabel names a window by its start: the clock time, or the date for a
// period of a day or more.
func (w *Detector) barLabel(t time.Time) string {
	if w.baseline.period >= 24*time.Hour {
		return t.UTC().Format("Jan 2")
	}
	return clockMinute(t)
}

func clockMinute(t time.Time) string { return t.UTC().Format("15:04") }

// successText says how many of the requests got a 2xx answer.
func successText(requests, successful int64) string {
	switch {
	case requests == 0:
		return "No requests yet."
	case requests == successful:
		return "All " + cases.Thousands(requests) + " got a 2xx answer."
	}
	return fmt.Sprintf("%s of %s got a 2xx answer.", cases.Thousands(successful), cases.Thousands(requests))
}

// liveClosed counts the next window of the baseline when it has closed and
// waits for its allowance, so its count stays on screen until the
// baseline compares it.
func (w *Detector) liveClosed(ctx context.Context, p baselinePairing, cursor cases.BaselineCursor, found bool,
	now time.Time) (*LiveWindow, error) {
	b := w.baseline
	win := inquiry.Interval{From: cursor.Next, To: cursor.Next.Add(b.window)}
	due := win.To.Add(b.allowance)
	if !found || win.To.After(now) || !due.After(now) {
		return nil, nil
	}
	lw, err := w.liveWindow(ctx, p, win, now)
	if err != nil {
		return nil, err
	}
	lw.State, lw.EvaluatesAt = LiveWindowClosed, &due
	lw.Label = fmt.Sprintf("requests %s to %s UTC, closed", clockMinute(win.From), clockMinute(win.To))
	lw.EvaluatesText = fmt.Sprintf("The detector compares this window at %s UTC.", due.UTC().Format("15:04:05"))
	return lw, nil
}

// liveFeed is the feed's coverage for the view, with the gap that matters
// for windows from since on.
func (w *Detector) liveFeed(ctx context.Context, f config.Feed, cursor cases.BaselineCursor, found bool, since,
	now time.Time) (*LiveFeed, error) {
	statuses, err := w.store.FeedStatuses(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]cases.FeedStatus{}
	for _, st := range statuses {
		byName[st.Name] = st
	}
	cursors := map[string]cases.BaselineCursor{}
	if found {
		cursors[f.Name] = cursor
	}
	fc, err := w.feedReport(ctx, f, byName, cursors, now)
	if err != nil {
		return nil, err
	}
	lf := &LiveFeed{State: fc.State, StateLabel: fc.StateLabel, Reason: fc.Reason,
		Verified: fc.State == string(feed.StateReceiving) && fc.FirstVerifiedRequest != nil}
	for _, g := range fc.Gaps {
		if g.End == nil || g.End.After(since) {
			lf.Gap = &g
			break
		}
	}
	lf.Text = "Feed: " + fc.StateLabel + "."
	if lf.Verified {
		lf.Text = "Feed: " + fc.StateLabel + ", verified by read-back."
	}
	switch g := lf.Gap; {
	case g == nil:
	case g.End == nil:
		lf.Text += fmt.Sprintf(" Open gap since %s UTC.", g.Start.UTC().Format("15:04:05"))
	default:
		lf.Text += fmt.Sprintf(" Gap from %s to %s UTC.", g.Start.UTC().Format("15:04:05"), g.End.UTC().Format("15:04:05"))
	}
	return lf, nil
}

// signInLiveName heads the live view while it shows a case of failed
// sign-ins.
const signInLiveName = "Failed sign-ins"

// liveCase shows the newest baseline case of the credential on the
// operation, or of failed sign-ins on the feed, unless it was resolved
// more than liveResolvedHold ago.
func (w *Detector) liveCase(ctx context.Context, p baselinePairing, now time.Time) (*LiveCase, error) {
	l := w.live
	incs, err := w.store.Incidents(ctx)
	if err != nil {
		return nil, err
	}
	var inc *cases.Incident
	for _, c := range slices.Backward(incs) {
		fp := c.Fingerprint
		followed := fp.Operation == l.Operation && fp.Key.CredentialRef == l.CredentialRef && !fp.NoCredential
		if !c.Baseline() || fp.BaselineFeed != l.Feed || (!followed && fp.Signal != detect.BaselineSignInFailures) {
			continue
		}
		if c.State == cases.StateResolved && now.Sub(c.ResolvedAt) > liveResolvedHold {
			continue
		}
		inc = &c
		break
	}
	if inc == nil {
		return nil, nil
	}
	rec, err := w.store.CaseRecord(ctx, inc.ID)
	if err != nil {
		return nil, err
	}
	var rows []client.OperatorEvidence
	var evidenceAt time.Time
	down := false
	if len(rec.Jobs) > 0 {
		rows, evidenceAt, down = w.liveEvidenceRows(ctx, rec, now)
	}
	v := w.withContainment(ctx, rec, buildCaseView(rec, rows, down))
	lc := &LiveCase{CaseID: v.CaseID, Link: "/cases/" + v.CaseID, Title: v.Title, State: v.State, StatusLabel: v.StatusLabel,
		OpenedAt: inc.OpenedAt, Page: livePage(rec), Investigator: liveInvestigator(rec, v, evidenceAt)}

	if err := w.liveCaseCounts(ctx, p, rec, lc, now); err != nil {
		return nil, err
	}
	if lc.Check = liveCheck(rec); lc.Check != nil && lc.Check.Answered {
		n := lc.Check.Unexplained
		lc.Unexplained = &n
	}
	lc.Steps = liveSteps(rec, lc)
	head := caseHead(rec)
	if lc.Window != nil {
		head = countHead(rec, lc.Observed, lc.Usual, lc.Window.End.Sub(lc.Window.Start))
	}
	// The live view follows the latest attempt only. The case page keeps
	// the earlier ones.
	if lc.Investigation = investigationOf(rec, v, rows, head, w.sprites); lc.Investigation != nil {
		lc.Investigation.dropEarlierAttempts()
	}
	lc.Containment = v.Containment
	if signInCaseRecord(rec) {
		lc.Name, lc.Operation = signInLiveName, rec.Incident.Fingerprint.Operation
	}
	return lc, nil
}

// liveCaseCounts counts the case window again from the store, beside the
// counts that the case's job froze. A case without a window keeps none.
func (w *Detector) liveCaseCounts(ctx context.Context, p baselinePairing, rec cases.CaseRecord, lc *LiveCase, now time.Time) error {
	var win inquiry.Interval
	var signal *cases.JobSignal
	if len(rec.Jobs) > 0 {
		signal = rec.Jobs[0].Signal
	}
	switch {
	case signal != nil:
		win = inquiry.Interval{From: signal.WindowStart, To: signal.WindowEnd()}
	case len(rec.Findings) > 0:
		last := rec.Findings[len(rec.Findings)-1]
		win = inquiry.Interval{From: last.WindowStart, To: last.WindowEnd}
	default:
		return nil
	}
	fp := rec.Incident.Fingerprint
	signIn := fp.Signal == detect.BaselineSignInFailures
	var err error
	if signIn {
		lc.Window, err = w.signInLiveWindow(ctx, p, fp.Operation, win, now)
	} else {
		lc.Window, err = w.liveWindow(ctx, p, win, now)
	}
	if err != nil {
		return err
	}
	lc.Window.State = LiveWindowCase
	lc.Window.Label = fmt.Sprintf("successful, case window %s to %s UTC", clockMinute(win.From), clockMinute(win.To))
	lc.Observed = int(lc.Window.Successful)
	if signIn {
		lc.Window.Label = fmt.Sprintf("failed sign-ins, case window %s to %s UTC", clockMinute(win.From), clockMinute(win.To))
		lc.Observed = int(lc.Window.Failed)
	}
	if signal != nil {
		// The job froze the checked counts. A later line can change the
		// store's count, never the case.
		lc.Observed = signal.Reads
		if lc.Window.Baseline.State == LiveBaselineReady {
			lc.Usual = &signal.ExpectedRequests
		}
	}
	lc.CountText = "Usually: not known, because the baseline was still learning."
	if lc.Usual != nil {
		lc.CountText = "Usually " + thousands(*lc.Usual) + " in this window."
	}
	return nil
}

// liveEvidenceRows returns the case's evidence rows. It reads them again
// at most every liveEvidenceEvery while the job is pending, and once more
// after the job ends. down reports that the last read got no answer.
func (w *Detector) liveEvidenceRows(ctx context.Context, rec cases.CaseRecord, now time.Time) (rows []client.OperatorEvidence,
	at time.Time, down bool) {
	e := &w.liveEv
	e.mu.Lock()
	defer e.mu.Unlock()
	caseID := rec.Incident.CaseID()
	pending := slices.ContainsFunc(rec.Jobs, func(j cases.JobRecord) bool { return j.Status == cases.JobPending })
	if e.caseID == caseID && (e.final || now.Sub(e.at) < liveEvidenceEvery) {
		return e.rows, e.at, e.down
	}
	rctx, cancel := context.WithTimeout(ctx, liveEvidenceTimeout)
	defer cancel()
	fetched, err := w.evidence.Evidence(rctx, caseID)
	if err != nil {
		w.log.Warn("evidence service did not answer for the live view", "case_id", caseID, "err", err)
	}
	e.caseID, e.at, e.rows, e.down = caseID, now, fetched, err != nil
	e.final = !pending && err == nil
	return e.rows, e.at, e.down
}

// livePage shows the first page of the case.
func livePage(rec cases.CaseRecord) LivePage {
	d, ok := firstPage(rec.Deliveries)
	if !ok {
		return LivePage{State: "none", Text: "No page is queued."}
	}
	switch {
	case checkingJobSource(rec, d):
		return LivePage{State: "held", Text: "Held while the detector checks whether job history is connected."}
	case d.TriageHold == cases.TriageHeld:
		return LivePage{State: "held", Deadline: optionalTime(d.TriageUntil),
			Text: fmt.Sprintf("Held until %s UTC, so a late receipt can still explain the requests.",
				d.TriageUntil.UTC().Format("15:04:05"))}
	case explainedDrop(d):
		return LivePage{State: "not_sent", Text: "Not sent. The detector's check found approved, signed work for every request."}
	case d.TriageHold == cases.TriageDropped:
		return LivePage{State: "not_sent", Text: "Not sent. " + cases.TriageText(d.TriageReason)}
	case d.Status == cases.DeliveryAccepted:
		return LivePage{State: "accepted", Text: "Sent. The notifier's provider accepted the page."}
	case d.Status == cases.DeliveryFailed:
		return LivePage{State: "failed", Text: fmt.Sprintf("Failed after %d attempts.", d.Attempts)}
	}
	return LivePage{State: "sending", Text: "Released. The notifier is sending the page."}
}

// liveInvestigator shows the job of the case. A pending job runs while
// its latest audit row is a claim; after an attempt that ended without an
// answer, it waits for the next attempt. A pending job with an answer is
// done: the detector's fixed rule decides the held page.
func liveInvestigator(rec cases.CaseRecord, v CaseView, evidenceAt time.Time) LiveInvestigator {
	li := LiveInvestigator{Queries: []LiveQuery{}, EvidenceAt: optionalTime(evidenceAt)}
	if len(rec.Jobs) == 0 {
		li.State, li.Text = LiveJobNone, "No investigation runs for this case."
		return li
	}
	j := rec.Jobs[len(rec.Jobs)-1]
	switch {
	case j.Status == cases.JobDone || j.Status == cases.JobPending && j.Result != nil:
		li.State, li.Text = LiveJobDone, "Done without an answer from the investigator."
		if d, ok := firstPage(rec.Deliveries); ok && explainedDrop(d) && j.Result == nil {
			li.Text = "Not woken. The detector's receipt check explained every request."
		}
		if r := j.Result; r != nil {
			li.Since, li.Verification = optionalTime(r.ReceivedAt), string(r.Verification)
			li.Text = fmt.Sprintf("Answered at %s UTC. The detector's check of the answer: %s.", r.ReceivedAt.UTC().Format("15:04:05"),
				r.Verification)
		}
	case j.Status == cases.JobFailed:
		li.State, li.Text = LiveJobFailed, "Failed. The investigation could not finish."
	case j.Status == cases.JobCancelled:
		li.State, li.Text = LiveJobCancelled, "Cancelled, because the case was resolved."
	default:
		var last *cases.AuditEntry
		for i, a := range rec.Audit {
			if (a.Action == cases.AuditJobClaimed || a.Action == cases.AuditJobResult) && !a.At.Before(j.CreatedAt) {
				last = &rec.Audit[i]
			}
		}
		switch {
		case last == nil:
			li.State, li.Text = LiveJobQueued, queuedText
		case last.Action == cases.AuditJobClaimed:
			li.State, li.Since = LiveJobRunning, optionalTime(last.At)
			li.Text = fmt.Sprintf("Working since %s UTC.", last.At.UTC().Format("15:04:05"))
		default:
			li.State, li.Since = LiveJobWaiting, optionalTime(last.At)
			li.Text = "No answer yet. The detector runs the next attempt when it is due."
		}
	}
	if v.EvidenceError != "" {
		li.EvidenceError = "The evidence service did not answer, so the queries are not known."
		if j.Result != nil {
			li.EvidenceError = "The evidence service did not answer. The queries are as the investigator reports them."
			li.QueriesFrom = "investigator_trace"
			for _, t := range traceEntries(j.Result.Trace) {
				li.Queries = append(li.Queries, LiveQuery{At: t.At, Label: t.Source, Status: t.Status, EvidenceID: t.EvidenceID})
			}
		}
		return li
	}
	li.QueriesFrom = "evidence_service"
	for _, e := range v.Evidence {
		if e.Kind == evidenceKindTool {
			li.Queries = append(li.Queries, LiveQuery{At: e.CollectedAt, Tool: e.Tool, Label: e.Label, Status: e.Status,
				EvidenceID: e.EvidenceID})
		}
	}
	if jobStarting(li) {
		li.Text = fmt.Sprintf("Woken at %s UTC. The investigator has not asked for evidence yet.", li.Since.UTC().Format("15:04:05"))
	}
	return li
}

// jobStarting reports a running job whose current attempt has made no
// evidence query yet, as the evidence service lists them: the
// investigator is still starting, as the investigation region says too.
func jobStarting(li LiveInvestigator) bool {
	if li.State != LiveJobRunning || li.Since == nil || li.QueriesFrom != "evidence_service" {
		return false
	}
	return !slices.ContainsFunc(li.Queries, func(q LiveQuery) bool { return !q.At.Before(*li.Since) })
}

// liveCheck shows the detector's latest scheduler check of the case.
func liveCheck(rec cases.CaseRecord) *LiveCheck {
	c, stage := rec.DecisionCheck, "At the decision"
	if c == nil {
		c, stage = rec.DetectionCheck, "At detection"
	}
	if c == nil {
		return nil
	}
	lc := &LiveCheck{Stage: string(c.Stage), CheckedAt: c.CheckedAt}
	if c.Status == cases.CheckNotConnected {
		lc.NotConnected, lc.EvidenceID = true, c.EvidenceID
		lc.Text = stage + ": " + report.ApprovalUnknown
		return lc
	}
	if c.Status != statusOK {
		lc.Text = stage + ", the detector's check got no answer."
		return lc
	}
	members := max(c.Requests, c.Reads)
	lc.Answered, lc.EvidenceID, lc.Coverage = true, c.EvidenceID, c.Coverage
	lc.Requests, lc.Matched, lc.Unexplained, lc.Unchecked = members, c.Signed, members-c.Signed, members-c.Requests
	lc.Text = stage + ": " + matchedText(lc.Matched) + " " + unexplainedText(lc.Unexplained)
	if lc.Unchecked > 0 {
		lc.Text += fmt.Sprintf(" The detector could not check %s of them by request ID.", thousands(lc.Unchecked))
	}
	return lc
}

func matchedText(n int) string {
	if n == 1 {
		return "1 matches a signed scheduler receipt."
	}
	return thousands(n) + " match signed scheduler receipts."
}

func unexplainedText(n int) string {
	if n == 1 {
		return "1 is unexplained."
	}
	return thousands(n) + " are unexplained."
}
