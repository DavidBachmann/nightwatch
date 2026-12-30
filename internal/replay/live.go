package replay

import (
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// PublicLive converts one frame of the live view.
func PublicLive(v detector.LiveView, s Scope) (Live, error) {
	c, err := newConv(s)
	if err != nil {
		return Live{}, err
	}
	l := c.live(v)
	return l, c.done()
}

func (c *conv) live(v detector.LiveView) Live {
	l := Live{Configured: v.Configured, Name: c.s.Names.Vendor, Operation: c.routeOrApp(v.Operation), UpdatedAt: c.at("updated_at", v.UpdatedAt)}
	l.UpdatedText = updatedText(l.UpdatedAt)
	if !v.Configured {
		l.Setup = setupText
		return l
	}
	if v.FeedState == nil || v.Window == nil {
		c.fail("window", "missing from a view that follows a key")
		return l
	}
	l.FeedState = c.feed("feed_state", *v.FeedState)
	l.Window = c.window("window", v.Window)
	l.Closed = c.window("closed", v.Closed)
	l.Case = c.liveCase("case", v.Case)
	l.Refused = c.refused("refused", v.Refused)
	// The live view keeps the health of the feed beside the evidence, as
	// the detector's first note does.
	if l.Case != nil && l.Case.Investigation != nil {
		tone := "gap"
		if l.FeedState.Verified && l.FeedState.Gap == nil {
			tone = "healthy"
		}
		l.Case.Investigation.Notes = []Note{{Tone: tone, Text: l.FeedState.Text}}
	}
	return l
}

func (c *conv) feed(f string, v detector.LiveFeed) *Feed {
	o := &Feed{State: c.oneOf(f+".state", v.State, feedStates), Verified: v.Verified}
	o.StateLabel = feedLabels[o.State]
	if g := v.Gap; g != nil {
		o.Gap = &Gap{Start: c.at(f+".gap.start", g.Start), End: c.atPtr(f+".gap.end", g.End), Lost: c.count64Ptr(f+".gap.lost", g.Lost)}
	}
	o.Text = feedText(*o)
	return o
}

func (c *conv) window(f string, w *detector.LiveWindow) *Window {
	if w == nil {
		return nil
	}
	o := &Window{State: c.oneOf(f+".state", w.State, windowStates), Start: c.at(f+".start", w.Start), End: c.at(f+".end", w.End),
		Requests: c.count(f+".requests", w.Requests), Successful: c.count(f+".successful", w.Successful), SignIn: w.SignIn,
		Failed: c.count(f+".failed", w.Failed), EvaluatesAt: c.atPtr(f+".evaluates_at", w.EvaluatesAt), Bars: []Bar{}}
	bars := list(c, f+".bars", w.Bars)
	var period time.Duration
	if len(bars) > 1 {
		period = bars[1].Start.Sub(bars[0].Start)
	}
	for i, b := range bars {
		p := fmt.Sprintf("%s.bars[%d]", f, i)
		bar := Bar{Start: c.at(p+".start", b.Start), End: c.at(p+".end", b.End), PeriodsBack: c.countInt(p+".periods_back", b.PeriodsBack),
			Observed: b.Observed, Partial: b.Partial, Ordinary: b.Ordinary, Requests: c.count(p+".requests", b.Requests),
			Successful: c.count(p+".successful", b.Successful), Failed: c.count(p+".failed", b.Failed)}
		bar.Label = barLabel(bar.Start, period)
		o.Bars = append(o.Bars, bar)
	}
	if w.Baseline == nil {
		c.fail(f+".baseline", "missing")
		return o
	}
	b := w.Baseline
	o.Baseline = &Baseline{State: c.oneOf(f+".baseline.state", b.State, baselineStates), Ordinary: c.count(f+".baseline.ordinary_priors", b.Ordinary),
		Needed: c.countInt(f+".baseline.needed_priors", b.Needed), Priors: c.countInt(f+".baseline.prior_windows", b.Priors),
		Usual: c.count64Ptr(f+".baseline.usual", b.Usual), Threshold: c.count(f+".baseline.surge_threshold", b.Threshold)}
	if b.Impaired != "" {
		o.Baseline.Impaired = impairedText
	}
	o.Baseline.Text, o.Baseline.UsualText = baselineText(*o.Baseline), usualText(o.Baseline.Usual)
	o.Label, o.SuccessText = windowLabel(*o), successText(o.Requests, o.Successful)
	if o.EvaluatesAt != nil {
		o.EvaluatesText = evaluatesText(*o.EvaluatesAt)
	}
	return o
}

func (c *conv) refused(f string, r *detector.LiveRefused) *Refused {
	if r == nil {
		return nil
	}
	o := &Refused{Window: c.oneOf(f+".window", r.Window, refusedWindows), Start: c.at(f+".start", r.Start), End: c.at(f+".end", r.End),
		Requests: c.count(f+".requests", r.Requests), Statuses: []Status{}}
	for i, s := range list(c, f+".statuses", r.Statuses) {
		p := fmt.Sprintf("%s.statuses[%d]", f, i)
		if s.Status < 100 || s.Status > 599 {
			c.fail(p+".status", "not an HTTP status")
		}
		o.Statuses = append(o.Statuses, Status{Status: s.Status, Requests: c.count(p+".requests", s.Requests)})
	}
	if len(o.Statuses) == 0 {
		c.fail(f+".statuses", "empty")
		return o
	}
	o.Text = refusedText(*o)
	return o
}

func (c *conv) liveCase(f string, v *detector.LiveCase) *LiveCase {
	if v == nil {
		return nil
	}
	lc := &LiveCase{CaseID: c.caseID(f+".case_id", v.CaseID), State: c.oneOf(f+".state", v.State, caseStates),
		OpenedAt: c.at(f+".opened_at", v.OpenedAt), Observed: c.countInt(f+".observed", v.Observed), Usual: c.countPtr(f+".usual", v.Usual),
		Window: c.window(f+".window", v.Window), Page: c.livePage(f+".page", v.Page),
		Investigator: c.liveInvestigator(f+".investigator", v.Investigator), Check: c.liveCheck(f+".check", v.Check),
		Unexplained: c.countPtr(f+".unexplained", v.Unexplained)}
	signIn := lc.Window != nil && lc.Window.SignIn
	lc.Title, lc.StatusLabel, lc.CountText = caseTitle(signIn, c.s.Names), caseStateWords[lc.State][0], caseCountText(lc.Usual)
	if signIn {
		lc.Name, lc.Operation = signInName, c.routeOrApp(v.Operation)
	}
	lc.Investigation = c.investigation(f+".investigation", v.Investigation)
	lc.Containment = c.containment(f+".containment", v.Containment)
	withRecommendation(lc.Investigation, lc.Containment)
	lc.Steps = c.steps(f+".steps", v.Steps, lc)
	return lc
}

func (c *conv) livePage(f string, p detector.LivePage) LivePage {
	o := LivePage{State: c.oneOf(f+".state", p.State, pageStates), Deadline: c.atPtr(f+".deadline", p.Deadline)}
	o.Text = livePageText(o)
	return o
}

func (c *conv) liveInvestigator(f string, v detector.LiveInvestigator) LiveInvestigator {
	o := LiveInvestigator{State: c.oneOf(f+".state", v.State, jobStates), Since: c.atPtr(f+".since", v.Since),
		Verification: c.oneOf(f+".verification", v.Verification, verifications), Queries: []Query{},
		QueriesFrom: c.oneOf(f+".queries_from", v.QueriesFrom, queriesFrom), EvidenceAt: c.atPtr(f+".evidence_at", v.EvidenceAt)}
	if v.EvidenceError != "" {
		o.EvidenceError = evidenceDown
	}
	// Queries from the investigator's trace carry its own labels, so the
	// public frame lists only the evidence service's.
	if o.QueriesFrom == "evidence_service" {
		for i, q := range list(c, f+".queries", v.Queries) {
			p := fmt.Sprintf("%s.queries[%d]", f, i)
			pq := Query{At: c.at(p+".at", q.At), Tool: c.oneOf(p+".tool", q.Tool, tools), Status: c.oneOf(p+".status", q.Status, evidenceStates),
				EvidenceID: c.evidenceID(p+".evidence_id", q.EvidenceID)}
			pq.Label = evidenceLabel("tool", pq.Tool)
			o.Queries = append(o.Queries, pq)
		}
	}
	o.Text = investigatorText(o)
	return o
}

// jobStarting reports a running job whose current attempt has made no
// evidence query yet, as the detector decides it: the investigator is still
// starting.
func jobStarting(li LiveInvestigator) bool {
	if li.State != "running" || li.Since == nil || li.QueriesFrom != "evidence_service" {
		return false
	}
	return !slices.ContainsFunc(li.Queries, func(q Query) bool { return !q.At.Before(*li.Since) })
}

func (c *conv) liveCheck(f string, v *detector.LiveCheck) *LiveCheck {
	if v == nil {
		return nil
	}
	o := &LiveCheck{Stage: c.oneOf(f+".stage", v.Stage, checkStages), CheckedAt: c.at(f+".checked_at", v.CheckedAt), Answered: v.Answered,
		EvidenceID: c.optionalEvidenceID(f+".evidence_id", v.EvidenceID), Coverage: c.oneOf(f+".coverage", v.Coverage, coverages),
		Requests: c.countInt(f+".requests", v.Requests), Matched: c.countInt(f+".matched", v.Matched),
		Unexplained: c.countInt(f+".unexplained", v.Unexplained), Unchecked: c.countInt(f+".unchecked", v.Unchecked),
		NotConnected: v.NotConnected}
	o.Text = checkText(*o)
	return o
}

// The labels that a step of the live view may carry.
var stepLabelSet = []string{"Surge detected", "Alert held", "Investigator", "Evidence", "Receipt check", "Alert", "Resolved",
	"Baseline break", "Sign-in failures", "Alert not held", "Alert not sent", "Alert accepted", "Alert failed", "Alert sent", "Acknowledged"}

// alertLabels give the label of a step in an older capture, which named
// the alert a page, in the words of the current pages.
var alertLabels = map[string]string{"Page held": "Alert held", "Page": "Alert", "Page not held": "Alert not held",
	"Page not sent": "Alert not sent", "Page accepted": "Alert accepted", "Page failed": "Alert failed", "Page sent": "Alert sent"}

// stepLabel gives a label of a step in the words of the current pages.
func stepLabel(label string) string {
	if l, ok := alertLabels[label]; ok {
		return l
	}
	return label
}

// steps converts the steps of a case. Each keeps its name, state, tone
// and times. Its words come from the templates, with the case's checked
// counts.
func (c *conv) steps(f string, steps []detector.LiveStep, lc *LiveCase) []Step {
	out := []Step{}
	for i, s := range list(c, f, steps) {
		p := fmt.Sprintf("%s[%d]", f, i)
		st := Step{Name: c.oneOf(p+".name", s.Name, stepNames), State: c.oneOf(p+".state", s.State, stepStates),
			Tone: c.oneOf(p+".tone", s.Tone, tones), Label: c.fixed(p+".label", stepLabel(s.Label), stepLabelSet), At: c.atPtr(p+".at", s.At),
			Until: c.atPtr(p+".until", s.Until)}
		st.Text, st.Short = stepText(st, lc)
		out = append(out, st)
	}
	return out
}

func stepText(s Step, lc *LiveCase) (text, short string) {
	if s.Name == "resolution" && s.State == "pending" && approved(lc.Containment) {
		switch {
		case lc.Containment.Action == "invalidate_session":
			return sessionOpenText, "open"
		// Only a verified effect shows that the old password no longer
		// works: the application's acceptance does not prove it.
		case lc.Containment.Action == resetKind && containEnd(lc.Containment) == endContainVerified:
			return resetOpenText, "open"
		}
		return "Open. The case stays open for review after the approved containment.", "open"
	}
	if s.State == "pending" && s.Name != "surge" {
		return "", "-"
	}
	switch s.Name {
	case "surge":
		return surgeText(lc)
	case "hold":
		if s.State == "active" && s.Until != nil {
			return "Held until " + clock(*s.Until) + " UTC.", "held"
		}
		if s.Label == "Alert not held" {
			return "Not held. The alert went to the notifier at once.", "not held"
		}
	case "investigator":
		switch li := lc.Investigator; {
		case li.State == "queued" || jobStarting(li):
			return investigatorText(li), "starting"
		case li.State == "running":
			return investigatorText(li), "working"
		}
		return investigatorText(lc.Investigator), lc.Investigator.State
	case "evidence":
		n := len(lc.Investigator.Queries)
		if n == 1 {
			return "1 evidence query so far.", "1 query"
		}
		return thousands(n) + " evidence queries so far.", thousands(n) + " queries"
	case "check":
		if lc.Window != nil && lc.Window.SignIn {
			return "Not needed. No signed job receipt can explain a failed sign-in.", "not needed"
		}
		if k := lc.Check; k != nil && k.Answered {
			return checkText(*k), thousands(k.Unexplained) + " unexplained"
		} else if k != nil {
			return checkText(*k), "no count"
		}
	case "page":
		return livePageText(lc.Page), pageWords[lc.Page.State][0]
	case "resolution":
		if s.Label == "Acknowledged" {
			return "An operator acknowledged the case.", "acknowledged"
		}
	}
	w := stepWords[s.Name][s.State]
	return w[0], w[1]
}

// surgeText words the count that opened the case.
func surgeText(lc *LiveCase) (text, short string) {
	w := lc.Window
	if w == nil || w.Baseline == nil {
		return lc.Title + ".", "opened"
	}
	span := clockMinute(w.Start) + " to " + clockMinute(w.End) + " UTC"
	need := thousands(w.Baseline.Threshold)
	switch {
	case w.SignIn && lc.Usual != nil:
		return fmt.Sprintf("%s failed sign-ins in %s, usually %s. A case needs %s.", thousands(lc.Observed), span, thousands(*lc.Usual), need),
			thousands(lc.Observed) + ", usual " + thousands(*lc.Usual)
	case w.SignIn:
		return fmt.Sprintf("%s failed sign-ins in %s, the usual count was not known. A case needs %s.", thousands(lc.Observed), span, need),
			thousands(lc.Observed) + " failed"
	case lc.Usual == nil:
		return fmt.Sprintf("%s successful in %s. The baseline was still learning, so a surge needs %s.", thousands(lc.Observed), span, need),
			thousands(lc.Observed) + " successful"
	}
	return fmt.Sprintf("%s successful in %s, usually %s. A surge needs %s.", thousands(lc.Observed), span, thousands(*lc.Usual), need),
		thousands(lc.Observed) + ", usual " + thousands(*lc.Usual)
}

// period returns a baseline period such as 1h0m0s: whole minutes from one
// minute to 31 days. Empty stays empty.
func (c *conv) period(f, v string) string {
	if v == "" {
		return ""
	}
	d, err := time.ParseDuration(v)
	if err != nil || d.String() != v || d < time.Minute || d > 31*24*time.Hour || d%time.Minute != 0 {
		c.fail(f, "not a baseline period such as 1h0m0s")
		return ""
	}
	return v
}

// routeOrApp returns an allowlisted operation, and else the app's display
// name, which the live view shows in its place.
func (c *conv) routeOrApp(v string) string {
	if op := c.operation(v); op != "" {
		return op
	}
	return c.s.Names.App
}

// fixed returns v when it is one of the fixed labels in set. It is
// oneOf for labels.
func (c *conv) fixed(f, v string, set []string) string {
	if slices.Contains(set, v) {
		return v
	}
	c.fail(f, "not one of the fixed labels")
	return ""
}
