package replay

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// The Activity column of a public replay site: what happened during the
// run, in fixed sentences filled with checked values from the public
// frames. Each entry has the detector's time of the frame that first showed
// it. An entry never says why the investigator chose something: the
// frames hold no reasoning.

// The sources of an Activity entry, besides the app's display name.
const (
	sourceDetector     = "Detector"
	sourceSprites      = "Sprites"
	sourceInvestigator = "Investigator"
	sourceEvidence     = "Evidence"
	sourceNotifier     = "Notifier"
	sourceNightwatch   = "Nightwatch"
)

// The fixed sentences of the Activity column.
const (
	spriteText    = "The detector woke a Fly Sprite for the investigator."
	fallbackText  = "No checked model report shows. The detector built a rule-based report from the evidence alone."
	failedText    = "The investigation could not finish."
	uncheckedText = "The detector could not check the investigator's answer."
)

// closingTexts end the Activity of a finished run, one for each way that
// it can end: see outcome. After an approved containment, the line tells
// how far it got, so it never says that an operator would still decide
// on an action that worked.
var closingTexts = map[string]string{
	"reported":    "Investigation finished. The detector reported the case: the evidence explains it.",
	"needs_human": "Investigation finished. The case waits for human review, and an operator would decide what to do.",
	"resolved":    "An operator resolved the case. The replay ends here.",
	"failed":      "The investigation did not finish. An operator would decide what to do with the case.",
	endContainPending: "Investigation finished. An operator approved the containment. " +
		"The capture ended before the detector counted its effect.",
	endContainVerified: "Investigation finished. An operator approved the containment, and the detector verified its effect. " +
		"The replay ends here.",
	endContainUnverified: "Investigation finished. An operator approved the containment, but no request came after it, " +
		"so the detector could not verify its effect.",
	endContainFailed: "Investigation finished. An operator approved the containment, but requests still succeeded after it. " +
		"An operator would decide what to do next.",
	endContainRefused: "Investigation finished. An operator approved the containment, but the application did not confirm it. " +
		"An operator would decide what to do next.",
}

// The ends of a run with an approved containment: see containEnd.
const (
	endContainPending    = "contain_pending"
	endContainVerified   = "contain_verified"
	endContainUnverified = "contain_unverified"
	endContainFailed     = "contain_failed"
	endContainRefused    = "contain_refused"
)

// incompleteText ends the Activity of a run whose capture ended before it
// showed one agreed final state of the case.
const incompleteText = "The capture ended before it showed the final state of the case. This replay is incomplete."

// moment is one public frame at the detector's time: a frame of the live view
// or of the case page.
type moment struct {
	At   time.Time
	Live *Live
	Case *CaseLive
}

// activity builds the entries of one run from its moments in time order.
type activity struct {
	app, vendor, caseID, title string
	start, end                 time.Time
	entries                    []detector.DemoEntry

	opened, traffic, acknowledged, started, sessions, pattern, handoff, tree bool
	calls, branches, told                                                    map[string]bool
	topics                                                                   map[string]string
	// checkSpan is the span from detection to the detector's check of a
	// verified answer, when the frames show both times.
	checkSpan time.Duration
	checked   bool
	// emailed marks a run whose first page has its own email entry.
	emailed bool
	// base is the effect of the effect entry of each effect state, counted
	// the last count of that state that a frame showed, and grew each later
	// count, at the frame that first showed it.
	base    map[string]ContainmentEffect
	counted map[string]int64
	grew    []growth
	// contain and liveContain are the containments of the last case frame
	// and of the last live frame. The case page shows the first.
	contain, liveContain *Containment
	// size is the bytes of the entries so far, and full is set once the
	// entries pass the Activity's budget.
	size int
	full bool
}

// activityOf returns the Activity entries of a run, newest first. title is
// the case's public title, and start and end bound the run. ending is how
// a finished run ended, as outcome names it, and empty for an incomplete
// run; it picks the closing entry. deliveries are the emails of the final
// case view; each one that the email provider answered within the run gets
// an entry at the time of the answer. It refuses a moment of another case,
// so the entries of two cases never mix, and an Activity over its budget,
// which every page of the site would repeat.
func activityOf(moments []moment, names Names, caseID, title string, start, end time.Time, ending string,
	deliveries []Delivery) ([]detector.DemoEntry, error) {
	a := &activity{app: names.App, vendor: names.Vendor, caseID: caseID, title: title, start: start, end: end, calls: map[string]bool{},
		branches: map[string]bool{}, told: map[string]bool{}, topics: map[string]string{}, base: map[string]ContainmentEffect{},
		counted: map[string]int64{}}
	a.checkSpan, _, a.checked = detectionToCheck(moments)
	var emails []Delivery
	for _, d := range deliveries {
		if d.At != nil && !d.At.After(end) {
			emails = append(emails, d)
			a.emailed = a.emailed || d.Kind == string(cases.KindPage) && d.UpdateNo == 1
		}
	}
	for _, m := range moments {
		if (m.Live != nil && m.Live.Case != nil && m.Live.Case.CaseID != caseID) || (m.Case != nil && m.Case.CaseID != caseID) {
			return nil, errors.New("activity: a frame shows another case")
		}
		a.moment(m)
	}
	a.tellGrowth()
	for _, d := range emails {
		text, tone := deliveryText(d)
		a.add(*d.At, *d.At, sourceNotifier, "", tone, text)
	}
	text, ok := closingTexts[ending]
	c := a.contain
	if c == nil {
		c = a.liveContain
	}
	// After a verified end of a session, the run closes with what stays
	// true: the session's refused requests, and a password that still
	// works. After a verified reset, it closes with the ended sessions and
	// what the application refused.
	switch {
	case ending != endContainVerified || c == nil:
	case c.Action == "invalidate_session":
		text = stillTrue(a.containTarget(c), c.Effect.Refused)
	case c.Action == resetKind:
		requests, signIns := effectParts(c.Effect)
		text = resetTrue(a.containTarget(c), requests, signIns)
	}
	if ok {
		a.add(end, end, sourceNightwatch, "", "", text)
	} else {
		a.add(end, end, sourceNightwatch, "", detector.ActivityFollow, incompleteText)
	}
	slices.SortStableFunc(a.entries, func(x, y detector.DemoEntry) int { return x.At.Compare(y.At) })
	if a.full {
		return nil, fmt.Errorf("activity: the run tells more than %d entries or %d bytes", limits.activityEntries, limits.activityBytes)
	}
	// The column shows the newest entry first. The entries of one moment
	// turn around too, so the last step of that moment comes first.
	slices.Reverse(a.entries)
	return a.entries, nil
}

// detectionToCheck returns the span from the case's opening to the
// detector's check of the investigator's answer, and the time of that
// check, from the case's own times on the live frames. It counts only a
// check that verified the answer, and reports false when no frame shows
// both times.
func detectionToCheck(moments []moment) (span time.Duration, checked time.Time, ok bool) {
	var opened time.Time
	for _, m := range moments {
		if m.Live == nil || m.Live.Case == nil {
			continue
		}
		lc := m.Live.Case
		if opened.IsZero() {
			opened = lc.OpenedAt
		}
		if i := lc.Investigator; i.State == "done" && i.Verification == "verified" && i.Since != nil {
			checked = *i.Since
			break
		}
	}
	if opened.IsZero() || checked.IsZero() || checked.Before(opened) {
		return 0, time.Time{}, false
	}
	return checked.Sub(opened), checked, true
}

// add appends an entry at the time at, which must not be later than the
// frame that showed it nor earlier than the run. Past the budget, it only
// marks the Activity full.
func (a *activity) add(at, frame time.Time, source, kind, tone, text string, links ...detector.DemoLink) {
	size := len(source) + len(kind) + len(tone) + len(text)
	for _, l := range links {
		size += len(l.Label) + len(l.URL)
	}
	if a.size += size; a.full || a.size > limits.activityBytes || len(a.entries) >= limits.activityEntries {
		a.full = true
		return
	}
	if at.IsZero() || at.After(frame) {
		at = frame
	}
	if at.Before(a.start) {
		at = a.start
	}
	a.entries = append(a.entries, detector.DemoEntry{At: at, Source: source, Kind: kind, Tone: tone, Text: text, Links: links})
}

func (a *activity) caseLink() detector.DemoLink {
	return detector.DemoLink{Label: "Open " + a.caseID, URL: "/cases/" + a.caseID}
}

func (a *activity) evidenceLink(id string) []detector.DemoLink {
	if id == "" {
		return nil
	}
	return []detector.DemoLink{{Label: "Evidence " + id, URL: "/cases/" + a.caseID + "#" + id}}
}

func (a *activity) sectionLink(label, section string) detector.DemoLink {
	return detector.DemoLink{Label: label, URL: "/cases/" + a.caseID + "#" + section}
}

func (a *activity) moment(m moment) {
	var lc *LiveCase
	var inv *Investigation
	var cont *Containment
	state, page := "", ""
	switch {
	case m.Live != nil && m.Live.Case != nil:
		lc, inv, cont, state, page = m.Live.Case, m.Live.Case.Investigation, m.Live.Case.Containment, m.Live.Case.State, m.Live.Case.Page.State
	case m.Case != nil:
		inv, cont, state, page = m.Case.Investigation, m.Case.Containment, m.Case.State, m.Case.Page.State
	default:
		return
	}
	if lc != nil && !a.traffic {
		a.trafficEntry(lc, m.At)
	}
	if !a.opened {
		a.opened = true
		opened := m.At
		if lc != nil {
			opened = lc.OpenedAt
		}
		a.add(opened, m.At, sourceDetector, "", detector.ActivityFollow, fmt.Sprintf("The detector opened %s: %s.", a.caseID,
			lowerFirst(a.title)), a.caseLink())
	}
	if m.Case != nil && m.Case.Acknowledged != nil && !a.acknowledged {
		a.acknowledged = true
		a.add(m.Case.Acknowledged.At, m.At, sourceDetector, "", detector.ActivityRoutine,
			fmt.Sprintf("The detector recorded that an operator acknowledged %s.", a.caseID))
	}
	if inv != nil {
		a.investigation(inv, lc, m.At)
	}
	if cont != nil {
		if m.Case != nil {
			a.contain = cont
		} else {
			a.liveContain = cont
		}
		a.containment(cont, m.At)
	}
	// The live view and the case page show the same case, so a state that
	// one surface showed is told once, even when the other one shows it
	// later.
	if !a.told["page "+page] {
		a.told["page "+page] = true
		a.pageEntry(page, lc, inv, m.At)
	}
	if !a.told["state "+state] {
		a.told["state "+state] = true
		a.stateEntry(state, m)
	}
}

// trafficEntry says what the app's traffic did in the case window, from
// the detector's counts on the live view.
func (a *activity) trafficEntry(lc *LiveCase, at time.Time) {
	w := lc.Window
	if w == nil {
		return
	}
	a.traffic = true
	span := clockMinute(w.Start) + " to " + clockMinute(w.End) + " UTC"
	usual := "The usual count was not known."
	if lc.Usual != nil {
		usual = "The usual count is " + thousands(*lc.Usual) + "."
	}
	text := fmt.Sprintf("%s successful requests from %s. %s", thousands(lc.Observed), span, usual)
	if lc.Observed == 1 {
		text = fmt.Sprintf("1 successful request from %s. %s", span, usual)
	}
	if w.SignIn {
		text = fmt.Sprintf("%s failed from %s. %s", countOf(lc.Observed, "sign-in"), span, usual)
	}
	a.add(w.End, at, a.app, "", detector.ActivityFollow, text)
}

func (a *activity) pageEntry(page string, lc *LiveCase, inv *Investigation, at time.Time) {
	switch page {
	case "held":
		var until *time.Time
		if lc != nil && lc.Page.Deadline != nil {
			until = lc.Page.Deadline
		} else if inv != nil {
			until = inv.Hold.Until
		}
		text := "The detector held the first alert while it checks the requests."
		if until != nil {
			text = "The detector held the first alert until " + clock(*until) + " UTC, so a late signed receipt can still explain the requests."
		}
		a.add(at, at, sourceDetector, "", detector.ActivityFollow, text)
	case "sending":
		a.add(at, at, sourceDetector, "", detector.ActivityFollow, "The detector released the first alert to the notifier.")
	case "not_sent":
		a.add(at, at, sourceDetector, "", detector.ActivityRoutine, "The detector dropped the first alert: its check found no reason to send it.")
	}
	// A first page that went by email has its own entry at the provider's
	// answer.
	if a.emailed {
		return
	}
	switch page {
	case "accepted":
		a.add(at, at, sourceNotifier, "", detector.ActivityRoutine, "The notifier's provider accepted the alert.")
	case "failed":
		a.add(at, at, sourceNotifier, "", detector.ActivityProblem, "The alert failed. No person got it.")
	}
}

// deliveryText tells an email of the case at the time when the email
// provider answered. Acceptance by the provider is not arrival in an
// inbox, so the words stop at accepted.
func deliveryText(d Delivery) (text, tone string) {
	if d.Status == string(cases.DeliveryAccepted) {
		return d.Label + " emailed to " + lowerFirst(d.Recipient) + ". The email provider accepted it.", detector.ActivityOutbound
	}
	what := "The alert email"
	switch {
	case d.Kind == string(cases.KindExport):
		what = "The case file email"
	case d.UpdateNo > 1:
		what = fmt.Sprintf("The email of update %d", d.UpdateNo)
	}
	return what + " failed. No person got it.", detector.ActivityProblem
}

func (a *activity) stateEntry(state string, m moment) {
	switch state {
	case "needs_human":
		a.add(m.At, m.At, sourceDetector, "", detector.ActivityFollow, fmt.Sprintf("The detector marked %s for human review.", a.caseID),
			a.caseLink())
	case "reported":
		a.add(m.At, m.At, sourceDetector, "", detector.ActivityRoutine,
			fmt.Sprintf("The detector marked %s as reported: the evidence explains it.", a.caseID), a.caseLink())
	case "resolved":
		at := m.At
		if m.Case != nil && m.Case.Resolved != nil {
			at = m.Case.Resolved.At
		}
		a.add(at, m.At, sourceDetector, "", detector.ActivityRoutine, fmt.Sprintf("The detector recorded that an operator resolved %s.", a.caseID))
	}
}

// containment tells an approved containment in three steps: the approval,
// the application's answer, and the effect that the detector counts on the
// feed, with each later count of the effect. Acceptance by the
// application does not prove the effect, so the two are separate entries.
func (a *activity) containment(c *Containment, at time.Time) {
	if !approved(c) {
		return
	}
	w, target := containKinds[c.Action], a.containTarget(c)
	stepTime := func(name string) *time.Time {
		for _, s := range c.Steps {
			if s.Name == name {
				return s.At
			}
		}
		return nil
	}
	when := func(times ...*time.Time) time.Time {
		for _, t := range times {
			if t != nil {
				return *t
			}
		}
		return at
	}
	if !a.told["contain approved"] {
		a.told["contain approved"] = true
		approvedAt := when(c.ApprovedAt, stepTime("approved"))
		a.add(approvedAt, at, sourceDetector, "", detector.ActivityFollow,
			"An operator approved "+fmt.Sprintf(w.approvedOn, target)+".", a.sectionLink("Containment", "containment"))
		// The player shows the visitor's words after the visitor approved.
		if !a.full {
			v := "You approved " + fmt.Sprintf(w.visitorOn, target) + ". In the live run, an operator approved at " + clock(approvedAt) +
				" UTC."
			a.size += len(v)
			a.entries[len(a.entries)-1].Visitor = v
		}
	}
	answered := when(stepTime("accepted"), c.ExecutedAt)
	act := fmt.Sprintf(w.actOn, target)
	switch {
	case c.State == "done" && !a.told["contain accepted"]:
		a.told["contain accepted"] = true
		a.add(answered, at, a.app, "", detector.ActivityRoutine, "The application accepted "+act+". Acceptance does not prove the effect.")
	case c.State == "failed" && !a.told["contain failed"]:
		a.told["contain failed"] = true
		text, tone := "The outcome of "+act+" is unknown.", detector.ActivityProblem
		switch c.Result {
		case "refused":
			text = fmt.Sprintf("The application refused %s. The %s is unchanged.", act, w.target)
		case "not_run":
			text, tone = strings.ToUpper(act[:1])+act[1:]+" was not carried out.", detector.ActivityFollow
		}
		a.add(answered, at, a.app, "", tone, text)
	}
	e := c.Effect
	if c.State != "done" || e.State == "pending" {
		return
	}
	if a.told["effect "+e.State] {
		if n := effectCount(e); n > a.counted[e.State] {
			a.counted[e.State] = n
			a.grew = append(a.grew, growth{at: at, c: c, target: target})
		}
		return
	}
	a.told["effect "+e.State] = true
	a.base[e.State], a.counted[e.State] = e, effectCount(e)
	var text, tone string
	switch e.State {
	case "verified":
		text, tone = fmt.Sprintf("The detector saw %s with %s refused after %s, and none succeeded.", countOf(e.Refused, "request"), target,
			w.since), detector.ActivitySuccess
	case "failed":
		text, tone = fmt.Sprintf("The detector saw %s with %s still succeed after the %s.", countOf(e.SucceededAfter, "request"), target,
			w.noun), detector.ActivityProblem
	default:
		text, tone = fmt.Sprintf("The detector saw no request with %s after %s, so it cannot verify the effect yet.", target, w.since),
			detector.ActivityFollow
	}
	if c.Action == resetKind {
		text = resetEffectEntry(e, target)
	}
	// The card shows the count of other requests. It grows with ordinary
	// traffic, so Activity names no number that the card would contradict.
	if e.OthersOK > 0 {
		text += fmt.Sprintf(" Requests of %s still succeed.", strings.ToLower(w.others))
	}
	a.add(when(e.At, stepTime("check")), at, sourceDetector, "", tone, text)
}

// growth is a later count of an effect that Activity told, at the frame
// that first showed it.
type growth struct {
	at     time.Time
	c      *Containment
	target string
}

// effectCount is the count that an effect's state tells: the refused
// requests of a verified effect, and the ones that succeeded after a failed
// one. After a reset, the count holds the account's sign-ins too.
func effectCount(e ContainmentEffect) int64 {
	if e.State == "failed" {
		return e.SucceededAfter
	}
	return e.Refused
}

// effectParts splits the count of an effect's state into the requests and
// the sign-ins. Only a reset counts sign-ins.
func effectParts(e ContainmentEffect) (requests, signIns int64) {
	if e.State == "failed" {
		return e.SucceededAfter - e.SignInsSucceeded, e.SignInsSucceeded
	}
	return e.Refused - e.SignInsRefused, e.SignInsRefused
}

// maxGrowth bounds the later counts that Activity tells for each state of
// an effect, so a session that keeps trying cannot push the Activity past
// its budget.
const maxGrowth = 5

// tellGrowth tells each later count of an effect: more requests refused
// while the effect stays verified, or more that succeeded after it failed.
// Past maxGrowth counts of one state, it tells the first ones and the
// last, so the last count of the Activity is still the card's.
func (a *activity) tellGrowth() {
	for _, state := range []string{"verified", "failed"} {
		var told []growth
		for _, g := range a.grew {
			if g.c.Effect.State == state {
				told = append(told, g)
			}
		}
		if len(told) > maxGrowth {
			told = append(told[:maxGrowth-1], told[len(told)-1])
		}
		before := a.base[state]
		for _, g := range told {
			if g.c.Action == resetKind {
				a.tellResetGrowth(g, before)
				before = g.c.Effect
				continue
			}
			w, count := containKinds[g.c.Action], effectCount(g.c.Effect)
			n, more := count-effectCount(before), moreRequests(g.c.Action, g.target, count-effectCount(before))
			before = g.c.Effect
			if state == "failed" {
				they := "they"
				if n == 1 {
					they = "it"
				}
				a.add(g.at, g.at, sourceDetector, "", detector.ActivityProblem, fmt.Sprintf("%s, and %s succeeded. %s succeeded since %s.",
					more, they, countOf(count, "request"), w.ended))
				continue
			}
			them := "them"
			if n == 1 {
				them = "it"
			}
			a.add(g.at, g.at, sourceDetector, "", detector.ActivitySuccess, fmt.Sprintf("%s. The application refused %s. %s refused since %s.",
				more, them, countOf(count, "request"), w.ended))
		}
	}
}

// resetEffectEntry tells the first count of a state of the effect of a
// reset: the requests with the account's sessions and its sign-ins apart.
func resetEffectEntry(e ContainmentEffect, account string) string {
	requests, signIns := effectParts(e)
	switch e.State {
	case "verified":
		return fmt.Sprintf("After the application reset %s, the detector saw %s refused, and none succeeded.", account,
			accountCounts(requests, signIns, "its sessions", " with the old password"))
	case "failed":
		return fmt.Sprintf("After the application reset %s, the detector saw %s still succeed.", account,
			accountCounts(requests, signIns, "its sessions", ""))
	}
	return "The detector saw no request or sign-in of " + account + " after the application reset it, so it cannot verify the effect yet."
}

// tellResetGrowth tells a later count of the effect of a reset, from the
// effect before it: more requests with the account's sessions, and each
// more sign-in in a line of its own.
func (a *activity) tellResetGrowth(g growth, before ContainmentEffect) {
	w := containKinds[resetKind]
	requests, signIns := effectParts(g.c.Effect)
	wasRequests, wasSignIns := effectParts(before)
	n, more := requests-wasRequests, moreRequests(resetKind, g.target, requests-wasRequests)
	failed := g.c.Effect.State == "failed"
	switch {
	case n > 0 && failed:
		they := "they"
		if n == 1 {
			they = "it"
		}
		a.add(g.at, g.at, sourceDetector, "", detector.ActivityProblem, fmt.Sprintf("%s, and %s succeeded. %s with its sessions succeeded "+
			"since %s.", more, they, countOf(requests, "request"), w.ended))
	case n > 0:
		them := "them"
		if n == 1 {
			them = "it"
		}
		a.add(g.at, g.at, sourceDetector, "", detector.ActivitySuccess, fmt.Sprintf("%s. The application refused %s. %s with its sessions "+
			"refused since %s.", more, them, countOf(requests, "request"), w.ended))
	}
	switch k := signIns - wasSignIns; {
	case k > 0 && failed:
		a.add(g.at, g.at, sourceDetector, "", detector.ActivityProblem, succeededSignIns(g.target, k))
	case k > 0:
		a.add(g.at, g.at, sourceDetector, "", detector.ActivitySuccess, refusedSignIns(g.target, k))
	}
}

// containTarget names what an action acts on: the session or the account
// by its replay-local name, or the followed key by the vendor's display
// name.
func (a *activity) containTarget(c *Containment) string {
	switch c.Action {
	case "invalidate_session":
		if c.SessionRef != "" {
			return c.SessionRef
		}
		return "the session"
	case resetKind:
		if c.AccountRef != "" {
			return c.AccountRef
		}
		return "the account"
	}
	return "the " + a.vendor + " key"
}

// approved reports whether an operator approved the containment c.
func approved(c *Containment) bool {
	return c != nil && c.State != "proposed" && (c.State != "failed" || c.ApprovedAt != nil)
}

// containEnd names how far an approved containment got by the end of the
// run, or returns empty when no operator approved one.
func containEnd(c *Containment) string {
	switch {
	case !approved(c):
		return ""
	case c.State == "failed":
		return endContainRefused
	case c.State != "done" || c.Effect.State == "pending":
		return endContainPending
	case c.Effect.State == "verified":
		return endContainVerified
	case c.Effect.State == "failed":
		return endContainFailed
	}
	return endContainUnverified
}

// callGroup is the new calls of one tool in one batch, which one entry
// tells together.
type callGroup struct {
	batch Batch
	tool  string
	calls []Call
}

func (a *activity) investigation(inv *Investigation, lc *LiveCase, at time.Time) {
	// A job in the queue has no Sprite yet: the detector wakes one when it
	// claims the job.
	woken := inv.State == "dispatched" && inv.PendingIcon != "circle"
	if !a.started && (woken || inv.State == "running" || len(inv.Batches) > 0) {
		a.started = true
		a.add(at, at, sourceSprites, "", detector.ActivityRoutine, spriteText)
	}
	var groups []*callGroup
	for _, b := range inv.Batches {
		if b.Earlier {
			continue
		}
		for i, c := range b.Calls {
			key := c.EvidenceID
			if key == "" {
				key = fmt.Sprintf("%s/%d/%s/%d", b.At.Format(time.RFC3339Nano), b.Turn, c.Tool, i)
			}
			if a.calls[key] {
				continue
			}
			a.calls[key] = true
			j := slices.IndexFunc(groups, func(g *callGroup) bool { return g.batch.At.Equal(b.At) && g.batch.Turn == b.Turn && g.tool == c.Tool })
			if j < 0 {
				groups = append(groups, &callGroup{batch: b, tool: c.Tool})
				j = len(groups) - 1
			}
			groups[j].calls = append(groups[j].calls, c)
		}
	}
	for _, g := range groups {
		a.callEntry(g, at)
	}
	if s := inv.Sessions; s != nil {
		if !a.sessions {
			a.sessions = true
			a.add(at, at, sourceEvidence, "", detector.ActivityRoutine, countOf(s.Started, "session")+" started in the case window.",
				a.evidenceLink(s.EvidenceID)...)
		}
		for _, st := range s.Steps {
			for _, b := range st.Branches {
				key := b.EvidenceID + "/" + b.SessionRef
				if !b.New || a.branches[key] {
					continue
				}
				a.branches[key] = true
				a.add(at, at, sourceEvidence, "", detector.ActivityFollow, sessionWords(b.SessionRef, b.Account)+" "+b.Text,
					a.evidenceLink(b.EvidenceID)...)
			}
		}
	}
	for _, t := range inv.Topics {
		if t.Verdict == "Unknown" || a.topics[t.ID] == t.Verdict {
			continue
		}
		a.topics[t.ID] = t.Verdict
		tone := detector.ActivityRoutine
		if t.Tone == "unexplained" || t.Tone == "gap" {
			tone = detector.ActivityFollow
		}
		a.add(at, at, sourceEvidence, "", tone, t.Topic+": "+lowerFirst(t.Verdict)+".")
	}
	if p := inv.Pattern; p != nil && !a.pattern {
		a.pattern = true
		tone := detector.ActivityRoutine
		if p.Counts.NewResponses > 0 {
			tone = detector.ActivityFollow
		}
		a.add(at, at, sourceEvidence, "", tone, p.Text, a.evidenceLink(p.EvidenceID)...)
	}
	if t := inv.Tree; t != nil && !a.tree {
		a.tree = true
		if text, ev := reviewWords(t); text != "" {
			a.add(at, at, sourceEvidence, "", detector.ActivityFollow, text,
				append(a.evidenceLink(ev), a.sectionLink("Findings", "sign-in-story"))...)
		}
	}
	if h := inv.Handoff; h != nil && !a.handoff {
		a.handoff = true
		tone := detector.ActivityRoutine
		if h.Tone == "unexplained" || h.Tone == "gap" {
			tone = detector.ActivityFollow
		}
		text := "Assessment: " + lowerFirst(h.AssessmentLabel) + "."
		switch {
		case a.checked && slices.Contains(verifiedChecks, h.Checked):
			text += " " + strings.TrimSuffix(h.Checked, ".") + " " + elapsed(a.checkSpan) + " after detection."
		case h.Checked != "":
			text += " " + h.Checked
		}
		a.add(at, at, sourceDetector, "", tone, text, a.sectionLink("Investigation", "investigation-block"))
	}
	if !a.told["investigation "+inv.State] {
		a.told["investigation "+inv.State] = true
		switch inv.State {
		case "fallback":
			a.add(at, at, sourceDetector, "", detector.ActivityFollow, fallbackText)
		case "unchecked":
			a.add(at, at, sourceDetector, "", detector.ActivityFollow, uncheckedText)
		case "failed":
			a.add(at, at, sourceDetector, "", detector.ActivityProblem, failedText)
		}
	}
}

// callEntry tells a group of new calls. A required check and a follow-up
// that the call record credits to the investigator get their own kinds.
// Calls of the fixed rule are the detector's.
func (a *activity) callEntry(g *callGroup, at time.Time) {
	source, kind := sourceInvestigator, ""
	required, chosen, fixed := true, true, true
	for _, c := range g.calls {
		required = required && (c.Origin == "first" || c.Origin == "required")
		chosen = chosen && c.Origin == "chosen" && c.Initiator == "investigator"
		fixed = fixed && c.Origin == "fallback"
	}
	switch {
	case fixed:
		source = sourceDetector
	case required:
		kind = detector.ActivityRequired
	case chosen:
		kind = detector.ActivityChosen
	}
	first := g.calls[0]
	text := callLabel(first.Tool, first.Result) + "."
	switch n := len(g.calls); {
	case fixed && n == 1:
		text = "The detector's fixed rule ran a check: " + lowerFirst(callLabel(first.Tool, first.Result)) + "."
	case fixed:
		text = fmt.Sprintf("The detector's fixed rule ran %d checks: %s.", n, lowerFirst(callLabel(first.Tool, first.Result)))
	case first.Tool == "session_activity" && n > 1:
		text = "Followed " + thousands(n) + " sessions."
	case n > 1:
		text = fmt.Sprintf("%s, in %d calls.", callLabel(first.Tool, first.Result), n)
	}
	a.add(at, at, source, kind, "", text, a.evidenceLink(first.EvidenceID)...)
}

// sessionWords names a followed session and its account by their
// replay-local names.
func sessionWords(session, account string) string {
	switch {
	case session != "" && account != "":
		return session + ", on " + account + ","
	case session != "":
		return session
	case account != "":
		return "A session on " + account + ","
	}
	return "A followed session"
}

// reviewWords tells the session that a shown sign-in report names for
// review: what the app returned through its new operation, the operation
// as the detail, and the detector's check.
func reviewWords(t *Tree) (text, evidence string) {
	i := slices.IndexFunc(t.Branches, func(b TreeBranch) bool { return b.Review })
	if i < 0 {
		return "", ""
	}
	b := t.Branches[i]
	if len(b.Evidence) > 0 {
		evidence = b.Evidence[0]
	}
	account := b.Account
	if account == unknownAccount {
		account = "an unknown account"
	}
	text = "Session to review: " + b.SessionRef + ", on " + account + "."
	if len(b.New) == 0 {
		return text, evidence
	}
	n := b.New[0]
	var records, checked string
	for _, bt := range n.Beats {
		switch bt.Kind {
		case "records":
			records = lowerFirst(bt.Text)
		case "checked", "evidence":
			checked = bt.Text
		}
	}
	if records != "" {
		text += " It got " + records + " from " + n.Operation + neverUsedOne
	} else {
		text += " It used " + n.Operation + neverUsedOne
	}
	if checked != "" {
		text += " " + checked + "."
	}
	return text, evidence
}

// lowerFirst lowers the first letter of a fixed label, so it can follow a
// colon in a sentence.
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
