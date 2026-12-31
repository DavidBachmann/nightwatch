package detector

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/pdf"
)

const weeklyTitle = "Nightwatch weekly report"

// noProof keeps a quiet week from reading as a safe one.
const noProof = "No case means that no rule and no watch matched a request that Nightwatch saw. It does not prove that nothing bad happened."

// The color of a report that asks for nothing.
var pdfNeutral = pdf.Color{R: 0x5b, G: 0x64, B: 0x73}

// weeklyPDF writes a WeeklyView with the helpers of the case PDF.
type weeklyPDF struct {
	*casePDF
	w WeeklyView
}

// RenderWeeklyPDF writes the weekly report. The first lines answer whether
// Nightwatch could see, what it did and what needs a person. The same view
// always gives the same file.
func RenderWeeklyPDF(v WeeklyView) ([]byte, error) {
	if !v.From.Before(v.To) {
		return nil, errors.New("render the weekly PDF: the period is empty")
	}
	return fitPDF("weekly", func(limit int) []byte {
		tag, accent := v.tag()
		c := &weeklyPDF{casePDF: &casePDF{Doc: pdf.New(weeklyTitle, weeklyTitle, accent), limit: limit}, w: v}
		c.SplitCode(newCodeFinder(v.codeValues()).split)
		c.Head("Nightwatch", tag, "Weekly report")
		c.Row("Period", periodText(v.start(), v.To))
		c.Key(c.clip(v.verdict()))
		if v.Opened == 0 {
			c.Small(noProof)
		}
		c.needs()
		c.saw()
		c.did()
		c.watches()
		c.end()
		return c.Bytes()
	})
}

// codeValues are the feeds, apps, watches and operations of the report.
func (v WeeklyView) codeValues() []string {
	var out []string
	for _, f := range v.Feeds {
		out = append(out, f.Name, f.App)
	}
	for _, w := range v.Watches {
		out = append(out, w.WatchID, w.Operation)
	}
	return out
}

// start is when the data of the report starts: From, or later when every
// feed started to count later.
func (v WeeklyView) start() time.Time {
	var first time.Time
	for _, f := range v.Feeds {
		if !f.Since.IsZero() && (first.IsZero() || f.Since.Before(first)) {
			first = f.Since
		}
	}
	return laterOf(v.From, first)
}

// whole reports a report about seven full days.
func (v WeeklyView) whole() bool { return v.To.Sub(v.start()) >= week }

// lateFeeds counts the feeds whose count starts within the period.
func (v WeeklyView) lateFeeds() int {
	n := 0
	for _, f := range v.Feeds {
		if f.Since.After(v.From) {
			n++
		}
	}
	return n
}

func (v WeeklyView) silentFeeds() []WeeklyFeed {
	var out []WeeklyFeed
	for _, f := range v.Feeds {
		if f.needsPerson(v.MadeAt) {
			out = append(out, f)
		}
	}
	return out
}

func (v WeeklyView) blindWatches() []WeeklyWatch {
	var out []WeeklyWatch
	for _, w := range v.Watches {
		if w.Blind {
			out = append(out, w)
		}
	}
	return out
}

func (v WeeklyView) heldWatches() []WeeklyWatch {
	var out []WeeklyWatch
	for _, w := range v.Watches {
		if w.Held != "" {
			out = append(out, w)
		}
	}
	return out
}

// needsNothing reports that the list of what needs a person is empty.
func (v WeeklyView) needsNothing() bool {
	return v.WaitingTotal == 0 && v.FailedAlertsTotal == 0 && len(v.Feeds) > 0 &&
		len(v.silentFeeds())+len(v.blindWatches())+len(v.heldWatches()) == 0
}

func (v WeeklyView) feedsWithGaps() int {
	n := 0
	for _, f := range v.Feeds {
		if f.GapsTotal > 0 {
			n++
		}
	}
	return n
}

// tag is the word beside the title, and the color of the report.
func (v WeeklyView) tag() (string, pdf.Color) {
	switch {
	case !v.needsNothing():
		return "NEEDS YOU", pdfCritical
	case v.feedsWithGaps() > 0:
		return "COULD NOT FULLY SEE", pdfModerate
	}
	return "", pdfNeutral
}

// verdict sums up the report. What Nightwatch could not see comes first.
func (v WeeklyView) verdict() string {
	if len(v.Feeds) == 0 {
		return "Nightwatch watches no app, because no feed is paired. " + v.casesVerdict()
	}
	var blind []string
	if n := v.feedsWithGaps(); n > 0 {
		blind = append(blind, countText(n, "feed had a gap", "feeds had gaps"))
	}
	if n := len(v.silentFeeds()); n > 0 {
		blind = append(blind, countText(n, "feed does not receive now", "feeds do not receive now"))
	}
	if n := len(v.blindWatches()); n > 0 {
		blind = append(blind, countText(n, "watch cannot tell who calls", "watches cannot tell who calls"))
	}
	text, who := "", "Nightwatch"
	if len(blind) > 0 {
		text, who = "Nightwatch could not see everything: "+andList(blind)+". ", "It"
	}
	var requests int64
	apps := map[string]bool{}
	for _, f := range v.Feeds {
		requests += f.Requests
		if f.Requests > 0 {
			apps[f.App] = true
		}
	}
	saw := who + " saw " + countText64(requests, "request")
	if requests > 0 {
		saw += " from " + countOf(len(apps), "app")
	}
	switch {
	case !v.whole():
		text += saw + ". The data starts " + weeklyTime(v.start()) + ", so this is not a whole week. "
	case v.lateFeeds() > 0:
		text += saw + ". " + countText(v.lateFeeds(), "feed", "feeds") + " started during the week. "
	case len(blind) == 0:
		text += who + " watched the whole week. It" + strings.TrimPrefix(saw, who) + ". "
	default:
		text += saw + ". "
	}
	return text + v.casesVerdict()
}

func (v WeeklyView) casesVerdict() string {
	text := "It opened no case."
	switch {
	case v.Opened == 1 && v.OpenedWaiting == 1:
		text = "It opened 1 case, and it still needs you."
	case v.Opened > 0 && v.OpenedWaiting == 0:
		text = "It opened " + countOf(v.Opened, "case") + ", and none needs you now."
	case v.Opened > 0:
		text = "It opened " + countOf(v.Opened, "case") + ", and " + countText(v.OpenedWaiting, "still needs you.", "still need you.")
	}
	if n := v.WaitingTotal - v.OpenedWaiting; n > 0 {
		text += " " + countText(n, "other case needs you too.", "other cases need you too.")
	}
	return text
}

func countText64(n int64, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return cases.Thousands(n) + " " + noun + "s"
}

// periodText names a period: by its days when it runs from midnight to
// midnight, and else by its times.
func periodText(from, to time.Time) string {
	const day = 24 * time.Hour
	if from.Equal(from.Truncate(day)) && to.Equal(to.Truncate(day)) {
		return from.Format("2 Jan 2006") + " to " + to.Add(-day).Format("2 Jan 2006") + ", in UTC"
	}
	if from.Truncate(day).Equal(to.Truncate(day)) {
		return from.Format("2 Jan 2006, 15:04") + " to " + to.Format("15:04 UTC")
	}
	return weeklyTime(from) + " to " + weeklyTime(to)
}

// weeklyTime gives a time to the minute, which is enough for a week.
func weeklyTime(t time.Time) string { return t.UTC().Format("2 Jan 2006, 15:04 UTC") }

// andMore says how many items of a list the file leaves out.
func (c *weeklyPDF) andMore(shown, total int, one, many string) {
	if total > shown {
		c.Small("And " + countText(total-shown, "more "+one, "more "+many) + ". The operator page has all of them.")
	}
}

// top bounds a list of feeds or watches.
func top[T any](list []T) []T { return list[:min(len(list), maxPDFItems)] }

func (c *weeklyPDF) needs() {
	v := c.w
	c.Section("What needs you")
	if v.needsNothing() {
		c.Text("Nothing needs you now.")
		return
	}
	for _, w := range v.Waiting {
		c.item(w.CaseID+":", c.name(w.Title), "(opened "+weeklyTime(w.OpenedAt)+")")
	}
	c.andMore(len(v.Waiting), v.WaitingTotal, "case", "cases")
	if len(v.Feeds) == 0 {
		c.item("Feeds:", "No feed is paired. Pair a feed with nightwatch pair-feed, then restart the detector.", "")
	}
	for _, f := range top(v.silentFeeds()) {
		text := f.StateLabel + ". Reason: " + codeText(f.Reason) + "."
		if len(f.Gaps) > 0 && f.Gaps[0].End == nil {
			text = "Open gap since " + weeklyTime(f.Gaps[0].Start) + ": " + codeText(f.Gaps[0].Reason) + "."
		} else if f.State == string(feed.StateUnverified) {
			text = "Connected, but no request arrived for more than a day. Check that the app still logs its requests."
		}
		c.item("Feed "+c.name(f.Name)+":", text, "")
	}
	c.andMore(maxPDFItems, len(v.silentFeeds()), "feed", "feeds")
	for _, w := range top(v.blindWatches()) {
		c.item("Watch "+c.watchName(w)+":", fmt.Sprintf("It cannot tell who calls: %d of the last %s to %s %s no caller. "+
			"Check the application's authentication logging.", w.Missing, countOf(w.Window, "request"), w.Operation,
			map[bool]string{true: "names", false: "name"}[w.Missing == 1]), "")
	}
	c.andMore(maxPDFItems, len(v.blindWatches()), "watch", "watches")
	for _, a := range v.FailedAlerts {
		about := "about the health of a watch or a feed"
		if a.CaseID != "" {
			about = "for " + a.CaseID
		}
		text := "The alert " + about + " failed. No person got it."
		if a.MayHaveArrived {
			text = "The alert " + about + " is unconfirmed. It may have arrived."
		}
		c.item("Alert:", text, "("+weeklyTime(a.At)+")")
	}
	c.andMore(len(v.FailedAlerts), v.FailedAlertsTotal, "failed alert", "failed alerts")
	for _, w := range top(v.heldWatches()) {
		c.item("Alerts of "+c.watchName(w)+":", w.Held, "")
	}
	c.andMore(maxPDFItems, len(v.heldWatches()), "watch", "watches")
}

// maxWeeklyName bounds one name, so a long one takes two lines at most.
const maxWeeklyName = 80

func (c *weeklyPDF) name(s string) string {
	out := clip(s, maxWeeklyName)
	c.short = c.short || out != s
	return out
}

func (c *weeklyPDF) watchName(w WeeklyWatch) string {
	if w.Name == "" {
		return w.WatchID
	}
	return w.WatchID + " (" + c.name(w.Name) + ")"
}

func (c *weeklyPDF) saw() {
	v := c.w
	c.Section("What it saw")
	if len(v.Feeds) == 0 {
		c.Text("Nothing. No feed is paired.")
		return
	}
	for _, f := range top(v.Feeds) {
		c.Subheading(c.name(f.Name) + " (" + c.name(f.App) + ", " + c.name(f.Environment) + ")")
		if f.Since.IsZero() {
			c.row("State", f.StateLabel+", reason: "+codeText(f.Reason)+". The report has no data of this feed.")
			continue
		}
		requests := cases.Thousands(f.Requests)
		if f.Since.After(v.From) {
			requests += ", since " + weeklyTime(f.Since)
		}
		c.row("Requests", requests)
		last := "never"
		if !f.LastMessage.IsZero() {
			last = weeklyTime(f.LastMessage)
		}
		c.row("Last message", last)
		c.row("State now", f.StateLabel)
		if f.GapsTotal == 0 {
			c.row("Gaps", "none recorded")
		} else {
			c.row("Gaps", thousands(f.GapsTotal))
		}
		for _, g := range f.Gaps {
			c.item("", weeklyGap(g), "")
		}
		c.andMore(len(f.Gaps), f.GapsTotal, "gap", "gaps")
		if f.Excluded {
			c.Small("This feed ignores requests on routes outside its list. Nightwatch keeps no count of them for one week.")
		}
	}
	c.andMore(maxPDFItems, len(v.Feeds), "feed", "feeds")
}

func weeklyGap(g GapReport) string {
	text := capitalized(codeText(g.Reason)) + ", "
	if g.End == nil {
		text += "since " + weeklyTime(g.Start) + ", and still open."
	} else {
		text += periodText(g.Start.UTC(), g.End.UTC()) + "."
	}
	switch {
	case g.Lost == nil:
		return text + " Lines lost not known."
	case *g.Lost == 1:
		return text + " 1 line lost."
	}
	return text + " " + cases.Thousands(*g.Lost) + " lines lost."
}

func (c *weeklyPDF) did() {
	v := c.w
	c.Section("What it did")
	c.row("Cases", fmt.Sprintf("%s opened, %s resolved", thousands(v.Opened), thousands(v.Resolved)))
	c.row("Investigations", investigationsText(v.Investigations))
	for _, k := range v.Cases {
		tail := "opened " + weeklyTime(k.OpenedAt) + ", " + strings.ToLower(caseStateOf(k.State).Label)
		if !k.ResolvedAt.IsZero() {
			tail += " " + weeklyTime(k.ResolvedAt)
		}
		c.item(k.CaseID+":", c.name(k.Title), "("+tail+")")
	}
	c.andMore(len(v.Cases), v.CasesTotal, "case", "cases")
}

func investigationsText(n cases.InvestigationCounts) string {
	finished := n.Verified + n.Rejected + n.Unverified
	if finished+n.Failed == 0 {
		return "none ended"
	}
	text := thousands(finished) + " finished."
	var checks []string
	for _, p := range []struct {
		n    int
		what string
	}{{n.Verified, "verified"}, {n.Rejected, "rejected"}, {n.Unverified, "could not check"}} {
		if p.n > 0 {
			checks = append(checks, p.what+" "+thousands(p.n))
		}
	}
	if len(checks) > 0 {
		text += " The detector " + andList(checks) + "."
	}
	return text + " " + thousands(n.Failed) + " failed."
}

func (c *weeklyPDF) watches() {
	v := c.w
	c.Section("Watches")
	if len(v.Watches) == 0 {
		c.Text("No watch is connected.")
		return
	}
	c.Lead("A match is a request in a case of the watch.")
	for _, w := range top(v.Watches) {
		matches := countText(w.Matches, "match", "matches")
		if w.Matches > cases.MaxWeeklyMatches {
			matches = "more than " + thousands(cases.MaxWeeklyMatches) + " matches"
		}
		text := w.Operation + ". Mode: " + WatchStatusText(w.Status) + ", " + matches + "."
		if w.AddedAt.After(v.From) {
			text += " Added " + weeklyTime(w.AddedAt) + "."
		}
		c.item(c.watchName(w)+":", text, "")
	}
	c.andMore(maxPDFItems, len(v.Watches), "watch", "watches")
}

func (c *weeklyPDF) end() {
	c.Divider()
	c.cutNotes()
	c.Small("This version was made on " + longTime(c.w.MadeAt) + ". A new version replaces it every Monday.")
}
