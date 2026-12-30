package detector

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The public replay site is a set of static pages of one captured run.
// Package replay builds the values below from its public types, which hold
// only approved fields, and calls the Render functions. This package owns
// the templates and never imports replay. A field that the replay does not
// set stays zero, and the templates hide its region.

// replayScript plays a captured run in the visitor's browser. Only the
// pages of a public replay site load it.
//
//go:embed assets/replay.js
var replayScript []byte

// operatorAssets are the static files that the pages load, by name, with
// their paths on an operator's detector.
var operatorAssets = map[string]string{
	"nightwatch.css": "/assets/nightwatch.css",
	"demo.css":       "/assets/demo.css",
	"nightwatch.js":  "/assets/nightwatch.js",
	"live.js":        "/live.js",
	"case.js":        "/assets/case.js",
	"demo.js":        "/assets/demo.js",
	"replay.js":      "/assets/replay.js",
	"favicon.svg":    "/favicon.svg",
}

// assetPath is the form of a static file's path on a replay site: one
// file under /assets/, so no path can name another host.
var assetPath = regexp.MustCompile(`^/assets/[A-Za-z0-9._-]{1,120}$`)

// Asset returns the path of the static file name for this page: the
// site's path on a public replay site, and else the operator's path.
func (s shell) Asset(name string) string {
	if s.Demo != nil {
		if p, ok := s.Demo.Assets[name]; ok {
			return p
		}
	}
	return operatorAssets[name]
}

// Publishes reports whether the page id exists for this page's reader:
// every page does on the detector, and only the published ones on a public
// replay site.
func (s shell) Publishes(id string) bool { return s.Demo == nil || s.Demo.Publishes(id) }

// DemoAssets returns the bytes of each static file that the pages of a
// public replay site load, by the names that DemoSite.Assets uses. The live
// page and the case page each load one script, as on the detector.
func DemoAssets() map[string][]byte {
	return map[string][]byte{
		"nightwatch.css": stylesheet,
		"demo.css":       demoStylesheet,
		"nightwatch.js":  pageScript,
		"live.js":        slices.Concat(investigationScript, containmentScript, liveScript),
		"case.js":        slices.Concat(investigationScript, containmentScript, caseScript),
		"demo.js":        demoScript,
		"replay.js":      replayScript,
		"favicon.svg":    logo,
	}
}

// DemoSite is what every page of a public replay site shows around its
// content. App is the application's display name, Captured the day of the
// run and Now the time in the top bar. Activity holds the entries newest
// first. Banner is the banner's sentence, or empty for DefaultBanner.
// Pages are the sidebar pages that the site publishes, and Assets the
// public path of each static file. Incomplete marks a run whose
// investigation had not finished when the capture ended; the banner says
// so.
type DemoSite struct {
	App        string
	CaseID     string
	Captured   time.Time
	Now        time.Time
	Banner     string
	Links      []DemoLink
	Activity   []DemoEntry
	Pages      []string
	Assets     map[string]string
	Incomplete bool
}

// replayAction starts the replay. Without the player script, it opens the
// live view.
var replayAction = DemoLink{Label: "Replay an incident", URL: "/live"}

func (s DemoSite) shell(pageID, title string, crumbs ...crumb) shell {
	d := &demoShell{App: s.App, Run: "Replay - " + s.CaseID, Links: s.Links, Activity: s.Activity, Pages: s.Pages, Assets: s.Assets,
		Player: true, Banner: demoBanner{State: replayReady, Captured: s.Captured, Text: s.Banner, Action: replayAction,
			Incomplete: s.Incomplete}}
	sh := shell{Title: title, Page: pageID, Stylesheet: operatorAssets["nightwatch.css"], Crumbs: crumbs, Now: s.Now.UTC(), SignedIn: true}
	if p, ok := s.Assets["nightwatch.css"]; ok {
		sh.Stylesheet = p
	}
	return publicShell(sh, d)
}

// RenderDemoLive writes the live view of a public replay site. Its script
// draws the view from the frames.
func RenderDemoLive(w io.Writer, s DemoSite) error {
	return renderPage(w, "live", s.shell("live", "Live", crumb{Label: "Live"}), liveStepNames)
}

// RenderDemoCases writes the case list of a public replay site. Before the
// case opens, the list holds no row and shows the empty state.
func RenderDemoCases(w io.Writer, s DemoSite, rows []IncidentSummary) error {
	return renderPage(w, "cases", s.shell("cases", "Cases", crumb{Label: "Cases"}), rows)
}

// The bounds of the About content.
const (
	MaxAboutBytes  = 256 << 10
	maxAboutBlocks = 64
	maxAboutItems  = 32
)

// RenderDemoAbout writes the About page from its content, a JSON object of
// typed blocks. It reads the content strictly, refuses content over its
// bounds, and refuses every link that is neither https nor a public page.
func RenderDemoAbout(w io.Writer, s DemoSite, content []byte) error {
	_, p, err := readAbout(content)
	if err != nil {
		return err
	}
	return renderPage(w, "about", s.shell("about", "About this demo", crumb{Label: "About this demo"}), p)
}

// DemoCount is one large number at the top of a case page.
type DemoCount struct {
	ID    string
	Value string
	Label string
	Tone  string
}

// DemoNote is one note under the detector's check.
type DemoNote struct {
	Label string
	Text  string
}

// DemoCase is a case page of a public replay site at one moment. View
// holds only approved fields. Counts and their source, Page and CheckNotes
// come from the case frame of that moment, and Investigation from the same
// frame. Updated is the detector's time of that moment. Saved is the span from
// detection to the checked findings, such as "22 s", or empty, Emails are
// the emails of the case, and Work is the evidence behind a sign-in
// report, or nil.
type DemoCase struct {
	View            CaseView
	Updated         time.Time
	Counts          []DemoCount
	CountSource     string
	CountEvidenceID string
	CountNote       string
	Page            string
	CheckNotes      []DemoNote
	Investigation   *Investigation
	Saved           string
	Emails          []DemoEmail
	Work            *DemoWork
}

// DemoWork lets a visitor check the investigator's work on a sign-in case
// from the evidence: the sessions that it could choose from, what each
// followed session did, and what the detector checked. Every text is a
// fixed sentence of the replay, filled with public values. What happened
// after comes from the containment card.
type DemoWork struct {
	Started  string
	Notes    []string
	Evidence []string
	Listed   []DemoListed
	Followed []DemoWorkSession
	Checked  []DemoWorkLine
	Limit    string
}

// DemoListed is one session of the session list, in the words of the
// table.
type DemoListed struct {
	Session  string
	Account  string
	Started  string
	Earlier  string
	Requests string
	New      string
	Followed string
}

// DemoWorkSession is one followed session: a sentence about it, its
// evidence and its operations. Review marks the session to review.
type DemoWorkSession struct {
	Session    string
	Text       string
	Review     bool
	Evidence   []string
	Operations []DemoWorkOperation
}

// DemoWorkOperation is one operation of a followed session, in the words
// of the table.
type DemoWorkOperation struct {
	Operation string
	Requests  string
	Rows      string
	Distinct  string
	New       string
}

// DemoWorkLine is one sentence of the detector's check, with the evidence
// that it cites.
type DemoWorkLine struct {
	Text     string
	Evidence []string
}

// DemoEmail is one email of a case, in fixed words: the time of the
// provider's answer or "-", what it was, whom it went to and its status.
type DemoEmail struct {
	Time   string
	What   string
	To     string
	Status string
}

// RenderDemoCase writes a case page of a public replay site. The page loads
// its script even for a resolved case, because the player moves it through
// the earlier moments of the run.
func RenderDemoCase(w io.Writer, s DemoSite, c DemoCase) error {
	if !caseIDText.MatchString(c.View.CaseID) {
		return errors.New("demo: the case page has no case ID")
	}
	if c.Updated.IsZero() {
		return errors.New("demo: the case page has no time")
	}
	p := demoCasePage(c)
	sh := s.shell("cases", pageTitle(p.CaseID, p.Title), crumb{Label: "Cases", Path: "/cases"}, crumb{Label: p.CaseID})
	return renderPage(w, "case", sh, p)
}

func demoCasePage(c DemoCase) casePage {
	p := casePage{CaseView: c.View, Lead: caseLead{Source: c.CountSource, EvidenceID: c.CountEvidenceID, Note: c.CountNote},
		Page: c.Page, Check: caseCheck{Verification: c.View.Verification, Rules: []string{}, Notes: []checkNote{}},
		Events: []caseEvent{}, Investigation: c.Investigation, Saved: c.Saved, Emails: c.Emails, Work: c.Work, replay: true, updated: c.Updated}
	if p.Page == "" {
		p.Page = pageNone
	}
	for _, n := range c.Counts {
		p.Lead.Counts = append(p.Lead.Counts, leadCount(n))
	}
	p.Counts = p.Lead.Counts
	if len(p.Counts) == 0 {
		p.Counts = []leadCount{{ID: "count-none", Value: "-", Label: "no count yet", Tone: "plain"}}
	}
	if rc := c.View.RuleComparison; rc != nil {
		p.Check.Rules, p.Check.RuleNote = rc.Texts(), ruleNote
	}
	for _, n := range c.CheckNotes {
		p.Check.Notes = append(p.Check.Notes, checkNote{Label: n.Label, Text: n.Text})
	}
	if b := c.View.Baseline; b != nil && b.SignIn {
		p.SignInStory = demoSignInStory(c.View, c.Investigation)
	}
	return p
}

// demoSignInStory is the top of a sign-in case page on a public replay
// site. It reads the sessions and the tree from the investigation, and
// leaves out the detector's own unknowns and the session coverage, which the
// public frames do not hold.
func demoSignInStory(v CaseView, inv *Investigation) *signInStory {
	st := &signInStory{Report: "none", Limit: report.SignInLimit, AssessmentState: "none", AssessmentLabel: "Not known yet",
		AssessmentTone: toneNeutral, BylineIcon: "progress", BylineTone: "plain", StartedEvidence: []string{}}
	r := v.Report
	if r == nil {
		st.Byline, st.Pending, st.PendingLabel = storyPending(inv)
		if st.PendingLabel != storyPendingLabel {
			st.BylineIcon, st.BylineTone = "gap", toneGap
		}
		st.Started = "Sessions that started in the case window"
		st.Followed = fmt.Sprintf("Sessions that the investigator follows, up to %d, and what each did", report.MaxFollowedSessions)
		return st
	}
	st.Report, st.BylineIcon, st.Byline = string(r.Source), sourceIcon("Investigator"), writtenBy(r.Source)
	if r.Source != report.SourceModel {
		st.BylineIcon, st.BylineTone, st.Byline = "gap", toneGap, "Rule-based report. This report comes from the evidence alone."
		if v.Verification == string(cases.Verified) {
			st.Byline = "Rule-based report. The detector checked it against the evidence."
		}
	}
	var s *InvestigationSessions
	var t *SignInTree
	if inv != nil {
		s, t = inv.Sessions, inv.Tree
	}
	switch {
	case s == nil:
		st.Started = "The evidence does not show which sessions started in the case window."
	case s.Started == 0:
		st.Started, st.StartedEvidence = "No session started in the case window.", []string{s.EvidenceID}
	default:
		st.Started, st.StartedEvidence = countOf(s.Started, "session")+" started in the case window.", []string{s.EvidenceID}
	}
	st.Followed = countOf(0, "session") + " followed"
	if t != nil {
		st.Tree, st.Followed = t, t.Title
	}
	if s != nil {
		st.Chosen = s.Chosen
	}
	st.AssessmentState, st.AssessmentLabel, st.AssessmentTone = string(r.Assessment), string(r.Assessment), toneGap
	if a, ok := assessmentLabels[r.Assessment]; ok {
		st.AssessmentLabel, st.AssessmentTone = a.label, a.tone
	}
	st.NextStep = actionLabels[r.RecommendedAction.Type]
	// The public card stands in for the stored containment that
	// actionLabelOf reads on the detector.
	if r.RecommendedAction.Type == report.ActionReviewSessionInvalidation && v.Containment != nil &&
		v.Containment.Action == actionsig.KindResetAccount {
		st.NextStep = resetActionLabel
	}
	return st
}

// DemoCard is one health card of the overview.
type DemoCard struct {
	ID    string
	Title string
	Icon  string
	Tone  string
	Pill  string
	Value string
	Lines []string
}

// DemoFollowed is the followed credential of the overview: its display
// name, the operation or the app's display name, and its window.
type DemoFollowed struct {
	Name      string
	Operation string
	Window    *LiveWindow
}

// DemoOverview is the overview page of a public replay site. Tone, Icon
// and Label sum up the page, as on the detector.
type DemoOverview struct {
	Tone     string
	Icon     string
	Label    string
	Status   string
	Cards    []DemoCard
	Cases    []IncidentSummary
	Followed *DemoFollowed
}

var demoTones = []string{toneHealthy, toneGap, toneUnexplained, toneNeutral, toneExplained}

// RenderDemoOverview writes the overview page of a public replay site.
func RenderDemoOverview(w io.Writer, s DemoSite, o DemoOverview) error {
	v := overviewView{Installation: s.App, Tone: o.Tone, Icon: o.Icon, Label: o.Label, Status: o.Status, Cases: o.Cases,
		Setup: "This replay follows no credential."}
	if !slices.Contains(demoTones, o.Tone) {
		return fmt.Errorf("demo: overview tone %q", o.Tone)
	}
	for _, c := range o.Cards {
		if !slices.Contains(demoTones, c.Tone) {
			return fmt.Errorf("demo: card %s has the tone %q", c.ID, c.Tone)
		}
		v.Cards = append(v.Cards, healthCard(c))
	}
	if f := o.Followed; f != nil && f.Window != nil && f.Window.Baseline != nil && len(f.Window.Bars) > 0 {
		v.Followed = &followedView{Name: f.Name, Operation: f.Operation, Window: f.Window, Chart: newMiniChart(f.Window)}
	}
	return renderPage(w, "overview", s.shell("overview", "Overview", crumb{Label: "Overview"}), v)
}
