package detector

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// stylesheet is the design system of every page. The part before
// signInEnd styles the sign-in page too, which loads it without a session.
//
//go:embed assets/nightwatch.css
var stylesheet []byte

const signInEnd = "/* End of the sign-in part. */"

var signInStylesheet = func() []byte {
	i := bytes.Index(stylesheet, []byte(signInEnd))
	if i < 0 {
		panic("detector: the stylesheet lacks the end of its sign-in part")
	}
	return stylesheet[:i]
}()

// logo is the Nightwatch mark: a white torch on a dark tile. The tile
// keeps it readable on light and dark browser tabs. It is the favicon and
// the mark beside the wordmark in the top bar.
//
//go:embed assets/favicon.svg
var logo []byte

// pageScript holds the small behaviors of the pages, such as the copy
// buttons. The live page has its own script.
//
//go:embed assets/nightwatch.js
var pageScript []byte

// navItem is one link of the sidebar. Icon names a symbol of the icon set
// in the layout.
type navItem struct {
	ID    string
	Label string
	Path  string
	Icon  string
}

// navGroup is one labelled group of sidebar links. A new page adds its
// item to a group here, in the order the sidebar shows it.
type navGroup struct {
	Label string
	Items []navItem
}

var navGroups = []navGroup{
	{Label: "Monitor", Items: []navItem{
		{ID: "overview", Label: "Overview", Path: "/", Icon: "overview"},
		{ID: "live", Label: "Live", Path: "/live", Icon: "live"},
		{ID: "cases", Label: "Cases", Path: "/cases", Icon: "cases"},
		{ID: "protection", Label: "Protection", Path: "/protection", Icon: "shield"},
		{ID: "coverage", Label: "Coverage", Path: "/coverage", Icon: "coverage"},
	}},
}

// crumb is one step of the breadcrumbs in the top bar. The last crumb has
// no path: it is the current page.
type crumb struct {
	Label string
	Path  string
}

// shell is what the shared layout shows around a page. Page names the
// current navigation item, and Installation the feed or app that
// the detector watches. FormToken is set only for a session, so a request
// with HTTP Basic authentication gets no Sign out button. Demo is set
// only for a page of the public demo, which renders in its own template
// set.
type shell struct {
	Title        string
	Page         string
	Stylesheet   string
	Installation string
	Crumbs       []crumb
	Now          time.Time
	Version      string
	SignedIn     bool
	FormToken    string
	Demo         *demoShell
}

// page is the data of a page template.
type page struct {
	Shell shell
	Data  any
}

// shell returns the layout data of a page. s is nil for a request with
// HTTP Basic authentication, and for the sign-in page.
func (w *Detector) shell(s *session, pageID, title string, crumbs ...crumb) shell {
	sh := shell{Title: title, Page: pageID, Stylesheet: "/assets/nightwatch.css", Installation: w.installation(),
		Crumbs: crumbs, Now: w.clock.Now().UTC(), Version: w.version, SignedIn: pageID != "sign-in"}
	if s != nil {
		sh.FormToken = s.formToken
	}
	if !sh.SignedIn {
		sh.Stylesheet = "/assets/sign-in.css"
	}
	return sh
}

// pageTitle names the page and the thing it shows, such as "Live: Report
// sync key". The layout adds " - Nightwatch", so a title has one dash.
func pageTitle(page, subject string) string {
	if subject == "" {
		return page
	}
	return page + ": " + subject
}

// installation names what this detector watches: the feed that the live
// view follows, else the first paired feed.
func (w *Detector) installation() string {
	switch {
	case w.live.Feed != "":
		return w.live.Feed
	case len(w.feeds) > 0:
		return w.feeds[0].Name
	}
	return "Detector"
}

// buildVersion is the module version or the VCS revision that the Go
// toolchain recorded in the binary, or "" when it recorded neither.
var buildVersion = sync.OnceValue(func() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	if v := bi.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	rev, dirty := "", false
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if rev != "" && dirty {
		rev += "+dirty"
	}
	return rev
})

func (w *Detector) handlePageScript(rw http.ResponseWriter, _ *http.Request, _ *session) {
	rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	rw.Write(pageScript)
}

func (w *Detector) handleStylesheet(rw http.ResponseWriter, _ *http.Request, _ *session) {
	rw.Header().Set("Content-Type", "text/css; charset=utf-8")
	rw.Write(stylesheet)
}

// handleSignInStylesheet serves the sign-in part of the stylesheet without
// a session. It holds the design tokens, the shell and the form.
func (w *Detector) handleSignInStylesheet(rw http.ResponseWriter, r *http.Request) {
	if crossSiteSubresource(r) {
		http.Error(rw, "Open the sign-in page directly.", http.StatusForbidden)
		return
	}
	if !allowMethod(rw, r, http.MethodGet) {
		return
	}
	h := rw.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "text/css; charset=utf-8")
	rw.Write(signInStylesheet)
}

// handleLogo serves the logo without a session, because the browser
// fetches the favicon before sign-in. Another site may not load it, so a
// page elsewhere cannot use it to find a detector on the private network.
func (w *Detector) handleLogo(rw http.ResponseWriter, r *http.Request) {
	if crossSiteSubresource(r) {
		http.Error(rw, "Open Nightwatch directly.", http.StatusForbidden)
		return
	}
	if !allowMethod(rw, r, http.MethodGet) {
		return
	}
	h := rw.Header()
	h.Set("Cache-Control", "public, max-age=86400")
	h.Set("Content-Security-Policy", "default-src 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Type", "image/svg+xml")
	rw.Write(logo)
}

// handleFaviconICO sends a browser that asks for the old favicon path to
// the SVG. The redirect is temporary, so a browser does not keep it for a
// local port that another program may use later.
func (w *Detector) handleFaviconICO(rw http.ResponseWriter, r *http.Request) {
	if !allowMethod(rw, r, http.MethodGet) {
		return
	}
	http.Redirect(rw, r, "/favicon.svg", http.StatusFound)
}

// leadCount is one large number at the top of a case page. Tone names the
// meaning of its color: unexplained, explained, healthy, gap or plain.
type leadCount struct {
	ID    string
	Value string
	Label string
	Tone  string
}

// caseLead is the top of a case page: the detector's own counts and where they
// come from. Source says which check counted them, and Note what the
// counts leave out.
type caseLead struct {
	Counts     []leadCount
	Source     string
	EvidenceID string
	Note       string
}

// caseLeadOf picks the counts that lead a case page from the view.
// The detector's scheduler check comes first, because only its counts are
// the detector's own by request ID. A baseline member that the check could not
// match by request ID counts as unexplained, as on the live page. Without
// job history, the counts that the case's job froze in rec lead instead.
func caseLeadOf(v CaseView, rec cases.CaseRecord) caseLead {
	var check *RuleCheck
	stage := ""
	if rc := v.RuleComparison; rc != nil {
		if check, stage = rc.AtDecision, "at the decision"; check == nil {
			check, stage = rc.AtDetection, "at detection"
		}
	}
	switch {
	case v.Baseline != nil && v.Baseline.SignIn:
		return signInLead(rec)
	case check != nil && check.Status == statusOK:
		members := check.Requests
		if v.Baseline != nil {
			members = max(members, v.Baseline.Members)
		}
		unexplained := members - check.Signed
		l := caseLead{EvidenceID: check.EvidenceID,
			Source: fmt.Sprintf("The detector's own scheduler check by request ID, %s, %s.", stage, stamp(check.CheckedAt))}
		matched := "match signed scheduler receipts"
		if check.Signed == 1 {
			matched = "matches a signed scheduler receipt"
		}
		l.Counts = []leadCount{
			{ID: "count-requests", Value: thousands(members), Label: "requests in the case", Tone: "plain"},
			{ID: "count-matched", Value: thousands(check.Signed), Label: matched, Tone: "explained"},
			{ID: "count-unexplained", Value: thousands(unexplained), Label: "unexplained", Tone: toneOf(unexplained > 0, toneUnexplained, toneExplained)},
			{ID: "count-coverage", Value: check.Coverage, Label: "scheduler coverage",
				Tone: toneOf(check.Coverage == string(report.CoverageComplete), toneHealthy, toneGap)},
		}
		if n := members - check.Requests; n > 0 {
			l.Note = fmt.Sprintf("The detector could not check %s of them by request ID.", thousands(n))
		}
		return l
	case check != nil && check.Status == cases.CheckNotConnected:
		return noJobSourceLead(check, rec)
	case check != nil:
		return caseLead{EvidenceID: check.EvidenceID, Note: "The detector's scheduler check got no answer, so no count is checked yet."}
	case v.Watch != nil:
		return caseLead{Source: "The store's count of the watch's matches.",
			Counts: []leadCount{{ID: "count-matches", Value: thousands(v.Watch.Matches), Label: "matches", Tone: "plain"}}}
	case v.Baseline != nil:
		return caseLead{Source: "The baseline's count of the case's requests. The detector has not checked them yet.",
			Counts: []leadCount{{ID: "count-requests", Value: thousands(v.Baseline.Members), Label: "requests in the case", Tone: "plain"}}}
	}
	return caseLead{}
}

// signInLead leads a sign-in failure case with the detector's own counts of
// its first window: the failed sign-ins, the usual count, the successful
// sign-ins and the attempts. A receipt check says nothing about failed
// sign-ins, so its counts do not lead.
func signInLead(rec cases.CaseRecord) caseLead {
	l := caseLead{Source: "The detector's own count of the case's first window, taken in SQL."}
	var c signInCase
	if len(rec.Findings) == 0 || json.Unmarshal(rec.Findings[0].CaseJSON, &c) != nil || len(c.Windows) == 0 {
		return l
	}
	cur := c.Windows[0]
	span := spanText(cur.To.Sub(cur.From))
	l.Counts = []leadCount{
		{ID: "count-failed", Value: cases.Thousands(cur.Failed), Label: "failed sign-ins in " + span, Tone: "plain"},
		{ID: "count-usual", Value: cases.Thousands(c.Median), Label: "usual for " + span, Tone: "plain"},
		{ID: "count-succeeded", Value: cases.Thousands(cur.Successful), Label: "successful sign-ins", Tone: "plain"},
		{ID: "count-attempts", Value: cases.Thousands(cur.Attempts), Label: "sign-in attempts", Tone: "plain"},
	}
	return l
}

// noJobSourceLead leads a case without job history with the detector's own
// count of the case window and the usual count. No receipt can exist, so
// it gives no matched or unexplained count.
func noJobSourceLead(check *RuleCheck, rec cases.CaseRecord) caseLead {
	l := caseLead{EvidenceID: check.EvidenceID, Source: "The detector's own count of the case window. " + report.ApprovalUnknown}
	approval := leadCount{ID: "count-approval", Value: "unknown", Label: "approval", Tone: toneGap}
	s := caseSignal(rec)
	if s == nil {
		l.Counts = []leadCount{{ID: "count-requests", Value: thousands(check.Requests), Label: "requests in the case", Tone: "plain"}, approval}
		return l
	}
	n, span := noun(rec), spanText(s.WindowEnd().Sub(s.WindowStart))
	label := "successful " + n + "s in " + span
	if s.Reads == 1 {
		label = "successful " + n + " in " + span
	}
	l.Counts = []leadCount{{ID: "count-requests", Value: thousands(s.Reads), Label: label, Tone: "plain"}}
	if s.ExpectedRequests > 0 {
		l.Counts = append(l.Counts, leadCount{ID: "count-usual", Value: thousands(s.ExpectedRequests), Label: "usual for " + span,
			Tone: "plain"})
	}
	l.Counts = append(l.Counts, approval)
	return l
}

func toneOf(cond bool, yes, no string) string {
	if cond {
		return yes
	}
	return no
}

// The states of a case's first page on the case page, as on the live
// page.
const (
	pageNone     = "none"
	pageHeld     = "held"
	pageSending  = "sending"
	pageAccepted = "accepted"
	pageFailed   = "failed"
	pageNotSent  = "not_sent"
)

// casePageState is the state of the case's first page.
func casePageState(v CaseView) string {
	i := slices.IndexFunc(v.Deliveries, func(d DeliveryView) bool { return d.Kind == "page" })
	if i < 0 {
		return pageNone
	}
	d := v.Deliveries[i]
	switch {
	case d.Status == "dropped":
		return pageNotSent
	case d.Status == "accepted":
		return pageAccepted
	case d.Status == "failed":
		return pageFailed
	case len(d.Holds) > 0:
		return pageHeld
	}
	return pageSending
}

var pageStateLabels = map[string]string{
	pageNone:     "No page",
	pageHeld:     "Held",
	pageSending:  "Sending",
	pageAccepted: "Sent",
	pageFailed:   "Failed",
	pageNotSent:  "Not sent",
}

// writtenBy says who wrote the report that the case page shows.
func writtenBy(source report.Source) string {
	if source == report.SourceDeterministic {
		return "Written by the deterministic fallback, from the evidence alone."
	}
	return "Written by the investigator. The detector checked it against the evidence."
}

// icons are the symbols of the icon set in the layout.
var icons = map[string]bool{
	"live": true, "cases": true, "feed": true, "clock": true, "signout": true, "copy": true, "chevron": true,
	"key": true, "route": true, "calendar": true, "alert": true, "check-circle": true, "check": true,
	"x-circle": true, "progress": true, "gap": true, "layers": true, "search": true, "send": true,
	"database": true, "eye": true, "grid": true, "open": true, "coverage": true, "circle": true, "overview": true,
	"shield": true,
}

// workingMark is the turning ring that marks work that runs now. It is a
// shape of the stylesheet, not a symbol, so it can turn while every icon
// stays still. A clock marks a wait until a known time instead.
const workingMark template.HTML = `<span class="spin" aria-hidden="true"></span>`

// icon returns a reference to a symbol of the icon set, or the turning
// ring for the name working. The icons are decoration: the text beside
// each one names the thing.
func icon(name string) (template.HTML, error) {
	if name == "working" {
		return workingMark, nil
	}
	if !icons[name] {
		return "", fmt.Errorf("no icon %q", name)
	}
	return template.HTML(`<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-` + name + `"></use></svg>`), nil
}

// The tones of a case state, as its pill and its row icon show them.
const (
	toneUnexplained = "unexplained"
	toneExplained   = "explained"
	toneNeutral     = "neutral"
	toneHealthy     = "healthy"
	toneGap         = "gap"
)

// caseState is how a page shows a case state: its tone, icon and label.
type caseState struct {
	Tone  string
	Icon  string
	Label string
}

// caseStateOf names a case state for the pages. Coral marks only a case
// that needs a person, and blue only a report that the evidence explains.
func caseStateOf(state string) caseState {
	switch state {
	case "needs_human":
		return caseState{toneUnexplained, "alert", "Human review"}
	case "reported":
		return caseState{toneExplained, "check-circle", "Reported"}
	case "resolved":
		return caseState{toneNeutral, "check", "Resolved"}
	}
	label := strings.ReplaceAll(state, "_", " ")
	if label != "" {
		label = strings.ToUpper(label[:1]) + label[1:]
	}
	return caseState{toneNeutral, "progress", label}
}

// caseKind is the type label of a case page.
func caseKind(signal string) string {
	switch {
	case signal == string(detect.WatchMatch):
		return "Watch case"
	case strings.HasPrefix(signal, "baseline_"):
		return "Unusual activity"
	}
	return "Rule case"
}

// pageTone is the tone of a page state. Green marks a page that the
// provider accepted, blue a page that the evidence made unnecessary.
func pageTone(state string) string {
	switch state {
	case pageAccepted:
		return toneHealthy
	case pageNotSent:
		return toneExplained
	case pageFailed:
		return toneUnexplained
	}
	return toneNeutral
}

// sourceIcon picks the icon of a timeline source.
func sourceIcon(source string) string {
	switch source {
	case "Detector":
		return "eye"
	case "Investigator":
		return "search"
	case "Notifier":
		return "send"
	case "Operator":
		return "check"
	}
	return "database"
}

func longTime(t time.Time) string { return t.UTC().Format("2 Jan 2006, 15:04:05 UTC") }

func shortTime(t time.Time) string { return t.UTC().Format("2 Jan 15:04 UTC") }
