package detector

import (
	"embed"
	"errors"
	"fmt"
	"html/template"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/offline"
)

// The public demo is a read-only replay of runs captured on our own
// installation. Its pages are the operator pages in another template set:
// a banner, a fixed viewer, an About page and an Activity column fill the
// shell's slots, and no page shows a form or a sign-in prompt.

//go:embed templates/demo/*.html
var demoTemplateFiles embed.FS

// demoStylesheet styles what only the public demo shows. Its pages load it
// after the stylesheet of every page.
//
//go:embed assets/demo.css
var demoStylesheet []byte

// demoScript opens and closes the Activity column.
//
//go:embed assets/demo.js
var demoScript []byte

// publicTemplates are the page templates of the public demo. Clone works
// only before the first page renders, so the set is made when the package
// starts.
var publicTemplates = func() *template.Template {
	t := template.Must(pageTemplates.Clone())
	t.Funcs(template.FuncMap{
		"public":   func() bool { return true },
		"demoIcon": demoIcon,
		"day":      func(t time.Time) string { return t.UTC().Format("2 Jan 2006") },
	})
	return template.Must(t.ParseFS(demoTemplateFiles, "templates/demo/*.html"))
}()

// demoViewer is the fixed identity of every visitor.
const demoViewer = "Demo Viewer"

// The states of the replay, as the banner shows them.
const (
	replayReady    = "ready"
	replayPlaying  = "playing"
	replayFinished = "finished"
)

// The tones of an Activity entry: muted for the ordinary work of the
// application, amber for something worth following, red only for a real
// problem, green for an effect that the detector verified, and an envelope for
// an email that left the installation. Only the notifier sends one. An
// entry without a tone is plain text.
const (
	ActivityRoutine  = "routine"
	ActivityFollow   = "follow"
	ActivityProblem  = "problem"
	ActivitySuccess  = "success"
	ActivityOutbound = "outbound"
)

// The kinds of an investigator entry. A required check and a follow-up
// that the model chose get different labels.
const (
	ActivityRequired = "required"
	ActivityChosen   = "chosen"
)

// demoShell is what the public demo adds to the shell. It is nil on a
// self-hosted detector, whose pages never show any of it. The export
// supplies every value.
type demoShell struct {
	// App is the application's display name for the breadcrumbs.
	App    string
	Banner demoBanner
	// Links open other sites in a new tab, such as the repository.
	Links []DemoLink
	// Run labels the run that Activity follows, such as "Replay - NW-51",
	// so an entry of one case never looks like part of another.
	Run string
	// Activity holds the entries newest first.
	Activity []DemoEntry
	Hint     navHint
	// Pages are the IDs of the sidebar's pages that the site publishes.
	// Nil means every page, as on the demo of a live detector.
	Pages []string
	// Assets maps the name of each static file to its public path, such
	// as a path with a hash. A missing name keeps the operator's path.
	Assets map[string]string
	// Player adds the replay's controls to the banner and loads the
	// player script. The banner then starts ready, and the script moves
	// it on.
	Player bool
}

// Publishes reports whether the site has the sidebar page id.
func (d *demoShell) Publishes(id string) bool { return d.Pages == nil || slices.Contains(d.Pages, id) }

// demoBanner is the state of the replay and the one action that fits it.
// Captured is the day the replayed run happened. Text is the sentence that
// the About content sets, or empty for the default. Incomplete marks a run
// whose investigation had not finished when the capture ended.
type demoBanner struct {
	State      string
	Captured   time.Time
	Text       string
	Action     DemoLink
	Incomplete bool
}

// DefaultBanner is the banner's sentence when the About content sets none.
const DefaultBanner = "Captured from a live Nightwatch investigation on Fly.io. Replayed in your browser."

// maxBannerChars bounds the banner's sentence.
const maxBannerChars = 160

// Note is the banner's sentence.
func (b demoBanner) Note() string {
	if b.Text == "" {
		return DefaultBanner
	}
	return b.Text
}

// checkBanner refuses a banner sentence that is not plain text on one line:
// markup, a control or format character, invalid UTF-8, text with only
// spaces, or more than maxBannerChars characters. Empty means the default.
func checkBanner(s string) error {
	switch {
	case s == "":
		return nil
	case !utf8.ValidString(s):
		return errors.New("the banner is not valid UTF-8")
	case strings.TrimSpace(s) == "":
		return errors.New("the banner holds only spaces")
	case utf8.RuneCountInString(s) > maxBannerChars:
		return fmt.Errorf("the banner holds more than %d characters", maxBannerChars)
	case strings.ContainsAny(s, "<>&*[]`"):
		return errors.New("the banner holds markup; it must be plain text without < > & * [ ] or `")
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return errors.New("the banner holds a control or format character")
		}
	}
	return nil
}

// DemoLink is a link with its label. URL is an https address or the path
// of a public page.
type DemoLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// External reports whether the link leaves the demo, so it opens in a new
// tab.
func (l DemoLink) External() bool { return strings.HasPrefix(l.URL, "https:") }

// DemoEntry is one entry of the Activity column: a time, a source, one
// or two sentences and optional links. Kind is set only for the
// investigator. Visitor is the text that the replay player shows in
// place of Text after the visitor made the operator's decision.
type DemoEntry struct {
	At      time.Time
	Source  string
	Kind    string
	Tone    string
	Text    string
	Visitor string
	Links   []DemoLink
}

// navHint points the visitor to a page of the sidebar, such as Cases with
// "1 new".
type navHint struct {
	Page  string
	Label string
}

// textRun is a run of an Activity entry's text. A case ID is a run of its
// own, so a line never breaks at its hyphen.
type textRun struct {
	Text   string
	CaseID bool
}

var caseIDText = regexp.MustCompile(`NW-[1-9][0-9]{0,17}`)

// Runs splits the entry's text at the case IDs in it.
func (a DemoEntry) Runs() []textRun {
	var out []textRun
	at := 0
	for _, m := range caseIDText.FindAllStringIndex(a.Text, -1) {
		if m[0] > at {
			out = append(out, textRun{Text: a.Text[at:m[0]]})
		}
		out = append(out, textRun{Text: a.Text[m[0]:m[1]], CaseID: true})
		at = m[1]
	}
	if at < len(a.Text) {
		out = append(out, textRun{Text: a.Text[at:]})
	}
	return out
}

// Viewer is the identity in the top bar.
func (d *demoShell) Viewer() string { return demoViewer }

// Latest is the newest Activity entry, for the narrow strip.
func (d *demoShell) Latest() *DemoEntry {
	if len(d.Activity) == 0 {
		return nil
	}
	return &d.Activity[0]
}

// check refuses a demo shell that a page must not show: an unknown state,
// tone, kind or source, an empty entry, or a link that is neither https
// nor a public page.
func (d *demoShell) check() error {
	if strings.TrimSpace(d.App) == "" {
		return errors.New("demo: the application has no display name")
	}
	switch d.Banner.State {
	case replayReady, replayPlaying, replayFinished:
	default:
		return fmt.Errorf("demo: unknown replay state %q", d.Banner.State)
	}
	if d.Banner.Captured.IsZero() {
		return errors.New("demo: the banner has no capture date")
	}
	if err := checkBanner(d.Banner.Text); err != nil {
		return fmt.Errorf("demo: %w", err)
	}
	if err := checkLink(d.Banner.Action); err != nil {
		return fmt.Errorf("demo: banner action: %w", err)
	}
	if d.Banner.Action.External() {
		return fmt.Errorf("demo: the banner action %q leaves the demo", d.Banner.Action.URL)
	}
	for _, l := range d.Links {
		if err := checkLink(l); err != nil {
			return fmt.Errorf("demo: banner link: %w", err)
		}
		if !l.External() {
			return fmt.Errorf("demo: banner link %q is not an https address", l.URL)
		}
	}
	if h := d.Hint; h.Page != "" || h.Label != "" {
		if !slices.Contains(demoPages(), h.Page) || strings.TrimSpace(h.Label) == "" || !d.Publishes(h.Page) {
			return fmt.Errorf("demo: navigation hint %q for page %q", h.Label, h.Page)
		}
	}
	for _, id := range d.Pages {
		if !slices.Contains(demoPages(), id) {
			return fmt.Errorf("demo: unknown page %q", id)
		}
	}
	for name, p := range d.Assets {
		if _, ok := operatorAssets[name]; !ok || !assetPath.MatchString(p) || strings.Contains(p, "..") {
			return fmt.Errorf("demo: asset %q at %q", name, p)
		}
	}
	sources := []string{d.App, "Detector", "Sprites", "Investigator", "Evidence", "Notifier", "Nightwatch"}
	for i, a := range d.Activity {
		switch {
		case a.At.IsZero() || strings.TrimSpace(a.Text) == "":
			return fmt.Errorf("demo: activity entry %d has no time or text", i+1)
		case !slices.Contains(sources, a.Source):
			return fmt.Errorf("demo: activity entry %d has the unknown source %q", i+1, a.Source)
		case a.Kind != "" && (a.Source != "Investigator" || (a.Kind != ActivityRequired && a.Kind != ActivityChosen)):
			return fmt.Errorf("demo: activity entry %d has the kind %q", i+1, a.Kind)
		case a.Tone != "" && a.Tone != ActivityRoutine && a.Tone != ActivityFollow && a.Tone != ActivityProblem && a.Tone != ActivitySuccess &&
			a.Tone != ActivityOutbound:
			return fmt.Errorf("demo: activity entry %d has the tone %q", i+1, a.Tone)
		case a.Tone == ActivityOutbound && a.Source != "Notifier":
			return fmt.Errorf("demo: activity entry %d is outbound, but its source is %q", i+1, a.Source)
		}
		for _, l := range a.Links {
			if err := checkLink(l); err != nil {
				return fmt.Errorf("demo: activity entry %d: %w", i+1, err)
			}
		}
	}
	return nil
}

// demoPages are the IDs of the sidebar's pages in the public demo.
func demoPages() []string {
	ids := []string{"about"}
	for _, g := range navGroups {
		for _, it := range g.Items {
			ids = append(ids, it.ID)
		}
	}
	return ids
}

// publicPage matches the path of a page that the public demo has, with an
// optional anchor. Every other path, such as /sign-in, an API route or a
// path that a browser could read as another host, is refused.
var publicPage = regexp.MustCompile(`^/(live|cases|cases/NW-[1-9][0-9]{0,17}|protection|coverage|about)?(#[A-Za-z0-9-]+)?$`)

// checkLink refuses a link without a label, and a URL that is neither an
// https address nor the path of a public page.
func checkLink(l DemoLink) error {
	if strings.TrimSpace(l.Label) == "" {
		return fmt.Errorf("the link to %q has no label", l.URL)
	}
	return checkURL(l.URL)
}

func checkURL(raw string) error {
	if publicPage.MatchString(raw) {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%q is neither an https address nor a public page", raw)
	}
	return nil
}

// publicShell turns the shell of a page into the public demo's: the
// demo's data, the application's display name and no form token, so no
// page shows a form.
func publicShell(sh shell, d *demoShell) shell {
	sh.Demo, sh.Installation, sh.FormToken, sh.SignedIn = d, d.App, "", true
	return sh
}

// aboutContent is the About page of the public demo. The export supplies
// it, because its words name people and places outside this code. Text
// may use **bold** and [label](url); everything else is plain text.
// Banner is the sentence of every page's banner, as plain text.
type aboutContent struct {
	Title  string       `json:"title"`
	Intro  string       `json:"intro"`
	Banner string       `json:"banner,omitempty"`
	Blocks []aboutBlock `json:"blocks"`
}

// aboutBlock is one block of the About page. Kind picks the fields that it
// uses:
//
//   - heading: Text
//   - paragraph: Text
//   - links: Links, side by side
//   - detail: Summary, and Paragraphs that stay closed until opened
//   - question: Text as the question, Paragraphs and Links
type aboutBlock struct {
	Kind       string     `json:"kind"`
	Text       string     `json:"text,omitempty"`
	Summary    string     `json:"summary,omitempty"`
	Paragraphs []string   `json:"paragraphs,omitempty"`
	Links      []DemoLink `json:"links,omitempty"`
}

// inline is one run of text on the About page. A run with Href is a link.
// The template escapes Text and Href.
type inline struct {
	Text     string
	Bold     bool
	Href     string
	External bool
}

// aboutPage is the About page as the template shows it.
type aboutPage struct {
	Title  string
	Intro  []inline
	Blocks []aboutView
}

type aboutView struct {
	Kind       string
	Text       []inline
	Summary    []inline
	Paragraphs [][]inline
	Links      []DemoLink
}

// aboutPageOf reads the content of the About page. It refuses an unknown
// block, an empty one, unclosed bold, any link that is neither https nor
// a public page, and a banner that is not plain text.
func aboutPageOf(c aboutContent) (aboutPage, error) {
	if strings.TrimSpace(c.Title) == "" {
		return aboutPage{}, errors.New("about: the page has no title")
	}
	if err := checkBanner(c.Banner); err != nil {
		return aboutPage{}, fmt.Errorf("about: %w", err)
	}
	intro, err := parseInline(c.Intro)
	if err != nil {
		return aboutPage{}, fmt.Errorf("about: intro: %w", err)
	}
	p := aboutPage{Title: c.Title, Intro: intro}
	for i, b := range c.Blocks {
		v, err := aboutViewOf(b)
		if err != nil {
			return aboutPage{}, fmt.Errorf("about: block %d (%s): %w", i+1, b.Kind, err)
		}
		p.Blocks = append(p.Blocks, v)
	}
	return p, nil
}

func aboutViewOf(b aboutBlock) (aboutView, error) {
	v := aboutView{Kind: b.Kind, Links: b.Links}
	var err error
	switch b.Kind {
	case "heading", "paragraph", "question":
		if strings.TrimSpace(b.Text) == "" {
			return v, errors.New("no text")
		}
		v.Text, err = parseInline(b.Text)
	case "detail":
		if strings.TrimSpace(b.Summary) == "" || len(b.Paragraphs) == 0 {
			return v, errors.New("no summary or no paragraphs")
		}
		v.Summary, err = parseInline(b.Summary)
	case "links":
		if len(b.Links) == 0 {
			return v, errors.New("no links")
		}
	default:
		return v, errors.New("unknown kind")
	}
	if err != nil {
		return v, err
	}
	for _, para := range b.Paragraphs {
		runs, err := parseInline(para)
		if err != nil {
			return v, err
		}
		v.Paragraphs = append(v.Paragraphs, runs)
	}
	for _, l := range b.Links {
		if err := checkLink(l); err != nil {
			return v, err
		}
	}
	return v, nil
}

// parseInline splits text into runs at **, which turns bold on and off,
// and at [label](url) links. A [ that starts no link is text.
func parseInline(s string) ([]inline, error) {
	var out []inline
	var text strings.Builder
	bold := false
	flush := func() {
		if text.Len() > 0 {
			out = append(out, inline{Text: text.String(), Bold: bold})
			text.Reset()
		}
	}
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "**") {
			flush()
			bold = !bold
			i += 2
			continue
		}
		// A link's label runs to the first ], which must open the URL.
		mid := -1
		if s[i] == '[' {
			mid = strings.IndexByte(s[i:], ']')
		}
		if mid < 0 || !strings.HasPrefix(s[i+mid:], "](") || strings.IndexByte(s[i+1:i+mid], '[') >= 0 {
			text.WriteByte(s[i])
			i++
			continue
		}
		rest := s[i+mid+2:]
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return nil, fmt.Errorf("the link %q has no closing parenthesis", s[i:])
		}
		label, raw := s[i+1:i+mid], rest[:end]
		if strings.TrimSpace(label) == "" {
			return nil, fmt.Errorf("the link to %q has no label", raw)
		}
		if err := checkURL(raw); err != nil {
			return nil, err
		}
		flush()
		out = append(out, inline{Text: label, Bold: bold, Href: raw, External: DemoLink{URL: raw}.External()})
		i += mid + 2 + end + 1
	}
	if bold {
		return nil, fmt.Errorf("%q opens bold and does not close it", s)
	}
	flush()
	return out, nil
}

// readAbout reads the About content strictly and within its bounds, and
// checks it as aboutPageOf does.
func readAbout(content []byte) (aboutContent, aboutPage, error) {
	if len(content) > MaxAboutBytes {
		return aboutContent{}, aboutPage{}, fmt.Errorf("about: the content holds more than %d bytes", MaxAboutBytes)
	}
	var c aboutContent
	if err := offline.Decode(content, &c); err != nil {
		return aboutContent{}, aboutPage{}, fmt.Errorf("about: %w", err)
	}
	if len(c.Blocks) > maxAboutBlocks {
		return aboutContent{}, aboutPage{}, fmt.Errorf("about: the content holds more than %d blocks", maxAboutBlocks)
	}
	for i, b := range c.Blocks {
		if len(b.Paragraphs) > maxAboutItems || len(b.Links) > maxAboutItems {
			return aboutContent{}, aboutPage{}, fmt.Errorf("about: block %d holds more than %d paragraphs or links", i+1, maxAboutItems)
		}
	}
	p, err := aboutPageOf(c)
	if err != nil {
		return aboutContent{}, aboutPage{}, err
	}
	return c, p, nil
}

// AboutBanner returns the banner sentence that the About content sets, or
// empty when it sets none. It refuses content that RenderDemoAbout
// refuses.
func AboutBanner(content []byte) (string, error) {
	c, _, err := readAbout(content)
	return c.Banner, err
}

// AboutText returns the visible text of the About content: the banner, the
// title, the text of each block without its inline markup, and the label
// and address of each link. Each run of text keeps its neighbours, so
// "**GET** /x" reads as "GET /x". A scan for operations reads this text,
// because the tags of bold and links can split a method from its path in
// the page.
func AboutText(content []byte) (string, error) {
	c, p, err := readAbout(content)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(c.Banner + "\n")
	runs := func(rs []inline) {
		for _, r := range rs {
			b.WriteString(r.Text)
		}
		b.WriteByte('\n')
		for _, r := range rs {
			if r.Href != "" {
				b.WriteString(r.Href + "\n")
			}
		}
	}
	b.WriteString(p.Title + "\n")
	runs(p.Intro)
	for _, v := range p.Blocks {
		runs(v.Text)
		runs(v.Summary)
		for _, para := range v.Paragraphs {
			runs(para)
		}
		for _, l := range v.Links {
			b.WriteString(l.Label + "\n" + l.URL + "\n")
		}
	}
	return b.String(), nil
}

// aboutShell is the shell of the About page.
func (w *Detector) aboutShell(d *demoShell) shell {
	return publicShell(w.shell(nil, "about", "About this demo", crumb{Label: "About this demo"}), d)
}

// demoIcons are the symbols that only the public demo's icon set has.
var demoIcons = map[string]bool{"info": true, "arrow": true, "panel": true, "replay": true, "mail": true}

func demoIcon(name string) (template.HTML, error) {
	if !demoIcons[name] {
		return "", fmt.Errorf("no demo icon %q", name)
	}
	return template.HTML(`<svg class="icon" aria-hidden="true" focusable="false"><use href="#d-` + name + `"></use></svg>`), nil
}
