package detector

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// testDemo is a public demo shell with neutral fixture words. Its
// Activity holds the newest entry first, as the replay builds it.
func testDemo(state string) *demoShell {
	at := time.Date(2026, 12, 28, 21, 30, 0, 0, time.UTC)
	return &demoShell{App: "Example Store", Run: "Replay - NW-42",
		Banner: demoBanner{State: state, Captured: at, Action: DemoLink{Label: "Open the case", URL: "/cases/NW-42"}},
		Links:  []DemoLink{{Label: "Read the guide", URL: "https://example.com/guide"}},
		Hint:   navHint{Page: "cases", Label: "1 new"},
		Activity: []DemoEntry{
			{At: at.Add(64 * time.Second), Source: "Detector", Tone: ActivitySuccess, Text: "The detector saw the key refused."},
			{At: at.Add(63 * time.Second), Source: "Notifier", Tone: ActivityProblem, Text: "The provider refused the page.",
				Links: []DemoLink{{Label: "Read more", URL: "https://example.com/more"}}},
			{At: at.Add(62 * time.Second), Source: "Investigator", Kind: ActivityChosen, Text: "Chose to compare sizes."},
			{At: at.Add(61 * time.Second), Source: "Investigator", Kind: ActivityRequired, Text: "Checked the usual volume."},
			{At: at.Add(time.Minute), Source: "Detector", Tone: ActivityFollow, Text: "Opened NW-42.",
				Links: []DemoLink{{Label: "Open NW-42", URL: "/cases/NW-42#evidence"}}},
			{At: at, Source: "Example Store", Tone: ActivityRoutine, Text: "A sync finished."},
			{At: at.Add(-time.Second), Source: "Notifier", Tone: ActivityOutbound, Text: "Critical alert emailed to the on-call address."},
		}}
}

func testAbout() aboutContent {
	return aboutContent{Title: "About this fixture", Intro: "A line with <b>markup</b>.", Blocks: []aboutBlock{
		{Kind: "paragraph", Text: "Plain <script>alert(1)</script> text, **bold words** and [a guide](https://example.com/a?b=1&c=2)."},
		{Kind: "links", Links: []DemoLink{{Label: "First", URL: "https://example.com/1"}, {Label: "Cases", URL: "/cases"}}},
		{Kind: "heading", Text: "A heading"},
		{Kind: "question", Text: "Which one?", Paragraphs: []string{"Look at [the case](/cases/NW-42#evidence)."},
			Links: []DemoLink{{Label: "Inspect it", URL: "/cases/NW-42"}}},
		{Kind: "detail", Summary: "More", Paragraphs: []string{"One.", "Two with **bold**."}},
	}}
}

// publicPages renders every page of a detector with a proposed key revoke
// in the public demo's set: the case with its containment card, the live
// view, the lists, Protection, Coverage and About.
func publicPages(t *testing.T) map[string]string {
	t.Helper()
	h, _ := containmentHarness(t)
	h.reportCase(*modelReport(), cases.Verified, "claude-opus-5-5")
	h.w.runContainment(ctx)
	d := testDemo(replayFinished)
	render := func(name string, sh shell, data any) string {
		t.Helper()
		var b bytes.Buffer
		if err := renderPage(&b, name, publicShell(sh, d), data); err != nil {
			t.Fatalf("render %s: %v", name, err)
		}
		return b.String()
	}
	cp, err := h.w.casePageView(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if c := cp.ContainmentCard().View; c == nil || !c.CanApprove {
		t.Fatalf("containment = %+v, want a proposal that an operator could approve", c)
	}
	ov, err := h.w.overview(ctx)
	if err != nil {
		t.Fatal(err)
	}
	list, err := h.w.incidentList(httptest.NewRequest("GET", "/cases", nil))
	if err != nil {
		t.Fatal(err)
	}
	prot, err := h.w.protectionResponse(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cov, err := h.w.coverage(ctx)
	if err != nil {
		t.Fatal(err)
	}
	about, err := aboutPageOf(testAbout())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"case":       render("case", h.w.shell(nil, "cases", "NW-42", crumb{Label: "NW-42"}), cp),
		"live":       render("live", h.w.shell(nil, "live", "Live", crumb{Label: "Live"}), liveStepNames),
		"overview":   render("overview", h.w.shell(nil, "overview", "Overview"), ov),
		"cases":      render("cases", h.w.shell(nil, "cases", "Cases"), list),
		"protection": render("protection", h.w.shell(nil, "protection", "Protection"), newProtectionPage(prot, "")),
		"coverage":   render("coverage", h.w.shell(nil, "coverage", "Coverage"), newCoveragePage(cov)),
		"about":      render("about", publicShell(h.w.shell(nil, "about", "About this demo", crumb{Label: "About this demo"}), d), about),
	}
}

// No public page offers a form, a sign-in prompt or a way to act on a
// case, and each shows the fixed viewer, the About link, the banner and
// Activity. The same case page in the operator's set does show the
// prompts, so the public set is what hides them.
func TestPublicPagesShowNoOperatorControls(t *testing.T) {
	pages := publicPages(t)
	for name, page := range pages {
		for _, bad := range []string{"<form", "/sign-in", "/sign-out", "Sign in", "Sign out", "sign-in-to-act", "containment-sign-in",
			`id="acknowledge"`, `id="resolve"`, `id="containment-approve"`, `id="containment-cancel"`, `id="sign-out"`} {
			if strings.Contains(page, bad) {
				t.Errorf("the public %s page holds %q", name, bad)
			}
		}
		for _, want := range []string{`id="viewer"`, ">Demo Viewer<", `<a id="nav-about" href="/about"`, `id="demo-banner"`,
			`id="activity"`, `href="/assets/demo.css"`, `<span class="data">Example Store</span>`} {
			if !strings.Contains(page, want) {
				t.Errorf("the public %s page lacks %s", name, want)
			}
		}
	}
	if !strings.Contains(pages["about"], `<a id="nav-about" href="/about" aria-current="page">`) {
		t.Error("About is not the current page of the About page")
	}

	h, _ := containmentHarness(t)
	h.reportCase(*modelReport(), cases.Verified, "claude-opus-5-5")
	h.w.runContainment(ctx)
	status, _, operator := h.operatorCall("GET", "/cases/NW-42", "basic "+operatorToken, "")
	if status != 200 {
		t.Fatalf("GET /cases/NW-42 = %d", status)
	}
	for _, want := range []string{`id="sign-in-to-act"`, `id="containment-sign-in"`, `href="/sign-in?next=/cases/NW-42"`} {
		if !strings.Contains(operator, want) {
			t.Errorf("the operator's case page lacks %s", want)
		}
	}
	for _, demo := range []string{"Demo Viewer", "nav-about", "demo-banner", "demo.css", `id="activity"`} {
		if strings.Contains(operator, demo) {
			t.Errorf("the operator's case page holds %q of the public demo", demo)
		}
	}
}

// A case page built for a session carries a form token. The public set
// then refuses the page rather than show its forms.
func TestPublicPageWithAFormFails(t *testing.T) {
	h, _ := containmentHarness(t)
	h.reportCase(*modelReport(), cases.Verified, "claude-opus-5-5")
	h.w.runContainment(ctx)
	cp, err := h.w.casePageView(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	cp.FormToken = "token"
	var b bytes.Buffer
	err = renderPage(&b, "case", publicShell(h.w.shell(nil, "cases", "NW-42"), testDemo(replayReady)), cp)
	if err == nil || !strings.Contains(err.Error(), "holds a form") || b.Len() > 0 {
		t.Fatalf("render = %v with %d bytes, want a refusal and nothing written", err, b.Len())
	}
}

// Links in the banner open in a new tab without access to this page.
func TestBannerLinksOpenInANewTab(t *testing.T) {
	page := publicPages(t)["overview"]
	links := regexp.MustCompile(`<ul class="banner-links">\s*<li><a href="([^"]*)" target="_blank" rel="noopener noreferrer">Read the guide`)
	if m := links.FindStringSubmatch(page); m == nil || m[1] != "https://example.com/guide" {
		t.Errorf("banner link = %v, want the https guide in a new tab", m)
	}
	for _, d := range []*demoShell{
		func() *demoShell { d := testDemo(replayReady); d.Links[0].URL = "http://example.com/guide"; return d }(),
		func() *demoShell { d := testDemo(replayReady); d.Links[0].URL = "/about"; return d }(),
		func() *demoShell {
			d := testDemo(replayReady)
			d.Banner.Action.URL = "https://example.com"
			d.Links = nil
			return d
		}(),
	} {
		var b bytes.Buffer
		if err := renderPage(&b, "live", publicShell(shell{Page: "live"}, d), liveStepNames); err == nil {
			t.Errorf("links %v and action %v rendered, want a refusal", d.Links, d.Banner.Action)
		}
	}
}

// The banner names the replay's state, and its action fits the state.
func TestBannerStates(t *testing.T) {
	for state, want := range map[string][]string{
		replayReady: {`data-replay="ready"`, `#d-replay`, `<span>Open the case</span>`,
			`<span class="banner-note">` + DefaultBanner + `</span><span class="banner-run">Run of 28 Dec 2026</span>`},
		replayPlaying:  {`data-replay="playing"`, `class="spin"`, "<span>Replaying</span>", `#d-arrow`},
		replayFinished: {`data-replay="finished"`, "<span>Replay finished</span>", `#d-arrow`},
	} {
		var b bytes.Buffer
		if err := renderPage(&b, "live", publicShell(shell{Page: "live"}, testDemo(state)), liveStepNames); err != nil {
			t.Fatal(err)
		}
		banner := b.String()[strings.Index(b.String(), `<div id="demo-banner"`):]
		banner = banner[:strings.Index(banner, "</div>")]
		for _, w := range want {
			if !strings.Contains(banner, w) {
				t.Errorf("%s banner lacks %s:\n%s", state, w, banner)
			}
		}
	}
}

// Activity labels the run, names each source and keeps a required check
// apart from a follow-up that the model chose. The tone sets a data
// attribute. The list shows the newest entry first, and the narrow strip
// repeats it.
func TestActivityColumn(t *testing.T) {
	var b bytes.Buffer
	if err := renderPage(&b, "live", publicShell(shell{Page: "live"}, testDemo(replayPlaying)), liveStepNames); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{
		`<span class="activity-run data">Replay - NW-42</span>`,
		`<li class="activity-item" data-tone="routine">`,
		`<span class="activity-source">Example Store</span>`,
		`<li class="activity-item" data-tone="follow">`,
		`Opened <span class="case-id">NW-42</span>.`,
		`<a href="/cases/NW-42#evidence">Open NW-42`,
		`data-kind="required">`, `<span class="activity-kind">Required check</span>`,
		`data-kind="chosen">`, `<span class="activity-kind">Chosen</span>`,
		`<li class="activity-item" data-tone="problem">`,
		`<li class="activity-item" data-tone="success">`,
		`<li class="activity-item" data-tone="outbound">` + "\n" + `<span class="activity-mark"><svg class="icon" aria-hidden="true" ` +
			`focusable="false"><use href="#d-mail"></use></svg></span>`,
		`<symbol id="d-mail" viewBox="0 0 24 24">`,
		`<a href="https://example.com/more" target="_blank" rel="noopener noreferrer">Read more`,
		`<p class="activity-latest"><time class="data" datetime="2026-12-28T21:31:04Z">21:31:04</time><span class="activity-source">Detector</span>`,
		`<a id="nav-cases" href="/cases">`, `<span class="nav-hint"><span class="nav-hint-text"><span class="visually-hidden">, </span>1 new</span></span>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if n := strings.Count(page, `class="nav-hint"`); n != 1 {
		t.Errorf("%d navigation hints, want 1", n)
	}
	if n := strings.Count(page, `class="activity-mark"`); n != 1 {
		t.Errorf("%d envelopes, want one for the one outbound entry", n)
	}
	_, list, _ := strings.Cut(page, `<ol class="activity-list">`)
	if newest, oldest := strings.Index(list, "The detector saw the key refused."), strings.Index(list, "A sync finished."); newest < 0 || oldest < newest {
		t.Errorf("the list does not show the newest entry first: newest at %d, oldest at %d", newest, oldest)
	}
	// The script that opens and closes the column finds its elements.
	for _, id := range []string{"activity", "activity-toggle", "activity-body"} {
		if !strings.Contains(string(demoScript), `getElementById("`+id+`")`) || !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("the script and the page do not share the element %s", id)
		}
	}
	if !strings.Contains(page, `<script src="/assets/demo.js" defer></script>`) {
		t.Error("the page does not load the demo script")
	}
}

// check refuses what Activity must not show: a source outside the fixed
// list, a kind on any entry but the investigator's, an unknown tone, an
// outbound entry that the notifier did not send, an empty entry and a
// link outside the demo that is not https.
func TestDemoShellCheck(t *testing.T) {
	for name, edit := range map[string]func(*demoShell){
		"unknown state":       func(d *demoShell) { d.Banner.State = "paused" },
		"no capture date":     func(d *demoShell) { d.Banner.Captured = time.Time{} },
		"no app":              func(d *demoShell) { d.App = " " },
		"unknown source":      func(d *demoShell) { d.Activity[0].Source = "Model" },
		"kind on detector":    func(d *demoShell) { d.Activity[4].Kind = ActivityChosen },
		"unknown kind":        func(d *demoShell) { d.Activity[2].Kind = "optional" },
		"unknown tone":        func(d *demoShell) { d.Activity[0].Tone = "warning" },
		"outbound detector":   func(d *demoShell) { d.Activity[0].Tone = ActivityOutbound },
		"empty text":          func(d *demoShell) { d.Activity[0].Text = "" },
		"no time":             func(d *demoShell) { d.Activity[0].At = time.Time{} },
		"operator route":      func(d *demoShell) { d.Activity[4].Links[0].URL = "/v1/incidents" },
		"javascript link":     func(d *demoShell) { d.Activity[4].Links[0].URL = "javascript:alert(1)" },
		"hint on no page":     func(d *demoShell) { d.Hint.Page = "sign-in" },
		"hint without label":  func(d *demoShell) { d.Hint.Label = "" },
		"action without name": func(d *demoShell) { d.Banner.Action.Label = "" },
		"banner with markup":  func(d *demoShell) { d.Banner.Text = "A <b>bold</b> replay." },
	} {
		d := testDemo(replayPlaying)
		edit(d)
		if err := d.check(); err == nil {
			t.Errorf("%s: check passed", name)
		}
	}
	if err := testDemo(replayPlaying).check(); err != nil {
		t.Errorf("the fixture fails its check: %v", err)
	}
}

// The About page escapes every word of its content and allows only bold
// and links. Its details stay closed.
func TestAboutPage(t *testing.T) {
	page := publicPages(t)["about"]
	for _, want := range []string{
		"<h1>About this fixture</h1>",
		`<p class="page-sub about-intro">A line with &lt;b&gt;markup&lt;/b&gt;.</p>`,
		"Plain &lt;script&gt;alert(1)&lt;/script&gt; text, <strong>bold words</strong> and ",
		`<a href="https://example.com/a?b=1&amp;c=2" target="_blank" rel="noopener noreferrer">a guide`,
		`<a class="button primary" href="https://example.com/1" target="_blank" rel="noopener noreferrer"><span>First</span>`,
		`<a class="button" href="/cases"><span>Cases</span>`,
		`<h2 class="about-heading">A heading</h2>`,
		`<h3 class="about-question-title">Which one?</h3>`,
		`Look at <a href="/cases/NW-42#evidence">the case</a>.`,
		`<details class="about-detail">`,
		"<p>Two with <strong>bold</strong>.</p>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the About page lacks %s", want)
		}
	}
	if strings.Contains(page, "<script>alert") || strings.Contains(page, "<b>markup") || strings.Contains(page, "<details class=\"about-detail\" open") {
		t.Error("the About page holds raw markup or an open detail")
	}
}

// aboutPageOf refuses a link that is neither https nor a public page,
// unclosed bold and malformed blocks, so the export fails instead of
// publishing them.
func TestAboutContentRefusals(t *testing.T) {
	para := func(text string) aboutContent {
		return aboutContent{Title: "T", Blocks: []aboutBlock{{Kind: "paragraph", Text: text}}}
	}
	for name, c := range map[string]aboutContent{
		"http link":          para("[x](http://example.com)"),
		"javascript link":    para("[x](javascript:alert(1))"),
		"data link":          para("[x](data:text/html,hi)"),
		"protocol-relative":  para("[x](//example.com/a)"),
		"backslash host":     para(`[x](/\example.com)`),
		"sign-in":            para("[x](/sign-in)"),
		"operator route":     para("[x](/v1/incidents/NW-1)"),
		"asset":              para("[x](/assets/nightwatch.css)"),
		"relative path":      para("[x](cases)"),
		"query":              para("[x](/cases?next=//evil)"),
		"user in host":       para("[x](https://user@example.com)"),
		"open link":          para("[x](https://example.com"),
		"empty label":        para("[](/cases)"),
		"unclosed bold":      para("**bold"),
		"no title":           {Blocks: []aboutBlock{{Kind: "paragraph", Text: "x"}}},
		"unknown kind":       {Title: "T", Blocks: []aboutBlock{{Kind: "html", Text: "x"}}},
		"empty paragraph":    {Title: "T", Blocks: []aboutBlock{{Kind: "paragraph"}}},
		"detail without any": {Title: "T", Blocks: []aboutBlock{{Kind: "detail", Summary: "s"}}},
		"links without any":  {Title: "T", Blocks: []aboutBlock{{Kind: "links"}}},
		"http button":        {Title: "T", Blocks: []aboutBlock{{Kind: "links", Links: []DemoLink{{Label: "x", URL: "http://example.com"}}}}},
		"bad intro":          {Title: "T", Intro: "[x](ftp://example.com)"},
	} {
		if _, err := aboutPageOf(c); err == nil {
			t.Errorf("%s: aboutPageOf accepted the content", name)
		}
	}
	runs, err := parseInline("a [b] c and [d](/about#top) **e [f](https://example.com/g)**")
	if err != nil {
		t.Fatal(err)
	}
	want := []inline{{Text: "a [b] c and "}, {Text: "d", Href: "/about#top"}, {Text: " "}, {Text: "e ", Bold: true},
		{Text: "f", Bold: true, Href: "https://example.com/g", External: true}}
	if len(runs) != len(want) {
		t.Fatalf("runs = %+v, want %+v", runs, want)
	}
	for i := range want {
		if runs[i] != want[i] {
			t.Errorf("run %d = %+v, want %+v", i, runs[i], want[i])
		}
	}
}

// A replay site's pages link only the sidebar pages that it publishes,
// load each static file from its site path, and carry the player's
// controls in a banner that starts ready.
func TestReplaySitePages(t *testing.T) {
	assets := map[string]string{}
	for name := range DemoAssets() {
		assets[name] = "/assets/x-" + name
	}
	s := DemoSite{App: "Example Store", CaseID: "NW-42", Captured: time.Date(2026, 12, 28, 21, 30, 0, 0, time.UTC),
		Now: time.Date(2026, 12, 28, 21, 40, 0, 0, time.UTC), Pages: []string{"overview", "live", "cases"}, Assets: assets,
		Activity: testDemo(replayReady).Activity}
	var b bytes.Buffer
	if err := RenderDemoLive(&b, s); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{`<a id="nav-live" href="/live" aria-current="page">`, `<a id="nav-cases" href="/cases">`,
		`<script src="/assets/x-replay.js"></script>`, `<script src="/assets/x-live.js"></script>`, `href="/assets/x-nightwatch.css"`,
		`href="/assets/x-favicon.svg"`, `data-replay="ready"`, `id="replay-pause"`, `id="replay-restart"`, `id="replay-progress"`,
		`<span id="demo-action-text">Replay an incident</span>`,
		`id="activity-empty" class="activity-empty" hidden`, "Quiet waits are shortened."} {
		if !strings.Contains(page, want) {
			t.Errorf("the live page lacks %s", want)
		}
	}
	for _, bad := range []string{"nav-protection", "nav-coverage", `"/live.js"`, `"/assets/demo.css"`} {
		if strings.Contains(page, bad) {
			t.Errorf("the live page holds %s", bad)
		}
	}
	for name, edit := range map[string]func(*demoShell){
		"unknown page":      func(d *demoShell) { d.Pages = []string{"sign-in"} },
		"hint off the site": func(d *demoShell) { d.Pages = []string{"live"} },
		"unknown asset":     func(d *demoShell) { d.Assets = map[string]string{"evil.js": "/assets/evil.js"} },
		"asset elsewhere":   func(d *demoShell) { d.Assets = map[string]string{"case.js": "//evil.example/case.js"} },
		"asset up a level":  func(d *demoShell) { d.Assets = map[string]string{"case.js": "/assets/../site.json"} },
	} {
		d := testDemo(replayReady)
		edit(d)
		if err := d.check(); err == nil {
			t.Errorf("%s: check passed", name)
		}
	}
}

// RenderDemoAbout reads the About content strictly and within bounds: no
// data after the object, no repeated key, no unknown field, and no more
// blocks, paragraphs or links than a page needs. A replay site of an
// incomplete capture says so in its banner.
func TestReplaySiteAboutAndBanner(t *testing.T) {
	at := time.Date(2026, 12, 28, 21, 30, 0, 0, time.UTC)
	s := DemoSite{App: "Example Store", CaseID: "NW-42", Captured: at, Now: at}
	about := func(content string) error {
		var b bytes.Buffer
		return RenderDemoAbout(&b, s, []byte(content))
	}
	if err := about(`{"title": "About", "blocks": [{"kind": "paragraph", "text": "A replay."}]}`); err != nil {
		t.Fatal(err)
	}
	many := `{"title": "About", "blocks": [` + strings.Repeat(`{"kind": "paragraph", "text": "x"},`, 64) + `{"kind": "paragraph", "text": "x"}]}`
	for name, content := range map[string]string{
		"data after the object": `{"title": "About", "blocks": []}}`,
		"a second object":       `{"title": "About", "blocks": []} {"title": "x"}`,
		"a repeated key":        `{"title": "About", "title": "Other", "blocks": []}`,
		"an unknown field":      `{"title": "About", "blocks": [], "script": "x"}`,
		"too many blocks":       many,
		"too many links": `{"title": "About", "blocks": [{"kind": "links", "links": [` +
			strings.Repeat(`{"label": "x", "url": "/live"},`, 32) + `{"label": "x", "url": "/live"}]}]}`,
		"too many bytes": `{"title": "` + strings.Repeat("x", MaxAboutBytes) + `", "blocks": []}`,
	} {
		if err := about(content); err == nil {
			t.Errorf("%s: RenderDemoAbout accepted the content", name)
		}
	}

	var b bytes.Buffer
	if err := RenderDemoLive(&b, s); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "Incomplete capture") {
		t.Error("the banner of a complete replay says that it is incomplete")
	}
	s.Incomplete = true
	b.Reset()
	if err := RenderDemoLive(&b, s); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `<span id="banner-incomplete" class="banner-tag">Incomplete capture</span>`) {
		t.Error("the banner of an incomplete replay does not say so")
	}
}

// The banner's sentence comes from the About content's banner field, as
// plain text of at most 160 characters, and has a fixed default. The day
// of the run stays beside it. The About content fails with markup, a
// control or format character, or a longer sentence.
func TestBannerSentence(t *testing.T) {
	at := time.Date(2026, 12, 20, 1, 20, 0, 0, time.UTC)
	banner := func(content string) (string, error) {
		b, err := AboutBanner([]byte(content))
		if err != nil {
			return "", err
		}
		var page bytes.Buffer
		if err := RenderDemoLive(&page, DemoSite{App: "Example Store", CaseID: "NW-42", Captured: at, Now: at, Banner: b}); err != nil {
			return "", err
		}
		s := page.String()
		s = s[strings.Index(s, `<p class="banner-text">`):]
		return s[:strings.Index(s, "</p>")], nil
	}
	for name, tt := range map[string]struct{ content, want string }{
		"default": {`{"title": "About", "blocks": []}`, DefaultBanner},
		"supplied": {`{"title": "About", "banner": "Replayed from our staging run, with its own traffic.", "blocks": []}`,
			"Replayed from our staging run, with its own traffic."},
		"160 characters": {`{"title": "About", "banner": "` + strings.Repeat("é", 160) + `", "blocks": []}`, strings.Repeat("é", 160)},
	} {
		got, err := banner(tt.content)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, want := range []string{`<span class="banner-note">` + tt.want + `</span>`, `<span class="banner-run">Run of 20 Dec 2026</span>`} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: the banner lacks %s:\n%s", name, want, got)
			}
		}
		if name != "default" && strings.Contains(got, DefaultBanner) {
			t.Errorf("%s: the banner keeps the default beside the supplied text", name)
		}
	}
	for name, text := range map[string]string{
		"a tag":           "A <b>bold</b> replay.",
		"bold":            "A **bold** replay.",
		"a link":          "Read [the guide](https://example.com).",
		"an entity":       "Fly.io &amp; friends.",
		"a line break":    "Two\nlines.",
		"a tab":           "A\treplay.",
		"a bell":          "A replay.\a",
		"a bidi override": "Replay \u202e of a run.",
		"only spaces":     "   ",
		"161 characters":  strings.Repeat("x", 161),
	} {
		content, err := json.Marshal(map[string]any{"title": "About", "banner": text, "blocks": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := AboutBanner(content); err == nil || !strings.Contains(err.Error(), "banner") {
			t.Errorf("%s: AboutBanner = %v, want a refusal of the banner", name, err)
		}
		var b bytes.Buffer
		if err := RenderDemoAbout(&b, DemoSite{App: "Example Store", CaseID: "NW-42", Captured: at, Now: at}, content); err == nil {
			t.Errorf("%s: RenderDemoAbout accepted the banner", name)
		}
	}
}

// A case page of a replay site keeps refreshing even when the case is
// resolved, and hides the regions whose data stays private: the next
// step, the impact, the gaps, the timeline and the deliveries.
func TestReplaySiteCasePage(t *testing.T) {
	at := time.Date(2026, 12, 28, 21, 30, 0, 0, time.UTC)
	c := DemoCase{View: CaseView{CaseID: "NW-42", Title: "Request surge by the Example key", State: "resolved", Severity: "critical",
		Signal: "baseline_volume_surge", FirstSeen: at, Resolved: &OperatorAction{By: "an operator", At: at},
		Baseline: &BaselineCaseView{Kind: "volume_surge", CredentialRef: "Example", Period: "1h0m0s"}},
		Counts: []DemoCount{{ID: "count-requests", Value: "700", Label: "requests in the case", Tone: "plain"}}, Page: "accepted"}
	site := DemoSite{App: "Example Store", CaseID: "NW-42", Captured: at, Now: at}
	var b bytes.Buffer
	if err := RenderDemoCase(&b, site, c); err == nil {
		t.Error("RenderDemoCase wrote a page without the time of its moment")
	}
	c.Updated = at.Add(37 * time.Second)
	b.Reset()
	if err := RenderDemoCase(&b, site, c); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	for _, want := range []string{`data-refresh="on"`, `<script src="/assets/case.js" defer></script>`, `<div class="fact" hidden><dt>Next step</dt>`,
		`<div class="fact" hidden><dt>Impact</dt>`, `aria-labelledby="gaps-title" hidden>`, `aria-labelledby="timeline-title" hidden>`,
		`aria-labelledby="deliveries-title" hidden>`, "volume_surge of credential Example</dd>",
		`<span id="case-updated" class="updated">Updated 21:30:37 UTC</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the case page lacks %s", want)
		}
	}
	for _, bad := range []string{"<form", `<details class="case-text">`, "feed </", `icon "route"`, "Updates every 2 seconds", `id="case-saved"`,
		`id="emails"`} {
		if strings.Contains(page, bad) {
			t.Errorf("the case page holds %s", bad)
		}
	}

	// With the span to the checked findings and the emails of the case, the
	// page shows both: the span near the top, and the emails as a list.
	c.Saved = "22 s"
	c.Emails = []DemoEmail{{Time: "21:30:14 UTC", What: "Critical alert", To: "The on-call address", Status: "Accepted by the email provider."}}
	b.Reset()
	if err := RenderDemoCase(&b, site, c); err != nil {
		t.Fatal(err)
	}
	page = b.String()
	for _, want := range []string{
		`<li id="case-saved"><span class="meta-key">Detection to checked findings</span> <span class="data">22 s</span></li>`,
		`<h2 id="emails-title">What reached people</h2>`,
		`<tr><td class="data">21:30:14 UTC</td><td>Critical alert</td><td>The on-call address</td><td>Accepted by the email provider.</td></tr>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the case page lacks %s", want)
		}
	}
	if top, list := strings.Index(page, `id="case-saved"`), strings.Index(page, `id="counts"`); top < 0 || top > list {
		t.Error("the span to the checked findings is not near the top of the page")
	}
}

// The detector's own case page of an open case still says how often it
// refreshes.
func TestSelfHostedCasePageKeepsItsRefreshText(t *testing.T) {
	cp := newCasePage(CaseView{CaseID: "NW-42", Title: "Request surge", State: "investigating", Severity: "critical",
		Signal: "baseline_volume_surge"}, cases.CaseRecord{})
	var b bytes.Buffer
	if err := renderPage(&b, "case", shell{Page: "cases", SignedIn: true}, cp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `<span id="case-updated" class="updated">Updates every 2 seconds</span>`) {
		t.Error("the self-hosted case page no longer says that it updates every 2 seconds")
	}
}

// The next step of a sign-in case page on a replay site names the reset
// of the account when the page's card offers it, as the operator's page
// does. With a card that ends one session, or no card, it names ending
// the session.
func TestReplaySignInStoryNamesTheActionOfTheCard(t *testing.T) {
	v := CaseView{CaseID: "NW-42", Signal: "baseline_sign_in_failures", Baseline: &BaselineCaseView{SignIn: true},
		Report: &report.Report{Source: report.SourceModel, Assessment: report.AssessmentPossibleTakeover,
			RecommendedAction: report.Action{Type: report.ActionReviewSessionInvalidation}}}
	session := actionLabels[report.ActionReviewSessionInvalidation]
	for _, tt := range []struct {
		name string
		card *ContainmentView
		want string
	}{
		{"reset", &ContainmentView{Action: actionsig.KindResetAccount}, resetActionLabel},
		{"one session", &ContainmentView{Action: actionsig.KindInvalidateSession}, session},
		{"no card", nil, session},
	} {
		v.Containment = tt.card
		if got := demoSignInStory(v, nil).NextStep; got != tt.want {
			t.Errorf("%s: next step %q, want %q", tt.name, got, tt.want)
		}
	}
}
