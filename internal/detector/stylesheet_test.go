package detector

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// cssDecl is one declaration of the stylesheet and the line it starts on.
type cssDecl struct {
	line        int
	prop, value string
}

var (
	cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssBody    = regexp.MustCompile(`\{([^{}]*)\}`)
	// scaleProps are the properties that place things apart or size text.
	// Widths, heights, borders, radii, line heights and icon sizes are
	// left out: they size a thing, not the space between things.
	scaleProps = regexp.MustCompile(`^((scroll-)?(padding|margin)(-(top|right|bottom|left|block|inline)(-(start|end))?)?|` +
		`gap|row-gap|column-gap|inset|top|right|bottom|left|font-size|font)$`)
	cssVar    = regexp.MustCompile(`var\(--[a-z0-9-]+\)`)
	cssLength = regexp.MustCompile(`-?(\d*\.)?\d+([a-z%]*)`)
	cssUse    = regexp.MustCompile(`var\((--[a-z0-9-]+)\)`)
	cssDefine = regexp.MustCompile(`(?m)(?:^|[;{\s])(--[a-z0-9-]+)\s*:`)
)

// blankComments blanks the comments of a stylesheet and keeps their line
// breaks, so the line numbers stay true.
func blankComments(css string) string {
	return cssComment.ReplaceAllStringFunc(css, func(c string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' {
				return r
			}
			return ' '
		}, c)
	})
}

// cssDecls returns the declarations of the stylesheet's rule bodies.
func cssDecls(css string) []cssDecl {
	css = blankComments(css)
	var out []cssDecl
	for _, m := range cssBody.FindAllStringSubmatchIndex(css, -1) {
		at := m[2]
		for _, d := range strings.Split(css[m[2]:m[3]], ";") {
			prop, value, ok := strings.Cut(d, ":")
			if ok {
				lead := len(d) - len(strings.TrimLeft(d, " \t\n"))
				out = append(out, cssDecl{line: strings.Count(css[:at+lead], "\n") + 1,
					prop: strings.TrimSpace(prop), value: strings.TrimSpace(value)})
			}
			at += len(d) + 1
		}
	}
	return out
}

// cssRule is one rule of a stylesheet: its selector list, its body and
// the line that the selector ends on. A rule inside an at-rule keeps only
// its own selector list.
type cssRule struct {
	line           int
	selector, body string
}

var cssRuleText = regexp.MustCompile(`([^{}]*)\{([^{}]*)\}`)

func cssRules(css string) []cssRule {
	css = blankComments(css)
	var out []cssRule
	for _, m := range cssRuleText.FindAllStringSubmatchIndex(css, -1) {
		out = append(out, cssRule{line: strings.Count(css[:m[3]], "\n") + 1,
			selector: strings.TrimSpace(css[m[2]:m[3]]), body: css[m[4]:m[5]]})
	}
	return out
}

// selectors splits a selector list at its own commas, and keeps the commas
// inside :is() and :has().
func selectors(list string) []string {
	var out []string
	depth, from := 0, 0
	for i, r := range list {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(list[from:i]))
				from = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(list[from:]))
}

// offScale returns the raw lengths of a value that are not on the scale.
// A value may use 0, auto, 1px for a hairline, a percentage, a var() and
// calc() of those with plain numbers.
func offScale(value string) []string {
	var bad []string
	for _, n := range cssLength.FindAllStringSubmatch(cssVar.ReplaceAllString(value, " "), -1) {
		switch unit := n[2]; {
		case unit == "" || unit == "%":
		case unit == "px" && (n[0] == "1px" || n[0] == "-1px" || n[0] == "0px"):
		default:
			bad = append(bad, n[0])
		}
	}
	return bad
}

// The stylesheets in the order a page of the public demo loads them. Every
// other page loads only the first.
var stylesheets = []struct {
	name string
	css  []byte
}{{"nightwatch.css", stylesheet}, {"demo.css", demoStylesheet}}

// Every padding, margin, gap, offset and font size of the stylesheets
// takes a step of the spacing or type scale in :root, so pages share one
// rhythm. A failure names the file, the line and the value to replace.
func TestStylesheetUsesTheScale(t *testing.T) {
	for _, s := range stylesheets {
		for _, d := range cssDecls(string(s.css)) {
			if !scaleProps.MatchString(d.prop) {
				continue
			}
			for _, v := range offScale(d.value) {
				t.Errorf("%s:%d: %s: %s uses %s; use 0, auto, 1px, a percentage or a var() of the scale in :root",
					s.name, d.line, d.prop, d.value, v)
			}
		}
	}
}

// Every custom property that a stylesheet uses is defined in it or in a
// stylesheet that loads before it. A browser drops a declaration with an
// unknown token and says nothing, so a mistyped step fails here instead.
func TestStylesheetDefinesItsTokens(t *testing.T) {
	defined := map[string]bool{}
	for _, s := range stylesheets {
		css := cssComment.ReplaceAllString(string(s.css), "")
		for _, m := range cssDefine.FindAllStringSubmatch(css, -1) {
			defined[m[1]] = true
		}
		for _, m := range cssUse.FindAllStringSubmatch(css, -1) {
			if !defined[m[1]] {
				t.Errorf("%s uses %s, which neither it nor an earlier stylesheet defines", s.name, m[1])
			}
		}
	}
}

// The scale check itself: raw lengths fail, the allowed forms pass.
func TestOffScale(t *testing.T) {
	for value, want := range map[string]string{
		"0":                                 "",
		"0 auto":                            "",
		"1px solid":                         "",
		"var(--space-2) var(--space-4)":     "",
		"calc(-1 * var(--pad))":             "",
		"calc(100% + var(--space-2))":       "",
		"var(--type-base)/1.5 var(--font)":  "",
		"7px 12px":                          "7px 12px",
		"calc(var(--space-2) + 3px)":        "3px",
		"12vh":                              "12vh",
		"0.92em":                            "0.92em",
		"15px/1.5 var(--font-sans)":         "15px",
		"var(--space-1) var(--space-3) 2px": "2px",
	} {
		if got := strings.Join(offScale(value), " "); got != want {
			t.Errorf("offScale(%q) = %q, want %q", value, got, want)
		}
	}
	if d := cssDecls(".a {\n  padding: 3px; /* x: 1 */\n  font: 12px/1 x;\n}"); fmt.Sprint(d) != "[{2 padding 3px} {3 font 12px/1 x}]" {
		t.Errorf("cssDecls = %v", d)
	}
}

var (
	hidesBox = regexp.MustCompile(`(^|;)\s*display:\s*none\b`)
	// findingsBox matches a selector whose subject is the findings by
	// topic, the tree of the followed sessions or one of its branches.
	findingsBox = regexp.MustCompile(`(\.inv-topics|#inv-topics|\.inv-tree|#inv-tree|\.tree|\.tree-branch(\[[^]]*\])?)$`)
)

// Once a report shows, every layout of the live view keeps the findings.
// Below the full stage they take the place of the calls, under the
// investigator's rows. A rule that hid them beside the handoff left out
// the session to review in every page area up to 900 px wide. A laptop
// window beside the Activity column of the public demo is such an area.
func TestLiveStylesheetKeepsTheFindingsBesideTheHandoff(t *testing.T) {
	for _, r := range cssRules(string(stylesheet)) {
		if !hidesBox.MatchString(r.body) {
			continue
		}
		for _, sel := range selectors(r.selector) {
			if strings.Contains(sel, ".page-live") && strings.Contains(sel, ".handoff)") && findingsBox.MatchString(sel) {
				t.Errorf("nightwatch.css:%d: %s hides the findings beside the handoff", r.line, sel)
			}
		}
	}
	if got := selectors(".a :is(.b, .c), .d:has(> .e, .f)"); fmt.Sprint(got) != "[.a :is(.b, .c) .d:has(> .e, .f)]" {
		t.Errorf("selectors = %q", got)
	}
}

// Once a replay starts, the banner of the public demo leaves out its
// sentence, which the controls would cut, and keeps the day of the run.
// The finished state has the controls too, and cut the sentence at 1440 px.
// In the ready state, the sentence shows. The player marks a paused replay
// as playing.
func TestReplayBannerLeavesOutItsSentenceWhilePlaying(t *testing.T) {
	want := map[string]bool{
		`.demo-banner[data-replay="playing"] .banner-note`:  false,
		`.demo-banner[data-replay="finished"] .banner-note`: false,
	}
	for _, r := range cssRules(string(demoStylesheet)) {
		for _, sel := range selectors(r.selector) {
			hides := hidesBox.MatchString(r.body)
			_, wanted := want[sel]
			switch {
			case wanted && hides:
				want[sel] = true
			case hides && strings.Contains(sel, ".banner-run") && strings.Contains(sel, "data-replay"):
				t.Errorf("demo.css:%d: %s hides the day of the run during a replay", r.line, sel)
			case hides && strings.Contains(sel, ".banner-note") && strings.Contains(sel, `"ready"`):
				t.Errorf("demo.css:%d: %s hides the sentence before the replay", r.line, sel)
			}
		}
	}
	for sel, found := range want {
		if !found {
			t.Errorf("demo.css has no rule that hides %s", sel)
		}
	}
}

// The line under a row title stays on one line. Beside the Activity column
// it once ran out of its cell and under the state of the case. The case
// list scrolls sideways instead of squeezing its columns.
func TestRowLinesStayInTheirCells(t *testing.T) {
	want := map[string][]string{
		".row-sub":               {"white-space: nowrap", "overflow: hidden", "text-overflow: ellipsis"},
		".table-scroll":          {"overflow-x: auto"},
		".table-scroll > .cases": {"min-width:"},
	}
	for _, r := range cssRules(string(stylesheet)) {
		for _, decl := range want[r.selector] {
			if !strings.Contains(r.body, decl) {
				t.Errorf("nightwatch.css:%d: %s lacks %q", r.line, r.selector, decl)
			}
		}
		delete(want, r.selector)
	}
	for sel := range want {
		t.Errorf("nightwatch.css has no rule %s", sel)
	}
}

// A mark that the list flagged has a ring of its own, so it differs from
// a followed mark and from a mark whose session used an operation new
// for its account. On the live view, the line below the marks is the
// first part that fit drops, and the stylesheet drops a part for each
// value of data-pin that the script sets.
func TestLiveStylesheetDropsTheListedLineFirst(t *testing.T) {
	var ring, first bool
	most := 0
	pin := regexp.MustCompile(`data-pin="([0-9])"`)
	for _, r := range cssRules(string(stylesheet)) {
		if r.selector == `.ss-mark[data-flagged="yes"]` && strings.Contains(r.body, "outline:") {
			ring = true
		}
		for _, sel := range selectors(r.selector) {
			if strings.HasSuffix(sel, "[data-pin] #ss-listed") && hidesBox.MatchString(r.body) {
				first = true
			}
			for _, m := range pin.FindAllStringSubmatch(sel, -1) {
				most = max(most, int(m[1][0]-'0'))
			}
		}
	}
	if !ring {
		t.Error(`nightwatch.css has no ring for .ss-mark[data-flagged="yes"]`)
	}
	if !first {
		t.Error("nightwatch.css does not drop #ss-listed at the first data-pin")
	}
	if want := fmt.Sprintf("var pinParts = %d;", most); !strings.Contains(string(investigationScript), want) {
		t.Errorf("investigation.js lacks %q, the last data-pin of nightwatch.css", want)
	}
}

// Below the full stage, the response pattern takes the whole width of the
// page area: the two cards beside the investigation give way, and the state
// row goes below the chart. The full stage has its own rules.
func TestLiveStylesheetGivesTheChartTheWidth(t *testing.T) {
	css := blankComments(string(stylesheet))
	start := strings.Index(css, ".has-investigation .live-grid:has(.pat-plot) {")
	if start < 0 {
		t.Fatal("nightwatch.css has no rule for a live grid with a response pattern")
	}
	block := css[strings.LastIndex(css[:start], "@container"):start]
	if !strings.HasPrefix(block, "@container page not ((min-width: 1400px) and (min-height: 760px)) {") {
		t.Errorf("the rules are in %q, want every area below the full stage", block)
	}
	want := map[string]string{
		".has-investigation .live-grid:has(.pat-plot) > :is(.chart-card, .side-card)":           "display: none",
		".page-live #investigation .inv-body:has(> .inv-pattern) > :is(.inv-pending, .handoff)": "grid-column: 1; grid-row: 2",
	}
	for _, r := range cssRules(string(stylesheet)) {
		if decl, ok := want[r.selector]; ok && strings.Contains(r.body, decl) {
			delete(want, r.selector)
		}
	}
	for sel, decl := range want {
		t.Errorf("nightwatch.css has no rule %s with %q", sel, decl)
	}
}
