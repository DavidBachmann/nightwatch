package watchman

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

// cssDecls returns the declarations of the stylesheet's rule bodies, with
// the comments blanked so the line numbers stay true.
func cssDecls(css string) []cssDecl {
	css = cssComment.ReplaceAllStringFunc(css, func(c string) string {
		return strings.Map(func(r rune) rune {
			if r == '\n' {
				return r
			}
			return ' '
		}, c)
	})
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
