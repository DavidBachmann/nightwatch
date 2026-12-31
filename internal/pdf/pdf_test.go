package pdf

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var red = Color{0xb8, 0x32, 0x2a}

func sample() *Doc {
	d := New("NW-7 Sample", "NW-7", red)
	d.Head("NW-7", "CRITICAL", "A title that is long enough to need a second line")
	d.Row("Status", "Human review")
	d.CodeRow("Operation", "GET /v1/customers/:id")
	d.Note("Answer rejected", strings.Repeat("The detector rejected the answer. ", 5))
	for i := range 12 {
		d.Section(fmt.Sprintf("Section %d", i))
		d.Lead("Two questions follow.")
		d.Text(strings.Repeat("Some words that fill a paragraph. ", 9))
		d.Subheading("Part")
		d.Item("E1", "Which sessions started?", "(E1, E2)")
		d.Detail("Answer: 16 sessions.")
		d.SubItem("C1:", "3 requests")
		d.Event("03:41:00", "Detector:", "Opened the case.")
		d.Table("2026-12-20 01:20  window   2,847 attempts, 2,844 failed")
	}
	d.Divider()
	d.Small("The end.")
	return d
}

// Every offset of the cross-reference table points at its object, and
// every stream has the length that it states.
func TestFileStructure(t *testing.T) {
	file := sample().Bytes()
	if !bytes.HasPrefix(file, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(file, []byte("%%EOF\n")) {
		t.Fatal("the file has no PDF header or end")
	}
	m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(file)
	if m == nil {
		t.Fatal("the file has no startxref")
	}
	at, _ := strconv.Atoi(string(m[1]))
	var count int
	if _, err := fmt.Sscanf(string(file[at:]), "xref\n0 %d\n", &count); err != nil {
		t.Fatalf("startxref points at %.20q: %v", file[at:], err)
	}
	_, table, _ := bytes.Cut(file[at+len("xref\n"):], []byte("\n"))
	const entry = 20
	if head := string(table[:entry]); head != "0000000000 65535 f \n" {
		t.Errorf("first entry = %q", head)
	}
	for i := 1; i < count; i++ {
		row := string(table[i*entry : (i+1)*entry])
		offset, err := strconv.Atoi(row[:10])
		if err != nil || row[10:] != " 00000 n \n" {
			t.Fatalf("entry %d = %q", i, row)
		}
		if want := fmt.Sprintf("%d 0 obj\n", i); !bytes.HasPrefix(file[offset:], []byte(want)) {
			t.Errorf("entry %d points at %.12q", i, file[offset:])
		}
	}
	streams := regexp.MustCompile(`<< /Length (\d+) >>\nstream\n`).FindAllSubmatchIndex(file, -1)
	if len(streams) < 2 {
		t.Fatalf("streams = %d, want several pages", len(streams))
	}
	for _, s := range streams {
		n, _ := strconv.Atoi(string(file[s[2]:s[3]]))
		if !bytes.HasPrefix(file[s[1]+n:], []byte("\nendstream")) {
			t.Errorf("a stream of length %d ends at %.12q", n, file[s[1]+n:])
		}
	}
	if !bytes.Contains(file, fmt.Appendf(nil, "/Count %d ", len(streams))) {
		t.Errorf("the page tree does not count %d pages", len(streams))
	}
	if !bytes.Equal(file, sample().Bytes()) {
		t.Error("the same calls gave another file")
	}
}

// No text runs past the margins, no heading ends a page, and a page holds
// at least two lines of a paragraph that it breaks.
func TestPageBreaks(t *testing.T) {
	const right = textWidth + 0.01
	for shift := range 30 {
		d := New("t", "f", red)
		for range shift {
			d.Small("One line.")
		}
		d.lines = append(d.lines, sample().lines...)
		pages := d.pages()
		total := 0
		for i, p := range pages {
			total += len(p)
			for _, l := range p {
				if l.top < topMargin || l.top+l.height > pageHeight-bottomMargin+0.01 {
					t.Fatalf("shift %d, page %d: a line stands at %.1f", shift, i+1, l.top)
				}
				for _, r := range l.runs {
					if r.x < 0 || r.x+width(r.text, r.style) > right {
						t.Errorf("shift %d, page %d: %q runs off the page", shift, i+1, r.text)
					}
				}
			}
			if last := p[len(p)-1]; last.keep && i < len(pages)-1 {
				t.Errorf("shift %d: page %d ends with a line that belongs to the next one: %+v", shift, i+1, last.runs)
			}
		}
		// Only a divider at the top of a page goes.
		if total > len(d.lines) || total < len(d.lines)-len(pages) {
			t.Errorf("shift %d: %d of %d lines are on the pages", shift, total, len(d.lines))
		}
	}
}

// A block that must stay together and is longer than a page still shows in
// full.
func TestBlockLongerThanAPage(t *testing.T) {
	d := New("t", "f", red)
	d.Text("Before.")
	d.Lead(strings.Repeat("word ", 3000))
	d.Text("After.")
	pages := d.pages()
	n := 0
	for i, p := range pages {
		if len(p) == 0 {
			t.Errorf("page %d is empty", i+1)
		}
		n += len(p)
	}
	if n != len(d.lines) || len(pages) < 4 {
		t.Errorf("%d of %d lines on %d pages", n, len(d.lines), len(pages))
	}
}

func TestPageBreak(t *testing.T) {
	d := New("t", "f", red)
	d.Text("One.")
	d.PageBreak()
	d.Section("Two")
	d.Text("Text.")
	d.Section("Three")
	if n := d.PageCount(); n != 2 {
		t.Errorf("pages = %d, want 2", n)
	}
}

func TestWrap(t *testing.T) {
	d := New("t", "f", red)
	lines := func(text string, limit float64) []string {
		var out []string
		for _, l := range wrap(d.cells([]span{{text: text, style: style{font: mono, size: 10}}}, false), limit) {
			s := ""
			for _, r := range runsOf(l, 0) {
				s += r.text
			}
			out = append(out, s)
		}
		return out
	}
	// A character is 6 points wide, so a line holds 10.
	for _, tt := range []struct {
		text string
		want []string
	}{
		{"", []string{""}},
		{"short", []string{"short"}},
		{"exactly 10", []string{"exactly 10"}},
		{"exactly 10 and more", []string{"exactly 10", "and more"}},
		{"0123456789abcdefghijXY", []string{"0123456789", "abcdefghij", "XY"}},
		{"key 0123456789ab end", []string{"key", "0123456789", "ab end"}},
	} {
		if got := lines(tt.text, 60); strings.Join(got, "|") != strings.Join(tt.want, "|") {
			t.Errorf("wrap(%q) = %q, want %q", tt.text, got, tt.want)
		}
	}
	if got := lines("abc", 1); strings.Join(got, "") != "abc" {
		t.Errorf("a line narrower than a character lost text: %q", got)
	}
}

func TestEncode(t *testing.T) {
	for _, tt := range []struct {
		in, want string
		replaced bool
	}{
		{"plain text", "plain text", false},
		{" two\n\tlines ", " two  lines ", false},
		{"Davíð Þór", "Dav\xed\xf0 \xde\xf3r", false},
		{"€ “x” … •", "\x80 \x93x\x94 \x85 \x95", false},
		{"a → b ≥ c", "a -> b >= c", false},
		{"no\u00a0break\u202eevil\u200b", "no break evil ", false},
		{"日本 ok", "?? ok", true},
		{"\U0001f600", "?", true},
		{"bad \xff byte", "bad ? byte", true},
	} {
		got, replaced := encode(tt.in)
		if got != tt.want || replaced != tt.replaced {
			t.Errorf("encode(%q) = %q, %t; want %q, %t", tt.in, got, replaced, tt.want, tt.replaced)
		}
	}
}

// splitTicks marks the text between two ticks as code.
func splitTicks(text string) []Segment {
	var out []Segment
	for i, part := range strings.Split(text, "'") {
		if part != "" {
			out = append(out, Segment{Text: part, Code: i%2 == 1})
		}
	}
	return out
}

// lineText is the text of each line, with code between ticks.
func lineText(d *Doc) []string {
	var out []string
	for _, l := range d.lines {
		s := ""
		for _, r := range l.runs {
			if r.style.code {
				s += "'" + r.text + "'"
			} else {
				s += r.text
			}
		}
		out = append(out, s)
	}
	return out
}

// Code keeps its own font inside a sentence, and no space appears or goes at
// its edges. It moves to the next line as one piece while it fits there.
func TestCodeInAParagraph(t *testing.T) {
	d := New("t", "f", red)
	d.SplitCode(splitTicks)
	for _, tt := range []struct{ in, want string }{
		{"Session 'sess-01', used", "Session 'sess-01', used"},
		{"It is 'sess-01'.", "It is 'sess-01'."},
		{"('sess-01')", "('sess-01')"},
		{"'a'  'b'", "'a' 'b'"},
		{"  'a' ", "'a'"},
	} {
		d.lines = nil
		d.Text(tt.in)
		if got := strings.Join(lineText(d), "|"); got != tt.want {
			t.Errorf("text %q = %q, want %q", tt.in, got, tt.want)
		}
	}

	fill := strings.Repeat("word ", 13)
	d.lines = nil
	d.Text(fill + "used 'GET /v1/customers/export' twice.")
	if got := lineText(d); len(got) != 2 || !strings.HasPrefix(got[1], "'GET /v1/customers/export' twice.") {
		t.Errorf("a route at the end of a line = %q", got)
	}
	long := "'" + strings.Repeat("0123456789", 12) + "'"
	d.lines = nil
	d.Text("Key " + long + ".")
	if got := strings.Join(lineText(d), ""); strings.ReplaceAll(got, "''", "") != "Key"+long+"." || len(d.lines) != 3 {
		t.Errorf("a long key = %q", lineText(d))
	}

	// Every run starts where the one before it ends.
	for _, l := range d.lines {
		for i := 1; i < len(l.runs); i++ {
			if end := l.runs[i-1].x + width(l.runs[i-1].text, l.runs[i-1].style); end-l.runs[i].x > 0.001 || l.runs[i].x-end > 0.001 {
				t.Errorf("%q starts at %.2f, want %.2f", l.runs[i].text, l.runs[i].x, end)
			}
		}
	}

	// A title, a heading and a table are never split.
	d.lines = nil
	d.Section("The 'x' heading")
	d.Table("a  'x'  b")
	if got := strings.Join(lineText(d), "|"); got != "|The 'x' heading|a  'x'  b" || d.lines[1].runs[0].style.code {
		t.Errorf("heading and table = %q", got)
	}
}

// On a phone of 390 points the body text stays at or above 9 points, and
// only the title, the headings and the severity are bold.
func TestTextSizes(t *testing.T) {
	const phone = 390.0 / pageWidth
	for name, s := range map[string]style{"body": bodyStyle, "key": keyStyle, "label": labelStyle, "event": eventStyle} {
		if s.size*phone < 9 || s.font == bold {
			t.Errorf("%s text has %.1f points on a phone", name, s.size*phone)
		}
	}
	for _, l := range sample().lines {
		for _, r := range l.runs {
			if r.style.font == bold && r.style != titleStyle && r.style != headingStyle && r.style.color != red {
				t.Errorf("%q is bold", r.text)
			}
		}
	}
}

func TestStringsAreEscaped(t *testing.T) {
	if got, want := literal("a (b) \\ \x80\xed"), `(a \(b\) \\ \200\355)`; got != want {
		t.Errorf("literal = %s, want %s", got, want)
	}
	if got, want := textString("NW-1 (x)"), `(NW-1 \(x\))`; got != want {
		t.Errorf("textString = %s, want %s", got, want)
	}
	if got, want := textString("Þ\U0001f600"), "<FEFF00DED83DDE00>"; got != want {
		t.Errorf("textString = %s, want %s", got, want)
	}
	d := New("t", "f", red)
	d.Text(") Tj ET Q endstream endobj")
	if file := string(d.Bytes()); !strings.Contains(file, `(\) Tj ET Q endstream endobj) Tj`) {
		t.Error("text can leave its string")
	}
}

func TestReplacedIsRemembered(t *testing.T) {
	d := New("t", "f", red)
	d.Text("fine")
	if d.Replaced() {
		t.Error("nothing was replaced")
	}
	d.Row("Name", "名")
	if !d.Replaced() {
		t.Error("the replaced character is not remembered")
	}
}

func TestWidths(t *testing.T) {
	// From the font metrics: H 722, e 556, l 222, o 556, and in bold 722,
	// 556, 278 and 611.
	if got := width("Hello", style{font: regular, size: 1000}); got != 722+556+222+222+556 {
		t.Errorf("Helvetica = %v", got)
	}
	if got := width("Hello", style{font: bold, size: 1000}); got != 722+556+278+278+611 {
		t.Errorf("Helvetica-Bold = %v", got)
	}
	for c := 0x20; c < 256; c++ {
		if helvetica[c] == 0 || helveticaBold[c] == 0 {
			t.Errorf("code %#x has no width", c)
		}
	}
}
