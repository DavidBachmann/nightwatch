// Package pdf writes small PDF files to read on a laptop or a phone: one
// column on an A5 page, with headings, paragraphs, lists, rows of a label and a
// value, and notes. It uses the built-in fonts, so a file embeds nothing and
// its text can be selected and searched. The same calls always give the same
// bytes.
package pdf

import "slices"

// Color is an RGB color.
type Color struct{ R, G, B uint8 }

// The page is A5, in points. A laptop shows a whole page, and a phone shows
// its width almost without a change of size.
const (
	pageWidth  = 420
	pageHeight = 595
	margin     = 28
	topMargin  = 32
	// bottomMargin leaves room for the footer.
	bottomMargin = 48
	footerY      = 24
	textWidth    = pageWidth - 2*margin

	labelWidth  = 92
	timeWidth   = 58
	bulletWidth = 14
	notePad     = 12
	noteEdge    = 8
)

var (
	ink   = Color{0x1a, 0x1f, 0x2b}
	muted = Color{0x5b, 0x64, 0x73}
	rule  = Color{0xdf, 0xe3, 0xe8}
	tint  = Color{0xf5, 0xf6, 0xf8}
)

type font int

const (
	regular font = iota
	bold
	mono
)

type style struct {
	font    font
	size    float64
	leading float64
	color   Color
}

var (
	titleStyle   = style{bold, 21, 26, ink}
	headingStyle = style{bold, 14, 19, ink}
	subStyle     = style{bold, 12, 17, ink}
	bodyStyle    = style{regular, 12, 17, ink}
	strongStyle  = style{bold, 12, 17, ink}
	labelStyle   = style{regular, 11, 17, muted}
	valueStyle   = style{regular, 11.5, 17, ink}
	codeStyle    = style{mono, 10, 17, ink}
	smallStyle   = style{regular, 10.5, 15, muted}
	tableStyle   = style{mono, 8.2, 13, ink}
	footerStyle  = style{regular, 9, 12, muted}
)

// run is text in one style at one place of a line. Its text is in WinAnsi.
type run struct {
	x     float64
	text  string
	style style
}

// line is one line of the document, before the page breaks.
type line struct {
	before, height float64
	runs           []run
	// keep holds the line on one page with the next one.
	keep    bool
	divider bool
	// fresh starts a new page with the line.
	fresh bool
	// note is the number of the note that the line belongs to, or 0.
	note int
}

// Doc is a document under construction. Every text that it takes is plain
// text: a control or format character becomes a space, and a character
// that the fonts do not have becomes a question mark.
type Doc struct {
	title    string
	footer   string
	accent   Color
	lines    []line
	notes    int
	fresh    bool
	replaced bool
}

// New starts a document. title is what a viewer shows as its name, footer
// stands at the bottom of every page, and accent colors the severity and
// the notes.
func New(title, footer string, accent Color) *Doc {
	return &Doc{title: title, footer: footer, accent: accent}
}

// Replaced reports whether the fonts lacked a character of the text so far.
func (d *Doc) Replaced() bool { return d.replaced }

// PageCount is the number of pages so far.
func (d *Doc) PageCount() int { return len(d.pages()) }

// Head writes the top of the document: a short line with left and, in the
// accent color, right, and then the title.
func (d *Doc) Head(left, right, title string) {
	l := d.fit(left, style{bold, 12, 18, muted}, textWidth/2)
	r := d.fit(right, style{bold, 12, 18, d.accent}, textWidth/2)
	r.x = textWidth - width(r.text, r.style)
	d.lines = append(d.lines, line{height: 18, runs: []run{l, r}, keep: true})
	d.block(block{spans: []span{{title, titleStyle}}, before: 6, after: 6, keep: true})
}

// Section starts a section with a divider and a heading.
func (d *Doc) Section(title string) {
	d.divide(12, 12)
	d.lines[len(d.lines)-1].fresh = d.fresh
	d.fresh = false
	d.block(block{spans: []span{{title, headingStyle}}, after: 2, keep: true})
}

// Heading starts a section without a divider, for a page with little room.
func (d *Doc) Heading(title string) {
	d.block(block{spans: []span{{title, headingStyle}}, before: 11, keep: true})
}

// Divider sets a last remark apart. The remark shares its page with the line
// before it.
func (d *Doc) Divider() {
	if n := len(d.lines); n > 0 {
		d.lines[n-1].keep = true
	}
	d.divide(12, 6)
}

func (d *Doc) divide(before, height float64) {
	d.lines = append(d.lines, line{before: before, height: height, divider: true, keep: true})
}

// PageBreak starts the next section on a new page.
func (d *Doc) PageBreak() { d.fresh = true }

// Subheading starts a part of a section.
func (d *Doc) Subheading(text string) {
	d.block(block{spans: []span{{text, subStyle}}, before: 9, keep: true})
}

// Text writes a paragraph.
func (d *Doc) Text(text string) {
	d.block(block{spans: []span{{text, bodyStyle}}, before: 5})
}

// Lead writes a paragraph that stays on one page with what follows.
func (d *Doc) Lead(text string) {
	d.block(block{spans: []span{{text, bodyStyle}}, before: 5, keep: true})
}

// Strong writes a paragraph in bold.
func (d *Doc) Strong(text string) {
	d.block(block{spans: []span{{text, strongStyle}}, before: 5})
}

// Small writes a paragraph in small gray text.
func (d *Doc) Small(text string) {
	d.block(block{spans: []span{{text, smallStyle}}, before: 4})
}

// Item writes a list item. lead is bold and starts the item, and tail is
// gray and ends it. Both can be empty.
func (d *Doc) Item(lead, text, tail string) {
	d.item(lead, text, tail, 0)
}

// Detail writes a paragraph that belongs to the list item above it, and
// starts on the same page.
func (d *Doc) Detail(text string) {
	if n := len(d.lines); n > 0 {
		d.lines[n-1].keep = true
	}
	d.block(block{spans: []span{{text, bodyStyle}}, before: 2, indent: bulletWidth})
}

// SubItem writes an item of a list within a list item.
func (d *Doc) SubItem(lead, text string) {
	d.item(lead, text, "", bulletWidth)
}

func (d *Doc) item(lead, text, tail string, indent float64) {
	d.block(block{spans: []span{{lead, strongStyle}, {text, bodyStyle}, {tail, style{regular, 10.5, 17, muted}}},
		before: 5, indent: indent + bulletWidth, mark: "\u2022", markX: indent + 2, markStyle: labelStyle})
}

// Row writes a label with its value beside it.
func (d *Doc) Row(label, value string) { d.row(label, value, valueStyle) }

// CodeRow writes a label with a value such as a route or a key ID.
func (d *Doc) CodeRow(label, value string) { d.row(label, value, codeStyle) }

func (d *Doc) row(label, value string, s style) {
	d.block(block{spans: []span{{value, s}}, before: 3, indent: labelWidth, mark: label, markStyle: labelStyle})
}

// Event writes one step of a timeline: its time, who acted and what
// happened.
func (d *Doc) Event(at, source, text string) {
	small := func(f font, c Color) style { return style{f, 10.5, 15, c} }
	d.block(block{spans: []span{{source, small(bold, ink)}, {text, small(regular, ink)}}, before: 5, indent: timeWidth,
		mark: at, markStyle: small(regular, muted)})
}

// Table writes one line of a plain-text table in a small fixed-width font.
func (d *Doc) Table(text string) {
	b := block{spans: []span{{text, tableStyle}}, spaces: true}
	if n := len(d.lines); n > 0 && (len(d.lines[n-1].runs) == 0 || d.lines[n-1].runs[0].style != tableStyle) {
		b.before = 5
	}
	d.block(b)
}

// Note writes a paragraph that stands out: a bold label, then the text.
func (d *Doc) Note(label, text string) {
	d.notes++
	edge := line{before: 10, height: noteEdge, note: d.notes, keep: true}
	d.lines = append(d.lines, edge)
	from := len(d.lines)
	d.block(block{spans: []span{{label, strongStyle}}, indent: notePad, right: notePad, keep: true})
	d.block(block{spans: []span{{text, style{regular, 11.5, 16.5, ink}}}, indent: notePad, right: notePad})
	for i := from; i < len(d.lines); i++ {
		d.lines[i].note = d.notes
	}
	d.lines[len(d.lines)-1].keep = true
	edge.before, edge.keep = 0, false
	d.lines = append(d.lines, edge)
}

// span is text in one style. A space separates it from the span before.
type span struct {
	text  string
	style style
}

// block is wrapped text. mark stands at markX on the first line, such as a
// bullet or the label of a row. indent and right keep the text off the
// edges, spaces keeps runs of spaces, and keep holds the whole block on one
// page with what follows.
type block struct {
	spans         []span
	before, after float64
	indent, right float64
	mark          string
	markX         float64
	markStyle     style
	spaces, keep  bool
}

func (d *Doc) block(b block) {
	var marks [][]cell
	if b.mark != "" {
		marks = wrap(d.cells([]span{{b.mark, b.markStyle}}, false), b.indent-b.markX-6)
	}
	texts := wrap(d.cells(b.spans, b.spaces), textWidth-b.indent-b.right)
	for len(texts) < len(marks) {
		texts = append(texts, nil)
	}
	for i, cells := range texts {
		l := line{keep: b.keep, height: b.spans[0].style.leading}
		if i == 0 {
			l.before = b.before
		}
		if i < len(marks) {
			l.runs = runsOf(marks[i], b.markX)
		}
		l.runs = append(l.runs, runsOf(cells, b.indent)...)
		// No page starts with the last line of a block, or ends with its
		// first.
		if n := len(texts); n > 1 && (i == 0 || i == n-2) {
			l.keep = true
		}
		if i == len(texts)-1 {
			l.height += b.after
		}
		d.lines = append(d.lines, l)
	}
}

// cell is one character with its style.
type cell struct {
	code  byte
	style style
}

func (c cell) width() float64 { return codeWidth(c.code, c.style) }

func (d *Doc) cells(spans []span, spaces bool) []cell {
	var out []cell
	for _, s := range spans {
		text, replaced := encode(s.text, spaces)
		d.replaced = d.replaced || replaced
		if text == "" {
			continue
		}
		if len(out) > 0 {
			out = append(out, cell{' ', s.style})
		}
		for i := range len(text) {
			out = append(out, cell{text[i], s.style})
		}
	}
	return out
}

// wrap breaks cells into lines of at most limit points. It breaks at the
// last space that fits, and inside a word that is longer than a line.
func wrap(cells []cell, limit float64) [][]cell {
	var out [][]cell
	for len(cells) > 0 {
		w, n, space := 0.0, 0, -1
		for n < len(cells) {
			w += cells[n].width()
			// A space may hang over the edge, because nobody sees it.
			if cells[n].code == ' ' {
				space = n
			} else if w > limit && n > 0 {
				break
			}
			n++
		}
		if n == len(cells) {
			return append(out, cells)
		}
		if space > 0 {
			out, cells = append(out, cells[:space]), cells[space+1:]
			continue
		}
		out, cells = append(out, cells[:n]), cells[n:]
	}
	if out == nil {
		return [][]cell{nil}
	}
	return out
}

// runsOf joins the cells of a line that share a style.
func runsOf(cells []cell, x float64) []run {
	var out []run
	for len(cells) > 0 {
		s := cells[0].style
		n := slices.IndexFunc(cells, func(c cell) bool { return c.style != s })
		if n < 0 {
			n = len(cells)
		}
		text := make([]byte, n)
		for i, c := range cells[:n] {
			text[i] = c.code
		}
		r := run{x: x, text: string(text), style: s}
		out = append(out, r)
		x += width(r.text, s)
		cells = cells[n:]
	}
	return out
}

// fit returns text as one run of at most limit points, and cuts what is
// longer.
func (d *Doc) fit(text string, s style, limit float64) run {
	code, replaced := encode(text, false)
	d.replaced = d.replaced || replaced
	if width(code, s) > limit {
		for code != "" && width(code+"...", s) > limit {
			code = code[:len(code)-1]
		}
		code += "..."
	}
	return run{text: code, style: s}
}
