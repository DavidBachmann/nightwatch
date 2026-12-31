package pdf

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"unicode/utf16"
)

// placed is a line with the distance of its top from the top of the page.
type placed struct {
	line
	top float64
}

// pages breaks the document into pages.
func (d *Doc) pages() [][]placed {
	const bottom = pageHeight - bottomMargin
	out := [][]placed{nil}
	y := float64(topMargin)
	for i := 0; i < len(d.lines); {
		end := i + 1
		for end < len(d.lines) && d.lines[end-1].keep {
			end++
		}
		need := 0.0
		for _, l := range d.lines[i:end] {
			need += l.before + l.height
		}
		first := out[len(out)-1] == nil
		if !first && (d.lines[i].fresh || y+need > bottom) {
			out, y, first = append(out, nil), topMargin, true
		}
		for _, l := range d.lines[i:end] {
			// What must stay together can still be longer than a page.
			if !first && y+l.before+l.height > bottom {
				out, y, first = append(out, nil), topMargin, true
			}
			if first && l.divider {
				continue
			}
			if !first {
				y += l.before
			}
			page := &out[len(out)-1]
			*page = append(*page, placed{l, y})
			y += l.height
			first = false
		}
		i = end
	}
	return out
}

// Bytes returns the PDF file.
func (d *Doc) Bytes() []byte {
	pages := d.pages()
	var (
		b       bytes.Buffer
		offsets []int
	)
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	object := func(format string, args ...any) {
		offsets = append(offsets, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n", len(offsets))
		fmt.Fprintf(&b, format, args...)
		b.WriteString("\nendobj\n")
	}

	// The first page object comes after the catalog, the page tree, the
	// information and the fonts. Its content follows each page.
	const firstPage = 7
	var kids bytes.Buffer
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", firstPage+2*i)
	}
	object("<< /Type /Catalog /Pages 2 0 R /Lang (en) /ViewerPreferences << /DisplayDocTitle true >> >>")
	object("<< /Type /Pages /Kids [ %s] /Count %d /MediaBox [0 0 %d %d] /Resources << /Font << /F0 4 0 R /F1 5 0 R /F2 6 0 R >> >> >>",
		kids.Bytes(), len(pages), pageWidth, pageHeight)
	object("<< /Title %s >>", textString(d.title))
	for _, name := range []string{"Helvetica", "Helvetica-Bold", "Courier"} {
		object("<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>", name)
	}
	for i, p := range pages {
		content := d.content(p, i+1, len(pages))
		object("<< /Type /Page /Parent 2 0 R /Contents %d 0 R >>", firstPage+2*i+1)
		object("<< /Length %d >>\nstream\n%s\nendstream", len(content), content)
	}

	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R /Info 3 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return b.Bytes()
}

// codePad is how far the background of code reaches past its text. It stays
// within the space beside it.
const codePad = 1.2

// content draws one page. The notes come first, because their background
// lies under the text.
func (d *Doc) content(lines []placed, number, total int) []byte {
	var b bytes.Buffer
	for i := 0; i < len(lines); {
		end := i + 1
		for end < len(lines) && lines[end].note == lines[i].note {
			end++
		}
		if lines[i].note != 0 {
			last := lines[end-1]
			height := last.top + last.height - lines[i].top
			box(&b, tint, margin, lines[i].top, textWidth, height)
			box(&b, d.accent, margin, lines[i].top, 2.5, height)
		}
		i = end
	}
	for _, l := range lines {
		if l.divider {
			box(&b, rule, margin, l.top, textWidth, 0.75)
		}
		for _, r := range l.runs {
			if r.style.code {
				box(&b, shade, margin+r.x-codePad, l.top+baseline(l)-r.style.size*0.86, width(r.text, r.style)+2*codePad, r.style.size*1.2)
			}
		}
		for _, r := range l.runs {
			draw(&b, r, margin, l.top+baseline(l))
		}
	}
	footer := pageHeight - float64(footerY)
	draw(&b, d.fit(d.footer, footerStyle, textWidth*2/3), margin, footer)
	page := run{text: fmt.Sprintf("Page %d of %d", number, total), style: footerStyle}
	draw(&b, page, margin+textWidth-width(page.text, page.style), footer)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// baseline is the distance from the top of a line to the foot of its
// letters. All runs of a line share it.
func baseline(l placed) float64 {
	leading, size := 0.0, 0.0
	for _, r := range l.runs {
		leading, size = max(leading, r.style.leading), max(size, r.style.size)
	}
	return (leading-size)/2 + size*0.8
}

// box fills a rectangle whose top left corner is x and top from the top
// left corner of the page.
func box(b *bytes.Buffer, c Color, x, top, w, h float64) {
	fmt.Fprintf(b, "%s rg %s %s %s %s re f\n", rgb(c), num(x), num(pageHeight-top-h), num(w), num(h))
}

func draw(b *bytes.Buffer, r run, x, foot float64) {
	if r.text == "" {
		return
	}
	fmt.Fprintf(b, "BT %s rg /F%d %s Tf %s %s Td %s Tj ET\n", rgb(r.style.color), r.style.font, num(r.style.size),
		num(x+r.x), num(pageHeight-foot), literal(r.text))
}

func rgb(c Color) string {
	return num(float64(c.R)/255) + " " + num(float64(c.G)/255) + " " + num(float64(c.B)/255)
}

func num(f float64) string {
	return strconv.FormatFloat(math.Round(f*1000)/1000, 'f', -1, 64)
}

// textString writes s as a PDF text string: UTF-16 when it holds more than
// ASCII, so a title keeps every character.
func textString(s string) string {
	ascii := true
	for i := range len(s) {
		ascii = ascii && s[i] >= 0x20 && s[i] < 0x7f
	}
	if ascii {
		return literal(s)
	}
	var b bytes.Buffer
	b.WriteString("<FEFF")
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&b, "%04X", u)
	}
	b.WriteString(">")
	return b.String()
}
