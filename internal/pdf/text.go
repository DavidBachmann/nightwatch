package pdf

import (
	"strings"
	"unicode"
)

// winAnsi maps the characters of WinAnsiEncoding from 0x80 to 0x9f. The
// others have the same code as in Unicode.
var winAnsi = map[rune]byte{
	'\u20ac': 0x80, '\u201a': 0x82, '\u0192': 0x83, '\u201e': 0x84, '\u2026': 0x85, '\u2020': 0x86, '\u2021': 0x87,
	'\u02c6': 0x88, '\u2030': 0x89, '\u0160': 0x8a, '\u2039': 0x8b, '\u0152': 0x8c, '\u017d': 0x8e, '\u2018': 0x91,
	'\u2019': 0x92, '\u201c': 0x93, '\u201d': 0x94, '\u2022': 0x95, '\u2013': 0x96, '\u2014': 0x97, '\u02dc': 0x98,
	'\u2122': 0x99, '\u0161': 0x9a, '\u203a': 0x9b, '\u0153': 0x9c, '\u017e': 0x9e, '\u0178': 0x9f,
}

// plainForms are the characters outside WinAnsi that have a plain form with
// the same meaning.
var plainForms = map[rune]string{
	'\u2010': "-", '\u2011': "-", '\u2012': "-", '\u2212': "-", '\u2190': "<-", '\u2192': "->", '\u2264': "<=", '\u2265': ">=",
}

// unknown stands for a character that the fonts do not have.
const unknown = '?'

// encode converts text to WinAnsi and reports whether it replaced a
// character with the unknown sign. Runs of spaces become one space, and the
// spaces at both ends go, unless spaces is set.
func encode(text string, spaces bool) (code string, replaced bool) {
	var b strings.Builder
	for _, r := range text {
		switch {
		case unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zs, unicode.Zl, unicode.Zp):
			b.WriteByte(' ')
		case r < 0x7f || r > 0xa0 && r <= 0xff:
			b.WriteByte(byte(r))
		case winAnsi[r] != 0:
			b.WriteByte(winAnsi[r])
		case plainForms[r] != "":
			b.WriteString(plainForms[r])
		default:
			b.WriteByte(unknown)
			replaced = true
		}
	}
	if spaces {
		return strings.TrimRight(b.String(), " "), replaced
	}
	return collapse(b.String()), replaced
}

// collapse works on bytes, because WinAnsi text is not valid UTF-8.
func collapse(code string) string {
	out := make([]byte, 0, len(code))
	for i := range len(code) {
		if code[i] == ' ' && (len(out) == 0 || out[len(out)-1] == ' ') {
			continue
		}
		out = append(out, code[i])
	}
	return strings.TrimRight(string(out), " ")
}

func codeWidth(code byte, s style) float64 {
	w := 600
	switch s.font {
	case regular:
		w = helvetica[code]
	case bold:
		w = helveticaBold[code]
	}
	return float64(w) * s.size / 1000
}

// width is the width of WinAnsi text in points.
func width(code string, s style) float64 {
	w := 0.0
	for i := range len(code) {
		w += codeWidth(code[i], s)
	}
	return w
}

// literal writes WinAnsi text as a PDF string. Bytes outside ASCII become
// octal escapes, so the file stays readable as text.
func literal(code string) string {
	const octal = "01234567"
	var b strings.Builder
	b.WriteByte('(')
	for i := range len(code) {
		switch c := code[i]; {
		case c == '(' || c == ')' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20 || c > 0x7e:
			b.Write([]byte{'\\', octal[c>>6], octal[c>>3&7], octal[c&7]})
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte(')')
	return b.String()
}
