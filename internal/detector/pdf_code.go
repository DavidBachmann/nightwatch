package detector

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/pdf"
)

// codeForms are the forms that are code in any text: a method with its
// path, the IDs that Nightwatch and its demo app write, a watch, a fixed
// code such as needs_human, a raw HTTP status and a nightwatch command. A
// form that everyday words can have is not here.
var codeForms = []*regexp.Regexp{
	regexp.MustCompile("(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) /[^\\s\"'`<>(),;\\[\\]]*"),
	regexp.MustCompile(`(?:sess|acct|cred|ap)-[A-Za-z0-9-]*[0-9][A-Za-z0-9-]*`),
	regexp.MustCompile(`W-[1-9][0-9]{0,8}`),
	regexp.MustCompile(`[a-z][a-z0-9]*(?:\[[0-9]+\])?(?:[_.][a-z0-9]+(?:\[[0-9]+\])?)+`),
	regexp.MustCompile(`HTTP [1-5][0-9]{2}`),
	regexp.MustCompile(`nightwatch (?:watch (?:add|test|enable|pause|release|case-files|check)|pair-feed|test-page|coverage)(?: W-[1-9][0-9]{0,8})?(?: -route [a-z0-9-]+)?`),
}

// quotedCode is what a text itself marks as code.
var quotedCode = regexp.MustCompile("`([^`\\s](?:[^`\\n]{0,198}[^`\\s])?)`")

// codeFinder splits a text into language and code. values are the exact
// values that the report knows.
type codeFinder struct{ values []string }

// newCodeFinder keeps the values that cannot be an everyday word: an app
// with the name analytics stays normal text.
func newCodeFinder(values []string) codeFinder {
	var f codeFinder
	for _, v := range values {
		if strings.ContainsAny(v, "0123456789-_/.:") && utf8.RuneCountInString(v) > 1 && !caseIDPath.MatchString(v) {
			f.values = append(f.values, v)
		}
	}
	slices.Sort(f.values)
	f.values = slices.Compact(f.values)
	return f
}

// textRange is a part of a text that is code. mark is the length of the
// sign that the text puts before and after it.
type textRange struct{ from, to, mark int }

// split gives the parts of text in order. It changes no character, except
// that the backquotes around code go.
func (f codeFinder) split(text string) []pdf.Segment {
	var found, candidates []textRange
	add := func(r textRange) {
		if !slices.ContainsFunc(found, func(o textRange) bool { return r.from < o.to && o.from < r.to }) {
			found = append(found, r)
		}
	}
	for _, m := range quotedCode.FindAllStringIndex(text, -1) {
		add(textRange{m[0], m[1], 1})
	}
	for _, v := range f.values {
		for at := 0; ; {
			i := strings.Index(text[at:], v)
			if i < 0 {
				break
			}
			from := at + i
			if at = from + len(v); wholeToken(text, from, at) {
				candidates = append(candidates, textRange{from: from, to: at})
			}
		}
	}
	for i, form := range codeForms {
		for _, m := range form.FindAllStringIndex(text, -1) {
			from, to := m[0], m[1]
			if i == 0 {
				// A sentence can end or go on after a path.
				to = from + len(strings.TrimRight(text[from:to], ".:!?"))
			}
			if wholeToken(text, from, to) && (i != 3 || strings.ContainsAny(text[from:to], "_[")) {
				candidates = append(candidates, textRange{from: from, to: to})
			}
		}
	}
	// A command holds the ID of its watch, so the longest part wins.
	slices.SortStableFunc(candidates, func(a, b textRange) int { return (b.to - b.from) - (a.to - a.from) })
	for _, r := range candidates {
		add(r)
	}
	slices.SortFunc(found, func(a, b textRange) int { return a.from - b.from })
	var out []pdf.Segment
	at := 0
	for _, r := range found {
		if r.from > at {
			out = append(out, pdf.Segment{Text: text[at:r.from]})
		}
		out = append(out, pdf.Segment{Text: text[r.from+r.mark : r.to-r.mark], Code: true})
		at = r.to
	}
	if at < len(text) {
		out = append(out, pdf.Segment{Text: text[at:]})
	}
	return out
}

// wholeToken reports that text[from:to] is no part of a longer token. A
// sign such as a full stop after it ends the token when a space, another
// sign or nothing follows.
func wholeToken(text string, from, to int) bool {
	inToken := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(`_-/\@%&=+#~`, r)
	}
	joins := func(r rune) bool { return strings.ContainsRune(".:[", r) }
	before, size := utf8.DecodeLastRuneInString(text[:from])
	if size > 0 && inToken(before) {
		return false
	}
	if size > 0 && joins(before) {
		if r, n := utf8.DecodeLastRuneInString(text[:from-size]); n > 0 && inToken(r) {
			return false
		}
	}
	after, size := utf8.DecodeRuneInString(text[to:])
	if size > 0 && inToken(after) {
		return false
	}
	if size > 0 && joins(after) {
		if r, n := utf8.DecodeRuneInString(text[to+size:]); n > 0 && inToken(r) {
			return false
		}
	}
	return true
}

// codeValues are the sessions, accounts, credentials, operations, apps,
// feeds and watches that a case names.
func codeValues(v CaseView) []string {
	out := []string{v.Service, v.IntegrationRef, v.CredentialRef}
	if wa := v.Watch; wa != nil {
		out = append(out, wa.WatchID, wa.Source, wa.Service, wa.Operation, wa.CredentialRef)
	}
	if b := v.Baseline; b != nil {
		out = append(out, b.Feed, b.Operation, b.CredentialRef)
	}
	if si := v.SignIn; si != nil {
		out = append(out, si.ReviewSession)
		if r := si.Review; r != nil {
			out = append(out, r.SessionRef, r.AccountRef, r.Operation, r.Service, r.Source)
		}
		for _, s := range si.Followed {
			out = append(out, s.SessionRef, s.AccountRef)
			for _, op := range s.Operations {
				out = append(out, op.Operation)
			}
		}
	}
	if ct := v.Containment; ct != nil {
		out = append(out, ct.CredentialRef, ct.SessionRef, ct.AccountRef, ct.Operation, ct.TargetName)
	}
	for _, name := range aliasNames(v) {
		out = append(out, name)
	}
	return out
}
