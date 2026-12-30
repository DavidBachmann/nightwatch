package report

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// watchNames is what the text of a watch report may name and count.
type watchNames struct {
	// routes holds each operation and its path alone, the longest first.
	routes  []string
	regions map[string]bool
	refs    map[string]bool
	numbers map[int]bool
	// dates holds each date of the evidence, in the form 2006-01-02.
	dates map[string]bool
}

func (f WatchFacts) names() watchNames {
	n := watchNames{regions: map[string]bool{}, refs: map[string]bool{}, numbers: f.numbers(), dates: f.dates()}
	for _, id := range f.EvidenceIDs {
		n.refs[id] = true
	}
	if f.Signal.CallerWatched {
		n.refs[WatchedCallerRef] = true
	}
	key := func(groupBy, k string) {
		switch {
		case k == requestset.KeyNone || k == requestset.KeyOther:
		case groupBy == requestset.ByOperation:
			n.addRoute(k)
		case groupBy == requestset.ByRegion:
			n.regions[k] = true
		case groupBy == requestset.ByCaller || groupBy == requestset.ByTenant:
			n.refs[k] = true
		}
	}
	filter := func(q requestset.Filter) {
		key(requestset.ByOperation, q.Operation)
		key(requestset.ByCaller, q.Caller)
	}
	n.addRoute(f.Signal.Operation)
	for _, s := range f.Summaries {
		filter(s.Args.Filter)
		for _, g := range s.Answer.Groups {
			key(s.Answer.GroupBy, g.Key)
		}
	}
	for _, c := range f.Comparisons {
		filter(c.Args.Filter)
		for _, g := range c.Answer.Groups {
			key(c.Answer.GroupBy, g.Key)
		}
	}
	slices.SortFunc(n.routes, func(a, b string) int { return len(b) - len(a) })
	return n
}

func (n *watchNames) addRoute(op string) {
	if op == "" {
		return
	}
	n.routes = append(n.routes, op)
	if _, path, ok := strings.Cut(op, " "); ok && len(path) > 1 {
		n.routes = append(n.routes, path)
	}
}

// withoutRoutes puts a plain word in place of each route that the results
// name. A word keeps the words around it apart, so "not GET /x confirmed"
// does not read as "not confirmed".
func (n watchNames) withoutRoutes(s string) string {
	for _, r := range n.routes {
		s = strings.ReplaceAll(s, r, " route ")
	}
	return s
}

var (
	datePattern   = regexp.MustCompile(`\b[0-9]{4}-[0-9]{2}-[0-9]{2}(T([01][0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9](\.[0-9]+)?)?Z?)?\b`)
	clockPattern  = regexp.MustCompile(`\b([01][0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9](\.[0-9]+)?)?Z?\b`)
	periodPattern = regexp.MustCompile(`\bP[0-9]+\b`)
	refsPattern   = regexp.MustCompile(`\b[CTE][1-9][0-9]*\b`)
	regionPattern = regexp.MustCompile(`\b[a-z][a-z0-9-]*[0-9][a-z0-9-]*`)
	// numberPattern takes the unit that a count is written with, so that
	// "17k" and "17%" never pass for a measured 17.
	numberPattern = regexp.MustCompile(`(?i)[0-9]+(,[0-9]{3})*(\.[0-9]+)?([a-z_%]+| ?(percent|hundred|thousand|million|billion)\b)?`)
)

// check returns what is wrong with the numbers and the refs of a text
// without routes. It sets aside the times, dates and names, and then every
// digit left must belong to a known number.
func (n watchNames) check(s string) []string {
	var out []string
	if strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII && unicode.IsNumber(r) }) {
		out = append(out, "must write numbers with the digits 0 to 9")
	}
	s = datePattern.ReplaceAllStringFunc(s, func(m string) string {
		if _, err := time.Parse(time.DateOnly, m[:len(time.DateOnly)]); err != nil {
			return m
		}
		if day := m[:len(time.DateOnly)]; !n.dates[day] {
			out = append(out, fmt.Sprintf("names the date %s, but neither the signal nor a tool result holds that date. Copy dates from the results", day))
		}
		return " date "
	})
	s = clockPattern.ReplaceAllString(s, " time ")
	if periodPattern.MatchString(s) {
		out = append(out, "names a period such as P0, which the reader does not know. Write \"the minute of the match\", \"the hour before\" or a date")
		s = periodPattern.ReplaceAllString(s, " period ")
	}
	s = refsPattern.ReplaceAllStringFunc(s, func(m string) string {
		if !n.refs[m] {
			out = append(out, fmt.Sprintf("names %s, but no result holds that ref", m))
		}
		return " ref "
	})
	s = regionPattern.ReplaceAllStringFunc(s, func(m string) string {
		if n.regions[m] {
			return " region "
		}
		return m
	})
	for _, m := range numberPattern.FindAllString(s, -1) {
		// A leading zero marks a piece of a longer number, such as "17 000".
		v, err := strconv.Atoi(strings.ReplaceAll(m, ",", ""))
		if err != nil || !n.numbers[v] || (len(m) > 1 && m[0] == '0') {
			out = append(out, fmt.Sprintf("states %s, but neither the signal nor a tool result holds that number. Copy numbers from the results. You may say in how many earlier periods a group has requests, and do no other arithmetic", m))
		}
	}
	return out
}
