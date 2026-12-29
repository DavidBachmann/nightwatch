package report

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ToolCompareResponseShape is the evidence tool that compares the timing and
// the rows per response of the case credential's successful responses with
// the window of the same length before the signal window.
const ToolCompareResponseShape = "compare_response_shape"

// The bounds of a compare_response_shape result, as the evidence service
// keeps them.
const (
	maxShapeBuckets = 120
	maxShapeOffsets = 120
)

// Shape is a compare_response_shape result for the signal window. The
// regular group is the row count per response that dominates the earlier
// window. The new group is the row count with the most responses in the
// signal window and none in the earlier one. Every number is a count of
// measured responses, a row count per response or a whole-second offset
// from the start of its window.
type Shape struct {
	EvidenceID       string
	IntervalSeconds  int
	BucketSeconds    int
	Responses        int
	EarlierResponses int
	// RegularRows is nil when the earlier window holds no response with a
	// row count.
	RegularRows    *int
	RegularEarlier int
	RegularCurrent int
	// RegularOffsets and EarlierRegularOffsets are the offsets of the
	// regular responses in the signal window and in the earlier window.
	RegularOffsets        []int
	EarlierRegularOffsets []int
	// NewRows is nil when every row count of the signal window also
	// appears in the earlier window.
	NewRows        *int
	NewResponses   int
	NewFirstOffset int
	NewLastOffset  int
	NewSpanSeconds int
	// NewPerSecond lists the new group's buckets as [offset, responses].
	NewPerSecond [][2]int
	// RegularInNewSpan counts the regular responses from the first to the
	// last new response. It is nil without both groups.
	RegularInNewSpan        *int
	RegularInNewSpanOffsets []int
	// groupNumbers are the row counts and the responses of every listed
	// group in both windows.
	groupNumbers []int
}

// shapeData is the strict projection of compare_response_shape.
type shapeData struct {
	IntervalSeconds int             `json:"interval_seconds"`
	BucketSeconds   int             `json:"bucket_seconds"`
	Earlier         shapeWindowData `json:"earlier"`
	Current         shapeWindowData `json:"current"`
	Pattern         struct {
		RegularRows             *int  `json:"regular_rows"`
		RegularEarlier          int   `json:"regular_earlier"`
		RegularCurrent          int   `json:"regular_current"`
		NewRows                 *int  `json:"new_rows"`
		NewResponses            int   `json:"new_responses"`
		NewFirstOffset          *int  `json:"new_first_offset"`
		NewLastOffset           *int  `json:"new_last_offset"`
		NewSpanSeconds          int   `json:"new_span_seconds"`
		RegularInNewSpan        *int  `json:"regular_in_new_span"`
		RegularInNewSpanOffsets []int `json:"regular_in_new_span_offsets"`
	} `json:"pattern"`
}

type shapeWindowData struct {
	Responses int `json:"responses"`
	Groups    []struct {
		Kind      string   `json:"kind"`
		Rows      *int     `json:"rows"`
		Responses int      `json:"responses"`
		PerSecond [][2]int `json:"per_second"`
	} `json:"groups"`
	RegularOffsets []int `json:"regular_offsets"`
}

// groupOf returns the responses and the buckets of the group with a row
// count, and false when the window lists none.
func (w shapeWindowData) groupOf(rows int) (int, [][2]int, bool) {
	for _, g := range w.Groups {
		if g.Kind == "rows" && g.Rows != nil && *g.Rows == rows {
			return g.Responses, g.PerSecond, true
		}
	}
	return 0, nil, false
}

// check reports whether the window agrees with itself: its groups add up to
// its responses, and each group's buckets to the group.
func (w shapeWindowData) check(interval int) bool {
	if w.Responses < 0 || len(w.RegularOffsets) > maxShapeOffsets || !offsetsWithin(w.RegularOffsets, 0, interval-1) {
		return false
	}
	sum := 0
	for _, g := range w.Groups {
		switch {
		case g.Kind == "rows" && (g.Rows == nil || *g.Rows < 0):
			return false
		case g.Kind != "rows" && (g.Kind != "unknown" && g.Kind != "other" || g.Rows != nil):
			return false
		case g.Responses <= 0 || len(g.PerSecond) > maxShapeBuckets:
			return false
		}
		in := 0
		for _, b := range g.PerSecond {
			if b[0] < 0 || b[0] >= interval || b[1] <= 0 {
				return false
			}
			in += b[1]
		}
		if in != g.Responses {
			return false
		}
		sum += g.Responses
	}
	return sum == w.Responses
}

func offsetsWithin(offsets []int, lo, hi int) bool {
	for _, o := range offsets {
		if o < lo || o > hi {
			return false
		}
	}
	return true
}

// parseShape makes a Shape of a strict projection. It returns false for
// data that does not parse or that contradicts itself.
func parseShape(id string, raw json.RawMessage) (*Shape, bool) {
	var d shapeData
	if json.Unmarshal(raw, &d) != nil || d.IntervalSeconds <= 0 || d.BucketSeconds <= 0 ||
		!d.Earlier.check(d.IntervalSeconds) || !d.Current.check(d.IntervalSeconds) {
		return nil, false
	}
	p := d.Pattern
	s := &Shape{
		EvidenceID: id, IntervalSeconds: d.IntervalSeconds, BucketSeconds: d.BucketSeconds,
		Responses: d.Current.Responses, EarlierResponses: d.Earlier.Responses,
		RegularOffsets: nonNilInts(d.Current.RegularOffsets), EarlierRegularOffsets: nonNilInts(d.Earlier.RegularOffsets),
		NewPerSecond: [][2]int{}, RegularInNewSpanOffsets: []int{},
	}
	if p.RegularRows == nil {
		if p.RegularEarlier != 0 || p.RegularCurrent != 0 || len(s.RegularOffsets) > 0 || len(s.EarlierRegularOffsets) > 0 {
			return nil, false
		}
	} else {
		earlier, _, listed := d.Earlier.groupOf(*p.RegularRows)
		current, _, _ := d.Current.groupOf(*p.RegularRows)
		if !listed || earlier != p.RegularEarlier || current != p.RegularCurrent ||
			len(s.EarlierRegularOffsets) > earlier || len(s.RegularOffsets) > current {
			return nil, false
		}
		s.RegularRows, s.RegularEarlier, s.RegularCurrent = new(*p.RegularRows), p.RegularEarlier, p.RegularCurrent
	}
	if p.NewRows == nil {
		if p.NewResponses != 0 || p.NewSpanSeconds != 0 || p.NewFirstOffset != nil || p.NewLastOffset != nil {
			return nil, false
		}
	} else {
		n, buckets, listed := d.Current.groupOf(*p.NewRows)
		_, _, before := d.Earlier.groupOf(*p.NewRows)
		if !listed || before || n != p.NewResponses || p.NewFirstOffset == nil || p.NewLastOffset == nil ||
			*p.NewFirstOffset < 0 || *p.NewLastOffset < *p.NewFirstOffset || *p.NewLastOffset >= d.IntervalSeconds ||
			p.NewSpanSeconds != *p.NewLastOffset-*p.NewFirstOffset+1 {
			return nil, false
		}
		s.NewRows, s.NewResponses, s.NewSpanSeconds = new(*p.NewRows), p.NewResponses, p.NewSpanSeconds
		s.NewFirstOffset, s.NewLastOffset, s.NewPerSecond = *p.NewFirstOffset, *p.NewLastOffset, buckets
	}
	switch {
	case p.RegularInNewSpan == nil:
		if s.RegularRows != nil && s.NewRows != nil || len(p.RegularInNewSpanOffsets) > 0 {
			return nil, false
		}
	case s.RegularRows == nil || s.NewRows == nil:
		return nil, false
	default:
		n := *p.RegularInNewSpan
		if n < 0 || n > s.RegularCurrent || len(p.RegularInNewSpanOffsets) > n ||
			!offsetsWithin(p.RegularInNewSpanOffsets, s.NewFirstOffset, s.NewLastOffset) {
			return nil, false
		}
		s.RegularInNewSpan, s.RegularInNewSpanOffsets = new(n), nonNilInts(p.RegularInNewSpanOffsets)
	}
	for _, w := range []shapeWindowData{d.Earlier, d.Current} {
		for _, g := range w.Groups {
			if g.Rows != nil {
				s.groupNumbers = append(s.groupNumbers, *g.Rows)
			}
			s.groupNumbers = append(s.groupNumbers, g.Responses)
		}
	}
	return s, true
}

func nonNilInts(s []int) []int {
	if s == nil {
		return []int{}
	}
	return s
}

// numbers lists every number that the result states: counts, row counts
// per response, the interval and the offsets of the new group and of the
// regular responses beside it.
func (s *Shape) numbers() []int {
	out := append([]int{s.IntervalSeconds, s.Responses, s.EarlierResponses, s.RegularEarlier, s.RegularCurrent,
		s.NewResponses}, s.groupNumbers...)
	if s.IntervalSeconds%60 == 0 {
		out = append(out, s.IntervalSeconds/60)
	}
	for _, p := range []*int{s.RegularRows, s.NewRows, s.RegularInNewSpan} {
		if p != nil {
			out = append(out, *p)
		}
	}
	if s.NewRows != nil {
		out = append(out, s.NewSpanSeconds, s.NewFirstOffset, s.NewLastOffset)
	}
	return append(out, s.RegularInNewSpanOffsets...)
}

// measuredNumbers lists every number that the facts and the signal state.
// The number rule accepts these and no other.
func (f Facts) measuredNumbers() []int {
	sg := f.Signal
	out := []int{sg.ObservedRequests, sg.ExpectedRequests, sg.RegionsObserved, sg.RegionsExpected}
	if d := sg.WindowEnd.Sub(sg.WindowStart); d > 0 && d%time.Minute == 0 {
		out = append(out, int(d.Minutes()))
	}
	if j := f.Jobs; j != nil {
		out = append(out, j.Matched, j.Unmatched, j.Matched+j.Unmatched)
	}
	if e := f.Exposure; e != nil {
		out = append(out, e.RowsReturned)
		if e.DistinctRecords != nil {
			out = append(out, *e.DistinctRecords)
		}
	}
	if a := f.Activity; a != nil {
		out = append(out, a.Observed, a.Expected, a.RegionsObserved, a.RegionsExpected)
	}
	if i := f.Identity; i != nil {
		out = append(out, i.AgeDays, i.ScopeChanges)
	}
	if d := f.Deployment; d != nil {
		out = append(out, d.ReleasesInWindow)
	}
	if s := f.Shape; s != nil {
		out = append(out, s.numbers()...)
	}
	return append(out, f.signInNumbers()...)
}

// measured checks that every number in a text is one that the facts state,
// once a compare_response_shape result exists, and always in a sign-in
// report. A count that the evidence does not hold, such as the usual count
// subtracted from the observed one, is not a count of any requests.
func (c *checker) measured(field, s string) {
	if !c.numbers {
		return
	}
	known := c.facts.measuredNumbers()
	for _, n := range numbersIn(s) {
		v, err := strconv.Atoi(strings.ReplaceAll(n, ",", ""))
		if err != nil || !slices.Contains(known, v) {
			c.add(field, "states %s, but neither E1 nor a result for the signal window holds that number; state only measured counts, and never subtract one count from another", n)
		}
	}
}

// numbersIn returns the numbers written in digits in s, such as "512",
// "84,291" or "9.9". It skips digits inside a word, such as E5 or 40x, the
// tail of a name such as crm-01, and digits that a colon, a slash or a
// hyphen joins to more digits, such as a time, a date, a ratio or a range.
func numbersIn(s string) []string {
	var out []string
	rs := []rune(s)
	at := func(i int) rune {
		if i < 0 || i >= len(rs) {
			return ' '
		}
		return rs[i]
	}
	isDigit := func(r rune) bool { return r >= '0' && r <= '9' }
	inWord := func(r rune) bool { return unicode.IsLetter(r) || isDigit(r) || r == '_' }
	joiner := func(r rune) bool { return r == ':' || r == '/' || r == '-' || r == '.' }
	for i := 0; i < len(rs); i++ {
		if !isDigit(rs[i]) || inWord(at(i-1)) {
			continue
		}
		j := i
		for j < len(rs) && isDigit(rs[j]) {
			j++
		}
		// Thousands separators: a comma followed by exactly three digits.
		for at(j) == ',' && isDigit(at(j+1)) && isDigit(at(j+2)) && isDigit(at(j+3)) && !isDigit(at(j+4)) {
			j += 4
		}
		if at(j) == '.' && isDigit(at(j+1)) {
			j++
			for j < len(rs) && isDigit(rs[j]) {
				j++
			}
		}
		next := at(j)
		skip := unicode.IsLetter(next) || next == '_' ||
			(joiner(at(i-1)) && inWord(at(i-2))) ||
			(next != '.' && joiner(next) && isDigit(at(j+1)))
		if !skip {
			out = append(out, string(rs[i:j]))
		}
		i = j
	}
	return out
}
