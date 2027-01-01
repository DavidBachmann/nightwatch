package observe

import (
	"bytes"
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// maxSuggestions bounds the templates a Suggester returns. The owner
	// reviews every suggestion before approval, and a longer list stops
	// being reviewable. A route left out shows up in the outside-routes
	// count after the read.
	maxSuggestions = 20
	// maxShapes bounds the distinct path shapes a Suggester holds, so a
	// hostile file cannot grow it without end. Past it, a new shape is
	// dropped, and the shapes already held keep counting.
	maxShapes = 100_000
	// placeholder marks a value position inside a shape. No literal segment
	// holds a colon.
	placeholder = ":"
)

var (
	// versionSegment is the one shape with a digit that stays literal, such
	// as "v1" in /api/v1/items.
	versionSegment = regexp.MustCompile(`^v[0-9]{1,3}$`)
	// fileSegment is a file name with an extension, such as export.csv.
	fileSegment = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9]{1,8}$`)
	// prefixWords open a path rather than name a collection, so the segment
	// after one is never taken for a value.
	prefixWords = map[string]bool{"api": true, "rest": true, "public": true, "private": true,
		"internal": true, "admin": true, "app": true}
	// routeWords are fixed route parts that a merge never replaces.
	routeWords = map[string]bool{"me": true, "self": true, "new": true, "edit": true, "search": true,
		"list": true, "all": true, "export": true, "import": true, "login": true, "logout": true,
		"auth": true, "health": true, "status": true, "metrics": true, "settings": true,
		"profile": true, "count": true, "stats": true, "latest": true, "current": true, "default": true}
)

// Suggester proposes route templates for the raw URL field of a mapping,
// for the owner to approve. Add every line of the file, then call
// Templates. Templates must see all shapes at once: a value seen once in
// each of two batches would otherwise survive as two literal templates.
type Suggester struct {
	completed, rawURL *fieldPath
	equals            string
	counts            map[string]int
}

// NewSuggester reads completions with m's completion rule and raw URL
// field. Without a raw URL field it suggests nothing.
func NewSuggester(m Mapping) *Suggester {
	if m.Fields.RawURL == "" || !pathPattern.MatchString(m.Completed.Field) || !pathPattern.MatchString(m.Fields.RawURL) {
		return &Suggester{}
	}
	return &Suggester{
		completed: compilePath(m.Completed.Field),
		rawURL:    compilePath(m.Fields.RawURL),
		equals:    m.Completed.Equals,
		counts:    map[string]int{},
	}
}

// Add reads one line. It keeps only the shape of a completion's path, with
// the query, the fragment and every value-like segment removed.
func (s *Suggester) Add(line []byte) {
	if s.counts == nil {
		return
	}
	top, code := decodeObject(bytes.TrimSpace(line))
	if code != "" {
		return
	}
	app, _, _, f := unwrap(top)
	if f != nil {
		return
	}
	marker, _ := s.completed.lookup(app)
	if m, ok := marker.(string); !ok || m != s.equals {
		return
	}
	v, res := s.rawURL.lookup(app)
	raw, ok := v.(string)
	if res != found || !ok {
		return
	}
	segments, ok := rawSegments(raw)
	if !ok {
		return
	}
	for i, seg := range segments {
		if seg != "" && valueSegment(seg) {
			segments[i] = placeholder
		}
	}
	if _, ok := parsePattern(render(segments)); !ok {
		return
	}
	key := strings.Join(segments, "/")
	if _, held := s.counts[key]; !held && len(s.counts) >= maxShapes {
		return
	}
	s.counts[key]++
}

// Templates returns at most 20 distinct templates, the most frequent first,
// with placeholders named ":param1", ":param2" and so on. It first merges
// shapes that differ in one literal segment, when the evidence says that
// segment is a value; see mergeShapes. A letters-only value seen with only
// one value stays literal, such as a customer slug with a single customer
// in the file, so the owner must review each suggestion.
func (s *Suggester) Templates() []string {
	if s.counts == nil {
		return nil
	}
	shapes := mergeShapes(s.counts)
	count := make(map[string]int, len(shapes))
	for key, n := range shapes {
		count[render(strings.Split(key, "/"))] = n
	}
	templates := slices.SortedFunc(maps.Keys(count), func(a, b string) int {
		return cmp.Or(cmp.Compare(count[b], count[a]), strings.Compare(a, b))
	})
	return templates[:min(len(templates), maxSuggestions)]
}

// Suggestion is one proposed route template. Review says that the template
// keeps a literal segment where a value may sit, such as the only customer
// slug in /api/v1/customers/acme/guests. Positions lists those segments,
// counted from 0 after the leading slash. The owner must confirm such a
// template on its own, never as part of a group.
type Suggestion struct {
	Template  string `json:"template"`
	Review    bool   `json:"review"`
	Positions []int  `json:"positions,omitempty"`
}

// WithPlaceholders returns the template with a placeholder at each review
// position, such as /api/v1/customers/:param1/guests for
// /api/v1/customers/acme/guests. It numbers every placeholder again from
// the left.
func (s Suggestion) WithPlaceholders() string {
	if !strings.HasPrefix(s.Template, "/") {
		return s.Template
	}
	segs := strings.Split(s.Template[1:], "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, ":") || slices.Contains(s.Positions, i) {
			segs[i] = placeholder
		}
	}
	return render(segs)
}

// Suggestions returns the templates of Templates, in the same order, with
// review marks.
func (s *Suggester) Suggestions() []Suggestion {
	templates := s.Templates()
	out := make([]Suggestion, len(templates))
	for i, t := range templates {
		positions := reviewPositions(t)
		out[i] = Suggestion{Template: t, Review: len(positions) > 0, Positions: positions}
	}
	return out
}

// collectionSegment matches a plural word, such as customers or orgs. The
// segment after a collection usually holds a value.
var collectionSegment = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]*[a-z]s$`)

// reviewPositions lists the literal segments of a template that follow a
// collection and are not fixed words, such as acme after customers.
func reviewPositions(template string) []int {
	segs := strings.Split(template[1:], "/")
	var positions []int
	for i := 1; i < len(segs); i++ {
		before, seg := segs[i-1], segs[i]
		if collectionSegment.MatchString(before) && !fixedWord(before) &&
			seg != "" && !strings.HasPrefix(seg, ":") && !fixedWord(seg) {
			positions = append(positions, i)
		}
	}
	return positions
}

// MayHoldValue reports whether a route template keeps a literal segment that
// may be a customer value, such as acme in /v1/customers/acme/guests. An app
// can log a real path in its route template field, so the owner must confirm
// such a template on its own.
func MayHoldValue(template string) bool {
	if !strings.HasPrefix(template, "/") {
		return true
	}
	segs := strings.Split(template, "/")
	for i, seg := range segs {
		switch {
		case !literalSegment.MatchString(seg):
			// A placeholder of any style, such as {id} or *.
			segs[i] = placeholder
		case seg != "" && valueSegment(seg):
			return true
		}
	}
	return len(reviewPositions(strings.Join(segs, "/"))) > 0
}

// MayHoldValueNear is MayHoldValue for a route that is shown because it is
// near like. It also finds acme in /v1/acme/orders near /v1/:tenant/guests.
func MayHoldValueNear(route, like string) bool {
	if MayHoldValue(route) {
		return true
	}
	segs := strings.Split(route[1:], "/")
	for i, value := range NewApprovedRoutes([]string{like}).valuePositions(segs) {
		if value && !approvedPlaceholder(segs[i]) {
			return true
		}
	}
	return false
}

// OnlyRouteWords reports whether a holds a placeholder in the place of some
// segment of route, and each such segment is a version or a common route
// word, such as export in /v1/orders/export beside /v1/orders/:id. Only the
// owner knows whether that is a fixed route or a customer with this name. It
// says no for another placeholder, which can hold a name as :acme does.
func (a ApprovedRoutes) OnlyRouteWords(route string) bool {
	if MayHoldValue(route) {
		return false
	}
	segs := strings.Split(route[1:], "/")
	words := 0
	for i, value := range a.valuePositions(segs) {
		if !value {
			continue
		}
		if name, _, _ := strings.Cut(segs[i], "."); !routeWords[name] && !versionSegment.MatchString(name) {
			return false
		}
		words++
	}
	return words > 0
}

// render writes shape segments as a template, numbering the placeholders.
func render(segments []string) string {
	var b strings.Builder
	n := 0
	for _, seg := range segments {
		b.WriteByte('/')
		if seg == placeholder {
			n++
			b.WriteString(":param" + strconv.Itoa(n))
			continue
		}
		b.WriteString(seg)
	}
	return b.String()
}

func valueSegment(seg string) bool {
	return !literalSegment.MatchString(seg) || looksLikeValue(seg) ||
		(strings.ContainsAny(seg, "0123456789") && !versionSegment.MatchString(seg))
}

// fixedWord reports whether a segment is a route part that a merge never
// replaces: a file name, a version, a prefix or a common route word.
func fixedWord(seg string) bool {
	return fileSegment.MatchString(seg) || versionSegment.MatchString(seg) || prefixWords[seg] || routeWords[seg]
}

// mergeShapes merges shapes that are equal except for one literal segment
// at the same position, such as /customers/acme/guests and
// /customers/globex/guests, into one shape with a placeholder there. Two
// real routes merged by mistake would hide a changed operation, so a merge
// needs evidence that the position holds a value:
//
//   - the segment before it is a literal that is not a prefix or a version,
//     so /api/v1/users and /api/v1/orders stay apart;
//   - and a shared segment follows it, or the same collection already has
//     a placeholder at that position, or more than 8 distinct values sit
//     there.
//
// Fixed words never merge, and at least two other values must remain. The
// merge repeats until nothing changes, so a merge can supply the evidence
// for the next one.
func mergeShapes(counts map[string]int) map[string]int {
	shapes := maps.Clone(counts)
	for {
		type group struct {
			segments []string // the shape, with the varying position blank
			pos      int
			byValue  map[string][]string
		}
		groups := map[string]*group{}
		collections := map[string]bool{}
		for key := range shapes {
			segs := strings.Split(key, "/")
			for i, seg := range segs {
				if seg == placeholder {
					collections[strings.Join(segs[:i], "/")] = true
					continue
				}
				if seg == "" || fixedWord(seg) {
					continue
				}
				hole := slices.Clone(segs)
				hole[i] = ""
				gk := strconv.Itoa(i) + "\x00" + strings.Join(hole, "/")
				g := groups[gk]
				if g == nil {
					g = &group{segments: hole, pos: i, byValue: map[string][]string{}}
					groups[gk] = g
				}
				g.byValue[seg] = append(g.byValue[seg], key)
			}
		}
		merged := false
		for _, gk := range slices.Sorted(maps.Keys(groups)) {
			g := groups[gk]
			if len(g.byValue) < 2 || !valuePosition(g.segments, g.pos, len(g.byValue), collections) {
				continue
			}
			var members []string
			for _, keys := range g.byValue {
				members = append(members, keys...)
			}
			if slices.ContainsFunc(members, func(k string) bool { _, ok := shapes[k]; return !ok }) {
				continue // an earlier merge in this pass took a member
			}
			to := slices.Clone(g.segments)
			to[g.pos] = placeholder
			total := 0
			for _, k := range members {
				total += shapes[k]
				delete(shapes, k)
			}
			shapes[strings.Join(to, "/")] += total
			merged = true
		}
		if !merged {
			return shapes
		}
	}
}

func valuePosition(segs []string, pos, values int, collections map[string]bool) bool {
	if pos == 0 {
		return false
	}
	before := segs[pos-1]
	if before == "" || before == placeholder || prefixWords[before] || versionSegment.MatchString(before) {
		return false
	}
	followed := pos < len(segs)-1 && !(pos == len(segs)-2 && segs[len(segs)-1] == "")
	return followed || collections[strings.Join(segs[:pos], "/")] || values > maxValueSiblings
}
