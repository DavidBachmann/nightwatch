package observe

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// UnknownSegment stands in a stored route for a segment that no approved
// route template holds.
const UnknownSegment = "{unknown}"

// routePlaceholder matches the placeholders of common routers, such as :id,
// :path*, {id}, {proxy+}, * and *path. A segment of a logged route keeps
// its place in a stored route only in one of these forms.
var routePlaceholder = regexp.MustCompile(`^(:[A-Za-z_][A-Za-z0-9_]{0,63}[*+]?|\{[A-Za-z_][A-Za-z0-9_]{0,63}[*+]?\}|\*([A-Za-z_][A-Za-z0-9_]{0,63})?)$`)

// ApprovedRoutes holds the route templates that the owner approved. It
// decides what Nightwatch may store of a completion on any other template.
//
// A route that fits an approved template with a literal where the template
// has a placeholder, such as /v1/acme/guests for /v1/:tenant/guests, is the
// template with a value in it. Nothing of it is stored. Any other route may
// be stored as a new route, with UnknownSegment in place of each segment
// that is not a word of an approved template or a placeholder, such as
// /v1/{unknown}/guests. So a stored route holds only words that the owner
// approved, and the owner still learns that a new operation exists. No
// list of common route words is kept beside them: a tenant can be named
// health or admin too.
type ApprovedRoutes struct {
	shapes [][]string
	words  map[string]bool
}

// NewApprovedRoutes returns the rule for the approved templates.
func NewApprovedRoutes(templates []string) ApprovedRoutes {
	a := ApprovedRoutes{words: map[string]bool{}}
	for _, t := range templates {
		if !strings.HasPrefix(t, "/") {
			continue
		}
		segs := strings.Split(t[1:], "/")
		a.shapes = append(a.shapes, segs)
		for _, seg := range segs {
			if seg != "" && !approvedPlaceholder(seg) {
				a.words[seg] = true
			}
		}
	}
	return a
}

// CarriesValue reports whether route fits an approved template with a
// literal segment where the template has a placeholder.
func (a ApprovedRoutes) CarriesValue(route string) bool {
	if !strings.HasPrefix(route, "/") {
		return false
	}
	segs := strings.Split(route[1:], "/")
	for _, shape := range a.shapes {
		if fitsWithValue(shape, segs, false) {
			return true
		}
	}
	return false
}

// NewRoute returns the route under which a completion on route, a valid
// template outside the approved ones, may be stored as an unapproved
// route. ok is false when nothing of it may be stored: when the route
// carries a value, or when the masked route is not a valid template.
func (a ApprovedRoutes) NewRoute(route string) (string, bool) {
	if !isRouteTemplate(route) || a.CarriesValue(route) {
		return "", false
	}
	segs := strings.Split(route[1:], "/")
	for i, seg := range segs {
		if seg != "" && !a.words[seg] && !routePlaceholder.MatchString(seg) {
			segs[i] = UnknownSegment
		}
	}
	stored := "/" + strings.Join(segs, "/")
	return stored, isRouteTemplate(stored)
}

// approvedPlaceholder reports whether a segment of an approved template is
// a placeholder. It reads any segment that opens like one as one, so a
// route fits an unusual placeholder too.
func approvedPlaceholder(seg string) bool {
	return strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "{") || strings.HasPrefix(seg, "*")
}

// fitsWithValue reports whether segs fit shape with at least one literal
// in a placeholder position. A placeholder takes one non-empty segment, and
// one with a * or a +, such as {proxy+}, takes one or more.
func fitsWithValue(shape, segs []string, value bool) bool {
	if len(shape) == 0 {
		return len(segs) == 0 && value
	}
	head := shape[0]
	if !approvedPlaceholder(head) {
		return len(segs) > 0 && segs[0] == head && fitsWithValue(shape[1:], segs[1:], value)
	}
	if !strings.ContainsAny(head, "*+") {
		return len(segs) > 0 && segs[0] != "" && fitsWithValue(shape[1:], segs[1:], value || literalValue(segs[0]))
	}
	for n := 1; n <= len(segs) && segs[n-1] != ""; n++ {
		if fitsWithValue(shape[1:], segs[n:], value || slices.ContainsFunc(segs[:n], literalValue)) {
			return true
		}
	}
	return false
}

func literalValue(seg string) bool { return seg != "" && !routePlaceholder.MatchString(seg) }

// RouteProposal is a route template for the completions outside the
// approved routes, for the owner to approve on this computer. Template
// holds only words of the approved templates and placeholders, never a
// value from a line.
type RouteProposal struct {
	Template string
	// Logged says that the app logged Template itself, so approving it
	// makes these completions match. Otherwise Template has a placeholder,
	// such as :param1, where the app logged a word that no approved
	// template holds. After the approval those lines carry a value.
	Logged      bool
	Completions int
}

// proposeRoutes groups stored routes by shape, with each placeholder and
// UnknownSegment as one position, and proposes one template for each
// shape, the most frequent first. A shape proposes the template that the
// app logged most often, when the app logged one; otherwise it proposes
// the shape with :param1, :param2 and so on.
func proposeRoutes(stored map[string]int) []RouteProposal {
	type shape struct {
		segs   []string
		total  int
		logged map[string]int
	}
	shapes := map[string]*shape{}
	for route, n := range stored {
		segs := strings.Split(route[1:], "/")
		masked := false
		for i, seg := range segs {
			if seg == UnknownSegment {
				masked = true
			}
			if routePlaceholder.MatchString(seg) {
				segs[i] = placeholder
			}
		}
		key := strings.Join(segs, "/")
		s := shapes[key]
		if s == nil {
			s = &shape{segs: segs, logged: map[string]int{}}
			shapes[key] = s
		}
		s.total += n
		if !masked {
			s.logged[route] += n
		}
	}
	out := make([]RouteProposal, 0, len(shapes))
	for _, s := range shapes {
		p := RouteProposal{Template: render(s.segs), Completions: s.total}
		if len(s.logged) > 0 {
			p.Template = slices.MinFunc(slices.Collect(maps.Keys(s.logged)), func(a, b string) int {
				return cmp.Or(cmp.Compare(s.logged[b], s.logged[a]), strings.Compare(a, b))
			})
			p.Logged = true
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b RouteProposal) int {
		return cmp.Or(cmp.Compare(b.Completions, a.Completions), strings.Compare(a.Template, b.Template))
	})
	return out[:min(len(out), maxSuggestions)]
}
