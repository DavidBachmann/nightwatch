package observe

import (
	"cmp"
	"maps"
	"slices"
	"strings"
)

// UnknownSegment stands in a stored route for each segment that no approved
// route template holds, a word or a placeholder.
const UnknownSegment = "{unknown}"

// ApprovedRoutes holds the route templates that the owner approved. It
// decides what Nightwatch may store of a completion on any other template.
//
// A route that fits an approved template but is not that template is the
// template with a value in it, such as /v1/acme/guests or /v1/:acme/guests
// for /v1/:tenant/guests. Nothing of it is stored. Any other route may be
// stored as a new route, with UnknownSegment in place of each segment that
// no approved template holds, such as /v1/{unknown}/guests, and of each
// segment in the place of an approved template's placeholder. A
// placeholder is a segment like any other: :tenant stays only when an
// approved template holds :tenant, because a misconfigured field can log a
// tenant as :acme. So a stored route holds only segments that the owner
// approved, never in a place where a value can stand, and the owner still
// learns that a new operation exists. No list of common route words is
// kept beside them: a tenant can be named health or admin too.
type ApprovedRoutes struct {
	shapes   [][]string
	segments map[string]bool
}

// NewApprovedRoutes returns the rule for the approved templates.
func NewApprovedRoutes(templates []string) ApprovedRoutes {
	// UnknownSegment stays, so a stored route comes back unchanged.
	a := ApprovedRoutes{segments: map[string]bool{UnknownSegment: true}}
	for _, t := range templates {
		if !strings.HasPrefix(t, "/") {
			continue
		}
		segs := strings.Split(t[1:], "/")
		a.shapes = append(a.shapes, segs)
		for _, seg := range segs {
			a.segments[seg] = true
		}
	}
	return a
}

// CarriesValue reports whether route fits an approved template but holds
// another segment where the template has a placeholder.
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
	value := a.valuePositions(segs)
	for i, seg := range segs {
		if seg != "" && (!a.segments[seg] || value[i]) {
			segs[i] = UnknownSegment
		}
	}
	stored := "/" + strings.Join(segs, "/")
	return stored, isRouteTemplate(stored)
}

// valuePositions marks each segment that sits where an approved template
// has a placeholder, after a prefix that fits that template, unless the
// segment is the placeholder itself. Such a segment can be a value even
// when the rest of the route differs, and even when another template holds
// it as a word: a tenant can be named admin, and /v1/admin/guests/export
// fits /v1/:tenant/guests up to its last segment.
func (a ApprovedRoutes) valuePositions(segs []string) []bool {
	out := make([]bool, len(segs))
	for _, shape := range a.shapes {
		for j := 0; j < len(shape) && j < len(segs); j++ {
			head := shape[j]
			if !approvedPlaceholder(head) {
				if segs[j] != head {
					break
				}
				continue
			}
			if strings.ContainsAny(head, "*+") {
				// It takes one or more segments, so every later one may be
				// part of the value.
				for k := j; k < len(segs); k++ {
					out[k] = out[k] || segs[k] != head
				}
				break
			}
			out[j] = out[j] || segs[j] != head
		}
	}
	return out
}

// approvedPlaceholder reports whether a template segment is a placeholder,
// such as :id, {id}, {proxy+} or *. It reads any segment that opens like
// one as one, so a route fits an unusual placeholder too.
func approvedPlaceholder(seg string) bool {
	return strings.HasPrefix(seg, ":") || strings.HasPrefix(seg, "{") || strings.HasPrefix(seg, "*")
}

// fitsWithValue reports whether segs fit shape with another segment in at
// least one placeholder position. A placeholder takes one non-empty
// segment, and one with a * or a +, such as {proxy+}, takes one or more.
func fitsWithValue(shape, segs []string, value bool) bool {
	if len(shape) == 0 {
		return len(segs) == 0 && value
	}
	head := shape[0]
	if !approvedPlaceholder(head) {
		return len(segs) > 0 && segs[0] == head && fitsWithValue(shape[1:], segs[1:], value)
	}
	other := func(seg string) bool { return seg != head }
	if !strings.ContainsAny(head, "*+") {
		return len(segs) > 0 && segs[0] != "" && fitsWithValue(shape[1:], segs[1:], value || other(segs[0]))
	}
	for n := 1; n <= len(segs) && segs[n-1] != ""; n++ {
		if fitsWithValue(shape[1:], segs[n:], value || slices.ContainsFunc(segs[:n], other)) {
			return true
		}
	}
	return false
}

// RouteProposal is a route template for the completions outside the
// approved routes, for the owner to approve on this computer. Template
// holds only segments of the approved templates and placeholders such as
// :param1, never a value from a line.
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
			if approvedPlaceholder(seg) {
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
