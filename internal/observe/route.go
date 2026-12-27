package observe

import (
	"regexp"
	"strings"
)

const (
	maxRouteBytes = 256
	// maxRawURLBytes bounds a raw URL that the reader tries to match.
	maxRawURLBytes = 8 << 10
)

var (
	templateSegment = regexp.MustCompile(`^[A-Za-z0-9._~:*{}+-]*$`)
	literalSegment  = regexp.MustCompile(`^[A-Za-z0-9._~-]*$`)
	paramSegment    = regexp.MustCompile(`^:[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	digitSegment    = regexp.MustCompile(`^[0-9]+$`)
	uuidSegment     = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	longHexSegment  = regexp.MustCompile(`^[0-9A-Fa-f]*[0-9][0-9A-Fa-f]*$`)
	ipv4Segment     = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
	ipv6Segment     = regexp.MustCompile(`^[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{0,4}){2,7}$`)
)

// isRouteTemplate reports whether s looks like a route template, such as
// "/items/:id", rather than a raw path. A query string, percent-encoding or
// a segment that looks like a value marks a raw path.
func isRouteTemplate(s string) bool {
	if s == "" || len(s) > maxRouteBytes || s[0] != '/' {
		return false
	}
	for seg := range strings.SplitSeq(s[1:], "/") {
		if !templateSegment.MatchString(seg) || looksLikeValue(seg) {
			return false
		}
	}
	return true
}

// ValidOperation reports whether s has the form of Observation.Operation:
// an upper-case method, one space and a route template.
func ValidOperation(s string) bool {
	method, route, ok := strings.Cut(s, " ")
	return ok && method == strings.ToUpper(method) && methodPattern.MatchString(method) && isRouteTemplate(route)
}

// looksLikeValue reports whether a path segment is a value rather than part
// of a template: digits, a UUID, 16 or more hex characters, an IP address
// or anything with an "@", such as an email address.
func looksLikeValue(seg string) bool {
	return digitSegment.MatchString(seg) || uuidSegment.MatchString(seg) ||
		(len(seg) >= 16 && longHexSegment.MatchString(seg)) ||
		ipv4Segment.MatchString(seg) || ipv6Segment.MatchString(seg) || strings.Contains(seg, "@")
}

// Bounds for routesLookRaw. A large API serves a few hundred route
// templates, so 1,000 leaves room while raw paths with IDs grow with the
// data. With 50 or more templates, a template that occurs once on most of
// them marks raw paths. Literal siblings with digits, such as v1 and v2,
// rarely exceed a handful, while IDs or slugs in one position of otherwise
// equal routes, such as /hotels/h-001/guests, exceed 8 quickly.
const (
	maxRouteTemplates      = 1000
	minTemplatesForSingles = 50
	maxValueSiblings       = 8
)

// routesLookRaw reports whether a route field holds raw paths rather than
// templates, from how often each distinct value occurs. Segment checks miss
// a value such as "acme-042"; the shape of the whole set does not.
func routesLookRaw(counts map[string]int) bool {
	if len(counts) > maxRouteTemplates {
		return true
	}
	if len(counts) >= minTemplatesForSingles {
		singles := 0
		for _, n := range counts {
			if n == 1 {
				singles++
			}
		}
		if singles*2 > len(counts) {
			return true
		}
	}
	siblings := map[string]map[string]bool{}
	for route := range counts {
		segs := strings.Split(route, "/")
		for i, seg := range segs {
			if strings.HasPrefix(seg, ":") || !strings.ContainsAny(seg, "0123456789") {
				continue
			}
			key := strings.Join(segs[:i], "/") + "\x00" + strings.Join(segs[i+1:], "/")
			set := siblings[key]
			if set == nil {
				set = map[string]bool{}
				siblings[key] = set
			}
			set[seg] = true
			if len(set) > maxValueSiblings {
				return true
			}
		}
	}
	return false
}

// routePattern is an allowed route template split into segments. An empty
// literal with param set matches any one non-empty segment.
type routePattern struct {
	template string
	segments []routeSegment
}

type routeSegment struct {
	literal string
	param   bool
}

// parsePattern splits a template whose segments are literals or ":name"
// parameters. Other template syntax cannot be matched to a raw path safely.
func parsePattern(template string) (routePattern, bool) {
	if !isRouteTemplate(template) {
		return routePattern{}, false
	}
	p := routePattern{template: template}
	for seg := range strings.SplitSeq(template[1:], "/") {
		switch {
		case paramSegment.MatchString(seg):
			p.segments = append(p.segments, routeSegment{param: true})
		case literalSegment.MatchString(seg):
			p.segments = append(p.segments, routeSegment{literal: seg})
		default:
			return routePattern{}, false
		}
	}
	return p, true
}

// samePaths finds two templates that match exactly the same paths, such as
// "/a/:x" and "/a/:y". Such a pair would make every match ambiguous.
func samePaths(templates []string) (int, int, bool) {
	patterns := make([]routePattern, len(templates))
	for i, t := range templates {
		patterns[i], _ = parsePattern(t)
	}
	for i := range patterns {
		for j := i + 1; j < len(patterns); j++ {
			if patterns[i].segments != nil && equalShape(patterns[i], patterns[j]) {
				return i, j, true
			}
		}
	}
	return 0, 0, false
}

// SameRoute reports whether two route templates match exactly the same
// paths, such as /a/:x and /a/:y.
func SameRoute(a, b string) bool {
	pa, okA := parsePattern(a)
	pb, okB := parsePattern(b)
	return okA && okB && equalShape(pa, pb)
}

func equalShape(a, b routePattern) bool {
	if len(a.segments) != len(b.segments) {
		return false
	}
	for k := range a.segments {
		if a.segments[k] != b.segments[k] {
			return false
		}
	}
	return true
}

type matchResult int

const (
	matchOne matchResult = iota
	matchNone
	matchMany
	matchUnsupported
)

// routeMatcher matches raw URL paths to a finite list of route templates.
type routeMatcher []routePattern

func newRouteMatcher(templates []string) routeMatcher {
	m := make(routeMatcher, 0, len(templates))
	for _, t := range templates {
		if p, ok := parsePattern(t); ok {
			m = append(m, p)
		}
	}
	return m
}

// rawSegments strips the query and fragment from a raw URL and splits its
// path. It refuses anything that is not a plain path.
func rawSegments(rawURL string) ([]string, bool) {
	if rawURL == "" || len(rawURL) > maxRawURLBytes || rawURL[0] != '/' {
		return nil, false
	}
	path, _, _ := strings.Cut(rawURL, "?")
	path, _, _ = strings.Cut(path, "#")
	for i := 0; i < len(path); i++ {
		if path[i] <= ' ' || path[i] == 0x7f {
			return nil, false
		}
	}
	return strings.Split(path[1:], "/"), true
}

// match returns the one template that matches the whole path of rawURL.
// The path itself is never kept.
func (m routeMatcher) match(rawURL string) (string, matchResult) {
	segments, ok := rawSegments(rawURL)
	if !ok {
		return "", matchUnsupported
	}
	template, found := "", 0
	for _, p := range m {
		if p.matches(segments) {
			template = p.template
			found++
		}
	}
	switch found {
	case 0:
		return "", matchNone
	case 1:
		return template, matchOne
	default:
		return "", matchMany
	}
}

func (p routePattern) matches(segments []string) bool {
	if len(segments) != len(p.segments) {
		return false
	}
	for i, s := range p.segments {
		if s.param {
			if segments[i] == "" {
				return false
			}
		} else if segments[i] != s.literal {
			return false
		}
	}
	return true
}
