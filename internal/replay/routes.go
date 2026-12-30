package replay

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// Routes is the allowlist of the operations that a public frame may name,
// such as "GET /v1/records". The publisher passes it in from a file. A
// converter shows an operation only when the list holds it exactly, and
// else a fixed word, so the operator data can never add a route.
type Routes struct {
	names []string
}

// routePattern is the form of an allowlisted operation: an HTTP method,
// one space and a path of plain characters.
var routePattern = regexp.MustCompile(`^(GET|HEAD|POST|PUT|PATCH|DELETE) /[A-Za-z0-9/._~-]{0,120}$`)

// otherOperation stands in for an operation that the allowlist leaves out.
const otherOperation = "another operation"

// maxRoutes bounds the allowlist.
const maxRoutes = 200

// NewRoutes returns the allowlist of names. It refuses a name that is not
// an HTTP method and a plain path.
func NewRoutes(names []string) (Routes, error) {
	if len(names) > maxRoutes {
		return Routes{}, fmt.Errorf("the route list holds more than %d routes", maxRoutes)
	}
	r := Routes{}
	for i, n := range names {
		if !routePattern.MatchString(n) {
			return Routes{}, fmt.Errorf("route %d is not an HTTP method and a plain path, such as GET /v1/records", i+1)
		}
		if !slices.Contains(r.names, n) {
			r.names = append(r.names, n)
		}
	}
	return r, nil
}

// ReadRoutes reads an allowlist with one operation per line. It skips
// empty lines and lines that start with #.
func ReadRoutes(rd io.Reader) (Routes, error) {
	var names []string
	s := bufio.NewScanner(rd)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		names = append(names, line)
	}
	if err := s.Err(); err != nil {
		return Routes{}, fmt.Errorf("read the route list: %w", err)
	}
	return NewRoutes(names)
}

// Allows reports whether the list holds name.
func (r Routes) Allows(name string) bool { return slices.Contains(r.names, name) }

// Names returns the allowlisted operations in their order.
func (r Routes) Names() []string { return slices.Clone(r.names) }

// shown returns name when the list holds it, and else the fixed word.
func (r Routes) shown(name string) string {
	if r.Allows(name) {
		return name
	}
	return otherOperation
}
