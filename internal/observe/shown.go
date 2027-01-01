package observe

import "strings"

// MayHoldValue reports whether a logged route that nobody approved can hold a
// customer value. An example is acme in /v1/customers/acme. Another is acme
// in /v1/acme/guests when like is /v1/:tenant/guests.
func MayHoldValue(route, like string) bool {
	if !strings.HasPrefix(route, "/") {
		return true
	}
	segs := strings.Split(route[1:], "/")
	value := NewApprovedRoutes([]string{like}).valuePositions(segs)
	for _, i := range reviewPositions(route) {
		value[i] = true
	}
	for i, seg := range segs {
		if value[i] && !approvedPlaceholder(seg) {
			return true
		}
	}
	return false
}
