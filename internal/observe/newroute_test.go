package observe

import "testing"

// A template that may hold a customer value is never stored as a new
// route, and an ordinary template still is.
func TestStorableNewRoute(t *testing.T) {
	for _, route := range []string{
		"/v1/users/jon.doe",
		"/v1/customers/acme.com",
		"/acme/v1/records",
		"/v1/user/jondoe",
		"/v1/people/jdoe",
		"/v1/tenant/acme/guests",
		"/v1/team/blue-team/members",
		"/v1/files/:id/acme42",
		"/v1/records/:id/jon+doe",
		"/v1/records/:id/jon~doe",
		"/v1/customers/acme/guests",
		"/v1/exports/report2026.csv",
	} {
		if StorableNewRoute(route) {
			t.Errorf("StorableNewRoute(%q) = true; the template may hold a customer value", route)
		}
	}
	for _, route := range []string{
		"/v1/guests/:id/export.csv",
		"/v1/records",
		"/v1/records/export",
		"/v1/admin/dump",
		"/api/v1/items/:itemId/export.csv",
		"/api/v2/users/me",
		"/health",
		"/graphql",
		"/v1/{proxy+}",
	} {
		if !StorableNewRoute(route) {
			t.Errorf("StorableNewRoute(%q) = false; the template holds no value", route)
		}
	}
}
