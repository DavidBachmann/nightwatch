package observe

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

var testApproved = []string{"/v1/:tenant/guests", "/v1/records", "/v1/records/export",
	"/api/v1/items/:itemId/export.csv", "/files/{proxy+}"}

// A route that fits an approved template but holds another segment where
// the template has a placeholder is that template with a value in it, and
// nothing of it is stored. That covers a placeholder with another name,
// such as :acme or {acme}. Any other route is stored with only the
// segments of the approved templates, words and placeholders alike, so no
// customer value can reach the store.
func TestApprovedRoutesKeepValuesOut(t *testing.T) {
	a := NewApprovedRoutes(testApproved)
	for _, route := range []string{
		"/v1/acme/guests",
		"/v1/globex-co/guests",
		"/v1/records/guests",
		"/files/acme/report.pdf",
		"/files/acme",
		"/v1/:acme/guests",
		"/v1/{acme}/guests",
		"/v1/:t/guests",
		"/v1/{tenant}/guests",
		"/files/:path*",
		"/files/{acme}",
		"/v1/{unknown}/guests",
	} {
		if !a.CarriesValue(route) {
			t.Errorf("CarriesValue(%q) = false", route)
		}
		if stored, ok := a.NewRoute(route); ok || stored != "" {
			t.Errorf("NewRoute(%q) = %q, %v; a route with a value is never stored", route, stored, ok)
		}
	}
	// /v1/:tenant/guests puts a placeholder second after v1, so a second
	// segment after v1 is masked even where /v1/records holds it as a word:
	// a tenant can be named records.
	for route, want := range map[string]string{
		"/v1/:acme/rooms":                    "/v1/{unknown}/{unknown}",
		"/v1/{acme}":                         "/v1/{unknown}",
		"/v1/:tenant/rooms":                  "/v1/:tenant/{unknown}",
		"/v1/records/{proxy+}":               "/v1/{unknown}/{proxy+}",
		"/v1/records/:acme*":                 "/v1/{unknown}/{unknown}",
		"/v1/*":                              "/v1/{unknown}",
		"/v1/admin/dump":                     "/v1/{unknown}/{unknown}",
		"/acme/v1/records":                   "/{unknown}/v1/records",
		"/v1/users/jon.doe":                  "/v1/{unknown}/{unknown}",
		"/v1/customers/acme/list":            "/v1/{unknown}/{unknown}/{unknown}",
		"/v1/records/export.csv":             "/v1/{unknown}/export.csv",
		"/v1/records/:id/acme42":             "/v1/{unknown}/{unknown}/{unknown}",
		"/v1/{jon.doe}":                      "/v1/{unknown}",
		"/v1/records/":                       "/v1/{unknown}/",
		"/health":                            "/{unknown}",
		"/v1/records/guests/export":          "/v1/{unknown}/guests/export",
		"/api/v1/items/export.csv/x":         "/api/v1/items/{unknown}/{unknown}",
		"/api/v1/items/:itemId/export.csv/x": "/api/v1/items/:itemId/export.csv/{unknown}",
	} {
		if a.CarriesValue(route) {
			t.Errorf("CarriesValue(%q) = true", route)
		}
		stored, ok := a.NewRoute(route)
		if !ok || stored != want {
			t.Errorf("NewRoute(%q) = %q, %v; want %q", route, stored, ok, want)
			continue
		}
		if again, ok := a.NewRoute(stored); !ok || again != stored {
			t.Errorf("NewRoute(%q) = %q, %v; a stored route must stay as it is", stored, again, ok)
		}
		if slices.Contains(testApproved, stored) || strings.Contains(stored, "acme") {
			t.Errorf("NewRoute(%q) = %q, an approved route or one with a value", route, stored)
		}
	}
	long := strings.Repeat("/a", 100)
	if stored, ok := a.NewRoute(long); ok || a.CarriesValue(long) {
		t.Errorf("NewRoute of 100 short segments = %q, %v; the masked route is too long to store", stored, ok)
	}
	if stored, ok := NewApprovedRoutes(nil).NewRoute("/v1/acme/guests"); !ok || stored != "/{unknown}/{unknown}/{unknown}" {
		t.Errorf("with no approved route, NewRoute = %q, %v", stored, ok)
	}
}

// A tenant named like a word of another approved template stays out of a
// new route that fits the tenant template only up to a changed suffix.
func TestNewRouteMasksAnApprovedWordInAPlaceholderPosition(t *testing.T) {
	a := NewApprovedRoutes([]string{"/v1/:tenant/guests", "/v1/admin/status"})
	for route, want := range map[string]string{
		"/v1/admin/guests/export": "/v1/{unknown}/guests/{unknown}",
		"/v1/admin/rooms":         "/v1/{unknown}/{unknown}",
		"/v1/:tenant/guests/x":    "/v1/:tenant/guests/{unknown}",
		"/v1/status":              "/v1/{unknown}",
	} {
		if a.CarriesValue(route) {
			t.Errorf("CarriesValue(%q) = true", route)
		}
		if stored, ok := a.NewRoute(route); !ok || stored != want {
			t.Errorf("NewRoute(%q) = %q, %v; want %q", route, stored, ok, want)
		}
	}
}

// The reader applies the rule to a route template field. A route with a
// value counts as outside the routes, with its own reason, also without
// new-route detection. With detection a new route is kept under its stored
// route. The proposals and the import never hold the unknown literal, as
// a word or as a placeholder name.
func TestReadKeepsRouteValuesOut(t *testing.T) {
	const marker = "nwtenantmarker"
	m := kitMapping(t, "fly")
	line := func(i int, route string) []byte {
		r := kitCompletion(i)
		r["route"] = route
		return append(mustJSON(kitEnvelope(r)), '\n')
	}
	var file []byte
	file = append(file, line(1, kitUsualRoute)...)
	file = append(file, line(2, "/api/v1/hotels/"+marker+"/guests")...)
	file = append(file, line(3, "/api/v1/hotels/"+marker+"/guests/export.csv")...)
	file = append(file, line(4, "/api/v1/hotels/:hotelId/rooms")...)
	file = append(file, line(5, "/api/v1/hotels/"+marker+"/rooms")...)
	file = append(file, line(6, "/api/v1/hotels/:hotelId/rooms")...)
	file = append(file, line(7, "/api/v1/hotels/:hotelId")...)
	file = append(file, line(8, "/api/v1/hotels/:"+marker+"/guests")...)
	file = append(file, line(9, "/api/v1/hotels/{"+marker+"}/guests")...)
	file = append(file, line(10, "/api/v1/hotels/:"+marker+"/rooms")...)
	file = append(file, line(11, "/api/v1/hotels/{"+marker+"}")...)
	for _, keep := range []bool{false, true} {
		imp, err := Read(context.Background(), bytes.NewReader(file), m, ReadOptions{KeepUnapprovedRoutes: keep})
		if err != nil {
			t.Fatal(err)
		}
		checkBalance(t, imp.Stats)
		if s := imp.Stats; s.RouteValues != 4 || s.OutsideRoutes+s.UnapprovedRoutes != 10 {
			t.Errorf("keep %v: stats %+v", keep, s)
		}
		var ops []string
		for _, o := range imp.Observations {
			ops = append(ops, fmt.Sprintf("%s %v", o.Operation, o.UnapprovedRoute))
		}
		want := []string{"GET " + kitUsualRoute + " false"}
		if keep {
			want = append(want, "GET /api/v1/hotels/:hotelId/{unknown} true", "GET /api/v1/hotels/{unknown}/{unknown} true",
				"GET /api/v1/hotels/:hotelId/{unknown} true", "GET /api/v1/hotels/:hotelId true",
				"GET /api/v1/hotels/{unknown}/{unknown} true", "GET /api/v1/hotels/{unknown} true")
		}
		if !slices.Equal(ops, want) {
			t.Errorf("keep %v: observations %q, want %q", keep, ops, want)
		}
		wantProposals := []RouteProposal{{Template: "/api/v1/hotels/:param1/:param2", Completions: 4},
			{Template: "/api/v1/hotels/:hotelId", Logged: true, Completions: 2}}
		if keep {
			wantProposals = []RouteProposal{}
		}
		if !slices.Equal(imp.Proposals, wantProposals) {
			t.Errorf("keep %v: proposals %+v, want %+v", keep, imp.Proposals, wantProposals)
		}
		if dump := fmt.Sprintf("%+v", imp); strings.Contains(dump, marker) {
			t.Errorf("keep %v: the import holds the marker: %s", keep, dump)
		}
	}
}

// A route field that logs the new template itself gets that template as
// its proposal, so approving it makes its lines match.
func TestProposalsPreferTheLoggedTemplate(t *testing.T) {
	got := proposeRoutes(map[string]int{
		"/v1/:tenant/guests":   5,
		"/v1/{unknown}/guests": 2,
		"/v1/:t/guests":        1,
		"/v1/{unknown}":        9,
	})
	want := []RouteProposal{{Template: "/v1/:param1", Completions: 9},
		{Template: "/v1/:tenant/guests", Logged: true, Completions: 8}}
	if !slices.Equal(got, want) {
		t.Errorf("proposals = %+v, want %+v", got, want)
	}
}
