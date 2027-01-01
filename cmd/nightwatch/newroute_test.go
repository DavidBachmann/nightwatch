package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

const (
	tenantMarker = "nwtenantmarker91c2"
	tenantRoute  = "/v1/:tenant/guests"
	recordRoute  = "/v1/records"
)

// routeMapping is a mapping of the lines that routeExport writes, with
// the given approved routes.
func routeMapping(t *testing.T, routes ...string) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"version": 1, "source": "local-api", "completed": map[string]string{"field": "event", "equals": "http.completed"},
		"fields": map[string]string{"time": "time", "request_id": "reqId", "method": "method", "route_template": "route",
			"status": "res.statusCode", "credential_ref": "keyId"},
		"time_unit": "unix_ms", "trusted_fields": []string{"keyId"}, "allowed_routes": append([]string{}, routes...),
		"request_ids_unique": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "mapping.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// routeExport writes eight nights of 20 reads of /v1/records at 02:10 UTC
// and, on the last night, n more reads on each route of last at 02:15.
func routeExport(t *testing.T, last map[string]int) string {
	t.Helper()
	var b bytes.Buffer
	line := func(at time.Time, id, route string) {
		fmt.Fprintf(&b, `{"event":"http.completed","time":%d,"reqId":%q,"method":"GET","route":%q,"res":{"statusCode":200},"keyId":"key_1"}`+"\n",
			at.UnixMilli(), id, route)
	}
	for day := 3; day <= 10; day++ {
		for i := range 20 {
			line(time.Date(2026, 12, day, 2, 10, i, 0, time.UTC), fmt.Sprintf("r-%d-%d", day, i), recordRoute)
		}
	}
	for k, route := range slices.Sorted(maps.Keys(last)) {
		for i := range last[route] {
			line(time.Date(2026, 12, 10, 2, 15, i, 0, time.UTC), fmt.Sprintf("x-%d-%d", k, i), route)
		}
	}
	path := filepath.Join(t.TempDir(), "api.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func noTenantMarker(t *testing.T, what, text string) {
	t.Helper()
	if strings.Contains(text, tenantMarker) {
		t.Errorf("%s holds the tenant marker:\n%s", what, text)
	}
}

// The owner approved /v1/:tenant/guests. The app logs a synthetic tenant
// in its route template field on some lines: as a word, as a placeholder
// name such as :acme and in braces such as {acme}. One new route shape
// holds the tenant in the same three forms. No output of investigate,
// pair-feed or history import shows the tenant, and the history import
// sends it nowhere. The lines with a value are counted with their own
// reason. With new-route detection, the new shape is sent with {unknown}
// in place of the tenant.
func TestRouteValueStaysOutOfTheCLI(t *testing.T) {
	export := routeExport(t, map[string]int{tenantRoute: 4, "/v1/" + tenantMarker + "/guests": 3, "/v1/" + tenantMarker + "/rooms": 2,
		"/v1/:" + tenantMarker + "/guests": 2, "/v1/{" + tenantMarker + "}/guests": 1,
		"/v1/:" + tenantMarker + "/rooms": 1, "/v1/{" + tenantMarker + "}/rooms": 1})
	approved := routeMapping(t, tenantRoute, recordRoute)
	window := []string{"-mapping", approved, "-date", "2026-12-10", "-from", "02:00", "-to", "02:30", "-yes"}

	var out, errOut bytes.Buffer
	if err := run(append([]string{"investigate", export, "-json"}, window...), &out, &errOut); err != nil {
		t.Fatalf("investigate -json: %v\n%s", err, errOut.String())
	}
	var doc struct {
		Import struct {
			Stats struct {
				OutsideRoutes int `json:"outside_routes"`
				RouteValues   int `json:"route_values"`
			} `json:"stats"`
		} `json:"import"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if s := doc.Import.Stats; s.OutsideRoutes != 10 || s.RouteValues != 6 {
		t.Errorf("import stats = %+v", s)
	}
	noTenantMarker(t, "investigate -json", out.String()+errOut.String())

	out.Reset()
	errOut.Reset()
	if err := run(append([]string{"investigate", export}, window...), &out, &errOut); err != nil {
		t.Fatalf("investigate: %v\n%s", err, errOut.String())
	}
	if !strings.Contains(out.String(), "4 outside the allowed routes, 6 with a value in the route field") {
		t.Errorf("the preview does not count the route values:\n%s", out.String())
	}
	noTenantMarker(t, "investigate", out.String()+errOut.String())

	s, prompts := scripted("", "", "")
	out.Reset()
	f := investigateFlags{mappingPath: approved, date: "2026-12-10", from: "02:00", to: "02:30", yes: true}
	if err := investigate(context.Background(), export, f, s, &out, io.Discard); err != nil {
		t.Fatalf("investigate in a terminal: %v\n%s", err, prompts.String())
	}
	for _, want := range []string{
		"6 completion lines fit an approved template but carry a value where it has a placeholder",
		"4 completion lines match no approved template.",
		"1. /v1/:param1/:param2  4 lines, the app logs other words in its placeholders",
	} {
		if !strings.Contains(prompts.String(), want) {
			t.Errorf("the prompts lack %q:\n%s", want, prompts.String())
		}
	}
	noTenantMarker(t, "investigate in a terminal", out.String()+prompts.String())

	history := baselineAPI(t)
	configPath := writeConfig(t)
	pf := pairFlags(routeMapping(t), export, configPath)
	pf.routes, pf.detectNewRoutes = tenantRoute+","+recordRoute, true
	var preview bytes.Buffer
	if err := pairFeed(context.Background(), pf, session{}, io.Discard, &preview); err != nil {
		t.Fatalf("pair-feed: %v\n%s", err, preview.String())
	}
	for _, want := range []string{
		`GET /v1/\{unknown\}/\{unknown\} +4 completions in the export, stored as unapproved\n`,
		`6 completions in the export hold another word where an accepted template has a placeholder: counted only\n`,
	} {
		if !regexp.MustCompile(want).MatchString(preview.String()) {
			t.Errorf("the pair-feed preview does not match %q:\n%s", want, preview.String())
		}
	}
	noTenantMarker(t, "the pair-feed preview", preview.String())
	cfgData, _ := os.ReadFile(configPath)
	noTenantMarker(t, "the detector config", string(cfgData))

	out.Reset()
	preview.Reset()
	if err := run([]string{"history", "import", export, "-feed", pairApp, "-config", configPath, "-yes"}, &out, &preview); err != nil {
		t.Fatalf("history import: %v\n%s", err, preview.String())
	}
	for _, want := range []string{
		`Send +164 completions on the approved routes\n +4 completions on new routes, stored as unapproved\.`,
		`Exclude +6 lines with a value in the route field: counted, never sent\n`,
	} {
		if !regexp.MustCompile(want).MatchString(preview.String()) {
			t.Errorf("the history preview does not match %q:\n%s", want, preview.String())
		}
	}
	noTenantMarker(t, "history import", out.String()+preview.String())
	if len(*history) != 1 {
		t.Fatalf("history requests = %d", len(*history))
	}
	body, _ := io.ReadAll((*history)[0].Body)
	noTenantMarker(t, "the history request", string(body))
	var up detector.HistoryUpload
	if err := json.Unmarshal(body, &up); err != nil {
		t.Fatal(err)
	}
	unapproved := 0
	for _, o := range up.Observations {
		if o.UnapprovedRoute {
			unapproved++
			if o.Operation != "GET /v1/{unknown}/{unknown}" {
				t.Errorf("sent an unapproved operation %q", o.Operation)
			}
		}
	}
	if unapproved != 4 {
		t.Errorf("sent %d unapproved observations, want 4", unapproved)
	}
}

// The app starts to log a new template and logs a tenant there by mistake
// on some lines, as a word and as a placeholder name. investigate proposes
// a template built only from the segments of the approved templates. When
// the app's template holds only such segments, the proposal is that
// template and a number approves it. Otherwise the person types the
// template. Either way its lines are accepted from then on, the lines with
// a tenant count as route values, and no output or saved mapping holds the
// tenant.
func TestInvestigateApprovesATemplateLocally(t *testing.T) {
	for _, tc := range []struct {
		name, logged, answer, proposal string
	}{
		{"proposed", "/v1/:hotelId/guests", "1", "1. /v1/:hotelId/guests  8 lines, as the app logs it"},
		{"typed", tenantRoute, tenantRoute, "1. /v1/:param1/guests  8 lines, the app logs other words in its placeholders"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			export := routeExport(t, map[string]int{tc.logged: 5, "/v1/" + tenantMarker + "/guests": 2,
				"/v1/:" + tenantMarker + "/guests": 1})
			f := investigateFlags{mappingPath: routeMapping(t, recordRoute, "/v1/hotels/:hotelId/guests"), date: "2026-12-10",
				from: "02:00", to: "02:30", yes: true, saveMapping: filepath.Join(t.TempDir(), "saved.json")}
			s, prompts := scripted(tc.answer, "", "", "")
			var out, errOut bytes.Buffer
			if err := investigate(context.Background(), export, f, s, &out, &errOut); err != nil {
				t.Fatalf("investigate: %v\n%s", err, prompts.String())
			}
			for _, want := range []string{
				"8 completion lines match no approved template.",
				tc.proposal,
				"Entry 1 added. 165 completion lines are accepted now, and 3 carry a value in the route field.",
			} {
				if !strings.Contains(prompts.String(), want) {
					t.Errorf("the prompts lack %q:\n%s", want, prompts.String())
				}
			}
			saved, err := os.ReadFile(f.saveMapping)
			if err != nil {
				t.Fatal(err)
			}
			var m struct {
				AllowedRoutes []string `json:"allowed_routes"`
			}
			if err := json.Unmarshal(saved, &m); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(m.AllowedRoutes, []string{recordRoute, "/v1/hotels/:hotelId/guests", tc.logged}) {
				t.Errorf("saved routes = %q", m.AllowedRoutes)
			}
			noTenantMarker(t, "investigate", out.String()+errOut.String()+prompts.String()+string(saved))
		})
	}
}
