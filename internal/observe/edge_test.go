package observe

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testMapping reads lines such as
// {"event":"done","time":"2026-12-28T03:41:00Z","id":"r1","method":"GET","route":"/v1/items/:id","status":200}.
func testMapping() Mapping {
	return Mapping{
		Version: 1, Source: "api", Environment: "test",
		Completed: Completion{Field: "event", Equals: "done"},
		Fields: Fields{Time: "time", RequestID: "id", Method: "method", RouteTemplate: "route", Status: "status",
			CredentialRef: "cred", TenantRef: "tenant", Rows: "rows", RecordRefs: "records"},
		TimeUnit:      TimeRFC3339,
		TrustedFields: []string{"cred", "tenant"},
	}
}

func uniqueIDs(m Mapping) Mapping {
	m.RequestIDsUnique = true
	return m
}

// done builds a completion line. Each extra pair is a raw JSON key and
// value that replaces or adds a field; an empty value removes it.
func done(extra ...string) string {
	fields := [][2]string{
		{"event", `"done"`}, {"time", `"2026-12-28T03:41:00Z"`}, {"id", `"r1"`},
		{"method", `"GET"`}, {"route", `"/v1/items/:id"`}, {"status", `200`},
	}
	for i := 0; i+1 < len(extra); i += 2 {
		replaced := false
		for j := range fields {
			if fields[j][0] == extra[i] {
				fields[j][1], replaced = extra[i+1], true
			}
		}
		if !replaced {
			fields = append(fields, [2]string{extra[i], extra[i+1]})
		}
	}
	var parts []string
	for _, f := range fields {
		if f[1] != "" {
			parts = append(parts, `"`+f[0]+`":`+f[1])
		}
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func lines(ls ...string) string { return strings.Join(ls, "\n") + "\n" }

func TestReadDuplicatesAndConflicts(t *testing.T) {
	t.Run("exact repeat counts once", func(t *testing.T) {
		imp := readString(t, lines(done(), done()), uniqueIDs(testMapping()))
		if imp.Stats.Accepted != 1 || imp.Stats.Duplicates != 1 || !imp.RequestIDsUnique {
			t.Fatalf("stats %+v, unique %v", imp.Stats, imp.RequestIDsUnique)
		}
		if o := imp.Observations[0]; o.IDScope != "" || o.Key() != "api\x00\x00r1" {
			t.Errorf("unique ID scoped as %q", o.IDScope)
		}
	})
	t.Run("same ID with other values is a conflict", func(t *testing.T) {
		imp := readString(t, lines(done(), done("status", "500"), done(), done("id", `"r2"`)), uniqueIDs(testMapping()))
		want := Stats{Lines: 4, Completions: 4, Accepted: 1, Conflicts: 3, Success: 1, RejectedBy: map[string]int{}}
		if !reflect.DeepEqual(imp.Stats, want) {
			t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
		}
		checkBalance(t, imp.Stats)
		if imp.Observations[0].RequestID != "r2" || imp.RequestIDsUnique {
			t.Errorf("kept %+v, unique %v", imp.Observations[0], imp.RequestIDsUnique)
		}
		want2 := []Problem{
			{Line: 1, Field: "request_id", Path: "id", Code: ReasonConflict},
			{Line: 2, Field: "request_id", Path: "id", Code: ReasonConflict},
			{Line: 3, Field: "request_id", Path: "id", Code: ReasonConflict},
		}
		if !reflect.DeepEqual(imp.Problems, want2) {
			t.Errorf("problems %v", imp.Problems)
		}
		at := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
		refs := []ConflictRef{{at, "GET /v1/items/:id"}, {at, "GET /v1/items/:id"}, {at, "GET /v1/items/:id"}}
		if !reflect.DeepEqual(imp.Conflicts, refs) {
			t.Errorf("conflict refs %v", imp.Conflicts)
		}
	})
	t.Run("an excluded copy still conflicts", func(t *testing.T) {
		m := uniqueIDs(testMapping())
		m.AllowedRoutes = []string{"/v1/items/:id"}
		imp := readString(t, lines(
			done(), done("status", "302"),
			done("id", `"r2"`, "status", "302"), done("id", `"r2"`, "status", "302"),
			done("id", `"r3"`), done("id", `"r3"`, "route", `"/v1/other"`),
			done("id", `"r4"`, "method", `"PROPFIND"`), done("id", `"r4"`, "method", `"PROPFIND"`),
		), m)
		want := Stats{Lines: 8, Completions: 8, Conflicts: 4, Duplicates: 2, UnsupportedStatus: 1, UnsupportedMethod: 1,
			RejectedBy: map[string]int{}}
		if !reflect.DeepEqual(imp.Stats, want) {
			t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
		}
		checkBalance(t, imp.Stats)
		ops := map[string]int{}
		for _, c := range imp.Conflicts {
			ops[c.Operation]++
		}
		if !reflect.DeepEqual(ops, map[string]int{"GET /v1/items/:id": 3, "GET /v1/{unknown}": 1}) {
			t.Errorf("conflict refs %v", imp.Conflicts)
		}
	})
	t.Run("two retries with different IDs are two requests", func(t *testing.T) {
		imp := readString(t, lines(done(), done("id", `"r2"`)), testMapping())
		if imp.Stats.Accepted != 2 {
			t.Fatalf("stats %+v", imp.Stats)
		}
	})
	t.Run("an ID that is not confirmed unique joins nothing", func(t *testing.T) {
		env := func(instance, msg string) string {
			return `{"fly":{"app":{"name":"api","instance":"` + instance + `"},"region":"fra"},"timestamp":"2026-12-28T03:41:01Z","message":` + quote(msg) + `}`
		}
		input := lines(
			env("m1", done()), env("m2", done()), env("m1", done()), env("m1", done("status", "404")),
			done("time", `"2026-12-28T05:00:00Z"`), done("id", `"r2"`),
		)
		imp := readString(t, input, testMapping())
		want := Stats{Lines: 6, Completions: 6, Accepted: 6, PossibleOverlaps: 4, Success: 5, ClientError: 1,
			RejectedBy: map[string]int{}}
		if !reflect.DeepEqual(imp.Stats, want) {
			t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
		}
		keys := map[string]bool{}
		for _, o := range imp.Observations {
			if !strings.HasPrefix(o.IDScope, imp.ImportID+":") {
				t.Errorf("IDScope %q", o.IDScope)
			}
			keys[o.Key()] = true
		}
		if len(keys) != 6 || imp.RequestIDsUnique || len(imp.Problems) != 0 {
			t.Errorf("%d keys, unique %v, problems %v", len(keys), imp.RequestIDsUnique, imp.Problems)
		}
	})
	t.Run("lines without an ID are kept by position", func(t *testing.T) {
		input := lines(done("id", ""), done("id", ""), done())
		m := uniqueIDs(testMapping())
		imp := readString(t, input, m)
		if imp.Stats.Accepted != 3 || imp.Stats.Duplicates != 0 || imp.RequestIDsUnique {
			t.Fatalf("stats %+v, unique %v", imp.Stats, imp.RequestIDsUnique)
		}
		var scopes []string
		for _, o := range imp.Observations {
			if o.RequestID == "" {
				scopes = append(scopes, o.IDScope)
			}
		}
		want := []string{imp.ImportID + ":1", imp.ImportID + ":2"}
		if !reflect.DeepEqual(scopes, want) {
			t.Errorf("scopes %q, want %q", scopes, want)
		}
		again := readString(t, input, m)
		if !reflect.DeepEqual(again, imp) {
			t.Error("reading the same file again gave another result")
		}
		other := readString(t, input+"\n", m)
		if other.ImportID == imp.ImportID {
			t.Error("a different file has the same import ID")
		}
	})
}

func quote(s string) string { return string(mustJSON(s)) }

// Regression: a stock counter restarts on the same instance and reuses
// req-1 and req-2. Without a unique confirmation all four lines count, and
// two of them are flagged as possible overlaps.
func TestReadRestartReusesRequestIDs(t *testing.T) {
	line := func(id, at, route string) string {
		return `{"fly":{"app":{"name":"api","instance":"m1"},"region":"fra"},"timestamp":"2026-12-28T05:00:00Z","message":` +
			quote(done("id", quote(id), "time", quote(at), "route", quote(route))) + `}`
	}
	input := lines(
		line("req-1", "2026-12-28T03:41:00Z", "/v1/items/:id"),
		line("req-2", "2026-12-28T03:41:01Z", "/v1/items/:id"),
		line("req-1", "2026-12-28T04:10:00Z", "/v1/items/:id/export"),
		line("req-2", "2026-12-28T04:10:01Z", "/v1/items/:id"),
	)
	imp := readString(t, input, testMapping())
	want := Stats{Lines: 4, Completions: 4, Accepted: 4, PossibleOverlaps: 2, Success: 4, RejectedBy: map[string]int{}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
	keys := map[string]bool{}
	for _, o := range imp.Observations {
		if o.Instance != "m1" || !strings.HasPrefix(o.IDScope, imp.ImportID+":") {
			t.Errorf("observation %+v", o)
		}
		keys[o.Key()] = true
	}
	if len(keys) != 4 || imp.RequestIDsUnique || len(imp.Conflicts) != 0 {
		t.Errorf("%d keys, unique %v, conflicts %v", len(keys), imp.RequestIDsUnique, imp.Conflicts)
	}

	// A mapping that wrongly confirms the counter as unique turns the
	// restart into conflicts, which stay visible instead of being counted.
	imp = readString(t, input, uniqueIDs(testMapping()))
	if imp.Stats.Accepted != 0 || imp.Stats.Conflicts != 4 || len(imp.Conflicts) != 4 {
		t.Errorf("unique mapping: stats %+v", imp.Stats)
	}
}

// With unique IDs confirmed, a completion without an ID is not rejected. It
// takes the import-position identity and counts once, even when the same
// line repeats. Import.RequestIDsUnique turns false, because one
// observation cannot name a request.
func TestReadUniqueMappingWithMissingID(t *testing.T) {
	noID := done("id", "", "status", "201")
	imp := readString(t, lines(done(), done("id", `"r2"`), noID, noID, done()), uniqueIDs(testMapping()))
	want := Stats{Lines: 5, Completions: 5, Accepted: 4, Duplicates: 1, Success: 4, RejectedBy: map[string]int{}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
	var scopes []string
	for _, o := range imp.Observations {
		switch {
		case o.RequestID == "":
			scopes = append(scopes, o.IDScope)
		case o.IDScope != "":
			t.Errorf("unique ID %s scoped as %q", o.RequestID, o.IDScope)
		}
	}
	if !reflect.DeepEqual(scopes, []string{imp.ImportID + ":3", imp.ImportID + ":4"}) {
		t.Errorf("scopes %q", scopes)
	}
	if imp.RequestIDsUnique || imp.Presence("request_id") != PresentSome {
		t.Errorf("unique %v, presence %s", imp.RequestIDsUnique, imp.Presence("request_id"))
	}
	if note := NewPreview(imp, uniqueIDs(testMapping())).RequestIDs; note != "not unique: some observations have no request ID" {
		t.Errorf("preview note %q", note)
	}
}

func TestReadStatuses(t *testing.T) {
	var ls []string
	for _, s := range []string{"200", "204", `"201"`, "401", "403", "404", "429", "500", "503", "301", "304", "101", "600", "0", "200.5", `"ok"`, "-1"} {
		ls = append(ls, done("status", s, "id", ""))
	}
	imp := readString(t, lines(ls...), testMapping())
	want := Stats{Lines: 17, Completions: 17, Accepted: 9, Rejected: 3, UnsupportedStatus: 5,
		Success: 3, Denied: 2, ClientError: 2, ServerError: 2, RejectedBy: map[string]int{ReasonInvalidField: 3}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
}

func TestReadRoutes(t *testing.T) {
	m := testMapping()
	m.AllowedRoutes = []string{"/v1/items/:id"}
	imp := readString(t, lines(
		done(),
		done("route", `"/v1/items/:id/history"`),
		done("route", `"/v1/items/42"`),
		done("route", `"/v1/items/:id?x=1"`),
		done("route", `"/v1/items/0f8fad5b-d9cb-469f-a165-70867728950e"`),
		done("route", `"v1/items"`),
		done("route", `7`),
		done("route", ""),
	), m)
	want := Stats{Lines: 8, Completions: 8, Accepted: 1, Rejected: 6, OutsideRoutes: 1, Success: 1,
		RejectedBy: map[string]int{ReasonInvalidField: 5, ReasonMissingField: 1}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
	if imp.Observations[0].Operation != "GET /v1/items/:id" {
		t.Errorf("operation %q", imp.Observations[0].Operation)
	}
}

func TestReadRawURL(t *testing.T) {
	m := testMapping()
	m.Fields.RouteTemplate, m.Fields.RawURL = "", "url"
	m.AllowedRoutes = []string{"/users/:id", "/users/me", "/files/:name/raw", "/"}
	url := func(u string) string { return done("route", "", "id", "", "url", u) }
	imp := readString(t, lines(
		url(`"/users/42?email=a%40b.example"`),
		url(`"/files/report.pdf/raw#top"`),
		url(`"/"`),
		url(`"/users/me"`),
		url(`"/users/"`),
		url(`"/users/42/extra"`),
		url(`"/Users/42"`),
		url(`"https://host.example/users/42"`),
		url(`"/users/a b"`),
		url(`42`),
		url(""),
	), m)
	want := Stats{Lines: 11, Completions: 11, Accepted: 3, Rejected: 4, OutsideRoutes: 3, AmbiguousRoutes: 1, Success: 3,
		RejectedBy: map[string]int{ReasonUnsupportedPath: 3, ReasonMissingField: 1}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
	var ops []string
	for _, o := range imp.Observations {
		ops = append(ops, o.Operation)
	}
	wantOps := []string{"GET /users/:id", "GET /files/:name/raw", "GET /"}
	if !reflect.DeepEqual(ops, wantOps) {
		t.Errorf("operations %q, want %q", ops, wantOps)
	}
	for _, p := range imp.Problems {
		if p.Field != "route" || p.Path != "url" {
			t.Errorf("problem %v", p)
		}
	}
}

func TestReadWrappers(t *testing.T) {
	m := testMapping()
	envelope := func(message string) string {
		return `{"fly":{"app":{"name":"api","instance":"m1"},"region":"fra"},"timestamp":"2026-12-28T03:41:01.5Z","message":` + message + `}`
	}
	tests := []struct {
		name   string
		line   string
		ignore bool
		reason string
		path   string
	}{
		{name: "fly envelope", line: envelope(quote(done()))},
		{name: "loki merged", line: `{"fly":{"app":{"name":"api","instance":"m1"},"region":"fra"},"timestamp":"2026-12-28T03:41:01Z",` + done()[1:]},
		{name: "fly line with plain text", line: envelope(`"listening on port 8080"`), ignore: true},
		{name: "fly line with broken JSON", line: envelope(`"{\"event\":"`), reason: ReasonInvalidJSON, path: "message"},
		{name: "message decoded once only", line: envelope(quote(`{"message":` + quote(done()) + `}`)), ignore: true},
		{name: "raw string is not decoded", line: `{"raw":` + quote(envelope(quote(done()))) + `}`, ignore: true},
		{name: "flat fly keys", line: `{"fly.app.name":"api","message":` + quote(done()) + `}`, reason: ReasonAmbiguousField, path: "fly.app.name"},
		{name: "invalid JSON", line: `{"event":"done",`, reason: ReasonInvalidJSON},
		{name: "trailing data", line: done() + " {}", reason: ReasonInvalidJSON},
		{name: "array", line: `[` + done() + `]`, reason: ReasonNotObject},
		{name: "string", line: `"done"`, reason: ReasonNotObject},
		{name: "repeated key", line: strings.TrimSuffix(done(), "}") + `,"status":500}`, reason: ReasonAmbiguousField},
		{name: "repeated nested key", line: done("res", `{"a":1,"a":2}`), reason: ReasonAmbiguousField},
		{name: "repeated escaped key", line: done("\\u0073tatus", "500"), reason: ReasonAmbiguousField},
		{name: "repeated key in message", line: envelope(quote(done("event", `"done","event":"done"`))), reason: ReasonAmbiguousField, path: "message"},
		{name: "invalid app name", line: `{"fly":{"app":{"name":"no spaces allowed"}},"message":` + quote(done()) + `}`, reason: ReasonInvalidField, path: "fly.app.name"},
		{name: "invalid region", line: `{"fly":{"app":{"name":"api"},"region":"f r a"},"message":` + quote(done()) + `}`, reason: ReasonInvalidField, path: "fly.region"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := readString(t, lines(tt.line), m)
			s := imp.Stats
			switch {
			case tt.ignore:
				if s.Ignored != 1 {
					t.Fatalf("stats %+v, want one ignored line", s)
				}
			case tt.reason != "":
				if s.Rejected != 1 || s.RejectedBy[tt.reason] != 1 {
					t.Fatalf("stats %+v, want one %s", s, tt.reason)
				}
				if tt.path != "" && imp.Problems[0].Path != tt.path {
					t.Errorf("problem %v, want path %s", imp.Problems[0], tt.path)
				}
			default:
				if s.Accepted != 1 {
					t.Fatalf("stats %+v, problems %v", s, imp.Problems)
				}
				o := imp.Observations[0]
				if o.Service != "api" || o.Instance != "m1" || o.Region != "fra" || o.Arrived.IsZero() {
					t.Errorf("envelope fields not read: %+v", o)
				}
			}
		})
	}
	t.Run("flat status keys", func(t *testing.T) {
		m := testMapping()
		m.Fields.Status = "res.statusCode"
		imp := readString(t, lines(
			done("status", "", "res.statusCode", "200"),
			done("status", "", "res", `{"statusCode":200}`, "res.statusCode", "500"),
			done("id", `"r2"`, "status", "", "res", `{"statusCode":200}`),
		), m)
		if imp.Stats.RejectedBy[ReasonAmbiguousField] != 2 || imp.Stats.Accepted != 1 {
			t.Fatalf("stats %+v", imp.Stats)
		}
		for _, p := range imp.Problems {
			if p.Field != "status" || p.Path != "res.statusCode" {
				t.Errorf("problem %v", p)
			}
		}
	})
	t.Run("blank lines, a BOM and CRLF", func(t *testing.T) {
		imp := readString(t, "\xef\xbb\xbf"+done()+"\r\n\r\n   \n"+done("id", `"r2"`), m)
		want := Stats{Lines: 4, Completions: 2, Accepted: 2, Ignored: 2, Success: 2, RejectedBy: map[string]int{}}
		if !reflect.DeepEqual(imp.Stats, want) {
			t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
		}
	})
}

func TestReadOtherApps(t *testing.T) {
	line := func(app, msg string) string {
		return `{"fly":{"app":{"name":"` + app + `","instance":"m1"}},"message":` + quote(msg) + `}`
	}
	input := lines(line("api", done()), line("other-app", done("id", `"r2"`)), line("other-app", `{"msg":"listening"}`), line("api", done("id", `"r3"`)))
	m := testMapping()
	imp := readString(t, input, m)
	if imp.Stats.Accepted != 2 || imp.Stats.OtherApps != 2 {
		t.Fatalf("stats %+v", imp.Stats)
	}
	checkBalance(t, imp.Stats)
	for _, o := range imp.Observations {
		if o.Service != "api" {
			t.Errorf("accepted a line from %q", o.Service)
		}
	}
	m.FlyApp = "other-app"
	imp = readString(t, input, m)
	if imp.Stats.Accepted != 1 || imp.Stats.OtherApps != 2 || imp.Observations[0].Service != "other-app" ||
		imp.Observations[0].Source != "api" {
		t.Fatalf("with fly_app: stats %+v, observations %+v", imp.Stats, imp.Observations)
	}
}

func TestReadMethods(t *testing.T) {
	var ls []string
	for i, method := range []string{"get", "HEAD", "POST", "put", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "BREW"} {
		ls = append(ls, done("method", quote(method), "id", quote("r"+strconv.Itoa(i))))
	}
	imp := readString(t, lines(ls...), testMapping())
	if imp.Stats.Accepted != 9 || imp.Stats.UnsupportedMethod != 2 {
		t.Fatalf("stats %+v", imp.Stats)
	}
	checkBalance(t, imp.Stats)
}

func TestReadRawRouteGuard(t *testing.T) {
	route := func(r string, i int) string { return done("route", quote(r), "id", quote("r"+strconv.Itoa(i))) }
	t.Run("value segments", func(t *testing.T) {
		imp := readString(t, lines(
			route("/u/192.0.2.71", 1), route("/u/2001:db8::1", 2), route("/u/someone@example.com", 3), route("/u/:id", 4),
		), testMapping())
		if imp.Stats.Accepted != 1 || imp.Stats.RejectedBy[ReasonInvalidField] != 3 {
			t.Fatalf("stats %+v", imp.Stats)
		}
	})
	sets := []struct {
		name string
		gen  func(i int) string
		n    int
		raw  bool
	}{
		{"nine slugs with digits in one position", func(i int) string { return "/hotels/h-" + strconv.Itoa(i%9) + "/guests" }, 90, true},
		{"eight slugs with digits in one position", func(i int) string { return "/hotels/h-" + strconv.Itoa(i%8) + "/guests" }, 90, false},
		{"versions and resources", func(i int) string {
			return "/api/v" + strconv.Itoa(1+i%3) + "/" + []string{"users", "orders", "items", "hotels"}[i%4]
		}, 120, false},
		{"mostly single", func(i int) string { return "/r" + strings.Repeat("x", i%60) + "/a" }, 70, true},
		{"too many templates", func(i int) string { return "/r/" + strings.Repeat("x", 1+i/52) + string(rune('a'+i/2%26)) }, 2 * (maxRouteTemplates + 1), true},
	}
	for _, tt := range sets {
		t.Run(tt.name, func(t *testing.T) {
			var ls []string
			for i := range tt.n {
				ls = append(ls, route(tt.gen(i), i))
			}
			m := testMapping()
			imp := readString(t, lines(ls...), m)
			if !tt.raw {
				if imp.Stats.Accepted != tt.n {
					t.Fatalf("stats %+v, problems %v", imp.Stats, imp.Problems)
				}
				return
			}
			want := Stats{Lines: tt.n, Completions: tt.n, Rejected: tt.n, RejectedBy: map[string]int{ReasonRawRoutes: tt.n}}
			if !reflect.DeepEqual(imp.Stats, want) || len(imp.Observations) != 0 {
				t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
			}
			if imp.Problems[0] != (Problem{Field: "route", Path: "route", Code: ReasonRawRoutes}) {
				t.Errorf("problems %v", imp.Problems)
			}
			if !strings.Contains(NewPreview(imp, m).Text(), "Problems        route (route): raw_routes\n") {
				t.Errorf("preview does not name the raw route field:\n%s", NewPreview(imp, m).Text())
			}
			m.AllowedRoutes = []string{"/hotels/:hotelId/guests"}
			if imp := readString(t, lines(ls...), m); imp.Stats.RejectedBy[ReasonRawRoutes] != 0 {
				t.Errorf("allowed routes still tripped the guard: %+v", imp.Stats)
			}
		})
	}
}

func TestReadFields(t *testing.T) {
	m := testMapping()
	t.Run("values", func(t *testing.T) {
		imp := readString(t, lines(done("method", `"get"`, "cred", `"key_1"`, "tenant", "42", "rows", "3", "records", `["g_1","g_2"]`)), m)
		if imp.Stats.Accepted != 1 {
			t.Fatalf("problems %v", imp.Problems)
		}
		o := imp.Observations[0]
		if o.Operation != "GET /v1/items/:id" || o.CredentialRef != "key_1" || o.TenantRef != "42" ||
			o.Rows == nil || *o.Rows != 3 || !reflect.DeepEqual(o.RecordRefs, []string{"g_1", "g_2"}) ||
			o.Source != "api" || o.Service != "api" || o.Environment != "test" {
			t.Errorf("observation %+v", o)
		}
	})
	t.Run("empty and missing optional fields differ", func(t *testing.T) {
		imp := readString(t, lines(done("records", `[]`), done("id", `"r2"`, "records", "null")), m)
		if imp.Observations[0].RecordRefs == nil || len(imp.Observations[0].RecordRefs) != 0 || imp.Observations[1].RecordRefs != nil {
			t.Errorf("record refs %#v and %#v", imp.Observations[0].RecordRefs, imp.Observations[1].RecordRefs)
		}
		if imp.Presence("record_refs") != PresentSome {
			t.Errorf("record refs presence %s", imp.Presence("record_refs"))
		}
	})
	t.Run("an untrusted path is never read", func(t *testing.T) {
		m := testMapping()
		m.TrustedFields = []string{"cred"}
		imp := readString(t, lines(done("tenant", `"not a ref"`)), m)
		if imp.Stats.Accepted != 1 || imp.Observations[0].TenantRef != "" {
			t.Fatalf("stats %+v, observation %+v", imp.Stats, imp.Observations)
		}
	})
	invalid := []struct {
		name, key, value, field, reason string
	}{
		{"method", "method", `"G3T"`, "method", ReasonInvalidField},
		{"missing method", "method", "", "method", ReasonMissingField},
		{"missing time", "time", "", "time", ReasonMissingField},
		{"time without zone", "time", `"2026-12-28T03:41:00"`, "time", ReasonInvalidField},
		{"time before 2000", "time", `"1999-12-31T23:59:59Z"`, "time", ReasonInvalidField},
		{"credential", "cred", `"has space"`, "credential_ref", ReasonInvalidField},
		{"long tenant", "tenant", quote(strings.Repeat("t", 129)), "tenant_ref", ReasonInvalidField},
		{"fractional tenant", "tenant", "4.2", "tenant_ref", ReasonInvalidField},
		{"request ID", "id", `"a/b c"`, "request_id", ReasonInvalidField},
		{"request ID object", "id", `{}`, "request_id", ReasonInvalidField},
		{"rows", "rows", "-1", "rows", ReasonInvalidField},
		{"record ref", "records", `["ok","not ok"]`, "record_refs", ReasonInvalidField},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			imp := readString(t, lines(done(tt.key, tt.value)), m)
			want := []Problem{{Line: 1, Field: tt.field, Path: map[string]string{
				"method": "method", "time": "time", "credential_ref": "cred", "tenant_ref": "tenant",
				"request_id": "id", "rows": "rows", "record_refs": "records"}[tt.field], Code: tt.reason}}
			if imp.Stats.Rejected != 1 || !reflect.DeepEqual(imp.Problems, want) {
				t.Fatalf("stats %+v, problems %v, want %v", imp.Stats, imp.Problems, want)
			}
		})
	}
}

func TestReadTimeUnits(t *testing.T) {
	tests := []struct {
		unit  TimeUnit
		value string
		want  time.Time
	}{
		{TimeUnixMillis, "1798429267412", time.Date(2026, 12, 28, 3, 41, 7, 412e6, time.UTC)},
		{TimeUnixMillis, "1798429267412.5", time.Date(2026, 12, 28, 3, 41, 7, 412500e3, time.UTC)},
		{TimeUnixMillis, `"1798429267412"`, time.Date(2026, 12, 28, 3, 41, 7, 412e6, time.UTC)},
		{TimeUnixSeconds, "1798429267", time.Date(2026, 12, 28, 3, 41, 7, 0, time.UTC)},
		{TimeUnixSeconds, "1798429267.412", time.Date(2026, 12, 28, 3, 41, 7, 412e6, time.UTC)},
		{TimeRFC3339, `"2026-12-28T04:41:07.412+01:00"`, time.Date(2026, 12, 28, 3, 41, 7, 412e6, time.UTC)},
		{TimeUnixMillis, "1798429267", time.Time{}},
		{TimeUnixSeconds, "1798429267412", time.Time{}},
		{TimeUnixMillis, "1.798429267412e12", time.Time{}},
		{TimeUnixMillis, "1e999999999", time.Time{}},
		{TimeUnixMillis, `"2026-12-28T03:41:07Z"`, time.Time{}},
		{TimeRFC3339, "1798429267412", time.Time{}},
	}
	for _, tt := range tests {
		m := testMapping()
		m.TimeUnit = tt.unit
		imp := readString(t, lines(done("time", tt.value)), m)
		if tt.want.IsZero() {
			if imp.Stats.RejectedBy[ReasonInvalidField] != 1 {
				t.Errorf("%s %s: accepted", tt.unit, tt.value)
			}
			continue
		}
		if imp.Stats.Accepted != 1 || !imp.Observations[0].Time.Equal(tt.want) || imp.Observations[0].Time.Location() != time.UTC {
			t.Errorf("%s %s: got %v, problems %v", tt.unit, tt.value, imp.Observations, imp.Problems)
		}
	}
}

func TestReadLongLines(t *testing.T) {
	m := testMapping()
	t.Run("small limit", func(t *testing.T) {
		short := done()
		long := done("pad", quote(strings.Repeat("x", 100)))
		imp, err := Read(context.Background(), strings.NewReader(lines(long, short+"\r", long+"\r", done("id", `"r2"`))), m,
			ReadOptions{MaxLineBytes: len(short)})
		if err != nil {
			t.Fatal(err)
		}
		want := Stats{Lines: 4, Completions: 2, Accepted: 2, Rejected: 2, Success: 2,
			RejectedBy: map[string]int{ReasonLineTooLong: 2}}
		if !reflect.DeepEqual(imp.Stats, want) {
			t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
		}
		if imp.Problems[0] != (Problem{Line: 1, Code: ReasonLineTooLong}) || imp.Problems[1].Line != 3 {
			t.Errorf("problems %v", imp.Problems)
		}
	})
	t.Run("one MiB", func(t *testing.T) {
		base := done("pad", `""`)
		fits := done("pad", quote(strings.Repeat("x", DefaultMaxLineBytes-len(base))))
		over := done("id", `"r2"`, "pad", quote(strings.Repeat("x", DefaultMaxLineBytes-len(base)+1)))
		if len(fits) != DefaultMaxLineBytes {
			t.Fatalf("test line is %d bytes", len(fits))
		}
		imp := readString(t, fits+"\r\n"+over+"\n"+done("id", `"r3"`), m)
		if imp.Stats.Accepted != 2 || imp.Stats.RejectedBy[ReasonLineTooLong] != 1 || imp.Problems[0].Line != 2 {
			t.Fatalf("stats %+v, problems %v", imp.Stats, imp.Problems)
		}
	})
}

func TestReadProblemsCapped(t *testing.T) {
	imp, err := Read(context.Background(), strings.NewReader(lines("x", "y", "z", "[]", done())), testMapping(), ReadOptions{MaxProblems: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(imp.Problems) != 2 || imp.Stats.Rejected != 4 || imp.Stats.RejectedBy[ReasonInvalidJSON] != 3 || imp.Stats.RejectedBy[ReasonNotObject] != 1 {
		t.Fatalf("problems %v, stats %+v", imp.Problems, imp.Stats)
	}
}

func TestReadErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Read(ctx, strings.NewReader(done()), testMapping(), ReadOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled read: %v", err)
	}
	ctx, cancel = context.WithCancel(context.Background())
	mid := cancelOnRead{r: strings.NewReader(lines(done(), done("id", `"r2"`))), cancel: cancel}
	if _, err := Read(ctx, &mid, testMapping(), ReadOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("read canceled during the file: %v", err)
	}
	bad := testMapping()
	bad.Version = 2
	if _, err := Read(context.Background(), strings.NewReader(done()), bad, ReadOptions{}); err == nil {
		t.Error("read with an invalid mapping")
	}
	if _, err := ReadFile(context.Background(), t.TempDir()+"/missing.jsonl", testMapping(), ReadOptions{}); err == nil {
		t.Error("read a missing file")
	}
	src := errReader{}
	if _, err := Read(context.Background(), src, testMapping(), ReadOptions{}); !errors.Is(err, errBroken) {
		t.Errorf("broken reader: %v", err)
	}
}

// cancelOnRead cancels its context on the first read, so the reader sees
// the cancel between lines.
type cancelOnRead struct {
	r      io.Reader
	cancel context.CancelFunc
}

func (c *cancelOnRead) Read(p []byte) (int, error) {
	c.cancel()
	return c.r.Read(p)
}

var errBroken = errors.New("broken")

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errBroken }

// The mixed kit input is about 6 MB. Run with -bench to measure.
func BenchmarkReadMixed(b *testing.B) {
	data := kitOnce()["mixed"]
	m, err := ParseMapping([]byte(kitMappingJSON))
	if err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		if _, err := Read(context.Background(), strings.NewReader(string(data)), m, ReadOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}
