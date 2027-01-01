package observe

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func expressProposal(t *testing.T) Mapping {
	t.Helper()
	m, _ := Propose(kitSample("express", 300, 3))
	if m.Fields.RawURL == "" {
		t.Fatalf("proposal has no raw URL field: %+v", m)
	}
	return m
}

// suggestTemplates runs a Suggester over sample.
func suggestTemplates(sample [][]byte, m Mapping) []string {
	s := NewSuggester(m)
	for _, line := range sample {
		s.Add(line)
	}
	return s.Templates()
}

func TestSuggestTemplatesExpress(t *testing.T) {
	data := strings.TrimSpace(string(kitOnce()["express"]))
	var sample [][]byte
	for _, line := range strings.Split(data, "\n") {
		sample = append(sample, []byte(line))
	}
	m := expressProposal(t)
	got := suggestTemplates(sample, m)
	want := []string{"/api/v1/hotels/:param1/guests", "/api/v1/hotels/:param1/guests/export.csv"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("suggestions %q, want %q", got, want)
	}
	checkPrivate(t, "suggestions", strings.Join(got, "\n"))

	// Approving the suggestions gives the same answer as the kit's mapping.
	// Only the placeholder name differs from the kit's focus route.
	m.Source, m.AllowedRoutes = kitApp, got
	imp := readKit(t, "express", m)
	renamed := make([]Observation, len(imp.Observations))
	for i, o := range imp.Observations {
		o.Operation = strings.Replace(o.Operation, ":param1", ":hotelId", 1)
		renamed[i] = o
	}
	if s := summarize(renamed); s != kitExpected["express"] {
		t.Errorf("kit facts %+v, want %+v", s, kitExpected["express"])
	}
	if imp.Stats.Accepted != 6873 || imp.Stats.OutsideRoutes != 0 || imp.Stats.AmbiguousRoutes != 0 {
		t.Errorf("stats %+v", imp.Stats)
	}
	if !strings.Contains(string(mustJSON(imp.Observations[0])), "/api/v1/hotels/:param1/guests") {
		t.Error("observations do not carry the approved template")
	}
}

func TestSuggestTemplatesValues(t *testing.T) {
	m := Mapping{Completed: Completion{Field: "msg", Equals: "request completed"}, Fields: Fields{RawURL: "req.url"}}
	var sample [][]byte
	for _, url := range []string{
		"/users/42?email=a%40b.example",
		"/users/0f8fad5b-d9cb-469f-a165-70867728950e",
		"/files/deadbeefdeadbeef00/raw#top",
		"/ip/192.0.2.71",
		"/ip/2001:db8::1",
		"/u/someone@example.com",
		"/u/a%40b.example",
		"/u/a+b",
		"/api/v2/orders/ord-123/items",
		"/oauth2/token",
		"/",
		"https://host.example/users/9",
		"/users/a b",
	} {
		sample = append(sample, []byte(`{"msg":"request completed","req":{"url":`+quote(url)+`}}`))
	}
	sample = append(sample,
		[]byte(`{"msg":"request aborted","req":{"url":"/aborted/path"}}`),
		[]byte(`{"msg":"request completed","req":{"url":7}}`),
		[]byte(`not json`))
	got := suggestTemplates(sample, m)
	want := []string{"/u/:param1", "/ip/:param1", "/users/:param1", "/", "/:param1/token",
		"/api/v2/orders/:param1/items", "/files/:param1/raw"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("suggestions %q, want %q", got, want)
	}
	joined := strings.Join(got, " ")
	for _, value := range []string{"42", "0f8f", "dead", "192.0.2", "db8", "@", "%40", "example", "123", "+", "aborted"} {
		if strings.Contains(joined, value) {
			t.Errorf("a suggestion holds %q: %q", value, got)
		}
	}
	if suggestTemplates(sample, Mapping{Completed: m.Completed}) != nil {
		t.Error("suggested templates without a raw URL field")
	}
}

// A first segment never merges, so 30 of them test the bound and order.
func TestSuggestTemplatesBound(t *testing.T) {
	m := Mapping{Completed: Completion{Field: "msg", Equals: "request completed"}, Fields: Fields{RawURL: "req.url"}}
	var sample [][]byte
	for i := range 30 {
		url := "/" + strings.Repeat("a", 1+i)
		for range 1 + i%3 {
			sample = append(sample, []byte(`{"msg":"request completed","req":{"url":"`+url+`"}}`))
		}
	}
	got := suggestTemplates(sample, m)
	if len(got) != maxSuggestions {
		t.Fatalf("%d suggestions, want %d", len(got), maxSuggestions)
	}
	if got[0] != "/aaa" || got[9] != "/"+strings.Repeat("a", 30) {
		t.Errorf("not ordered by count, then text: %q", got[:10])
	}
	for _, template := range got {
		if _, ok := parsePattern(template); !ok {
			t.Errorf("suggestion %q is not a valid allowed route", template)
		}
	}
	m.AllowedRoutes = got
	m.Source, m.Fields.Time, m.Fields.Method, m.Fields.Status, m.TimeUnit, m.Version = "api", "time", "method", "status", TimeUnixMillis, 1
	if err := m.Validate(); err != nil {
		t.Errorf("a mapping with the suggestions does not validate: %v", err)
	}
}

// slugSample writes one completion line for each url, n times.
func slugSample(urls map[string]int) [][]byte {
	var sample [][]byte
	for _, url := range slices.Sorted(maps.Keys(urls)) {
		for range urls[url] {
			sample = append(sample, []byte(`{"msg":"request completed","res":{"statusCode":200},"time":1798429267412,`+
				`"req":{"method":"GET","url":`+quote(url+"?q=1")+`}}`))
		}
	}
	return sample
}

func TestSuggestTemplatesMergesSlugs(t *testing.T) {
	m := Mapping{Completed: Completion{Field: "msg", Equals: "request completed"}, Fields: Fields{RawURL: "req.url"}}
	sample := slugSample(map[string]int{
		// A slug seen with two values merges, and so does the same slug at
		// the end of a path once its collection has a placeholder.
		"/api/v1/customers/acme/guests":   5,
		"/api/v1/customers/globex/guests": 3,
		"/api/v1/customers/acme":          1,
		"/api/v1/customers/globex":        1,
		// A route word stays beside the merged shape.
		"/api/v1/customers/me/guests": 1,
		// A slug seen with one value stays, for the owner to review.
		"/api/v1/partners/initech/orders": 2,
		// Collections after a version, file names and actions after a
		// value are route parts.
		"/api/v1/users":                      4,
		"/api/v1/orders":                     4,
		"/api/v1/hotels/7/guests/export.csv": 2,
		"/api/v1/hotels/9/guests/report.pdf": 1,
		"/api/v1/orders/41/cancel":           1,
		"/api/v1/orders/42/refund":           1,
		"/u/alice":                           1,
		"/u/bob":                             1,
		"/u/carol":                           1,
		"/u/dave":                            1,
		"/u/erin":                            1,
		"/u/frank":                           1,
		"/u/grace":                           1,
		"/u/heidi":                           1,
		"/u/ivan":                            1,
		"/settings/profile":                  1,
		// A shared action after collections under a prefix stays apart.
		"/api/users/search":  1,
		"/api/orders/search": 1,
		"/settings/billing":  1,
	})
	got := suggestTemplates(sample, m)
	want := []string{
		"/u/:param1",
		"/api/v1/customers/:param1/guests",
		"/api/v1/orders",
		"/api/v1/users",
		"/api/v1/customers/:param1",
		"/api/v1/hotels/:param1/guests/export.csv",
		"/api/v1/partners/initech/orders",
		"/api/orders/search",
		"/api/users/search",
		"/api/v1/customers/me/guests",
		"/api/v1/hotels/:param1/guests/report.pdf",
		"/api/v1/orders/:param1/cancel",
		"/api/v1/orders/:param1/refund",
		"/settings/billing",
		"/settings/profile",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("suggestions\n got %q\nwant %q", got, want)
	}
	joined := strings.Join(got, " ")
	for _, slug := range []string{"acme", "globex", "alice", "ivan", "?q"} {
		if strings.Contains(joined, slug) {
			t.Errorf("a suggestion holds %q", slug)
		}
	}
}

// With merged templates approved, a path that matches two of them is
// ambiguous and never a success, an aborted response is no completion, and
// the saved mapping holds no slug and no raw URL.
func TestSuggestTemplatesApproved(t *testing.T) {
	sample := slugSample(map[string]int{
		"/api/v1/customers/acme/guests":   3,
		"/api/v1/customers/globex/guests": 2,
		"/api/v1/customers/me/guests":     1,
	})
	sample = append(sample, []byte(`{"msg":"request aborted","res":{"statusCode":200},"time":1798429267412,`+
		`"req":{"method":"GET","url":"/api/v1/customers/acme/guests"}}`))
	m, questions := Propose(sample)
	if m.Fields.RawURL != "req.url" || len(questions) != 1 || questions[0].Kind != QuestionRoutes {
		t.Fatalf("proposal %+v, questions %q", m.Fields, kinds(questions))
	}
	m.Source, m.AllowedRoutes = "api", suggestTemplates(sample, m)
	if !reflect.DeepEqual(m.AllowedRoutes, []string{"/api/v1/customers/:param1/guests", "/api/v1/customers/me/guests"}) {
		t.Fatalf("suggestions %q", m.AllowedRoutes)
	}
	var input strings.Builder
	for _, line := range sample {
		input.Write(line)
		input.WriteByte('\n')
	}
	imp := readString(t, input.String(), m)
	want := Stats{Lines: 7, Completions: 6, Accepted: 5, Ignored: 1, AmbiguousRoutes: 1, Success: 5, RejectedBy: map[string]int{}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
	path := filepath.Join(t.TempDir(), "mapping.json")
	if err := m.Save(path); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"acme", "globex", "?q", "q=1"} {
		if strings.Contains(string(saved)+string(mustJSON(imp)), value) {
			t.Errorf("saved mapping or import holds %q", value)
		}
	}
}

func TestSuggestionsMarkSlugsForReview(t *testing.T) {
	m := Mapping{Completed: Completion{Field: "msg", Equals: "request completed"}, Fields: Fields{RawURL: "req.url"}}
	suggest := func(urls map[string]int) []Suggestion {
		s := NewSuggester(m)
		for _, line := range slugSample(urls) {
			s.Add(line)
		}
		return s.Suggestions()
	}

	t.Run("one customer is marked", func(t *testing.T) {
		got := suggest(map[string]int{"/api/v1/customers/acme/guests": 3})
		want := []Suggestion{{Template: "/api/v1/customers/acme/guests", Review: true, Positions: []int{3}}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("suggestions %+v, want %+v", got, want)
		}
	})
	t.Run("two customers merge with no mark", func(t *testing.T) {
		got := suggest(map[string]int{"/api/v1/customers/acme/guests": 3, "/api/v1/customers/globex/guests": 1})
		want := []Suggestion{{Template: "/api/v1/customers/:param1/guests"}}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("suggestions %+v, want %+v", got, want)
		}
		if out := string(mustJSON(got)); strings.Contains(out, "acme") || strings.Contains(out, "globex") {
			t.Errorf("suggestions hold a slug: %s", out)
		}
	})
	t.Run("route words, file names and placeholders are not marked", func(t *testing.T) {
		got := suggest(map[string]int{
			"/api/v1/users/search":                 2,
			"/api/v1/customers/me/guests":          2,
			"/api/v1/hotels/7/guests/export.csv":   2,
			"/api/v1/orders/41/cancel":             2,
			"/settings/billing":                    2,
			"/api/v1/accounts/acme/users/bob/keys": 1,
		})
		if len(got) != 6 {
			t.Fatalf("%d suggestions: %+v", len(got), got)
		}
		for _, s := range got {
			wantReview := s.Template == "/api/v1/accounts/acme/users/bob/keys"
			if s.Review != wantReview {
				t.Errorf("%s: review %v, want %v", s.Template, s.Review, wantReview)
			}
			if wantReview && !reflect.DeepEqual(s.Positions, []int{3, 5}) {
				t.Errorf("%s: positions %v", s.Template, s.Positions)
			}
		}
	})
	t.Run("the kit's express templates need no review", func(t *testing.T) {
		s := NewSuggester(expressProposal(t))
		for _, line := range strings.Split(strings.TrimSpace(string(kitOnce()["express"])), "\n") {
			s.Add([]byte(line))
		}
		for _, sug := range s.Suggestions() {
			if sug.Review {
				t.Errorf("%s is marked for review", sug.Template)
			}
		}
	})
}

// Twenty routes, each more frequent than the export, fill the suggestions.
// The 47 late export lines then match no approved template, and the reader
// counts them as outside the allowed routes instead of dropping them.
func TestSuggestionsLeaveOutLateExport(t *testing.T) {
	words := []string{"guests", "rooms", "rates", "bookings", "invoices", "reviews", "photos", "amenities",
		"staff", "events", "offers", "policies", "taxes", "fees", "payments", "refunds", "messages",
		"notes", "tags", "groups"}
	line := func(i int, rest string) string {
		url := "/api/v1/hotels/" + kitPrivatePath + pad3(1+i%83) + "/" + rest + "?email=" + kitMarker
		return `{"msg":"request completed","res":{"statusCode":200},"time":1798429267412,` +
			`"req":{"method":"GET","url":` + quote(url) + `}}`
	}
	var sample []string
	for i := range 50 * len(words) {
		sample = append(sample, line(i, words[i%len(words)]))
	}
	for i := range kitExports {
		sample = append(sample, line(i, "guests/export.csv"))
	}
	m := Mapping{
		Version: 1, Source: "api", Completed: Completion{Field: "msg", Equals: "request completed"},
		Fields:        Fields{Time: "time", Method: "req.method", RawURL: "req.url", Status: "res.statusCode"},
		TimeUnit:      TimeUnixMillis,
		TrustedFields: []string{},
	}
	s := NewSuggester(m)
	for _, l := range sample {
		s.Add([]byte(l))
	}
	m.AllowedRoutes = s.Templates()
	if len(m.AllowedRoutes) != maxSuggestions || slices.Contains(m.AllowedRoutes, "/api/v1/hotels/:param1/guests/export.csv") {
		t.Fatalf("suggestions %q", m.AllowedRoutes)
	}
	checkPrivate(t, "suggestions", strings.Join(m.AllowedRoutes, "\n"))
	imp := readString(t, strings.Join(sample, "\n")+"\n", m)
	if imp.Stats.OutsideRoutes != kitExports || imp.Stats.Accepted != 50*len(words) || imp.Stats.AmbiguousRoutes != 0 {
		t.Fatalf("stats %+v", imp.Stats)
	}
	if !strings.Contains(NewPreview(imp, m).Text(), "47 outside the allowed routes") {
		t.Errorf("the preview does not show the 47:\n%s", NewPreview(imp, m).Text())
	}
}

// A mapping error names the list index of a route, never the route, so an
// unapproved literal from the logs cannot reach an error message.
func TestMappingErrorsNameNoRoute(t *testing.T) {
	m := Mapping{
		Version: 1, Source: "api", Completed: Completion{Field: "msg", Equals: "request completed"},
		Fields:   Fields{Time: "time", Method: "req.method", RawURL: "req.url", Status: "res.statusCode"},
		TimeUnit: TimeUnixMillis,
		AllowedRoutes: []string{"/customers/acme?email=" + kitMarker, "/customers/acme/:a.:b",
			"/customers/:id", "/customers/:slug", "/customers/:id"},
	}
	err := m.Validate()
	if err == nil {
		t.Fatal("valid")
	}
	for _, value := range []string{"acme", kitMarker, ":slug", ":id", "customers"} {
		if strings.Contains(err.Error(), value) {
			t.Errorf("error holds %q: %v", value, err)
		}
	}
}

// A declined slug becomes a placeholder, and every placeholder is numbered
// again from the left, so the template matches the same shape of paths.
func TestSuggestionWithPlaceholders(t *testing.T) {
	for _, tc := range []struct {
		sg   Suggestion
		want string
	}{
		{Suggestion{Template: "/api/v1/customers/acme/guests", Review: true, Positions: []int{3}}, "/api/v1/customers/:param1/guests"},
		{Suggestion{Template: "/api/v1/accounts/acme/users/bob/keys", Review: true, Positions: []int{3, 5}},
			"/api/v1/accounts/:param1/users/:param2/keys"},
		{Suggestion{Template: "/api/v1/hotels/:param1/customers/acme", Review: true, Positions: []int{5}},
			"/api/v1/hotels/:param1/customers/:param2"},
		{Suggestion{Template: "/api/v1/items/:param1/export.csv"}, "/api/v1/items/:param1/export.csv"},
	} {
		got := tc.sg.WithPlaceholders()
		if got != tc.want {
			t.Errorf("%s = %s, want %s", tc.sg.Template, got, tc.want)
		}
		if _, ok := parsePattern(got); !ok {
			t.Errorf("%s is not a route template", got)
		}
	}
}

func TestSameRoute(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"/a/:x/b", "/a/:y/b", true},
		{"/a/:x/b", "/a/c/b", false},
		{"/a/:x", "/a/:x/b", false},
		{"/a/:x", "/a/:x?q=1", false},
	} {
		if got := SameRoute(tc.a, tc.b); got != tc.want {
			t.Errorf("SameRoute(%s, %s) = %t, want %t", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestMayHoldValue(t *testing.T) {
	for template, want := range map[string]bool{
		"/": false, "/v1/guests": false, "/v1/guests/:id": false, "/api/v2/users/me": false, "/v1/items/{itemId}/export.csv": false, "/files/*": false,
		"/v1/customers/acme/guests": true, "/v1/report/q3-2026": true, "/v1/acme-042": true, "": true,
	} {
		if got := MayHoldValue(template); got != want {
			t.Errorf("MayHoldValue(%q) = %v", template, got)
		}
	}
}

func TestMayHoldValueNear(t *testing.T) {
	for _, tt := range []struct {
		route, like string
		want        bool
	}{
		{"/v1/guests", "/v1/guest", false},
		{"/v1/items/{id}", "/v1/items/:itemId", false},
		{"/v1/customers/export", "/v1/customers/:id", true},
		{"/v1/customers/acme", "/v1/guests", true},
		{"/v1/acme/orders", "/v1/:tenant/guests", true},
		{"", "/v1/guests", true},
	} {
		if got := MayHoldValueNear(tt.route, tt.like); got != tt.want {
			t.Errorf("MayHoldValueNear(%q, %q) = %t", tt.route, tt.like, got)
		}
	}
}

func TestOnlyRouteWords(t *testing.T) {
	a := NewApprovedRoutes([]string{"/v1/orders/:id", "/v1/orders/:id/items", "/:org/projects"})
	for route, want := range map[string]bool{
		"/v1/orders/export": true, "/v1/orders/export.csv": true, "/health": true, "/v1/orders/search/items": true,
		"/v1/orders/summary": false, "/v1/health": true, "/v1/orders/acme.com": false, "/acme/projects": false, "/v1/orders/:number": false, "/:acme/export": false,
		"/v1/orders/q3-2026": false, "": false,
	} {
		if got := a.OnlyRouteWords(route); got != want {
			t.Errorf("OnlyRouteWords(%q) = %v", route, got)
		}
	}
}
