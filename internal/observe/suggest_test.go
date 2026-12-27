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

func TestSuggestTemplatesExpress(t *testing.T) {
	data := strings.TrimSpace(string(kitOnce()["express"]))
	var sample [][]byte
	for _, line := range strings.Split(data, "\n") {
		sample = append(sample, []byte(line))
	}
	m := expressProposal(t)
	got := SuggestTemplates(sample, m)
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
	got := SuggestTemplates(sample, m)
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
	if SuggestTemplates(sample, Mapping{Completed: m.Completed}) != nil {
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
	got := SuggestTemplates(sample, m)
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
	got := SuggestTemplates(sample, m)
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

	// Batches give the same result only when one Suggester sees them all.
	s := NewSuggester(m)
	for _, line := range sample {
		s.Add(line)
	}
	if !reflect.DeepEqual(s.Templates(), got) {
		t.Error("a Suggester fed line by line differs from SuggestTemplates")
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
	m.Source, m.AllowedRoutes = "api", SuggestTemplates(sample, m)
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
