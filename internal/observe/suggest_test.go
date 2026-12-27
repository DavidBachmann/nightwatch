package observe

import (
	"reflect"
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

func TestSuggestTemplatesBound(t *testing.T) {
	m := Mapping{Completed: Completion{Field: "msg", Equals: "request completed"}, Fields: Fields{RawURL: "req.url"}}
	var sample [][]byte
	for i := range 30 {
		url := "/r/" + strings.Repeat("a", 1+i)
		for range 1 + i%3 {
			sample = append(sample, []byte(`{"msg":"request completed","req":{"url":"`+url+`"}}`))
		}
	}
	got := SuggestTemplates(sample, m)
	if len(got) != maxSuggestions {
		t.Fatalf("%d suggestions, want %d", len(got), maxSuggestions)
	}
	if got[0] != "/r/aaa" || got[9] != "/r/"+strings.Repeat("a", 30) {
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
