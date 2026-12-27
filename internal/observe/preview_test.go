package observe

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPreviewKitApp(t *testing.T) {
	m := kitMapping(t, "app")
	p := NewPreview(readKit(t, "app", m), m)
	want := `fictionalco-api · production                     Import preview

Available       6,875 observations on 8 UTC dates, 2026-12-21 03:41 to 2026-12-28 04:00 UTC
Dates           2026-12-21, 2026-12-22, 2026-12-23, 2026-12-24, 2026-12-25, 2026-12-26, 2026-12-27, 2026-12-28
Operations      2 distinct operations
Recognized      time, method, route template, status, request ID, credential (some), integration (some), tenant (some), environment (from the mapping)
Missing         region, instance, arrival time, rows, record refs
Excluded        headers, bodies and every unmapped field
Lines           6,877 read, 6,876 completions, 6,875 accepted
Outcomes        6,873 success, 2 denied, 0 client error, 0 server error
Not counted     1 duplicate, 1 ignored
Request IDs     unique, as the mapping states
`
	if got := p.Text(); got != want {
		t.Errorf("text\n%s\nwant\n%s", got, want)
	}
}

func TestPreviewJSON(t *testing.T) {
	m := kitMapping(t, "loki")
	m.TrustedFields = []string{"accountKeyId"}
	p := NewPreview(readKit(t, "loki", m), m)
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"source": kitApp, "environment": "production", "dates": 8.0,
		"first": "2026-12-21T03:41:00Z", "last": "2026-12-28T04:00:00Z",
		"recognized": []any{"time", "method", "route", "status", "request_id", "region", "instance", "arrived"},
		"operations": 2.0,
		"observed_dates": []any{"2026-12-21", "2026-12-22", "2026-12-23", "2026-12-24",
			"2026-12-25", "2026-12-26", "2026-12-27", "2026-12-28"},
		"partial":   []any{"credential_ref"},
		"missing":   []any{"rows", "record_refs"},
		"untrusted": []any{"integration_ref", "tenant_ref"},
		"problems":  []any{},
	} {
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("%s = %v, want %v", key, got[key], want)
		}
	}
	stats := got["stats"].(map[string]any)
	if stats["accepted"] != 6875.0 || stats["duplicates"] != 1.0 || stats["success"] != 6873.0 {
		t.Errorf("stats %v", stats)
	}
	if !strings.Contains(p.Text(), "tenant field hotelId, not trusted") {
		t.Errorf("text does not name the untrusted tenant field:\n%s", p.Text())
	}
}

func TestPreviewProblemsAndEmpty(t *testing.T) {
	m := testMapping()
	var ls []string
	for range 7 {
		ls = append(ls, "not json")
	}
	p := NewPreview(readString(t, lines(ls...), m), m)
	text := p.Text()
	for _, want := range []string{
		"Available       no observations\n",
		"Recognized      none\n",
		"Not counted     7 rejected\n",
		"Problems        line 1: invalid_json\n",
		"                line 5: invalid_json\n                and more\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "line 6") {
		t.Errorf("text shows more than five problems:\n%s", text)
	}
}

func TestPreviewSingleDate(t *testing.T) {
	m := kitMapping(t, "single")
	p := NewPreview(readKit(t, "single", m), m)
	if !reflect.DeepEqual(p.ObservedDates, []string{"2026-12-28"}) || p.Dates != 1 {
		t.Errorf("dates %v (%d)", p.ObservedDates, p.Dates)
	}
	if !strings.Contains(p.Text(), "Dates           2026-12-28\n") {
		t.Errorf("text:\n%s", p.Text())
	}
}

func TestCount(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 13754: "13,754", 1234567: "1,234,567"} {
		if got := count(n); got != want {
			t.Errorf("count(%d) = %q, want %q", n, got, want)
		}
	}
}
