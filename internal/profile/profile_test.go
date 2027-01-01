package profile

import (
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

var rules = Rules{Window: 10 * time.Minute, Period: day, MaxRows: 20_000, SurgeFloor: 500}

// monday is a Monday at midnight, and now is a week later.
var (
	monday = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
	now    = monday.Add(7*day + 5*time.Minute)
)

func obs(at time.Time, operation, caller string) observe.Observation {
	return observe.Observation{Time: at, Operation: operation, CredentialRef: caller}
}

// steady is a request every five minutes, so no window is empty.
func steady(from time.Time, d time.Duration, caller string) []observe.Observation {
	var out []observe.Observation
	for at := from; !at.After(from.Add(d)); at = at.Add(5 * time.Minute) {
		out = append(out, obs(at, "GET /health", caller))
	}
	return out
}

func TestSummary(t *testing.T) {
	var list []observe.Observation
	for m := range 7*24*60 + 1 {
		at := monday.Add(time.Duration(m) * time.Minute)
		list = append(list, obs(at, "GET /v1/guests", "booking-app"))
		if m%2 == 0 {
			list = append(list, obs(at, "GET /v1/images/:id", "thumbnail-worker"))
		}
		if m%3 == 0 {
			list = append(list, obs(at, "GET /health", ""))
		}
		if at.Hour() == 3 && at.Minute() == 0 {
			list = append(list, obs(at, "GET /v1/export", "nightly-sync"))
		}
	}
	want := `Sees         18,490 requests on 4 operations by 3 callers
             from 2026-11-02 00:00 to 2026-11-09 00:00 UTC
             GET /v1/guests: 10,081 requests by 1 caller
             GET /v1/images/:id: 5,041 requests by 1 caller
             GET /health: 3,361 requests, none with a caller
Catches now  Far more requests than usual, from 500 in 10 minutes.
             A new caller or a new operation on these routes, at each of the next 24 hours.
No caller    Some requests do not name their caller, most of them on GET /health (3,361).
Hours        nightly-sync works only from 03:00 to 04:00 UTC, seen on 7 days.
`
	if got := New(list, rules).Summary(now, true); got != want {
		t.Errorf("summary:\n%s", got)
	}
}

func TestSummaryClaimsOnlyWhatTheRequestsShow(t *testing.T) {
	week := steady(monday, 7*day, "x")
	hourly := func() (list []observe.Observation) {
		for h := range 7*24 + 1 {
			list = append(list, obs(monday.Add(time.Duration(h)*time.Hour), "GET /a", "x"))
		}
		return list
	}()
	var office []observe.Observation
	for d := range 7 {
		office = append(office, steady(monday.Add(time.Duration(d*24+8)*time.Hour), 12*time.Hour, "x")...)
	}
	// Three days, and a hole of 15 minutes in the second night.
	hole := append(steady(monday.Add(4*day), day+2*time.Hour, "x"), steady(monday.Add(5*day+135*time.Minute), 2*day-135*time.Minute, "x")...)
	var busy []observe.Observation
	for _, o := range week {
		for range 20 {
			busy = append(busy, o)
		}
	}
	for name, tt := range map[string]struct {
		list      []observe.Observation
		rules     Rules
		missing   bool
		want, not []string
	}{
		"two days": {list: steady(monday.Add(5*day), 2*day, "x"), want: []string{"Still learns  A new caller or a new operation on these routes. That takes up to 3 days"},
			not: []string{"next 24 hours", "No caller", "Hours  ", "Quiet"}},
		"three whole days": {list: steady(monday.Add(4*day-time.Hour), 3*day+time.Hour, "x"), want: []string{"at each of the next 24 hours"}},
		"a hole":           {list: hole, want: []string{"at 23 of the next 24 hours"}},
		// Every window is followed by a hole that is longer than itself.
		"one request an hour": {list: hourly, not: []string{"next 24 hours", "Quiet"}},
		"no caller":           {list: steady(monday, 7*day, ""), want: []string{"by no named caller", "A new operation on these routes, at each", "No request names its caller"}, not: []string{"new caller"}},
		"office hours": {list: office, want: []string{"at 12 of the next 24 hours", "The same for the other hours", "of 157 hours have no request"},
			not: []string{"works only"}},
		"compared by week": {list: week, rules: Rules{Window: 10 * time.Minute, Period: 7 * day, MaxRows: 20_000, SurgeFloor: 500}, want: []string{"up to 21 days"}, not: []string{"next 24 hours"}},
		"compared every 10 minutes": {list: steady(monday.Add(7*day-5*time.Minute), 5*time.Minute, "x"), rules: Rules{Window: 10 * time.Minute, Period: 10 * time.Minute, MaxRows: 20_000, SurgeFloor: 500},
			want: []string{"up to 30 minutes of"}},
		"not stored": {list: week, missing: true, want: []string{"Still learns  A new caller"}, not: []string{"Catches now", "next 24 hours"}},
		"busy": {list: busy, rules: Rules{Window: 10 * time.Minute, Period: day, MaxRows: 200, SurgeFloor: 500}, want: []string{"A new operation on these routes, at each", "Too busy", "144 windows"},
			not: []string{"A new caller"}},
	} {
		if tt.rules == (Rules{}) {
			tt.rules = rules
		}
		s := New(tt.list, tt.rules).Summary(now, !tt.missing)
		for _, w := range tt.want {
			if !strings.Contains(s, w) {
				t.Errorf("%s lacks %q:\n%s", name, w, s)
			}
		}
		for _, w := range tt.not {
			if strings.Contains(s, w) {
				t.Errorf("%s holds %q:\n%s", name, w, s)
			}
		}
		if n := strings.Count(s, "\n"); n > 12 {
			t.Errorf("%s: %d lines:\n%s", name, n, s)
		}
	}
}

// The hours of a caller are named only when they say something about it.
func TestSummaryNamesTheHoursOfACaller(t *testing.T) {
	for _, tt := range []struct {
		days, from, hours int
		want              string
	}{
		{7, 3, 1, "from 03:00 to 04:00 UTC, seen on 7 days"}, {5, 22, 4, "from 22:00 to 02:00 UTC, seen on 6 days"},
		{3, 18, 6, "from 18:00 to 00:00 UTC, seen on 3 days"}, {2, 3, 1, ""}, {7, 3, 7, ""}, {7, 0, 24, ""},
	} {
		list := steady(monday, 7*day, "app")
		for d := range tt.days {
			for h := range tt.hours {
				list = append(list, obs(monday.Add(time.Duration(d*24+tt.from+h)*time.Hour), "GET /v1/export", "sync"))
			}
		}
		s := New(list, rules).Summary(now, true)
		if tt.want == "" && strings.Contains(s, "works only") || !strings.Contains(s, tt.want) {
			t.Errorf("%+v:\n%s", tt, s)
		}
	}
}

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"GET /v1/guests/:id": "GET /v1/guests/:id", "a\x1b[2Jb\n": `a\x1b[2Jb\n`, "a\u202eb\u200b": `a\u202eb\u200b`,
		"é": "é", "a\xffb": `a\ufffdb`, strings.Repeat("x", 80): strings.Repeat("x", maxName) + "...",
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
	for d, want := range map[time.Duration]string{3 * day: "3 days", 90 * time.Minute: "90 minutes", time.Hour: "1 hour", 36 * time.Hour: "36 hours"} {
		if got := Duration(d); got != want {
			t.Errorf("Duration(%s) = %q, want %q", d, got, want)
		}
	}
}
