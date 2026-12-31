package cases

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

var askRule = detect.Watch{Source: app, Service: app, Environment: "production", Operation: export, CredentialRef: vendorKey,
	Trigger: requestset.Trigger{Outcome: requestset.Any, Count: 1}}

// askPeriods are the periods of a question asked 20 minutes after a surge in
// the minute runStart.
func askPeriods() []requestset.Period {
	out := []requestset.Period{{Start: runStart, End: runStart.Add(time.Minute)}, {Start: runStart.Add(-time.Hour), End: runStart}}
	for d := 1; d <= 7; d++ {
		end := runStart.Add(time.Minute).AddDate(0, 0, -d)
		out = append(out, requestset.Period{Start: end.Add(-61 * time.Minute), End: end})
	}
	out = append(out, requestset.Period{Start: runStart.Add(time.Minute), End: runStart.Add(21 * time.Minute)})
	for i := range out {
		out[i].Coverage = requestset.Complete
	}
	return out
}

// askTraffic is a key with perMinute requests a minute in every period, and
// a surge from another region. No two requests are alike when distinct.
func askTraffic(perMinute, surge int, distinct bool) []observe.Observation {
	var out []observe.Observation
	add := func(prefix, region string, rows, n int, at time.Time, gap time.Duration) {
		obs := completions(prefix, n, export, vendorKey, 200, at)
		for i := range obs {
			obs[i].Time, obs[i].Region, obs[i].Rows, obs[i].TenantRef = at.Add(time.Duration(i)*gap), region, &rows, fmt.Sprintf("hotel-%d", i%3)
			obs[i].RecordRefs = []string{"rec-0000001"}
			if distinct {
				obs[i].TenantRef = fmt.Sprintf("a-customer-with-a-long-name-%06d", i)
			}
		}
		out = append(out, obs...)
	}
	for p, period := range askPeriods() {
		length := period.End.Sub(period.Start)
		n := perMinute * int(length/time.Minute)
		add(fmt.Sprintf("usual-%d", p), "fra", 20, n, period.Start, length/time.Duration(n))
	}
	add("surge", "sin", 1, surge, runStart.Add(10*time.Second), 40*time.Second/time.Duration(surge))
	return out
}

func newInCopy(t *testing.T, set requestset.Set, region string) string {
	t.Helper()
	c, err := set.Compare(requestset.CompareArgs{GroupBy: requestset.ByRegion, Filter: requestset.Filter{Operation: export, Caller: "C1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range c.Groups {
		if g.Key == region {
			return g.New
		}
	}
	t.Fatalf("the copy holds no request from %s", region)
	return ""
}

func TestQuestionCopySize(t *testing.T) {
	for _, tt := range []struct {
		name             string
		perMinute, surge int
		distinct         bool
		want             string
	}{
		{"alike", 12, 5000, false, requestset.Yes},
		{"all distinct", 12, 5000, true, requestset.Yes},
		{"a busy key", 60, 5000, true, requestset.Unknown},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := openStore(t, demo)
			record(t, s, askTraffic(tt.perMinute, tt.surge, tt.distinct), runStart)
			started := time.Now()
			set, matches, err := s.RequestCopy(ctx, RequestScope{Rule: askRule, Feed: "fictionalco-feed", Question: true}, askPeriods())
			if err != nil {
				t.Fatal(err)
			}
			took := time.Since(started)
			if err := set.Validate(); err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(set)
			if err != nil || len(body) > requestset.MaxQuestionBytes {
				t.Fatalf("the copy has %d bytes, %v", len(body), err)
			}
			t.Logf("%d rows, %d KiB, built in %s", len(set.Rows), len(body)>>10, took.Round(time.Millisecond))
			if matches != tt.surge+tt.perMinute {
				t.Errorf("matches = %d", matches)
			}
			if got := newInCopy(t, set, "sin"); got != tt.want {
				t.Errorf("the region of the surge is new: %s, want %s", got, tt.want)
			}
			if got := newInCopy(t, set, "fra"); got != requestset.No {
				t.Errorf("the usual region is new: %s, want no", got)
			}
			sum, err := set.Summarize(requestset.SummarizeArgs{Period: "P0", GroupBy: requestset.ByRows, Filter: requestset.Filter{Region: "sin"}})
			if err != nil || len(sum.Groups) != 1 || sum.Groups[0].Requests != tt.surge || sum.Groups[0].BusiestMinute != tt.surge || sum.Groups[0].DistinctRecords != nil {
				t.Errorf("the surge = %+v, %v", sum, err)
			}
		})
	}
}

func TestSurgeStart(t *testing.T) {
	surge := func(prefix, region string, rows, n int, at time.Time) []observe.Observation {
		obs := completions(prefix, n, export, vendorKey, 200, at)
		for i := range obs {
			obs[i].Region, obs[i].Rows = region, &rows
		}
		return obs
	}
	for _, tt := range []struct {
		name         string
		usual, early []observe.Observation
		want         time.Time
	}{
		{"a few new requests before the window", surge("u", "fra", 20, 5, runStart.Add(-30*time.Minute)), surge("e", "sin", 1, 2, runStart.Add(-90*time.Second)), runStart.Add(-2 * time.Minute)},
		{"an unusual request of another kind", surge("u", "fra", 20, 5, runStart.Add(-30*time.Minute)), surge("e", "ams", 7, 2, runStart.Add(-90*time.Second)), runStart},
		{"requests of the usual kind", surge("u", "sin", 1, 5, runStart.Add(-30*time.Minute)), surge("e", "sin", 1, 2, runStart.Add(-90*time.Second)), runStart},
		{"no history", nil, surge("e", "sin", 1, 2, runStart.Add(-90*time.Second)), runStart},
	} {
		s := openStore(t, demo)
		record(t, s, append(append(surge("s", "sin", 1, 500, runStart), tt.usual...), tt.early...), runStart)
		got, err := s.SurgeStart(ctx, "fictionalco-feed", askRule, runStart, runStart.Add(time.Minute))
		if err != nil || !got.Equal(tt.want) {
			t.Errorf("%s: start = %s, %v; want %s", tt.name, got, err, tt.want)
		}
	}
}

func TestSurgeRequests(t *testing.T) {
	s := openStore(t, demo)
	record(t, s, completions("few", 2, guests, vendorKey, 200, runStart), runStart)
	record(t, s, completions("many", 9, export, vendorKey, 200, runStart), runStart)
	sig := func(edit func(*JobSignal)) JobSignal {
		out := JobSignal{Signal: detect.ReadSurge, WindowStart: runStart,
			Key: detect.CredentialKey{Service: "events-name", Environment: "production", IntegrationRef: "vendor", CredentialRef: vendorKey}}
		edit(&out)
		return out
	}
	baseline := func(feed string) func(*JobSignal) {
		return func(j *JobSignal) {
			j.Signal, j.Key.IntegrationRef, j.Operation, j.Window = detect.BaselineVolumeSurge, feed, guests, 10*time.Minute
		}
	}
	for _, tt := range []struct {
		name string
		sig  JobSignal
		want string
	}{
		{"a read surge", sig(func(*JobSignal) {}), export},
		{"a baseline surge", sig(baseline("fictionalco-feed")), guests},
		{"a baseline surge of another feed", sig(baseline("other")), ""},
		{"another key", sig(func(j *JobSignal) { j.Key.CredentialRef = "int_none" }), ""},
		{"another minute", sig(func(j *JobSignal) { j.WindowStart = runStart.Add(time.Hour) }), ""},
	} {
		feed, rule, found, err := s.SurgeRequests(ctx, tt.sig)
		if err != nil || found != (tt.want != "") || rule.Operation != tt.want || found && (feed != "fictionalco-feed" || rule.Service != app || rule.Source != app) {
			t.Errorf("%s: feed %q, rule %+v, %t, %v", tt.name, feed, rule, found, err)
		}
	}
}

func TestQuestionsOfADay(t *testing.T) {
	s := openStore(t, demo)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO incidents (id, service, environment, integration_ref, credential_ref, signal, severity, state,
		first_seen, last_seen, opened_at, updated_at) VALUES (42, 'a', 'b', 'c', 'd', 'integration_read_surge', 'critical', 'needs_human', '', '', '', '')`); err != nil {
		t.Fatal(err)
	}
	for i, reply := range []string{"", "a fixed reply", ""} {
		for range 2 {
			if err := s.AddQuestion(ctx, 42, fmt.Sprintf("1767195133.00000%d", i), "Which region?", reply, runStart); err != nil {
				t.Fatal(err)
			}
		}
	}
	for since, want := range map[time.Time]int{runStart: 2, runStart.Add(time.Second): 0} {
		if n, err := s.CountedQuestions(ctx, since); err != nil || n != want {
			t.Errorf("counted since %s = %d, %v; want %d", since, n, err, want)
		}
	}
	q, found, err := s.DueQuestion(ctx, runStart)
	if err != nil || !found || q.State != QuestionAsked {
		t.Fatalf("due = %+v, %t, %v", q, found, err)
	}
	// Only the first reply counts.
	for _, reply := range []string{"first", "second"} {
		if err := s.AnswerQuestion(ctx, q, reply, true, runStart); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil || len(rec.Questions) != 3 || rec.Questions[0].Answer != "first" {
		t.Errorf("questions = %+v, %v", rec.Questions, err)
	}
}
