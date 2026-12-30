package replay

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// activityRun is a small run in public frames: the case opens on the live
// view with its page held, the investigator makes a required check and
// follows two sessions that it chose, one of which used a new operation,
// Watchman checks the report and the page goes out, and an operator
// resolves the case.
func activityRun() (moments []moment, start, end time.Time) {
	start = time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	usual, deadline := 12, at(120)
	opened := &Live{Case: &LiveCase{CaseID: "NW-42", State: "investigating", OpenedAt: at(5), Observed: 640, Usual: &usual,
		Window: &Window{Start: start.Add(-time.Hour), End: start.Add(-time.Minute)},
		Page:   LivePage{State: "held", Deadline: &deadline}, Investigation: &Investigation{State: "dispatched"}}}
	required := Call{Tool: "sessions_started", Result: "ok", EvidenceID: "E2", Origin: "first", Initiator: "investigator"}
	chosen := func(id string) Call {
		return Call{Tool: "session_activity", Result: "ok", EvidenceID: id, Origin: "chosen", Initiator: "investigator"}
	}
	unknown := Call{Tool: "compare_activity", Result: "ok", EvidenceID: "E5", Origin: "unknown", Initiator: "not recorded"}
	working := &CaseLive{CaseID: "NW-42", State: "investigating", Page: CasePageState{State: "held"}, Acknowledged: &OperatorStep{At: at(8)},
		Investigation: &Investigation{State: "running", Batches: []Batch{
			{At: at(10), Kind: "turn", Turn: 1, Calls: []Call{required}},
			{At: at(12), Kind: "turn", Turn: 2, Calls: []Call{chosen("E3"), chosen("E4")}},
			{At: at(13), Kind: "checks", Calls: []Call{unknown}},
		}, Sessions: &Sessions{EvidenceID: "E2", Started: 16, Steps: []FollowUp{{Branches: []Branch{
			{Position: 14, SessionRef: "Session 14", Account: "Account 2", EvidenceID: "E3", Text: "used GET /v1/account."},
			{Position: 16, SessionRef: "Session 16", Account: "Account 3", EvidenceID: "E4", New: true,
				Text: "used GET /v1/customers/export (new for the account, 847 distinct records)."},
		}}}}, Topics: []Topic{{ID: "topic-activity", Topic: "Usual activity", Verdict: "Unknown"}}}}
	reported := *working
	reported.State, reported.Page = "needs_human", CasePageState{State: "accepted"}
	inv := *working.Investigation
	inv.State = "reported"
	inv.Topics = []Topic{{ID: "topic-activity", Topic: "Usual activity", Verdict: "Above the usual", Tone: "unexplained"}}
	inv.Handoff = &Handoff{AssessmentLabel: "Possible account takeover", Tone: "unexplained", Checked: "Watchman independently verified the findings."}
	inv.Tree = &Tree{Branches: []TreeBranch{{SessionRef: "Session 16", Account: "Account 3", Position: 16, Review: true, Evidence: []string{"E4"},
		New: []NewOperation{{Operation: "GET /v1/customers/export", Beats: []Beat{{Kind: "first"}, {Kind: "records", Text: "847 distinct records"},
			{Kind: "checked", Text: "Watchman checked"}}}}}}}
	reported.Investigation = &inv
	resolved := reported
	resolved.State, resolved.Resolved = "resolved", &OperatorStep{At: at(58)}
	return []moment{{At: at(6), Live: opened}, {At: at(14), Case: working}, {At: at(20), Case: &reported}, {At: at(60), Case: &resolved}},
		start, at(70)
}

// Activity tells the run in fixed sentences at Watchman's times: the
// traffic, the case, the page, each check with its kind only when the call
// record credits it, the results that change what we know, Watchman's
// check, the notifier's stage, and the end. Repeated reads of one turn
// make one entry.
func TestActivityTellsTheRun(t *testing.T) {
	moments, start, end := activityRun()
	entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42", "Request surge by the Acme Analytics key",
		start, end, "resolved")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s %s %s %s %s", e.At.Format("15:04:05"), e.Source, e.Kind, e.Tone, e.Text))
	}
	want := []string{
		"07:00:00 Booking API  follow 640 successful requests from 06:00 to 06:59 UTC. The usual count is 12.",
		"07:00:05 Watchman  follow Watchman opened NW-42: request surge by the Acme Analytics key.",
		"07:00:06 Sprites  routine The investigator started on a Fly Sprite.",
		"07:00:06 Watchman  follow Watchman held the first page until 07:02:00 UTC, so a late signed receipt can still explain the requests.",
		"07:00:08 Watchman  routine Watchman recorded that an operator acknowledged NW-42.",
		"07:00:14 Investigator required  Listed the sessions that started.",
		"07:00:14 Investigator chosen  Followed 2 sessions.",
		"07:00:14 Investigator   Compared recent activity.",
		"07:00:14 Evidence  routine 16 sessions started in the case window.",
		"07:00:14 Evidence  follow Session 16, on Account 3, used GET /v1/customers/export (new for the account, 847 distinct records).",
		"07:00:20 Evidence  follow Usual activity: above the usual.",
		"07:00:20 Evidence  follow Session to review: Session 16, on Account 3. GET /v1/customers/export was new for its account, " +
			"with 847 distinct records. Watchman checked.",
		"07:00:20 Watchman  follow Assessment: possible account takeover. Watchman independently verified the findings.",
		"07:00:20 Notifier  routine The notifier's provider accepted the page.",
		"07:00:20 Watchman  follow Watchman marked NW-42 for human review.",
		"07:00:58 Watchman  routine Watchman recorded that an operator resolved NW-42.",
		"07:01:10 Demo   An operator resolved the case. The replay ends here.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	links := regexp.MustCompile(`^/cases/NW-42(#[A-Za-z0-9-]+)?$`)
	sources := []string{"Booking API", "Watchman", "Sprites", "Investigator", "Evidence", "Notifier", "Demo"}
	for _, e := range entries {
		if !slices.Contains(sources, e.Source) || e.At.Before(start) || e.At.After(end) {
			t.Errorf("entry %+v has another source or a time outside the run", e)
		}
		for _, l := range e.Links {
			if !links.MatchString(l.URL) || l.Label == "" {
				t.Errorf("entry %q links to %+v", e.Text, l)
			}
		}
	}
	if !slices.ContainsFunc(entries, func(e watchman.DemoEntry) bool {
		return len(e.Links) > 0 && e.Links[0].URL == "/cases/NW-42#E4" && strings.HasPrefix(e.Text, "Session 16")
	}) {
		t.Error("the entry of the new operation does not link to its evidence")
	}
}

// Calls of the fixed rule are Watchman's, and a failed investigation is a
// problem.
func TestActivityOfAFallback(t *testing.T) {
	start := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	c := &CaseLive{CaseID: "NW-42", State: "needs_human", Page: CasePageState{State: "failed"}, Investigation: &Investigation{State: "failed",
		Batches: []Batch{{At: start, Kind: "fallback", Calls: []Call{{Tool: "match_jobs", Result: "ok", Origin: "fallback"},
			{Tool: "match_jobs", Result: "missing", Origin: "fallback"}}}}}}
	entries, err := activityOf([]moment{{At: start.Add(time.Second), Case: c}}, Names{App: "Booking API", Vendor: "Acme"}, "NW-42",
		"Request surge by the Acme key", start, start.Add(time.Minute), "failed")
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, e := range entries {
		texts = append(texts, e.Source+": "+e.Text+" ["+e.Tone+"]")
	}
	for _, want := range []string{
		"Watchman: Watchman's fixed rule ran 2 checks: matched requests to scheduled jobs. []",
		"Watchman: The investigation could not finish. [problem]",
		"Notifier: The page failed. No person got it. [problem]",
	} {
		if !slices.Contains(texts, want) {
			t.Errorf("entries %q lack %q", texts, want)
		}
	}
}

// Activity never tells two cases as one: a frame of another case refuses
// the whole column. A run whose final state shows no finished
// investigation ends with the incomplete entry, never with the finished
// one.
func TestActivityKeepsToOneFinishedCase(t *testing.T) {
	moments, start, end := activityRun()
	names := Names{App: "Booking API", Vendor: "Acme Analytics"}
	other := *moments[1].Case
	other.CaseID = "NW-43"
	mixed := append(slices.Clone(moments), moment{At: end, Case: &other})
	if _, err := activityOf(mixed, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "resolved"); err == nil {
		t.Error("Activity took a frame of another case")
	}
	otherLive := *moments[0].Live
	lc := *otherLive.Case
	lc.CaseID = "NW-41"
	otherLive.Case = &lc
	mixed = append([]moment{{At: start, Live: &otherLive}}, moments...)
	if _, err := activityOf(mixed, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "resolved"); err == nil {
		t.Error("Activity took a live frame of another case")
	}

	entries, err := activityOf(moments, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "")
	if err != nil {
		t.Fatal(err)
	}
	last := entries[len(entries)-1]
	if last.Text != incompleteText || slices.ContainsFunc(entries, func(e watchman.DemoEntry) bool {
		return strings.HasPrefix(e.Text, "Investigation finished")
	}) {
		t.Errorf("last entry = %+v, want the incomplete entry and no finished one", last)
	}
}

// A wait longer than quietAfter plays in quietPlay; the rest plays in its
// own time.
func TestQuietWaitsAreShortened(t *testing.T) {
	start := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	segs, total, short := segments([]time.Time{at(2), at(1), at(2), at(32), at(-5), at(90)}, start, at(40))
	var plays []int64
	for _, s := range segs {
		plays = append(plays, s.PlayMS)
	}
	if !slices.Equal(plays, []int64{1000, 1000, 3000, 8000}) || total != 13000 || !short {
		t.Errorf("segments = %+v, total %d, shortened %v", segs, total, short)
	}
	if segs[0].From != "2026-12-20T07:00:00.000Z" || segs[3].To != "2026-12-20T07:00:40.000Z" {
		t.Errorf("segments do not cover the run: %+v", segs)
	}
}

// The Activity ends with one fixed line for each way a finished run ends.
// A run never says that the investigation finished after it said that the
// investigation could not finish, nor that an operator would decide after
// an operator resolved the case.
func TestActivityClosesWithTheOutcome(t *testing.T) {
	moments, start, end := activityRun()
	names := Names{App: "Booking API", Vendor: "Acme Analytics"}
	for _, ending := range []string{"reported", "needs_human", "resolved", "failed", ""} {
		entries, err := activityOf(moments, names, "NW-42", "Request surge by the Acme Analytics key", start, end, ending)
		if err != nil {
			t.Fatal(err)
		}
		want := closingTexts[ending]
		if ending == "" {
			want = incompleteText
		}
		if last := entries[len(entries)-1]; last.Text != want || last.Source != sourceDemo {
			t.Errorf("%q: last entry = %+v, want %q", ending, last, want)
		}
	}
	resolved := &CaseLive{CaseID: "NW-42", State: "resolved", Investigation: &Investigation{State: "failed"}}
	failed := &CaseLive{CaseID: "NW-42", State: "needs_human", Investigation: &Investigation{State: "failed"}}
	fallback := &CaseLive{CaseID: "NW-42", State: "reported", Investigation: &Investigation{State: "fallback"}}
	for _, tt := range []struct {
		state string
		last  *CaseLive
		want  string
	}{
		{"resolved", resolved, "resolved"},
		{"needs_human", failed, "failed"},
		{"reported", fallback, "reported"},
		{"needs_human", nil, "needs_human"},
	} {
		if got := outcome(tt.state, tt.last); got != tt.want {
			t.Errorf("outcome(%s) = %s, want %s", tt.state, got, tt.want)
		}
	}
	for _, ending := range []string{"resolved", "failed"} {
		if text := closingTexts[ending]; strings.Contains(text, "finished") {
			t.Errorf("the %s line says that the investigation finished: %q", ending, text)
		}
	}
}

// The Activity stays within its budget, which every page of a site
// repeats.
func TestActivityStaysInItsBudget(t *testing.T) {
	moments, start, end := activityRun()
	names := Names{App: "Booking API", Vendor: "Acme Analytics"}
	for name, change := range map[string]func(*budget){
		"entries": func(b *budget) { b.activityEntries = 5 },
		"bytes":   func(b *budget) { b.activityBytes = 200 },
	} {
		t.Run(name, func(t *testing.T) {
			lowerLimits(t, change)
			_, err := activityOf(moments, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "resolved")
			if err == nil || !strings.HasPrefix(err.Error(), "activity: the run tells more than") {
				t.Errorf("activity over its budget = %v", err)
			}
		})
	}
}
