package replay

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// activityRun is a small run in public frames: the case opens on the live
// view with its page held, the investigator makes a required check and
// follows two sessions that it chose, one of which used a new operation,
// the detector checks the report and the page goes out, and an operator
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
				Text: "got 847 distinct records from GET /v1/customers/export, an operation its account had never used."},
		}}}}, Topics: []Topic{{ID: "topic-activity", Topic: "Usual activity", Verdict: "Unknown"}}}}
	reported := *working
	reported.State, reported.Page = "needs_human", CasePageState{State: "accepted"}
	inv := *working.Investigation
	inv.State = "reported"
	inv.Topics = []Topic{{ID: "topic-activity", Topic: "Usual activity", Verdict: "Above the usual", Tone: "unexplained"}}
	inv.Handoff = &Handoff{AssessmentLabel: "Possible account takeover", Tone: "unexplained", Checked: "The detector independently verified the findings."}
	inv.Tree = &Tree{Branches: []TreeBranch{{SessionRef: "Session 16", Account: "Account 3", Position: 16, Review: true, Evidence: []string{"E4"},
		New: []NewOperation{{Operation: "GET /v1/customers/export", Beats: []Beat{{Kind: "first"}, {Kind: "records", Text: "847 distinct records"},
			{Kind: "checked", Text: "The detector checked"}}}}}}}
	reported.Investigation = &inv
	resolved := reported
	resolved.State, resolved.Resolved = "resolved", &OperatorStep{At: at(58)}
	return []moment{{At: at(6), Live: opened}, {At: at(14), Case: working}, {At: at(20), Case: &reported}, {At: at(60), Case: &resolved}},
		start, at(70)
}

// Activity tells the run in fixed sentences at the detector's times, newest
// first: the traffic, the case, the page, each check with its kind only
// when the call record credits it, the results that change what we know,
// the detector's check, the notifier's stage, and the end. Repeated reads of
// one turn make one entry.
func TestActivityTellsTheRun(t *testing.T) {
	moments, start, end := activityRun()
	entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42", "Request surge by the Acme Analytics key",
		start, end, "resolved", nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s %s %s %s %s", e.At.Format("15:04:05"), e.Source, e.Kind, e.Tone, e.Text))
	}
	want := []string{
		"07:00:00 Booking API  follow 640 successful requests from 06:00 to 06:59 UTC. The usual count is 12.",
		"07:00:05 Detector  follow The detector opened NW-42: request surge by the Acme Analytics key.",
		"07:00:06 Sprites  routine The detector woke a Fly Sprite for the investigator.",
		"07:00:06 Detector  follow The detector held the first alert until 07:02:00 UTC, so a late signed receipt can still explain the requests.",
		"07:00:08 Detector  routine The detector recorded that an operator acknowledged NW-42.",
		"07:00:14 Investigator required  Listed the sessions that started.",
		"07:00:14 Investigator chosen  Followed 2 sessions.",
		"07:00:14 Investigator   Compared recent activity.",
		"07:00:14 Evidence  routine 16 sessions started in the case window.",
		"07:00:14 Evidence  follow Session 16, on Account 3, got 847 distinct records from GET /v1/customers/export, an operation its " +
			"account had never used.",
		"07:00:20 Evidence  follow Usual activity: above the usual.",
		"07:00:20 Evidence  follow Session to review: Session 16, on Account 3. It got 847 distinct records from " +
			"GET /v1/customers/export, an operation its account had never used. The detector checked.",
		"07:00:20 Detector  follow Assessment: possible account takeover. The detector independently verified the findings.",
		"07:00:20 Notifier  routine The notifier's provider accepted the alert.",
		"07:00:20 Detector  follow The detector marked NW-42 for human review.",
		"07:00:58 Detector  routine The detector recorded that an operator resolved NW-42.",
		"07:01:10 Nightwatch   An operator resolved the case. The replay ends here.",
	}
	slices.Reverse(want)
	if !slices.Equal(got, want) {
		t.Errorf("entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	links := regexp.MustCompile(`^/cases/NW-42(#[A-Za-z0-9-]+)?$`)
	sources := []string{"Booking API", "Detector", "Sprites", "Investigator", "Evidence", "Notifier", "Nightwatch"}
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
	if !slices.ContainsFunc(entries, func(e detector.DemoEntry) bool {
		return len(e.Links) > 0 && e.Links[0].URL == "/cases/NW-42#E4" && strings.HasPrefix(e.Text, "Session 16")
	}) {
		t.Error("the entry of the new operation does not link to its evidence")
	}
}

// Calls of the fixed rule are the detector's, and a failed investigation is a
// problem.
func TestActivityOfAFallback(t *testing.T) {
	start := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	c := &CaseLive{CaseID: "NW-42", State: "needs_human", Page: CasePageState{State: "failed"}, Investigation: &Investigation{State: "failed",
		Batches: []Batch{{At: start, Kind: "fallback", Calls: []Call{{Tool: "match_jobs", Result: "ok", Origin: "fallback"},
			{Tool: "match_jobs", Result: "missing", Origin: "fallback"}}}}}}
	entries, err := activityOf([]moment{{At: start.Add(time.Second), Case: c}}, Names{App: "Booking API", Vendor: "Acme"}, "NW-42",
		"Request surge by the Acme key", start, start.Add(time.Minute), "failed", nil)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, e := range entries {
		texts = append(texts, e.Source+": "+e.Text+" ["+e.Tone+"]")
	}
	for _, want := range []string{
		"Detector: The detector's fixed rule ran 2 checks: matched requests to scheduled jobs. []",
		"Detector: The investigation could not finish. [problem]",
		"Notifier: The alert failed. No person got it. [problem]",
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
	if _, err := activityOf(mixed, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "resolved", nil); err == nil {
		t.Error("Activity took a frame of another case")
	}
	otherLive := *moments[0].Live
	lc := *otherLive.Case
	lc.CaseID = "NW-41"
	otherLive.Case = &lc
	mixed = append([]moment{{At: start, Live: &otherLive}}, moments...)
	if _, err := activityOf(mixed, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "resolved", nil); err == nil {
		t.Error("Activity took a live frame of another case")
	}

	entries, err := activityOf(moments, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	last := entries[0]
	if last.Text != incompleteText || slices.ContainsFunc(entries, func(e detector.DemoEntry) bool {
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
	segs, total, short := segments([]time.Time{at(2), at(1), at(2), at(32), at(-5), at(90)}, nil, start, at(40), interval{})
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
	for _, ending := range []string{"reported", "needs_human", "resolved", "failed", endContainPending, endContainVerified,
		endContainUnverified, endContainFailed, endContainRefused, ""} {
		entries, err := activityOf(moments, names, "NW-42", "Request surge by the Acme Analytics key", start, end, ending, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := closingTexts[ending]
		if ending == "" {
			want = incompleteText
		}
		if last := entries[0]; last.Text != want || last.Source != sourceNightwatch {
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
	for _, ending := range []string{"resolved", endContainPending, endContainVerified, endContainUnverified} {
		if text := closingTexts[ending]; strings.Contains(text, "would decide") {
			t.Errorf("the %s line says that an operator would decide: %q", ending, text)
		}
	}
}

// containRun is a sign-in case for human review whose report proposes to
// end Session 16. The frames after it show the containment that
// each step makes: approved, accepted by the application, and then the
// given effect.
func containRun(effect ContainmentEffect) (moments []moment, start, end time.Time) {
	start = time.Date(2026, 12, 20, 11, 20, 0, 0, time.UTC)
	at := func(m, s int) time.Time {
		return start.Add(time.Duration(m)*time.Minute + time.Duration(s)*time.Second)
	}
	ptr := func(t time.Time) *time.Time { return &t }
	frame := func(c Containment) *CaseLive {
		return &CaseLive{CaseID: "NW-42", State: "needs_human", Page: CasePageState{State: "accepted"}, Containment: &c}
	}
	proposed := Containment{State: "proposed", Action: "invalidate_session", SessionRef: "Session 16", AccountRef: "Account 6"}
	approved := proposed
	approved.State, approved.ApprovedAt = "approved", ptr(at(4, 56))
	approved.Steps = []ContainmentStep{{Name: "approved", State: "done", At: approved.ApprovedAt}, {Name: "accepted", State: "active"}}
	done := approved
	done.State, done.Result, done.ExecutedAt = "done", "accepted", ptr(at(5, 6))
	done.Effect = ContainmentEffect{State: "pending"}
	done.Steps = []ContainmentStep{{Name: "approved", State: "done", At: approved.ApprovedAt}, {Name: "accepted", State: "done", At: ptr(at(5, 6))},
		{Name: "check", State: "active"}}
	settled := done
	settled.Effect = effect
	settled.Steps = append(slices.Clone(done.Steps[:2]), ContainmentStep{Name: "check", State: "done", At: effect.At})
	return []moment{{At: at(4, 30), Case: frame(proposed)}, {At: at(4, 58), Case: frame(approved)}, {At: at(5, 8), Case: frame(done)},
		{At: at(5, 16), Case: frame(settled)}}, start, at(6, 0)
}

// Activity tells an approved containment from the frames' fixed fields:
// the approval with the action and the replay-local session, the
// application's answer, and the effect that the detector counted, each at its
// own time. The application's acceptance and the detector's count are
// separate entries, and the verified count has the success tone. The
// closing line says what stays true after a verified end of a session,
// and does not say that an operator would decide.
func TestActivityTellsTheContainment(t *testing.T) {
	refusedAt := time.Date(2026, 12, 20, 11, 25, 14, 0, time.UTC)
	moments, start, end := containRun(ContainmentEffect{State: "verified", Refused: 1, OthersOK: 12, At: &refusedAt})
	last := moments[len(moments)-1].Case
	ending := outcome(last.State, last)
	entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42", "Surge of failed sign-ins on Booking API",
		start, end, ending, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, fmt.Sprintf("%s %s %s %s", e.At.Format("15:04:05"), e.Source, e.Tone, e.Text))
	}
	for _, want := range []string{
		"11:24:56 Detector follow An operator approved ending Session 16.",
		"11:25:06 Booking API routine The application accepted the instruction to end Session 16. Acceptance does not prove the effect.",
		"11:25:14 Detector success The detector saw 1 request with Session 16 refused after the application ended it, and none succeeded. " +
			"Requests of other sessions and keys still succeed.",
		"11:26:00 Nightwatch  Session 16 made one request after it ended. The application refused it. The password still works. " +
			"Reset it, then tell the account owner. The case stays open for review.",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("entries lack %q:\n%s", want, strings.Join(got, "\n"))
		}
	}
	if n := slices.IndexFunc(entries, func(e detector.DemoEntry) bool { return strings.HasPrefix(e.Text, "An operator approved") }); n < 0 ||
		len(entries[n].Links) != 1 || entries[n].Links[0].URL != "/cases/NW-42#containment" {
		t.Error("the approval does not link to the containment card")
	}
	for _, e := range entries {
		if strings.Contains(e.Text, "would decide") {
			t.Errorf("entry %q says that an operator would decide after a verified containment", e.Text)
		}
	}
}

// Each end of an approved containment has its own closing line, and the
// effect entry follows the effect state: a pending effect tells nothing
// yet, and an effect that failed is a problem. A refused action is a
// problem of the application, and it gets no effect entry.
func TestActivityClosesAfterAContainment(t *testing.T) {
	at := time.Date(2026, 12, 20, 11, 25, 14, 0, time.UTC)
	names := Names{App: "Booking API", Vendor: "Acme Analytics"}
	for _, tt := range []struct {
		name   string
		effect ContainmentEffect
		change func(*Containment)
		end    string
		entry  string
	}{
		{"pending", ContainmentEffect{State: "pending"}, nil, endContainPending, ""},
		{"unverified", ContainmentEffect{State: "unverified"}, nil, endContainUnverified,
			"Detector follow The detector saw no request with Session 16 after the application ended it, so it cannot verify the effect yet."},
		{"failed", ContainmentEffect{State: "failed", SucceededAfter: 3, At: &at}, nil, endContainFailed,
			"Detector problem The detector saw 3 requests with Session 16 still succeed after the instruction to end the session."},
		{"refused", ContainmentEffect{State: "pending"}, func(c *Containment) {
			c.State, c.Result, c.Steps = "failed", "refused", []ContainmentStep{{Name: "approved", State: "done"}, {Name: "accepted", State: "failed"}}
		}, endContainRefused, "Booking API problem The application refused the instruction to end Session 16. The session is unchanged."},
		{"not approved", ContainmentEffect{State: "pending"}, func(c *Containment) { c.State, c.ApprovedAt, c.Steps = "proposed", nil, nil },
			"needs_human", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			moments, start, end := containRun(tt.effect)
			last := *moments[len(moments)-1].Case
			c := *last.Containment
			if tt.change != nil {
				tt.change(&c)
			}
			last.Containment = &c
			moments[len(moments)-1].Case = &last
			if got := outcome(last.State, &last); got != tt.end {
				t.Fatalf("outcome = %s, want %s", got, tt.end)
			}
			entries, err := activityOf(moments, names, "NW-42", "Surge of failed sign-ins on Booking API", start, end, tt.end, nil)
			if err != nil {
				t.Fatal(err)
			}
			var effects []string
			for _, e := range entries {
				if strings.HasPrefix(e.Text, "The detector saw") || strings.HasPrefix(e.Text, "The application refused") {
					effects = append(effects, e.Source+" "+e.Tone+" "+e.Text)
				}
			}
			if want := []string{tt.entry}; tt.entry == "" && len(effects) != 0 || tt.entry != "" && !slices.Equal(effects, want) {
				t.Errorf("effect entries = %q, want %q", effects, tt.entry)
			}
			if last := entries[0]; last.Text != closingTexts[tt.end] {
				t.Errorf("last entry = %q, want the %s line", last.Text, tt.end)
			}
		})
	}
	moments, _, _ := containRun(ContainmentEffect{State: "verified", Refused: 1})
	resolved := *moments[len(moments)-1].Case
	resolved.State = "resolved"
	if got := outcome("resolved", &resolved); got != "resolved" {
		t.Errorf("outcome of a resolved case after a containment = %s, want resolved", got)
	}
}

// effectRun is containRun with a later frame for each effect after the
// first, 3 seconds apart.
func effectRun(effects ...ContainmentEffect) (moments []moment, start, end time.Time) {
	moments, start, end = containRun(effects[0])
	last := moments[len(moments)-1]
	for i, e := range effects[1:] {
		c := *last.Case
		cont := *c.Containment
		cont.Effect = e
		c.Containment = &cont
		moments = append(moments, moment{At: last.At.Add(time.Duration(i+1) * 3 * time.Second), Case: &c})
	}
	return moments, start, end
}

// Activity follows the count of the effect to the card's last count. A
// verified effect that refuses more requests later gets an entry for each
// new count, and so does a failed effect with more requests that
// succeeded. After a verified end of a session, the closing line counts
// the refused requests in words and says that the password still works.
// No entry says that the attacker came back, or that every session of the
// account failed.
func TestActivityFollowsTheEffectCount(t *testing.T) {
	at, later := time.Date(2026, 12, 20, 11, 25, 14, 0, time.UTC), time.Date(2026, 12, 20, 11, 25, 22, 0, time.UTC)
	verified := func(n int64) ContainmentEffect { return ContainmentEffect{State: "verified", Refused: n, At: &at} }
	failed := func(n int64) ContainmentEffect {
		return ContainmentEffect{State: "failed", Refused: 1, SucceededAfter: n, At: &at}
	}
	const rest = " The password still works. Reset it, then tell the account owner. The case stays open for review."
	for _, tt := range []struct {
		name    string
		effects []ContainmentEffect
		entries []string
		closing string
	}{
		{"no effect yet", []ContainmentEffect{{State: "pending"}}, nil, closingTexts[endContainPending]},
		{"no request", []ContainmentEffect{{State: "unverified"}},
			[]string{"follow The detector saw no request with Session 16 after the application ended it, so it cannot verify the effect yet."},
			closingTexts[endContainUnverified]},
		{"one refusal", []ContainmentEffect{verified(1)},
			[]string{"success The detector saw 1 request with Session 16 refused after the application ended it, and none succeeded."},
			"Session 16 made one request after it ended. The application refused it." + rest},
		{"many at once", []ContainmentEffect{verified(4)},
			[]string{"success The detector saw 4 requests with Session 16 refused after the application ended it, and none succeeded."},
			"Session 16 made four requests after it ended. The application refused all four." + rest},
		{"one after another", []ContainmentEffect{verified(1), verified(1), verified(2), verified(4)}, []string{
			"success The detector saw 1 request with Session 16 refused after the application ended it, and none succeeded.",
			"success Session 16 made another request. The application refused it. 2 requests refused since the session ended.",
			"success Session 16 made 2 more requests. The application refused them. 4 requests refused since the session ended.",
		}, "Session 16 made four requests after it ended. The application refused all four." + rest},
		{"a session that keeps trying", []ContainmentEffect{verified(1), verified(2), verified(3), verified(4), verified(5), verified(6),
			verified(7), verified(9), verified(12)}, []string{
			"success The detector saw 1 request with Session 16 refused after the application ended it, and none succeeded.",
			"success Session 16 made another request. The application refused it. 2 requests refused since the session ended.",
			"success Session 16 made another request. The application refused it. 3 requests refused since the session ended.",
			"success Session 16 made another request. The application refused it. 4 requests refused since the session ended.",
			"success Session 16 made another request. The application refused it. 5 requests refused since the session ended.",
			"success Session 16 made 7 more requests. The application refused them. 12 requests refused since the session ended.",
		}, "Session 16 made 12 requests after it ended. The application refused all 12." + rest},
		{"unverified, then verified", []ContainmentEffect{{State: "unverified"}, {State: "verified", Refused: 2, At: &later}}, []string{
			"follow The detector saw no request with Session 16 after the application ended it, so it cannot verify the effect yet.",
			"success The detector saw 2 requests with Session 16 refused after the application ended it, and none succeeded.",
		}, "Session 16 made two requests after it ended. The application refused both." + rest},
		{"verified, then failed", []ContainmentEffect{verified(1), failed(1), failed(3)}, []string{
			"success The detector saw 1 request with Session 16 refused after the application ended it, and none succeeded.",
			"problem The detector saw 1 request with Session 16 still succeed after the instruction to end the session.",
			"problem Session 16 made 2 more requests, and they succeeded. 3 requests succeeded since the session ended.",
		}, closingTexts[endContainFailed]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			moments, start, end := effectRun(tt.effects...)
			last := moments[len(moments)-1].Case
			entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42",
				"Surge of failed sign-ins on Booking API", start, end, outcome(last.State, last), nil)
			if err != nil {
				t.Fatal(err)
			}
			var effects []string
			for _, e := range slices.Backward(entries) {
				if strings.HasPrefix(e.Text, "The detector saw") || strings.Contains(e.Text, "since the session ended") {
					effects = append(effects, e.Tone+" "+e.Text)
				}
				if strings.Contains(e.Text, "attacker") || strings.Contains(e.Text, "every session") {
					t.Errorf("entry %q says more than the counts show", e.Text)
				}
			}
			if !slices.Equal(effects, tt.entries) {
				t.Errorf("effect entries:\n%s\nwant:\n%s", strings.Join(effects, "\n"), strings.Join(tt.entries, "\n"))
			}
			if entries[0].Text != tt.closing || !entries[0].At.Equal(end) {
				t.Errorf("closing = %s %q, want %q at the end", entries[0].At.Format("15:04:05"), entries[0].Text, tt.closing)
			}
		})
	}
}

// A revoke follows its count too, in the words of a key, and closes with
// the line of its verified end: a password belongs to a session's
// account, not to a key.
func TestActivityFollowsTheCountOfARevoke(t *testing.T) {
	at := time.Date(2026, 12, 20, 11, 25, 14, 0, time.UTC)
	moments, start, end := effectRun(ContainmentEffect{State: "verified", Refused: 1, At: &at},
		ContainmentEffect{State: "verified", Refused: 3, At: &at})
	for i, m := range moments {
		c := *m.Case
		cont := *c.Containment
		cont.Action, cont.SessionRef, cont.AccountRef = "revoke_credential", "", ""
		c.Containment = &cont
		moments[i].Case = &c
	}
	entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42",
		"Request surge by the Acme Analytics key", start, end, endContainVerified, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "2 more requests came with the Acme Analytics key. The application refused them. 3 requests refused since the revoke."
	if !slices.ContainsFunc(entries, func(e detector.DemoEntry) bool { return e.Text == want && e.Tone == detector.ActivitySuccess }) {
		t.Errorf("entries lack %q", want)
	}
	if entries[0].Text != closingTexts[endContainVerified] {
		t.Errorf("closing = %q, want the line of a verified containment", entries[0].Text)
	}
}

// Each email of the case that the email provider answered within the run
// gets an entry at the time of the answer: an accepted one in the
// outbound tone, a failed one as a problem. The first page's own email
// entry replaces the notifier's routine line. An email without
// an answer, or with an answer after the run, gets no entry.
func TestActivityTellsTheEmails(t *testing.T) {
	moments, start, end := activityRun()
	at := func(s int) *time.Time {
		t := start.Add(time.Duration(s) * time.Second)
		return &t
	}
	email := func(kind string, update int, status string, answered *time.Time) Delivery {
		d := Delivery{Kind: kind, UpdateNo: update, Status: status, Holds: []string{}, At: answered}
		d.Label, d.Recipient, d.StatusText = deliveryLabel(kind, update, "critical"), recipientText, deliveryStatusText(d)
		return d
	}
	deliveries := []Delivery{email("page", 1, "accepted", at(18)), email("page", 2, "failed", at(40)), email("page", 3, "pending", nil),
		email("export", 4, "accepted", at(65)), email("page", 5, "accepted", at(80))}
	entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42", "Request surge by the Acme Analytics key",
		start, end, "resolved", deliveries)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range slices.Backward(entries) {
		if e.Source == sourceNotifier {
			got = append(got, fmt.Sprintf("%s %s %s", e.At.Format("15:04:05"), e.Tone, e.Text))
		}
	}
	want := []string{
		"07:00:18 outbound Critical alert emailed to the on-call address. The email provider accepted it.",
		"07:00:40 problem The email of update 2 failed. No person got it.",
		"07:01:05 outbound Case file emailed to the on-call address. The email provider accepted it.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("notifier entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, e := range entries {
		if strings.Contains(e.Text, "delivered") || strings.Contains(e.Text, "@") {
			t.Errorf("entry %q claims arrival or names an address", e.Text)
		}
	}
	if text, tone := deliveryText(email("page", 1, "failed", at(18))); text != "The alert email failed. No person got it." ||
		tone != detector.ActivityProblem {
		t.Errorf("a failed first page = %q, %s", text, tone)
	}
}

// The entry of the checked findings says how long the detector took from
// the case's opening to its check of a verified answer, from the case's
// own times. Without a verified check, it says no time.
func TestActivityTellsTheTimeToCheckedFindings(t *testing.T) {
	for _, tt := range []struct {
		verification, want string
	}{
		{"verified", "Assessment: possible account takeover. The detector independently verified the findings 14 s after detection."},
		{"rejected", "Assessment: possible account takeover. The detector independently verified the findings."},
	} {
		moments, start, end := activityRun()
		checked := start.Add(19 * time.Second)
		moments = append(moments, moment{At: start.Add(21 * time.Second), Live: &Live{Case: &LiveCase{CaseID: "NW-42", State: "needs_human",
			OpenedAt: start.Add(5 * time.Second), Investigator: LiveInvestigator{State: "done", Verification: tt.verification, Since: &checked}}}})
		slices.SortStableFunc(moments, func(a, b moment) int { return a.At.Compare(b.At) })
		entries, err := activityOf(moments, Names{App: "Booking API", Vendor: "Acme Analytics"}, "NW-42", "Request surge by the Acme Analytics key",
			start, end, "resolved", nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(entries, func(e detector.DemoEntry) bool { return e.Text == tt.want }) {
			t.Errorf("%s: entries lack %q", tt.verification, tt.want)
		}
	}
}

func TestEndingWords(t *testing.T) {
	for d, want := range map[time.Duration]string{21834 * time.Millisecond: "22 s", 59600 * time.Millisecond: "1 min",
		65 * time.Second: "1 min 5 s", 3 * time.Minute: "3 min", 0: "0 s"} {
		if got := elapsed(d); got != want {
			t.Errorf("elapsed(%s) = %q, want %q", d, got, want)
		}
	}
	const rest = "The password still works. Reset it, then tell the account owner. The case stays open for review."
	for n, want := range map[int64]string{0: rest, 3: "Session 2 made three requests after it ended. The application refused all three. " + rest,
		12: "Session 2 made 12 requests after it ended. The application refused all 12. " + rest} {
		if got := stillTrue("Session 2", n); got != want {
			t.Errorf("stillTrue(%d) = %q, want %q", n, got, want)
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
			_, err := activityOf(moments, names, "NW-42", "Request surge by the Acme Analytics key", start, end, "resolved", nil)
			if err == nil || !strings.HasPrefix(err.Error(), "activity: the run tells more than") {
				t.Errorf("activity over its budget = %v", err)
			}
		})
	}
}
