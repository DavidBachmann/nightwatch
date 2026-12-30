package detector

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// listedSession is one session of a sessions_started list in a choice
// test. A nil requests or an empty flag leaves the field out of the
// entry, as a list from before the evidence service gave it.
type listedSession struct {
	earlier  int
	requests *int
	flag     string
}

func requestsOf(n int) *int { return &n }

// choiceRows are the rows of a sign-in job that listed the sessions (E2)
// and then followed some of them (E3 on), in that order. A followed
// session with the flag yes used a new operation that returned records.
func choiceRows(listed []listedSession, followed []int) []client.OperatorEvidence {
	var entries []map[string]any
	for i, s := range listed {
		n := i + 1
		e := map[string]any{"session_ref": signInSessionRef(n), "account_ref": fmt.Sprintf("acct-%04d", n-1),
			"started_at": atMinute(70).Add(time.Duration(n) * time.Second), "earlier_sessions": s.earlier}
		if s.requests != nil {
			e["requests_so_far"] = *s.requests
		}
		if s.flag != "" {
			e["new_operation_so_far"] = s.flag
		}
		entries = append(entries, e)
	}
	started := map[string]any{"filter": "all", "sessions": len(listed), "listed": len(listed), "entries": entries}
	rows := []client.OperatorEvidence{row(2, report.ToolSessionsStarted, "ok", "complete", rawJSON(map[string]any{}), started, started)}
	for i, n := range followed {
		s := listed[n-1]
		ops := []map[string]any{{"operation_ref": "O1", "requests": 1, "success": 1, "denied": 0, "invalid": 0, "other": 0, "rows": 0,
			"distinct_records": 0, "new_for_account": "no", "earlier_sessions_using": s.earlier}}
		requests := 1
		if s.flag == report.AnswerYes {
			ops = append(ops, map[string]any{"operation_ref": "O2", "requests": 1, "success": 1, "denied": 0, "invalid": 0, "other": 0,
				"rows": 50, "distinct_records": 50, "new_for_account": "yes", "earlier_sessions_using": 0})
			requests = 2
		}
		strict := map[string]any{"session_ref": signInSessionRef(n), "account_ref": fmt.Sprintf("acct-%04d", n-1), "started_at": atMinute(70),
			"requests": requests, "operations": ops, "earlier_sessions": s.earlier,
			"earlier_operations": []map[string]any{{"operation_ref": "O1", "sessions": s.earlier, "requests": s.earlier}}}
		rows = append(rows, row(3+i, report.ToolSessionActivity, "ok", "complete",
			rawJSON(map[string]any{"args": map[string]any{"session_ref": signInSessionRef(n)}}), strict, strict))
	}
	return rows
}

// choiceOf builds the choice of rows whose follow-up calls the
// investigator chose in one model turn.
func choiceOf(t *testing.T, rows []client.OperatorEvidence) *InvestigationSessions {
	t.Helper()
	b := InvestigationBatch{Kind: "turn", Turn: 2, Heading: "Follow-up", Calls: []InvestigationCall{}}
	for _, r := range rows[1:] {
		b.Calls = append(b.Calls, InvestigationCall{Tool: r.Tool, Result: "ok", EvidenceID: r.EvidenceID, Origin: originChosen, Turn: 2})
	}
	c := signInChoice(&Investigation{Batches: []InvestigationBatch{b}}, rows)
	if c == nil {
		t.Fatal("no choice")
	}
	return c
}

// nw51 is the list of a real sign-in case: 16 sessions, of which only
// session 11 was flagged, with 4 requests. Sessions 6, 7, 10, 13, 14 and
// 16 had 2 requests each, and every other session 1. The investigator
// followed sessions 11, 6, 10 and 16.
func nw51() ([]listedSession, []int) {
	listed := make([]listedSession, 16)
	for i := range listed {
		listed[i] = listedSession{earlier: 100, requests: requestsOf(1), flag: report.AnswerNo}
	}
	for _, n := range []int{6, 7, 10, 13, 14, 16} {
		listed[n-1].requests = requestsOf(2)
	}
	listed[5].earlier, listed[9].earlier, listed[15].earlier = 210, 40, 120
	listed[10] = listedSession{earlier: 2, requests: requestsOf(4), flag: report.AnswerYes}
	return listed, []int{11, 6, 10, 16}
}

// The marks keep what the list said about each session when the
// investigator listed it: its requests so far and whether it had used an
// operation new for its account. The labels, the line below the marks and
// the words on the choice say so in counts, never with a reason.
func TestTheChoiceSaysWhatTheListShowed(t *testing.T) {
	c := choiceOf(t, choiceRows(nw51()))
	for _, tt := range []struct {
		position int
		label    string
	}{
		{11, "Session 11: account acct-0010, 2 earlier sessions, 4 requests when listed, flagged for an operation new for its " +
			"account, followed, used an operation new for its account."},
		{6, "Session 6: account acct-0005, 210 earlier sessions, 2 requests when listed, not flagged, followed."},
		{7, "Session 7: account acct-0006, 100 earlier sessions, 2 requests when listed, not flagged, not followed."},
		{1, "Session 1: account acct-0000, 100 earlier sessions, 1 request when listed, not flagged, not followed."},
	} {
		if got := c.Marks[tt.position-1].Label; got != tt.label {
			t.Errorf("label of mark %d = %q, want %q", tt.position, got, tt.label)
		}
	}
	m := c.Marks[10]
	if m.Requests == nil || *m.Requests != 4 || m.Flagged != report.AnswerYes || !m.Followed || !m.New {
		t.Errorf("mark 11 = %+v", m)
	}
	if want := "When listed: Session 11 was flagged for an operation new for its account. Sessions 6, 7, 10, 11, 13, 14 and 16 " +
		"had more than one request."; c.WhenListed != want {
		t.Errorf("when listed = %q, want %q", c.WhenListed, want)
	}
	if want := "The investigator chose 4 sessions, on accounts with 2 to 210 earlier sessions. It chose the flagged session and " +
		"3 of the 6 other sessions with more than one request. The other 12 listed sessions belong to accounts with 100 earlier " +
		"sessions each."; c.Chosen != want {
		t.Errorf("chosen = %q, want %q", c.Chosen, want)
	}
}

// A list from before the evidence service gave the request counts and
// the flags still makes marks. They show no count and no flag, and no
// text guesses one. A count below zero or an unknown answer counts as
// missing.
func TestAListWithoutCountsOrFlags(t *testing.T) {
	listed, followed := nw51()
	for i := range listed {
		listed[i].requests, listed[i].flag = nil, ""
	}
	c := choiceOf(t, choiceRows(listed, followed))
	if len(c.Marks) != 16 || c.WhenListed != "" {
		t.Fatalf("choice = %d marks, when listed %q", len(c.Marks), c.WhenListed)
	}
	for _, m := range c.Marks {
		if m.Requests != nil || m.Flagged != "" {
			t.Errorf("mark %d = %+v, want no count and no flag", m.Position, m)
		}
	}
	if want := "Session 11: account acct-0010, 2 earlier sessions, followed."; c.Marks[10].Label != want {
		t.Errorf("label = %q, want %q", c.Marks[10].Label, want)
	}
	if want := "The investigator chose 4 sessions, on accounts with 2 to 210 earlier sessions. The other 12 listed sessions belong " +
		"to accounts with 100 earlier sessions each."; c.Chosen != want {
		t.Errorf("chosen = %q, want %q", c.Chosen, want)
	}
	b, err := json.Marshal(c.Marks[0])
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(b, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["requests"]; ok {
		t.Errorf("mark JSON = %s, want no request count", b)
	}
	if _, ok := fields["flagged"]; ok {
		t.Errorf("mark JSON = %s, want no flag", b)
	}

	listed[0].requests, listed[0].flag = requestsOf(-1), "maybe"
	if m := choiceOf(t, choiceRows(listed, followed)).Marks[0]; m.Requests != nil || m.Flagged != "" {
		t.Errorf("mark with a count below zero and an unknown answer = %+v", m)
	}
}

// The line below the marks and the words on the choice name each kind of
// mark that the list holds, and the kinds that the investigator left
// out.
func TestTheChoiceNamesEachKindOfMark(t *testing.T) {
	one, two := requestsOf(1), requestsOf(2)
	for _, tt := range []struct {
		name     string
		listed   []listedSession
		followed []int
		listedAs string
		clue     string
	}{
		{"a flagged session left out",
			[]listedSession{{1, two, "yes"}, {1, two, "no"}, {1, one, "no"}}, []int{2, 3},
			"When listed: Session 1 was flagged for an operation new for its account. Sessions 1 and 2 had more than one request.",
			"It chose the other session with more than one request and 1 other session. It did not choose the flagged session."},
		{"two flagged sessions and an unknown answer",
			[]listedSession{{1, two, "yes"}, {1, one, "yes"}, {1, one, "unknown"}, {1, two, "no"}}, []int{1, 2},
			"When listed: Sessions 1 and 2 were flagged for operations new for their accounts. For Session 3, the list could not " +
				"tell. Sessions 1 and 4 had more than one request.",
			"It chose the 2 flagged sessions. It did not choose the other session with more than one request."},
		{"no flag and no busy session",
			[]listedSession{{1, one, "no"}, {1, one, "no"}}, []int{1},
			"When listed: No session was flagged for an operation new for its account. No session had more than one request.",
			""},
		{"every session busy",
			[]listedSession{{1, two, "no"}, {1, two, "no"}, {1, two, "no"}}, []int{1, 3},
			"When listed: No session was flagged for an operation new for its account. Every listed session had more than one request.",
			"It chose 2 of the 3 sessions with more than one request."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := choiceOf(t, choiceRows(tt.listed, tt.followed))
			if c.WhenListed != tt.listedAs {
				t.Errorf("when listed = %q, want %q", c.WhenListed, tt.listedAs)
			}
			seen := map[string]bool{}
			for _, n := range tt.followed {
				seen[signInSessionRef(n)] = true
			}
			if got := choiceClue(c.Marks, seen, true); got != tt.clue {
				t.Errorf("clue = %q, want %q", got, tt.clue)
			}
		})
	}
}

// A list with the count and the flag of only some marks cannot say what
// the list held as a whole: "no session was flagged" could be false. The
// line and the choice sentence then say nothing.
func TestWhenListedNeedsEveryMark(t *testing.T) {
	one, four := 1, 4
	marks := []SessionMark{
		{Position: 1, SessionRef: "sess-0000000000000001", Requests: &one, Flagged: "no"},
		{Position: 2, SessionRef: "sess-0000000000000002", Requests: &four, Flagged: "yes", Followed: true},
		{Position: 3, SessionRef: "sess-0000000000000003"},
	}
	if got := whenListed(marks); got != "" {
		t.Errorf("partial list: whenListed = %q, want empty", got)
	}
	if got := choiceClue(marks, map[string]bool{"sess-0000000000000002": true}, true); got != "" {
		t.Errorf("partial list: choiceClue = %q, want empty", got)
	}
	marks[2].Requests, marks[2].Flagged = &one, "no"
	if got := whenListed(marks); got == "" {
		t.Error("complete list: whenListed is empty")
	}
}
