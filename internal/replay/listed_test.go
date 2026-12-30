package replay

import (
	"encoding/json"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// A Watchman older than the request counts in the session marks wrote the
// counts only in the sessions_started evidence row. Publish fills the
// marks from that row, so a replay of such a capture shows what the
// investigator saw when it chose. A malformed entry fills nothing, and a
// mark with its own values keeps them.
func TestPublishFillsTheListedClues(t *testing.T) {
	frame := func() *watchman.CaseLive {
		var v watchman.CaseLive
		if err := json.Unmarshal([]byte(`{"case_id": "NW-51",
			"evidence": [{"evidence_id": "E2", "tool": "sessions_started", "status": "ok", "strict": [
				{"key": "entries[0].session_ref", "value": "sess-0000000000000001"},
				{"key": "entries[0].requests_so_far", "value": "1"},
				{"key": "entries[0].new_operation_so_far", "value": "no"},
				{"key": "entries[1].session_ref", "value": "sess-0000000000000002"},
				{"key": "entries[1].requests_so_far", "value": "4"},
				{"key": "entries[1].new_operation_so_far", "value": "yes"},
				{"key": "entries[2].session_ref", "value": "sess-0000000000000003"},
				{"key": "entries[2].requests_so_far", "value": "-2"},
				{"key": "entries[2].new_operation_so_far", "value": "no"},
				{"key": "entries[3].session_ref", "value": "sess-0000000000000004"},
				{"key": "entries[3].requests_so_far", "value": "2"},
				{"key": "entries[3].new_operation_so_far", "value": "maybe"}]}],
			"investigation": {"sessions": {"evidence_id": "E2", "marks": [
				{"position": 1, "session_ref": "sess-0000000000000001", "account_ref": "acct-0001", "earlier_sessions": 202},
				{"position": 2, "session_ref": "sess-0000000000000002", "account_ref": "acct-0010", "earlier_sessions": 2, "followed": true, "new": true},
				{"position": 3, "session_ref": "sess-0000000000000003", "account_ref": "acct-0003", "earlier_sessions": 207},
				{"position": 4, "session_ref": "sess-0000000000000004", "account_ref": "acct-0005", "earlier_sessions": 203},
				{"position": 5, "session_ref": "sess-0000000000000005", "account_ref": "acct-0002", "earlier_sessions": 3, "requests": 7, "flagged": "unknown"}]}}}`), &v); err != nil {
			t.Fatal(err)
		}
		return &v
	}
	f := frame()
	fillListed(f.Investigation, listedSessions([]item{{frame: f}}))
	type want struct {
		requests int
		flagged  string
	}
	for i, w := range []*want{{1, "no"}, {4, "yes"}, nil, nil, {7, "unknown"}} {
		m := f.Investigation.Sessions.Marks[i]
		switch {
		case w == nil && (m.Requests != nil || m.Flagged != ""):
			t.Errorf("mark %d: requests %v, flag %q from a malformed entry; want none", m.Position, m.Requests, m.Flagged)
		case w != nil && (m.Requests == nil || *m.Requests != w.requests || m.Flagged != w.flagged):
			t.Errorf("mark %d: requests %v, flag %q; want %d, %q", m.Position, m.Requests, m.Flagged, w.requests, w.flagged)
		}
	}

	// A case view holds the whole list, and the view wins over the frame's
	// row, which stops after a fixed number of fields.
	var view watchman.CaseView
	if err := json.Unmarshal([]byte(`{"case_id": "NW-51", "evidence": [{"evidence_id": "E2", "tool": "sessions_started",
		"status": "ok", "strict": {"entries": [
			{"session_ref": "sess-0000000000000001", "requests_so_far": 1, "new_operation_so_far": "no"},
			{"session_ref": "sess-0000000000000002", "requests_so_far": 4, "new_operation_so_far": "yes"},
			{"session_ref": "sess-0000000000000003", "requests_so_far": 2, "new_operation_so_far": "no"},
			{"session_ref": "sess-0000000000000004", "requests_so_far": 1, "new_operation_so_far": "unknown"}]}}]}`), &view); err != nil {
		t.Fatal(err)
	}
	full := frame()
	fillListed(full.Investigation, listedSessions([]item{{view: &view}, {frame: frame()}}))
	for i, w := range []want{{1, "no"}, {4, "yes"}, {2, "no"}, {1, "unknown"}, {7, "unknown"}} {
		if m := full.Investigation.Sessions.Marks[i]; m.Requests == nil || *m.Requests != w.requests || m.Flagged != w.flagged {
			t.Errorf("from the view: mark %d: requests %v, flag %q; want %d, %q", m.Position, m.Requests, m.Flagged, w.requests, w.flagged)
		}
	}

	// A list of another evidence ID fills nothing.
	other := frame()
	other.Investigation.Sessions.EvidenceID = "E9"
	fillListed(other.Investigation, listedSessions([]item{{frame: frame()}}))
	if m := other.Investigation.Sessions.Marks[0]; m.Requests != nil || m.Flagged != "" {
		t.Errorf("a mark took the list of another evidence ID: %+v", m)
	}
}

// A row that stops after a fixed number of fields gave counts for the first
// ten of sixteen sessions, and the line then said that no session was
// flagged. Without the count and the flag of every mark, the line and the
// choice sentence say nothing.
func TestWhenListedNeedsEveryMark(t *testing.T) {
	one, two := 1, 4
	marks := []Mark{
		{SessionRef: "Session 1", Requests: &one, Flagged: "no"},
		{SessionRef: "Session 2", Requests: &two, Flagged: "yes", Followed: true},
		{SessionRef: "Session 3"},
	}
	if got := whenListed(marks); got != "" {
		t.Errorf("partial list: whenListed = %q, want empty", got)
	}
	if got := choiceClue(marks, map[string]bool{"Session 2": true}, true); got != "" {
		t.Errorf("partial list: choiceClue = %q, want empty", got)
	}
	marks[2].Requests, marks[2].Flagged = &one, "no"
	if got := whenListed(marks); got == "" {
		t.Error("complete list: whenListed is empty")
	}
}
