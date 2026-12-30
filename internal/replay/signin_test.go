package replay

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// fixtureLive is a live view whose every field holds a value, as the
// marker tests fill it.
func fixtureLive(t *testing.T) detector.LiveView {
	t.Helper()
	var v detector.LiveView
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	return v
}

// The sign-in story reaches the public frame: the marks with replay-local
// names, the follow-up with what the session did, and the tree with the
// new operation, its records and the detector's check. Every text is the
// replay's own, and the investigator's Sprite and model stay out.
func TestSignInStoryReachesThePublicFrame(t *testing.T) {
	l, err := PublicLive(fixtureLive(t), fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	inv := l.Case.Investigation
	s, tr := inv.Sessions, inv.Tree
	if s == nil || tr == nil {
		t.Fatalf("investigation = %+v, want the sessions and the tree", inv)
	}
	m := s.Marks[0]
	if m.SessionRef != "Session 1" || m.AccountRef != "Account 1" || m.Requests == nil || *m.Requests != 4 || m.Flagged != "yes" ||
		m.Label != "Session 1: Account 1, 1 earlier session, 4 requests when listed, flagged for an operation new for its account, "+
			"followed, used an operation new for its account." {
		t.Errorf("mark = %+v", m)
	}
	if want := "When listed: Session 1 was flagged for an operation new for its account. Session 1 had more than one " +
		"request."; s.WhenListed != want {
		t.Errorf("when listed = %q, want %q", s.WhenListed, want)
	}
	if s.StartedText != "1 session started" || s.LimitText != "Up to 4 follow-ups" || s.EvidenceID != "E2" {
		t.Errorf("sessions = %+v", s)
	}
	if s.By != "Chosen by the investigator on Fly Sprite" || s.Via != "Its model calls go through a Sprites connector." {
		t.Errorf("by = %q, via = %q, want the fixed words without a model", s.By, s.Via)
	}
	b := s.Steps[0].Branches[0]
	if b.Text != "got 847 distinct records from GET /v1/customers/export, an operation its account had never used. It also used "+
		"GET /v1/account." ||
		b.Earlier != "1 earlier session" || b.Account != "Account 1" || b.SessionRef != "Session 1" {
		t.Errorf("branch = %+v", b)
	}
	if s.Chosen != "The investigator chose 1 session, on an account with 1 earlier session. It chose the flagged session." {
		t.Errorf("chosen = %q", s.Chosen)
	}
	tb := tr.Branches[0]
	if tr.Title != "1 session followed" || tb.Account != "Account 1" || tb.SessionRef != "Session 1" ||
		!slices.Equal(tb.Did, []string{"GET /v1/account, as before"}) ||
		tb.New[0].Operation != "GET /v1/customers/export" || tb.New[0].Beats[0] != (Beat{Kind: "records", Text: "847 distinct records"}) {
		t.Errorf("tree = %+v", tr)
	}
	if l.Case.Operation != "POST /auth/login" || l.Operation != "GET /v1/records" {
		t.Errorf("operations = %q and %q, want the allowlisted routes", l.Case.Operation, l.Operation)
	}
	if c := l.Case.Containment; c.SessionRef != "Session 1" || c.AccountRef != "Account 1" {
		t.Errorf("containment = %q on %q, want the local names of the followed session", c.SessionRef, c.AccountRef)
	}
}

// The public marks keep what the list said when the investigator listed
// the sessions of a real case, NW-51: 16 sessions, of which only session
// 11 was flagged, with 4 requests, and sessions 6, 7, 10, 13, 14 and 16
// had 2 requests each. The investigator followed sessions 11, 6, 10 and
// 16. The replay writes the labels, the line below the marks and the
// words on the choice itself, with the replay-local names. A list
// without the counts and the flags gives marks without them.
func TestPublicMarksSayWhatTheListShowed(t *testing.T) {
	nw51 := func(counts bool) detector.LiveView {
		v := fixtureLive(t)
		s := v.Case.Investigation.Sessions
		first := s.Marks[0]
		s.Marks, s.Steps[0].Branches = nil, nil
		earlier := map[int]int{6: 210, 10: 40, 11: 2, 16: 120}
		for n := 1; n <= 16; n++ {
			// The first mark keeps the fixture's session and account, which
			// its tree and containment card name too.
			m := detector.SessionMark{Position: n, SessionRef: fmt.Sprintf("sess-00000000000000%02x", 0xa0+n),
				AccountRef: fmt.Sprintf("acct-01%02d", n), Earlier: 100}
			if n == 1 {
				m.SessionRef, m.AccountRef = first.SessionRef, first.AccountRef
			}
			if e, ok := earlier[n]; ok {
				m.Earlier = e
			}
			if counts {
				requests := 1
				switch n {
				case 6, 7, 10, 13, 14, 16:
					requests = 2
				case 11:
					requests = 4
				}
				m.Requests, m.Flagged = &requests, "no"
				if n == 11 {
					m.Flagged = "yes"
				}
			}
			s.Marks = append(s.Marks, m)
		}
		for i, n := range []int{11, 6, 10, 16} {
			m := &s.Marks[n-1]
			m.Followed, m.New = true, n == 11
			s.Steps[0].Branches = append(s.Steps[0].Branches, detector.FollowUpBranch{Position: n, SessionRef: m.SessionRef,
				Account: m.AccountRef, Earlier: fmt.Sprintf("%d earlier sessions", m.Earlier), Text: "used GET /v1/account.",
				New: m.New, Chosen: true, Result: "ok", EvidenceID: fmt.Sprintf("E%d", 3+i)})
		}
		return v
	}
	l, err := PublicLive(nw51(true), fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	s := l.Case.Investigation.Sessions
	for n, want := range map[int]string{
		11: "Session 11: Account 11, 2 earlier sessions, 4 requests when listed, flagged for an operation new for its account, " +
			"followed, used an operation new for its account.",
		7: "Session 7: Account 7, 100 earlier sessions, 2 requests when listed, not flagged, not followed.",
		1: "Session 1: Account 1, 100 earlier sessions, 1 request when listed, not flagged, not followed.",
	} {
		if got := s.Marks[n-1].Label; got != want {
			t.Errorf("label of mark %d = %q, want %q", n, got, want)
		}
	}
	if want := "When listed: Session 11 was flagged for an operation new for its account. Sessions 6, 7, 10, 11, 13, 14 and 16 " +
		"had more than one request."; s.WhenListed != want {
		t.Errorf("when listed = %q, want %q", s.WhenListed, want)
	}
	if want := "The investigator chose 4 sessions, on accounts with 2 to 210 earlier sessions. It chose the flagged session and " +
		"3 of the 6 other sessions with more than one request. The other 12 listed sessions belong to accounts with 100 earlier " +
		"sessions each."; s.Chosen != want {
		t.Errorf("chosen = %q, want %q", s.Chosen, want)
	}

	l, err = PublicLive(nw51(false), fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	s = l.Case.Investigation.Sessions
	if m := s.Marks[10]; m.Requests != nil || m.Flagged != "" || m.Label != "Session 11: Account 11, 2 earlier sessions, followed, "+
		"used an operation new for its account." {
		t.Errorf("mark without a count or a flag = %+v", m)
	}
	if b := mustJSON(s.Marks[10]); bytes.Contains(b, []byte(`"requests"`)) || bytes.Contains(b, []byte(`"flagged"`)) {
		t.Errorf("mark JSON = %s, want no count and no flag", b)
	}
	if s.WhenListed != "" || strings.Contains(s.Chosen, "flagged") {
		t.Errorf("sessions without counts or flags: when listed %q, chosen %q", s.WhenListed, s.Chosen)
	}
}

// A session or an account reference never reaches a public frame, even in
// the demo app's form: the frames name each by a replay-local name, which
// counts up in the order in which the publisher first meets it. The
// relations stay: one session keeps one name and one account everywhere.
func TestRealReferencesNeverReachAFrame(t *testing.T) {
	v := fixtureLive(t)
	inv := v.Case.Investigation
	second := inv.Sessions.Marks[0]
	second.Position, second.SessionRef, second.AccountRef = 2, "sess-00000000000000aa", "acct-0099"
	inv.Sessions.Marks = append(inv.Sessions.Marks, second)
	l, err := PublicLive(v, fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	b := mustJSON(l)
	for _, real := range []string{"sess-0000000000000010", "acct-0016", "sess-00000000000000aa", "acct-0099", "sess-", "acct-"} {
		if bytes.Contains(b, []byte(real)) {
			t.Errorf("the public frame holds %q", real)
		}
	}
	marks := l.Case.Investigation.Sessions.Marks
	if marks[0].SessionRef != "Session 1" || marks[1].SessionRef != "Session 2" || marks[1].AccountRef != "Account 2" ||
		l.Case.Investigation.Tree.Branches[0].SessionRef != "Session 1" {
		t.Errorf("marks = %+v, tree = %+v", marks, l.Case.Investigation.Tree.Branches)
	}
}

// An operation that the route list leaves out never reaches a frame. The
// sign-in story names it "another operation", and the live view shows the
// app's display name in place of the followed operation.
func TestOperationsOutsideTheRouteListStayPrivate(t *testing.T) {
	routes, err := NewRoutes([]string{"GET /v1/records"})
	if err != nil {
		t.Fatal(err)
	}
	s := fixtureScope
	s.Routes = routes
	l, err := PublicLive(fixtureLive(t), s)
	if err != nil {
		t.Fatal(err)
	}
	inv := l.Case.Investigation
	if got := inv.Sessions.Steps[0].Branches[0].Text; got != "got 847 distinct records from another operation, an operation its "+
		"account had never used. It also used another operation." {
		t.Errorf("branch text = %q", got)
	}
	tb := inv.Tree.Branches[0]
	if !slices.Equal(tb.Did, []string{"another operation, as before"}) || tb.New[0].Operation != "another operation" {
		t.Errorf("tree branch = %+v", tb)
	}
	if l.Case.Operation != "Booking API" || l.Operation != "GET /v1/records" || l.Case.Containment.Operation != "" {
		t.Errorf("operations = %q, %q and %q", l.Case.Operation, l.Operation, l.Case.Containment.Operation)
	}
	l, err = PublicLive(fixtureLive(t), Scope{Names: s.Names, From: s.From, To: s.To})
	if err != nil {
		t.Fatal(err)
	}
	if l.Operation != "Booking API" {
		t.Errorf("live operation = %q without a route list, want the app's display name", l.Operation)
	}
}

// A session or account reference of another form, and words that do not
// parse as the detector's, stop the conversion. The error names the field and
// never the value.
func TestSignInConvertersRefuseOtherForms(t *testing.T) {
	secret := "zqsecretzq"
	for _, tt := range []struct {
		name   string
		change func(*detector.Investigation)
		field  string
	}{
		{"session ref of a real app", func(i *detector.Investigation) { i.Sessions.Marks[0].SessionRef = secret + "@example.com" },
			"case.investigation.sessions.marks[0].session_ref"},
		{"account name", func(i *detector.Investigation) { i.Sessions.Marks[0].AccountRef = "alice " + secret },
			"case.investigation.sessions.marks[0].account_ref"},
		{"flag outside the fixed set", func(i *detector.Investigation) { i.Sessions.Marks[0].Flagged = secret },
			"case.investigation.sessions.marks[0].flagged"},
		{"request count below zero", func(i *detector.Investigation) { n := -1; i.Sessions.Marks[0].Requests = &n },
			"case.investigation.sessions.marks[0].requests"},
		{"count of earlier sessions in words", func(i *detector.Investigation) { i.Sessions.Steps[0].Branches[0].Earlier = secret },
			"case.investigation.sessions.steps[0].branches[0].earlier"},
		{"free text of a branch", func(i *detector.Investigation) { i.Sessions.Steps[0].Branches[0].Text = secret + " deleted it" },
			"case.investigation.sessions.steps[0].branches[0].text"},
		{"records with markup", func(i *detector.Investigation) { i.Tree.Branches[0].New[0].Beats[0].Text = "<b>" + secret + "</b>" },
			"case.investigation.tree.branches[0].new[0].beats[0].text"},
		{"tree account", func(i *detector.Investigation) { i.Tree.Branches[0].Account = secret },
			"case.investigation.tree.branches[0].account"},
	} {
		v := fixtureLive(t)
		tt.change(v.Case.Investigation)
		_, err := PublicLive(v, fixtureScope)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != tt.field {
			t.Errorf("%s: error = %v, want a problem with %s", tt.name, err, tt.field)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error repeats the value: %v", tt.name, err)
		}
	}
}

// The words of a followed session keep their structure and counts, and
// name only the routes of the list.
func TestUseTextRebuildsTheWords(t *testing.T) {
	routes, err := NewRoutes([]string{"GET /a", "GET /b"})
	if err != nil {
		t.Fatal(err)
	}
	c := &conv{s: Scope{Routes: routes}}
	for _, tt := range []struct{ in, result, want string }{
		{"used GET /a.", "ok", "used GET /a."},
		{"made no request.", "ok", "made no request."},
		{"used GET /a and GET /x.", "ok", "used GET /a and another operation."},
		{"got 1,234 distinct records from GET /b, an operation its account had never used. It also used GET /a and GET /x.", "ok",
			"got 1,234 distinct records from GET /b, an operation its account had never used. It also used GET /a and another operation."},
		{"got 2 rows, distinct count unknown from GET /a and no records from O7, operations its account had never used.", "ok",
			"got 2 rows, distinct count unknown from GET /a and no records from another operation, operations its account had never used."},
		{"got no rows from GET /a, an operation its account had never used.", "ok",
			"got no rows from GET /a, an operation its account had never used."},
		// An older capture holds the words that the detector wrote before.
		{"used GET /a, GET /x and GET /b (new for the account, 1,234 distinct records).", "ok",
			"got 1,234 distinct records from GET /b, an operation its account had never used. It also used GET /a and another operation."},
		{"used GET /a (new for the account, 2 rows, distinct count unknown) and O7.", "ok",
			"got 2 rows, distinct count unknown from GET /a, an operation its account had never used. It also used another operation."},
		{"used GET /b (new for the account, no records).", "ok", "got no records from GET /b, an operation its account had never used."},
		{"zq anything zq", "missing", "No session records available."},
		{"zq anything zq", "failed", "Session records: no usable answer."},
	} {
		if got := c.useText("f", tt.in, tt.result); got != tt.want || c.err != nil {
			t.Errorf("useText(%q) = %q, %v, want %q", tt.in, got, c.err, tt.want)
		}
		c.err = nil
	}
	for _, in := range []string{"used .", "used GET /a", "used GET /a and .", "deleted GET /a.", "got GET /a.",
		"got 3 rows from GET /a.", "got 3 rows from , an operation its account had never used.",
		"got 3 rows from GET /a, an operation its account had never used. It also used .",
		"got 3 rows from GET /a, an operation its account had never used. It also used GET /b (new for the account, no rows).",
		"got 3 rows from GET /a, an operation its account had never used. It also used GET /b"} {
		if c.useText("f", in, "ok"); c.err == nil {
			t.Errorf("useText(%q) passed", in)
		}
		c.err = nil
	}
}

// A route list holds only HTTP methods with plain paths.
func TestRouteList(t *testing.T) {
	r, err := ReadRoutes(strings.NewReader("# routes\n\nGET /v1/records\n  POST /auth/login  \nGET /v1/records\n"))
	if err != nil || !slices.Equal(r.Names(), []string{"GET /v1/records", "POST /auth/login"}) {
		t.Fatalf("routes = %q, %v", r.Names(), err)
	}
	for _, bad := range []string{"get /a", "GET a", "GET /a b", "GET /a<script>", "GET  /a", "CONNECT /a"} {
		if _, err := NewRoutes([]string{bad}); err == nil {
			t.Errorf("route %q passed", bad)
		}
	}
}
