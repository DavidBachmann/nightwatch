package replay

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// fixtureLive is a live view whose every field holds a value, as the
// marker tests fill it.
func fixtureLive(t *testing.T) watchman.LiveView {
	t.Helper()
	var v watchman.LiveView
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	return v
}

// The sign-in story reaches the public frame: the marks with replay-local
// names, the follow-up with what the session did, and the tree with the
// new operation, its records and Watchman's check. Every text is the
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
	if m.SessionRef != "Session 1" || m.AccountRef != "Account 1" ||
		m.Label != "Session 1: Account 1, 1 earlier session, followed, used an operation new for its account." {
		t.Errorf("mark = %+v", m)
	}
	if s.StartedText != "1 session started" || s.LimitText != "Up to 4 follow-ups" || s.EvidenceID != "E2" {
		t.Errorf("sessions = %+v", s)
	}
	if s.By != "Chosen by the investigator on Fly Sprite" || s.Via != "Its model calls go through a Sprites connector." {
		t.Errorf("by = %q, via = %q, want the fixed words without a model", s.By, s.Via)
	}
	b := s.Steps[0].Branches[0]
	if b.Text != "used GET /v1/account and GET /v1/customers/export (new for the account, 847 distinct records)." ||
		b.Earlier != "1 earlier session" || b.Account != "Account 1" || b.SessionRef != "Session 1" {
		t.Errorf("branch = %+v", b)
	}
	if s.Chosen != "The investigator chose 1 session, on an account with 1 earlier session." {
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
	if got := inv.Sessions.Steps[0].Branches[0].Text; got != "used another operation and another operation (new for the account, 847 distinct records)." {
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
// parse as Watchman's, stop the conversion. The error names the field and
// never the value.
func TestSignInConvertersRefuseOtherForms(t *testing.T) {
	secret := "zqsecretzq"
	for _, tt := range []struct {
		name   string
		change func(*watchman.Investigation)
		field  string
	}{
		{"session ref of a real app", func(i *watchman.Investigation) { i.Sessions.Marks[0].SessionRef = secret + "@example.com" },
			"case.investigation.sessions.marks[0].session_ref"},
		{"account name", func(i *watchman.Investigation) { i.Sessions.Marks[0].AccountRef = "alice " + secret },
			"case.investigation.sessions.marks[0].account_ref"},
		{"count of earlier sessions in words", func(i *watchman.Investigation) { i.Sessions.Steps[0].Branches[0].Earlier = secret },
			"case.investigation.sessions.steps[0].branches[0].earlier"},
		{"free text of a branch", func(i *watchman.Investigation) { i.Sessions.Steps[0].Branches[0].Text = secret + " deleted it" },
			"case.investigation.sessions.steps[0].branches[0].text"},
		{"records with markup", func(i *watchman.Investigation) { i.Tree.Branches[0].New[0].Beats[0].Text = "<b>" + secret + "</b>" },
			"case.investigation.tree.branches[0].new[0].beats[0].text"},
		{"tree account", func(i *watchman.Investigation) { i.Tree.Branches[0].Account = secret },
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
		{"used GET /a, GET /x and GET /b (new for the account, 1,234 distinct records).", "ok",
			"used GET /a, another operation and GET /b (new for the account, 1,234 distinct records)."},
		{"used GET /a (new for the account, 2 rows, distinct count unknown) and O7.", "ok",
			"used GET /a (new for the account, 2 rows, distinct count unknown) and another operation."},
		{"used GET /b (new for the account, no records).", "ok", "used GET /b (new for the account, no records)."},
		{"zq anything zq", "missing", "No session records available."},
		{"zq anything zq", "failed", "Session records: no usable answer."},
	} {
		if got := c.useText("f", tt.in, tt.result); got != tt.want || c.err != nil {
			t.Errorf("useText(%q) = %q, %v, want %q", tt.in, got, c.err, tt.want)
		}
		c.err = nil
	}
	for _, in := range []string{"used .", "used GET /a", "used GET /a and .", "deleted GET /a."} {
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
