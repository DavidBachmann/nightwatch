package replay

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// signInView is a case view of a sign-in report on three sessions, listed
// out of start order: the second started first. The list found that one
// of them had used an operation new for its account, and could not tell
// for another. The investigator followed two of them, and one used an
// operation that the route list leaves out. The fixture fills every other
// field, so the private fields of the report hold markers.
func signInView(t *testing.T) detector.CaseView {
	t.Helper()
	var v detector.CaseView
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	strict := `{"windows": [{"start": "2026-12-30T08:59:00Z", "end": "2026-12-30T09:00:00Z"}], "filter": "all", "sessions": 3,
		"new_operation_sessions": 1, "new_operation_unknown_sessions": 1, "listed": 3, "entries": [
		{"session_ref": "sess-00000000000000b2", "account_ref": "acct-0102", "started_at": "2026-12-30T08:59:40.700Z",
			"earlier_sessions": 2, "requests_so_far": 4, "new_operation_so_far": "yes"},
		{"session_ref": "sess-00000000000000b1", "account_ref": "acct-0101", "started_at": "2026-12-30T08:59:05.250Z",
			"earlier_sessions": 210, "requests_so_far": 1, "new_operation_so_far": "no"},
		{"session_ref": "sess-00000000000000b3", "account_ref": "", "started_at": "2026-12-30T08:59:51.999Z",
			"earlier_sessions": 0, "requests_so_far": 2, "new_operation_so_far": "unknown"}]}`
	v.Evidence = append(v.Evidence, detector.EvidenceView{EvidenceID: "E2", Kind: "tool", Tool: "sessions_started", Status: "ok",
		Coverage: "complete", CollectedAt: fixtureTime, Strict: json.RawMessage(strict)})
	n := func(i int) *int { return &i }
	v.SignIn = &detector.SignInView{SessionsStarted: 3, SessionsEvidence: []string{"E2"}, ReviewSession: "sess-00000000000000b2",
		Review: v.SignIn.Review, Limit: "zq the detector's limit zq", SessionCoverage: "complete", DetectorUnknowns: v.SignIn.DetectorUnknowns,
		Followed: []detector.SignInSessionView{
			{SessionRef: "sess-00000000000000b2", AccountRef: "acct-0102", EarlierSessions: 2, Requests: 5, Evidence: []string{"E3"},
				Operations: []detector.SignInOperationView{
					{OperationRef: "O1", Operation: "GET /v1/account", Requests: 4, DistinctRecords: n(0)},
					{OperationRef: "O2", Operation: "GET /v1/customers/export", Requests: 1, Rows: 120, DistinctRecords: n(120), NewForAccount: true}}},
			{SessionRef: "sess-00000000000000b1", AccountRef: "acct-0101", EarlierSessions: 210, Requests: 3, Evidence: []string{"E4"},
				Operations: []detector.SignInOperationView{{OperationRef: "O3", Operation: "GET /v1/zqprivatezq", Requests: 3, Rows: 9}}},
		}}
	return v
}

// The report's evidence reaches the public case: the session list in
// start order, cut to the second, with replay-local names that count up in
// that order; the followed sessions with their operations; the session to
// review; and the fixed limit. An operation outside the route list shows
// as the fixed word, and the report's private fields never show.
func TestSignInReportReachesThePublicCase(t *testing.T) {
	c, err := PublicCase(signInView(t), fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	s := c.SignIn
	if s == nil || s.List == nil {
		t.Fatalf("sign_in = %+v, want the report and its session list", s)
	}
	var got []string
	for _, e := range s.List.Entries {
		got = append(got, e.SessionRef+" "+e.AccountRef+" "+e.StartedAt.Format(time.RFC3339Nano)+" "+e.NewOperationSoFar)
	}
	want := []string{"Session 1 Account 1 2026-12-30T08:59:05Z no", "Session 2 Account 2 2026-12-30T08:59:40Z yes",
		"Session 3  2026-12-30T08:59:51Z unknown"}
	if !slices.Equal(got, want) {
		t.Errorf("listed = %q, want %q", got, want)
	}
	if l := s.List; l.Filter != "all" || l.Sessions != 3 || l.NewOperationSessions != 1 || l.NewOperationUnknownSessions != 1 ||
		l.Listed != 3 || *l.Entries[1].RequestsSoFar != 4 || l.Entries[0].EarlierSessions != 210 {
		t.Errorf("list = %+v", l)
	}
	if s.ReviewSession != "Session 2" || s.Limit != fixedLimit || !slices.Equal(s.SessionsEvidence, []string{"E2"}) || s.SessionsStarted != 3 {
		t.Errorf("sign_in = %+v", s)
	}
	f := s.Followed
	if len(f) != 2 || f[0].SessionRef != "Session 2" || f[0].AccountRef != "Account 2" || f[0].Requests != 5 ||
		!reflect.DeepEqual(f[0].Operations[1], FollowedOperation{Operation: "GET /v1/customers/export", Requests: 1, Rows: 120,
			DistinctRecords: f[0].Operations[1].DistinctRecords, NewForAccount: true}) || *f[0].Operations[1].DistinctRecords != 120 ||
		f[1].Operations[0].Operation != "another operation" || f[1].Operations[0].DistinctRecords != nil {
		t.Errorf("followed = %+v", f)
	}
	b, _ := json.Marshal(c)
	for _, private := range []string{"zq", "sess-", "acct-", `"O1"`, "operation_ref"} {
		if strings.Contains(string(b), private) {
			t.Errorf("the public case holds %s", private)
		}
	}
}

// fixedLimit is the detector's fixed statement about every sign-in report.
const fixedLimit = "Nightwatch links a session to its requests only through the app's session records. It cannot establish " +
	"that the failed sign-ins and a successful sign-in came from the same actor."

// A session list reaches the public case only from the one sessions_started
// row with status ok that the report cites.
func TestTheSessionListComesFromTheCitedRow(t *testing.T) {
	for name, change := range map[string]func(*detector.CaseView){
		"a row without an answer": func(v *detector.CaseView) { v.Evidence[len(v.Evidence)-1].Status = "missing" },
		"a row of another tool":   func(v *detector.CaseView) { v.Evidence[len(v.Evidence)-1].Tool = "session_activity" },
		"no cited row":            func(v *detector.CaseView) { v.SignIn.SessionsEvidence = []string{"E9"} },
		"two cited rows":          func(v *detector.CaseView) { v.SignIn.SessionsEvidence = []string{"E2", "E9"} },
	} {
		v := signInView(t)
		change(&v)
		c, err := PublicCase(v, fixtureScope)
		if err != nil || c.SignIn == nil || c.SignIn.List != nil {
			t.Errorf("%s: sign_in = %+v, %v; want the report without a list", name, c.SignIn, err)
		}
	}
	v := signInView(t)
	v.SignIn = nil
	if c, err := PublicCase(v, fixtureScope); err != nil || c.SignIn != nil {
		t.Errorf("a case without a sign-in report: sign_in = %+v, %v", c.SignIn, err)
	}
}

// A report or a list whose values do not hold together stops the
// conversion. The error names the field and never the value.
func TestSignInReportConverterRefusals(t *testing.T) {
	strict := func(v *detector.CaseView, edit func(map[string]any)) {
		var m map[string]any
		e := &v.Evidence[len(v.Evidence)-1]
		if err := json.Unmarshal(e.Strict, &m); err != nil {
			t.Fatal(err)
		}
		edit(m)
		e.Strict = mustJSON(m)
	}
	entry := func(m map[string]any, i int) map[string]any { return m["entries"].([]any)[i].(map[string]any) }
	list := "evidence[1].strict"
	for _, tt := range []struct {
		name   string
		change func(*detector.CaseView)
		field  string
	}{
		{"a count of new operations that the list contradicts", func(v *detector.CaseView) {
			strict(v, func(m map[string]any) { m["new_operation_sessions"] = 2 })
		}, list + ".new_operation_sessions"},
		{"an answer that the counts contradict", func(v *detector.CaseView) {
			strict(v, func(m map[string]any) { entry(m, 1)["new_operation_so_far"] = "yes" })
		}, list + ".new_operation_sessions"},
		{"a listed count of another length", func(v *detector.CaseView) { strict(v, func(m map[string]any) { m["listed"] = 4 }) },
			list + ".listed"},
		{"a session listed twice", func(v *detector.CaseView) {
			strict(v, func(m map[string]any) { entry(m, 2)["session_ref"] = "sess-00000000000000b1" })
		}, list + ".entries[2].session_ref"},
		{"an answer outside the fixed set", func(v *detector.CaseView) {
			strict(v, func(m map[string]any) { entry(m, 0)["new_operation_so_far"] = "zqmaybezq" })
		}, list + ".entries[0].new_operation_so_far"},
		{"a filter outside the fixed set", func(v *detector.CaseView) { strict(v, func(m map[string]any) { m["filter"] = "zq" }) },
			list + ".filter"},
		{"a session that the filter leaves out", func(v *detector.CaseView) {
			strict(v, func(m map[string]any) { m["filter"] = "new_operation" })
		}, list + ".entries"},
		{"a session reference of another form", func(v *detector.CaseView) {
			strict(v, func(m map[string]any) { entry(m, 0)["session_ref"] = "zqsessionzq" })
		}, list + ".entries[0].session_ref"},
		{"a start outside the replay", func(v *detector.CaseView) {
			strict(v, func(m map[string]any) { entry(m, 0)["started_at"] = "2027-12-30T09:00:00Z" })
		}, list + ".entries[0].started_at"},
		{"a list that is not one", func(v *detector.CaseView) { v.Evidence[len(v.Evidence)-1].Strict = json.RawMessage(`["zq"]`) }, list},
		{"a count of sessions that the list does not tell", func(v *detector.CaseView) { v.SignIn.SessionsStarted = 4 },
			"sign_in.sessions_started"},
		{"a session to review that the report does not follow", func(v *detector.CaseView) {
			v.SignIn.ReviewSession = "sess-00000000000000b3"
		}, "sign_in.review_session"},
		{"a session that the report follows twice", func(v *detector.CaseView) {
			v.SignIn.Followed[1].SessionRef = v.SignIn.Followed[0].SessionRef
		}, "sign_in.followed_sessions[1].session_ref"},
		{"a negative count of records", func(v *detector.CaseView) {
			n := -1
			v.SignIn.Followed[0].Operations[1].DistinctRecords = &n
		}, "sign_in.followed_sessions[0].operations[1].distinct_records"},
		{"an account reference of another form", func(v *detector.CaseView) { v.SignIn.Followed[0].AccountRef = "zq-account" },
			"sign_in.followed_sessions[0].account_ref"},
	} {
		v := signInView(t)
		tt.change(&v)
		_, err := PublicCase(v, fixtureScope)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != tt.field {
			t.Errorf("%s: error = %v, want a problem with %s", tt.name, err, tt.field)
			continue
		}
		if strings.Contains(err.Error(), "zq") {
			t.Errorf("%s: the error repeats the value: %v", tt.name, err)
		}
	}
}

// publicSignIn publishes the fixture run with the session list that its
// report cites: one session, flagged and followed, which its marks, its
// tree and its card name too. It returns the public directory.
func publicSignIn(t *testing.T) string {
	t.Helper()
	fx := newFixture(t, "zq", 1)
	live, caseLive, view := fixtureViews(t, fx)
	var cv detector.CaseView
	if err := json.Unmarshal(view, &cv); err != nil {
		t.Fatal(err)
	}
	var list startedStrict
	fx.fill(reflect.ValueOf(&list).Elem(), "")
	cv.Evidence = append(cv.Evidence, detector.EvidenceView{EvidenceID: "E2", Kind: "tool", Tool: "sessions_started", Status: "ok",
		Coverage: "complete", CollectedAt: fixtureTime, Strict: mustJSON(list)})
	view = mustJSON(cv)
	c := newTestCapture(t, capture.Format)
	c.save("frames", "/live.json", 200, live, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	c.save("frames", "/cases/NW-42/live.json", 200, caseLive, "")
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	out := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), out, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"}); err != nil {
		t.Fatal(err)
	}
	return out
}

// The case page of a sign-in replay lets a visitor check the
// investigator's work: the line from the counts, a row for each listed
// session with the replay-local names, what the followed session did,
// what the detector checked and what happened after.
func TestCasePageShowsTheInvestigatorsWork(t *testing.T) {
	out := filepath.Join(t.TempDir(), "site")
	if _, err := RenderSite(publicSignIn(t), out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "cases", "NW-42.html"))
	if err != nil {
		t.Fatal(err)
	}
	page := strings.ReplaceAll(string(b), "&#39;", "'")
	for _, want := range []string{
		`<h2 id="work-title">Check the investigator's work</h2>`,
		`1 session started in the case window. 1 had used an operation new for its account. The investigator followed 1. ` +
			`<span class="cites"><a class="ref" href="#E2">E2</a> </span>`,
		"Requests so far and new operations are counted at 09:00:00 UTC, when the investigator asked for the list.",
		`<tr data-session="Session 1" data-new="Yes" data-followed="Yes"><th scope="row" class="data">Session 1</th>` +
			`<td class="data">Account 1</td><td class="data">09:00:00</td><td class="data num">1</td><td class="data num">4</td>` +
			`<td>Yes</td><td>Yes</td></tr>`,
		"Session 1 of Account 1 made 1 request. The account had 1 session before it.",
		`<tr data-new="Yes"><th scope="row" class="data">GET /v1/customers/export</th><td class="data num">1</td>` +
			`<td class="data num">1</td><td class="data num">847</td><td>Yes</td></tr>`,
		"Session 1 used GET /v1/customers/export, an operation that Account 1 had never used. The app returned 847 distinct " +
			`records through it. <span class="cites"><a class="ref" href="#E5">E5</a> </span>`,
		"The detector requires the report to name such a session for review, and it names Session 1.",
		fixedLimit,
		`<p id="work-after-action" class="work-line">Proposed by the AI investigator: Revoke the Acme Analytics key.</p>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the case page lacks %s", want)
		}
	}
}

// The renderer checks the evidence behind a sign-in report like every
// other value. A tampered count or name fails, whether its own converter
// refuses it or the frames tell it otherwise, and the error never
// repeats the value.
func TestRenderSiteChecksTheInvestigatorsWork(t *testing.T) {
	signIn := func(edit func(*SignIn)) func([]byte) []byte {
		return func(b []byte) []byte {
			var c Case
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			edit(c.SignIn)
			return mustJSON(c)
		}
	}
	for _, tt := range []struct {
		name   string
		change func([]byte) []byte
		want   string
	}{
		{"a request count that the marks do not tell", signIn(func(s *SignIn) { *s.List.Entries[0].RequestsSoFar = 3 }),
			"live/000001.json: session mark 1 does not match the list E2"},
		{"a session renamed in the list", signIn(func(s *SignIn) { s.List.Entries[0].SessionRef = "Session 2" }),
			"live/000001.json: session mark 1 does not match the list E2"},
		{"a session name out of count", signIn(func(s *SignIn) { s.List.Entries[0].SessionRef = "Session 9" }),
			"the replay-local names of the sessions or the accounts do not count from 1 without a gap"},
		{"a listed session of another account", signIn(func(s *SignIn) { s.List.Entries[0].AccountRef = "Account 2" }),
			"views/000002.json: Session 1 belongs to two accounts"},
		{"another count of earlier sessions", signIn(func(s *SignIn) { s.Followed[0].EarlierSessions = 7 }),
			"views/000002.json: Session 1 has two counts of earlier sessions"},
		{"a count of new operations that the list contradicts", signIn(func(s *SignIn) { s.List.NewOperationSessions = 0 }),
			"views/000002.json: evidence[1].strict.new_operation_sessions: counts that the listed sessions contradict"},
		{"a record count that the tree does not tell", signIn(func(s *SignIn) {
			n := 846
			s.Followed[0].Operations[0].DistinctRecords = &n
		}), "case/000003.json: the shown report tells other new operations of Session 1 than its evidence"},
		{"another session to review", signIn(func(s *SignIn) { s.ReviewSession = "" }),
			"case/000003.json: the shown report follows other sessions than the report's evidence"},
		{"an operation outside the route list", signIn(func(s *SignIn) { s.Followed[0].Operations[0].Operation = "zq private zq" }),
			"views/000002.json: sign_in.followed_sessions[0].operations[0].operation is not what the converter writes"},
		{"a start to the millisecond", signIn(func(s *SignIn) { s.List.Entries[0].StartedAt = fixtureTime.Add(500 * time.Millisecond) }),
			"views/000002.json: sign_in.session_list.entries[0].started_at is not what the converter writes"},
		{"free text as the limit", signIn(func(s *SignIn) { s.Limit = "zq private zq" }),
			"views/000002.json: sign_in.limit is not what the converter writes"},
		{"a list without its evidence row", func(b []byte) []byte {
			var c Case
			if err := json.Unmarshal(b, &c); err != nil {
				t.Fatal(err)
			}
			c.Evidence = c.Evidence[:1]
			return mustJSON(c)
		}, "views/000002.json: sign_in.session_list is not what the converter writes"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pub := publicSignIn(t)
			// Both case views hold the same report, so the change goes into
			// both, and only the frames can tell it otherwise.
			tamper(t, pub, "views/000002.json", tt.change)
			tamper(t, pub, "views/000004.json", tt.change)
			_, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("render = %v, want an error with %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "zq") {
				t.Errorf("the error repeats the data: %v", err)
			}
		})
	}

	// The two case views must hold the same list.
	pub := publicSignIn(t)
	tamper(t, pub, "views/000004.json", signIn(func(s *SignIn) { *s.List.Entries[0].RequestsSoFar = 3 }))
	if _, err := RenderSite(pub, filepath.Join(t.TempDir(), "site"), SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err == nil ||
		!strings.Contains(err.Error(), "views/000004.json: the session list E2 differs from the one of an earlier case view") {
		t.Errorf("render of two lists of one evidence ID = %v", err)
	}
}
