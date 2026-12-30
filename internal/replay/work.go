package replay

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The evidence behind a sign-in report, so that a visitor can check the
// investigator's work: the session list that it chose from, what each
// followed session did, and what the detector checked. The converter reads
// them from the case view, the renderer checks them against the story of
// the frames, and the case page tells them in fixed sentences.

// startedStrict is what the replay reads of the strict projection of a
// sessions_started result. testdata/fields.txt classifies its fields
// beside those of the detector's views.
type startedStrict struct {
	Filter                      string         `json:"filter"`
	Sessions                    int            `json:"sessions"`
	NewOperationSessions        int            `json:"new_operation_sessions"`
	NewOperationUnknownSessions int            `json:"new_operation_unknown_sessions"`
	Listed                      int            `json:"listed"`
	Entries                     []startedEntry `json:"entries"`
}

// startedEntry is one listed session of a sessions_started result.
type startedEntry struct {
	SessionRef        string    `json:"session_ref"`
	AccountRef        string    `json:"account_ref"`
	StartedAt         time.Time `json:"started_at"`
	EarlierSessions   int       `json:"earlier_sessions"`
	RequestsSoFar     *int      `json:"requests_so_far"`
	NewOperationSoFar string    `json:"new_operation_so_far"`
}

// listFilters are the filters of sessions_started, and empty for a list
// from before the filter existed, which lists every session.
var listFilters = []string{"", report.FilterAll, report.FilterNewOperation, report.FilterNewOrUnknown}

// citedList returns the index of the evidence row that a sign-in report
// cites as its session list, or -1. A report cites one sessions_started
// result, and only a row with status ok holds a list.
func citedList(v *detector.SignInView, evidence []detector.EvidenceView) int {
	if v == nil || len(v.SessionsEvidence) != 1 {
		return -1
	}
	return slices.IndexFunc(evidence, func(e detector.EvidenceView) bool {
		return e.EvidenceID == v.SessionsEvidence[0] && e.Tool == report.ToolSessionsStarted && e.Status == "ok"
	})
}

// startOrder returns the indexes of entries in start order. The detector orders
// the session marks of a list the same way.
func startOrder(entries []startedEntry) []int {
	order := make([]int, len(entries))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return entries[a].StartedAt.Compare(entries[b].StartedAt) })
	return order
}

// signIn converts the structured part of a sign-in report and the session
// list that it cites. The list comes first, so that the publisher names a
// session that no frame named yet in start order.
func (c *conv) signIn(f string, v *detector.SignInView, evidence []detector.EvidenceView) *SignIn {
	if v == nil {
		return nil
	}
	o := &SignIn{SessionsStarted: c.countInt(f+".sessions_started", v.SessionsStarted),
		SessionsEvidence: c.evidenceIDs(f+".sessions_evidence", v.SessionsEvidence), Followed: []FollowedSession{}}
	if i := citedList(v, evidence); i >= 0 {
		o.List = c.sessionList(fmt.Sprintf("evidence[%d].strict", i), evidence[i].Strict)
		if o.List != nil && o.List.Sessions != o.SessionsStarted {
			c.fail(f+".sessions_started", "not the count of the session list that the report cites")
		}
	}
	seen := map[string]bool{}
	for i, s := range list(c, f+".followed_sessions", v.Followed) {
		p := fmt.Sprintf("%s.followed_sessions[%d]", f, i)
		fs := FollowedSession{SessionRef: c.sessionRef(p+".session_ref", s.SessionRef, false), AccountRef: c.accountRef(p+".account_ref", s.AccountRef),
			EarlierSessions: c.countInt(p+".earlier_sessions", s.EarlierSessions), Requests: c.countInt(p+".requests", s.Requests),
			Operations: []FollowedOperation{}, Evidence: c.evidenceIDs(p+".evidence", s.Evidence)}
		if seen[fs.SessionRef] {
			c.fail(p+".session_ref", "a session that the report follows twice")
		}
		seen[fs.SessionRef] = true
		for j, op := range list(c, p+".operations", s.Operations) {
			q := fmt.Sprintf("%s.operations[%d]", p, j)
			fs.Operations = append(fs.Operations, FollowedOperation{Operation: c.s.Routes.shown(op.Operation),
				Requests: c.countInt(q+".requests", op.Requests), Rows: c.countInt(q+".rows", op.Rows),
				DistinctRecords: c.countPtr(q+".distinct_records", op.DistinctRecords), NewForAccount: op.NewForAccount})
		}
		o.Followed = append(o.Followed, fs)
	}
	o.ReviewSession = c.sessionRef(f+".review_session", v.ReviewSession, true)
	if o.ReviewSession != "" && !seen[o.ReviewSession] {
		c.fail(f+".review_session", "not a session that the report follows")
	}
	if v.Limit != "" {
		o.Limit = report.SignInLimit
	}
	return o
}

// sessionList converts the session list of a sessions_started result. Its
// counts must hold together as the evidence service writes them, in one
// read: a list of every session that shows them all holds exactly the
// sessions that it counts as new or unknown.
func (c *conv) sessionList(f string, raw json.RawMessage) *SessionList {
	var d startedStrict
	if json.Unmarshal(raw, &d) != nil {
		c.fail(f, "not a session list")
		return nil
	}
	o := &SessionList{Filter: c.oneOf(f+".filter", d.Filter, listFilters), Sessions: c.countInt(f+".sessions", d.Sessions),
		NewOperationSessions:        c.countInt(f+".new_operation_sessions", d.NewOperationSessions),
		NewOperationUnknownSessions: c.countInt(f+".new_operation_unknown_sessions", d.NewOperationUnknownSessions),
		Listed:                      c.countInt(f+".listed", d.Listed), Entries: []ListedSession{}}
	entries := list(c, f+".entries", d.Entries)
	seen := map[string]bool{}
	answers := map[string]int{}
	for _, i := range startOrder(entries) {
		e, p := entries[i], fmt.Sprintf("%s.entries[%d]", f, i)
		en := ListedSession{SessionRef: c.sessionRef(p+".session_ref", e.SessionRef, false), AccountRef: c.accountRef(p+".account_ref", e.AccountRef),
			StartedAt: c.at(p+".started_at", e.StartedAt).Truncate(time.Second), EarlierSessions: c.countInt(p+".earlier_sessions", e.EarlierSessions),
			RequestsSoFar: c.countPtr(p+".requests_so_far", e.RequestsSoFar), NewOperationSoFar: c.oneOf(p+".new_operation_so_far", e.NewOperationSoFar, flagSet)}
		if seen[en.SessionRef] {
			c.fail(p+".session_ref", "a session that the list holds twice")
		}
		seen[en.SessionRef] = true
		answers[en.NewOperationSoFar]++
		o.Entries = append(o.Entries, en)
	}
	yes, unknown := answers[report.AnswerYes], answers[report.AnswerUnknown]
	all := o.Filter == "" || o.Filter == report.FilterAll
	switch {
	case o.Listed != len(o.Entries) || o.Listed > o.Sessions:
		c.fail(f+".listed", "not the count of the listed sessions")
	case o.NewOperationSessions+o.NewOperationUnknownSessions > o.Sessions || yes > o.NewOperationSessions ||
		unknown > o.NewOperationUnknownSessions:
		c.fail(f+".new_operation_sessions", "counts that the listed sessions contradict")
	case all && o.Listed == o.Sessions && (yes != o.NewOperationSessions || unknown != o.NewOperationUnknownSessions):
		c.fail(f+".new_operation_sessions", "counts that the listed sessions contradict")
	case o.Filter == report.FilterNewOperation && yes != len(o.Entries),
		o.Filter == report.FilterNewOrUnknown && answers[report.AnswerNo] > 0:
		c.fail(f+".entries", "a session that the filter of the list leaves out")
	}
	return o
}

// nameListed gives the sessions and accounts of the session list that a
// case view's report cites their replay-local names, in start order.
func (p *publisher) nameListed(v *detector.CaseView) {
	i := citedList(v.SignIn, v.Evidence)
	if i < 0 {
		return
	}
	var d startedStrict
	if json.Unmarshal(v.Evidence[i].Strict, &d) != nil {
		return
	}
	for _, j := range startOrder(d.Entries) {
		e := d.Entries[j]
		if sessionRefPattern.MatchString(e.SessionRef) {
			localName(p.refs.sessions, "Session", e.SessionRef)
		}
		if accountRefPattern.MatchString(e.AccountRef) {
			localName(p.refs.accounts, "Account", e.AccountRef)
		}
	}
}

// The fixed words of the case page's check of the investigator's work.
const (
	noListText     = "The evidence does not show which sessions started in the case window."
	listedAtText   = "Requests so far and new operations are counted at %s UTC, when the investigator asked for the list. A session can do more later."
	verifiedText   = "The detector checked the report against this evidence and verified it."
	matchesText    = "Every count in the report matches the evidence: the sessions, and each followed session with its operations."
	notCheckedText = "The detector could not check the report against this evidence."
	noReviewText   = "No followed session used an operation new for its account and got records back through it."
	requiresReview = "The detector requires the report to name such a session for review, and it names %s."
)

// answerWords are the list's answers to whether a session had used an
// operation new for its account. A list from before the answer existed
// could not tell either.
var answerWords = map[string]string{report.AnswerYes: "Yes", report.AnswerNo: "No", report.AnswerUnknown: "Unknown", "": "Unknown"}

// workOf tells the evidence behind a sign-in report for the case page, or
// returns nil for a case without one.
func workOf(v Case) *detector.DemoWork {
	s := v.SignIn
	if s == nil {
		return nil
	}
	w := &detector.DemoWork{Started: startedLine(s), Evidence: s.SessionsEvidence, Limit: s.Limit}
	followed := map[string]bool{}
	for _, f := range s.Followed {
		followed[f.SessionRef] = true
	}
	if l := s.List; l != nil {
		w.Notes = listNotes(l, v.Evidence, s.SessionsEvidence[0])
		for _, e := range l.Entries {
			requests := "-"
			if e.RequestsSoFar != nil {
				requests = thousands(*e.RequestsSoFar)
			}
			w.Listed = append(w.Listed, detector.DemoListed{Session: e.SessionRef, Account: accountWords(e.AccountRef), Started: clock(e.StartedAt),
				Earlier: thousands(e.EarlierSessions), Requests: requests, New: answerWords[e.NewOperationSoFar], Followed: yesNo(followed[e.SessionRef])})
		}
	}
	for _, f := range s.Followed {
		ws := detector.DemoWorkSession{Session: f.SessionRef, Text: followedLine(f), Review: f.SessionRef == s.ReviewSession, Evidence: f.Evidence}
		for _, op := range f.Operations {
			distinct := "Unknown"
			if op.DistinctRecords != nil {
				distinct = thousands(*op.DistinctRecords)
			}
			ws.Operations = append(ws.Operations, detector.DemoWorkOperation{Operation: op.Operation, Requests: thousands(op.Requests),
				Rows: thousands(op.Rows), Distinct: distinct, New: yesNo(op.NewForAccount)})
		}
		w.Followed = append(w.Followed, ws)
	}
	w.Checked = checkedLines(v.Verification, s)
	return w
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func accountWords(account string) string {
	if account == "" {
		return unknownAccount
	}
	return account
}

// startedLine says how many sessions started, how many of them the list
// found to have used an operation new for their account, and how many the
// investigator followed.
func startedLine(s *SignIn) string {
	if len(s.SessionsEvidence) == 0 {
		return noListText
	}
	text := "No session started in the case window."
	if s.SessionsStarted > 0 {
		text = countOf(s.SessionsStarted, "session") + " started in the case window."
	}
	if l := s.List; l != nil && l.Sessions > 0 {
		switch n := l.NewOperationSessions; n {
		case 0:
			text += " None had used an operation new for its account."
		case 1:
			text += " 1 had used an operation new for its account."
		default:
			text += " " + thousands(n) + " had used an operation new for their account."
		}
		if n := l.NewOperationUnknownSessions; n > 0 {
			text += " For " + countOf(n, "session") + ", the list could not tell."
		}
	}
	if n := len(s.Followed); n > 0 {
		return text + " The investigator followed " + thousands(n) + "."
	}
	return text + " The investigator followed none."
}

// listNotes says which sessions the list leaves out, and when it counted.
func listNotes(l *SessionList, evidence []Evidence, id string) []string {
	var out []string
	switch {
	case l.Filter == report.FilterNewOperation:
		out = append(out, "The list shows only the sessions that had used an operation new for their account.")
	case l.Filter == report.FilterNewOrUnknown:
		out = append(out, "The list shows only the sessions that had used an operation new for their account, and those it could not tell.")
	case l.Listed < l.Sessions:
		out = append(out, "The list shows the first "+thousands(l.Listed)+", in order of start.")
	}
	if i := slices.IndexFunc(evidence, func(e Evidence) bool { return e.EvidenceID == id }); i >= 0 && len(l.Entries) > 0 {
		out = append(out, fmt.Sprintf(listedAtText, clock(evidence[i].CollectedAt)))
	}
	return out
}

// followedLine says whose session a followed session was and how many
// requests it made.
func followedLine(f FollowedSession) string {
	account, made := "an unknown account", "made no request"
	if f.AccountRef != "" {
		account = f.AccountRef
	}
	if f.Requests > 0 {
		made = "made " + countOf(f.Requests, "request")
	}
	return fmt.Sprintf("%s of %s %s. The account had %s before it.", f.SessionRef, account, made, countOf(f.EarlierSessions, "session"))
}

// checkedLines says what the detector checked: its verification of the
// report, and what the evidence says about the session to review.
func checkedLines(verification string, s *SignIn) []detector.DemoWorkLine {
	var out []detector.DemoWorkLine
	switch verification {
	case "verified":
		out = append(out, detector.DemoWorkLine{Text: verifiedText}, detector.DemoWorkLine{Text: matchesText})
	case "rejected":
		out = append(out, detector.DemoWorkLine{Text: rejectedText})
	default:
		out = append(out, detector.DemoWorkLine{Text: notCheckedText})
	}
	f, op, ok := reviewOperation(s)
	switch {
	case ok:
		account := "its account"
		if f.AccountRef != "" {
			account = f.AccountRef
		}
		out = append(out, detector.DemoWorkLine{Text: fmt.Sprintf("%s used %s, an operation that %s had never used. %s",
			f.SessionRef, op.Operation, account, recordsGot(op)), Evidence: f.Evidence})
		if verification == "verified" {
			out = append(out, detector.DemoWorkLine{Text: fmt.Sprintf(requiresReview, f.SessionRef)})
		}
	case s.ReviewSession == "" && len(s.Followed) > 0:
		out = append(out, detector.DemoWorkLine{Text: noReviewText})
	}
	return out
}

// reviewOperation returns the session to review and its first operation
// that was new for its account and returned records, as the detector's
// check finds it.
func reviewOperation(s *SignIn) (FollowedSession, FollowedOperation, bool) {
	for _, f := range s.Followed {
		if f.SessionRef != s.ReviewSession {
			continue
		}
		for _, op := range f.Operations {
			if op.NewForAccount && (op.DistinctRecords != nil && *op.DistinctRecords > 0 || op.DistinctRecords == nil && op.Rows > 0) {
				return f, op, true
			}
		}
	}
	return FollowedSession{}, FollowedOperation{}, false
}

// recordsGot says what the app returned through an operation.
func recordsGot(op FollowedOperation) string {
	if op.DistinctRecords != nil {
		return "The app returned " + countOf(*op.DistinctRecords, "distinct record") + " through it."
	}
	return "The app returned " + countOf(op.Rows, "row") + " through it. The count of distinct records is unknown."
}

// recordsBeat is the records beat of the tree for a new operation, as
// the detector writes it from the same counts.
func recordsBeat(op FollowedOperation) string {
	switch {
	case op.DistinctRecords != nil && *op.DistinctRecords == 0:
		return "No records"
	case op.DistinctRecords != nil:
		return countOf(*op.DistinctRecords, "distinct record")
	case op.Rows > 0:
		return countOf(op.Rows, "row") + ", distinct count unknown"
	}
	return "No rows"
}

// checkWork checks the evidence behind each sign-in report against the
// story of the frames: a session keeps one count of earlier sessions
// everywhere, a session list that an investigation shows holds the same
// sessions in the same order with the same counts, and the shown report of
// the last case frame follows the sessions of the last case view with the
// same new operations and the same session to review.
func checkWork(entries []publicEntry) error {
	earlier := map[string]string{}
	same := func(name, session, words string) error {
		if session == "" || words == "" {
			return nil
		}
		if w, ok := earlier[session]; ok && w != words {
			return fmt.Errorf("%s: %s has two counts of earlier sessions", name, session)
		}
		earlier[session] = words
		return nil
	}
	lists := map[string]*SessionList{}
	var lastView *SignIn
	var lastFrame *Investigation
	lastName := ""
	for _, e := range entries {
		if e.view == nil || e.view.SignIn == nil {
			continue
		}
		s, name := e.view.SignIn, viewFile(e.seq)
		lastView = s
		if l := s.List; l != nil {
			if have, ok := lists[s.SessionsEvidence[0]]; ok && !slices.EqualFunc(have.Entries, l.Entries, sameListed) {
				return fmt.Errorf("%s: the session list %s differs from the one of an earlier case view", name, s.SessionsEvidence[0])
			}
			lists[s.SessionsEvidence[0]] = l
			for _, le := range l.Entries {
				if err := same(name, le.SessionRef, countOf(le.EarlierSessions, "earlier session")); err != nil {
					return err
				}
			}
		}
		for _, f := range s.Followed {
			if err := same(name, f.SessionRef, countOf(f.EarlierSessions, "earlier session")); err != nil {
				return err
			}
		}
	}
	for _, e := range entries {
		var inv *Investigation
		var name string
		switch {
		case e.live != nil && e.live.Case != nil:
			inv, name = e.live.Case.Investigation, liveFile(e.seq)
		case e.frame != nil:
			inv, name = e.frame.Investigation, caseFile(e.seq)
			lastFrame, lastName = inv, name
		}
		if inv == nil {
			continue
		}
		if s := inv.Sessions; s != nil {
			for _, m := range s.Marks {
				if err := same(name, m.SessionRef, countOf(m.Earlier, "earlier session")); err != nil {
					return err
				}
			}
			for _, st := range s.Steps {
				for _, b := range st.Branches {
					if err := same(name, b.SessionRef, b.Earlier); err != nil {
						return err
					}
				}
			}
			if l, ok := lists[s.EvidenceID]; ok {
				if err := sameAsList(name, s, l); err != nil {
					return err
				}
			}
		}
		if t := inv.Tree; t != nil {
			for _, b := range t.Branches {
				if err := same(name, b.SessionRef, b.Earlier); err != nil {
					return err
				}
			}
		}
	}
	if lastView == nil || lastFrame == nil {
		return nil
	}
	return sameFollowed(lastName, lastFrame, lastView)
}

func sameListed(a, b ListedSession) bool {
	return a.SessionRef == b.SessionRef && a.AccountRef == b.AccountRef && a.StartedAt.Equal(b.StartedAt) &&
		a.EarlierSessions == b.EarlierSessions && sameCount(a.RequestsSoFar, b.RequestsSoFar) && a.NewOperationSoFar == b.NewOperationSoFar
}

func sameCount(a, b *int) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }

// sameAsList checks the session marks of an investigation against the
// session list of the same evidence ID: the same count of sessions, and
// the same sessions in the same order with the same accounts, requests and
// answers. A mark without a count or an answer has none to compare.
func sameAsList(name string, s *Sessions, l *SessionList) error {
	if s.Started != l.Sessions || len(s.Marks) != len(l.Entries) {
		return fmt.Errorf("%s: the session marks do not count the sessions of the list %s", name, s.EvidenceID)
	}
	for i, m := range s.Marks {
		e := l.Entries[i]
		if m.SessionRef != e.SessionRef || m.AccountRef != e.AccountRef || m.Earlier != e.EarlierSessions ||
			m.Requests != nil && !sameCount(m.Requests, e.RequestsSoFar) || m.Flagged != "" && m.Flagged != e.NewOperationSoFar {
			return fmt.Errorf("%s: session mark %d does not match the list %s", name, i+1, s.EvidenceID)
		}
	}
	return nil
}

// sameFollowed checks the shown report of the last case frame against the
// report of the last case view: every followed session was one that the
// investigator followed, the tree holds the same sessions with the same
// session to review, and each branch the same new operations with the
// same records.
func sameFollowed(name string, inv *Investigation, s *SignIn) error {
	if inv.Sessions != nil {
		for _, f := range s.Followed {
			if !followed(inv.Sessions, f.SessionRef) {
				return fmt.Errorf("%s: the report's evidence follows %s, which the investigator did not follow", name, f.SessionRef)
			}
		}
	}
	t := inv.Tree
	if t == nil {
		return nil
	}
	if len(t.Branches) != len(s.Followed) {
		return fmt.Errorf("%s: the shown report follows other sessions than the report's evidence", name)
	}
	for _, b := range t.Branches {
		i := slices.IndexFunc(s.Followed, func(f FollowedSession) bool { return f.SessionRef == b.SessionRef })
		if i < 0 || b.Review != (b.SessionRef == s.ReviewSession) {
			return fmt.Errorf("%s: the shown report follows other sessions than the report's evidence", name)
		}
		var got, want []string
		for _, n := range b.New {
			got = append(got, n.Operation)
			for _, bt := range n.Beats {
				if bt.Kind == "records" {
					got = append(got, bt.Text)
				}
			}
		}
		for _, op := range s.Followed[i].Operations {
			if op.NewForAccount {
				want = append(want, op.Operation, recordsBeat(op))
			}
		}
		if !slices.Equal(got, want) {
			return fmt.Errorf("%s: the shown report tells other new operations of %s than its evidence", name, b.SessionRef)
		}
	}
	return nil
}
