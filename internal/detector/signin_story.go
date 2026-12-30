package detector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// InvestigationSessions is the choice of a sign-in investigation, from the
// evidence rows of its current attempt: every session that the
// sessions_started result lists, in start order, and the session_activity
// calls that followed some of them, by model turn. Chosen says in counts
// which accounts the investigator followed, and By who chose them. No
// text says why.
type InvestigationSessions struct {
	EvidenceID  string         `json:"evidence_id"`
	At          time.Time      `json:"at"`
	Started     int            `json:"started"`
	StartedText string         `json:"started_text"`
	LimitText   string         `json:"limit_text"`
	Marks       []SessionMark  `json:"marks"`
	Steps       []FollowUpStep `json:"steps"`
	// WhenListed says which marks the list flagged and which had more
	// than one request when the investigator listed them. It is empty
	// when no mark has a flag or a count.
	WhenListed string `json:"when_listed,omitempty"`
	// Unlisted counts the sessions that the list leaves out.
	Unlisted     int    `json:"unlisted"`
	UnlistedText string `json:"unlisted_text,omitempty"`
	Chosen       string `json:"chosen,omitempty"`
	// By names the investigator, its model when a view credits one, and
	// where it runs, with Sprite the name from the config. Via says how
	// its model calls leave the Sprite. All three are empty unless the
	// investigator chose every followed session.
	By     string `json:"by,omitempty"`
	Sprite string `json:"sprite,omitempty"`
	Via    string `json:"via,omitempty"`
}

// SessionMark is one listed session. Position counts from 1 in start
// order. Requests counts the session's requests when the investigator
// listed it, and Flagged is the list's answer then to whether the session
// had used an operation new for its account: yes, no or unknown. Both are
// empty when the list did not give them. Followed marks a session that a
// session_activity call of the attempt followed, and New one that used an
// operation new for its account that returned records. Label describes
// the mark for assistive tools.
type SessionMark struct {
	Position   int    `json:"position"`
	SessionRef string `json:"session_ref"`
	AccountRef string `json:"account_ref"`
	Earlier    int    `json:"earlier_sessions"`
	Requests   *int   `json:"requests,omitempty"`
	Flagged    string `json:"flagged,omitempty"`
	Followed   bool   `json:"followed"`
	New        bool   `json:"new"`
	Label      string `json:"label"`
}

// FollowUpStep is the session_activity calls of one model turn, or of
// calls that reached the evidence service together without a checked
// origin. Each call is one branch.
type FollowUpStep struct {
	Turn     int              `json:"turn,omitempty"`
	At       time.Time        `json:"at"`
	Heading  string           `json:"heading"`
	Branches []FollowUpBranch `json:"branches"`
}

// FollowUpBranch is one session_activity call: the session that it
// followed, its position in the list or 0, and what the call found.
// Result is the call's result, as on InvestigationCall.
type FollowUpBranch struct {
	Position   int    `json:"position"`
	SessionRef string `json:"session_ref"`
	Account    string `json:"account"`
	Earlier    string `json:"earlier"`
	Text       string `json:"text"`
	New        bool   `json:"new"`
	Chosen     bool   `json:"chosen"`
	Result     string `json:"result"`
	EvidenceID string `json:"evidence_id,omitempty"`
	earlier    int
}

// The fixed words of the choice.
const (
	sessionsVia = "Its model calls go through a Sprites connector."
	sessionsBy  = "Chosen by the investigator"
)

// signInChoice builds the choice of a sign-in investigation from the
// calls and the rows of its current attempt. It is nil until
// sessions_started answered.
func signInChoice(inv *Investigation, current []client.OperatorEvidence) *InvestigationSessions {
	i := slices.IndexFunc(current, func(r client.OperatorEvidence) bool {
		return r.Kind == evidenceKindTool && r.Tool == report.ToolSessionsStarted && r.Status == statusOK
	})
	if i < 0 {
		return nil
	}
	started := current[i]
	var d struct {
		Sessions int            `json:"sessions"`
		Entries  []startedEntry `json:"entries"`
	}
	if json.Unmarshal(started.Strict, &d) != nil || d.Sessions < 0 {
		return nil
	}
	entries := slices.DeleteFunc(d.Entries, func(e startedEntry) bool {
		return !report.ValidSessionRef(e.SessionRef) || e.EarlierSessions < 0
	})
	slices.SortStableFunc(entries, func(a, b startedEntry) int {
		return a.StartedAt.Compare(b.StartedAt)
	})
	c := &InvestigationSessions{EvidenceID: started.EvidenceID, At: started.CollectedAt, Started: d.Sessions,
		StartedText: countOf(d.Sessions, "session") + " started", LimitText: fmt.Sprintf("Up to %d follow-ups", report.MaxFollowedSessions),
		Marks: []SessionMark{}, Steps: []FollowUpStep{}}
	pos := map[string]int{}
	for _, e := range entries {
		if pos[e.SessionRef] > 0 {
			continue
		}
		m := SessionMark{Position: len(c.Marks) + 1, SessionRef: e.SessionRef, AccountRef: accountRefOrEmpty(e.AccountRef),
			Earlier: e.EarlierSessions}
		if e.RequestsSoFar != nil && *e.RequestsSoFar >= 0 {
			m.Requests = e.RequestsSoFar
		}
		if slices.Contains(flagAnswers, e.NewOperationSoFar) {
			m.Flagged = e.NewOperationSoFar
		}
		c.Marks = append(c.Marks, m)
		pos[e.SessionRef] = len(c.Marks)
	}
	c.WhenListed = whenListed(c.Marks)
	if n := d.Sessions - len(c.Marks); n > 0 {
		c.Unlisted, c.UnlistedText = n, fmt.Sprintf("%s more started. The list shows the first %d.", thousands(n), len(c.Marks))
	}

	rows := map[string]client.OperatorEvidence{}
	for _, r := range current {
		rows[r.EvidenceID] = r
	}
	var followed []FollowUpBranch
	for _, b := range inv.Batches {
		if b.Earlier {
			continue
		}
		step := -1
		for _, call := range b.Calls {
			if call.Tool != report.ToolSessionActivity {
				continue
			}
			br := followUpBranch(call, rows[call.EvidenceID], pos)
			if step < 0 {
				c.Steps = append(c.Steps, FollowUpStep{Turn: b.Turn, At: b.At, Heading: b.Heading, Branches: []FollowUpBranch{}})
				step = len(c.Steps) - 1
			}
			c.Steps[step].Branches = append(c.Steps[step].Branches, br)
			if br.Position > 0 {
				m := &c.Marks[br.Position-1]
				m.Followed, m.New = true, m.New || br.New
			}
			if br.Result == "ok" {
				followed = append(followed, br)
			}
		}
	}
	for i := range c.Marks {
		c.Marks[i].Label = markLabel(c.Marks[i])
	}
	c.Chosen, c.By = choiceText(c, followed, inv)
	if c.By != "" {
		c.Sprite, c.Via = inv.Sprite, sessionsVia
	}
	return c
}

// startedEntry is one listed session of a sessions_started result. A
// result from before the evidence service gave requests_so_far and
// new_operation_so_far leaves them out.
type startedEntry struct {
	SessionRef        string    `json:"session_ref"`
	AccountRef        string    `json:"account_ref"`
	StartedAt         time.Time `json:"started_at"`
	EarlierSessions   int       `json:"earlier_sessions"`
	RequestsSoFar     *int      `json:"requests_so_far"`
	NewOperationSoFar string    `json:"new_operation_so_far"`
}

// flagAnswers are the answers of new_operation_so_far that a mark keeps.
var flagAnswers = []string{report.AnswerYes, report.AnswerNo, report.AnswerUnknown}

// followUpBranch words one session_activity call. A row that does not
// parse keeps the call's own finding.
func followUpBranch(call InvestigationCall, r client.OperatorEvidence, pos map[string]int) FollowUpBranch {
	br := FollowUpBranch{Text: call.Finding, Chosen: call.Origin == originChosen, Result: call.Result, EvidenceID: call.EvidenceID}
	if call.Result != "ok" {
		var req struct {
			Args struct {
				SessionRef string `json:"session_ref"`
			} `json:"args"`
		}
		if json.Unmarshal(r.Request, &req) == nil && report.ValidSessionRef(req.Args.SessionRef) {
			br.SessionRef, br.Position = req.Args.SessionRef, pos[req.Args.SessionRef]
		}
		return br
	}
	a, names, ok := sessionCall(r)
	if !ok {
		return br
	}
	br.SessionRef, br.Account, br.Position, br.earlier = a.SessionRef, a.AccountRef, pos[a.SessionRef], a.EarlierSessions
	br.Earlier = countOf(a.EarlierSessions, "earlier session")
	br.Text, br.New = sessionUse(a, names)
	return br
}

// The words of the list's answer to whether a session had used an
// operation new for its account.
const (
	flaggedWords = "flagged for an operation new for its account"
	notTold      = "the list could not tell"
)

// markLabel describes one mark in words.
func markLabel(m SessionMark) string {
	text := fmt.Sprintf("Session %d: %s, %s", m.Position, accountText(m.AccountRef), countOf(m.Earlier, "earlier session"))
	if m.Requests != nil {
		text += ", " + countOf(*m.Requests, "request") + " when listed"
	}
	switch m.Flagged {
	case report.AnswerYes:
		text += ", " + flaggedWords
	case report.AnswerNo:
		text += ", not flagged"
	case report.AnswerUnknown:
		text += ", " + notTold + " if it used an operation new for its account"
	}
	switch {
	case m.New:
		return text + ", followed, used an operation new for its account."
	case m.Followed:
		return text + ", followed."
	}
	return text + ", not followed."
}

// whenListed says which marks the list flagged and which had more than
// one request, such as "When listed: Session 11 was flagged for an
// operation new for its account. Sessions 6, 7 and 11 had more than one
// request." It needs the count and the flag of every mark: from a partial
// list, "no session was flagged" could be false.
func whenListed(marks []SessionMark) string {
	if !listedComplete(marks) {
		return ""
	}
	var flags, counts bool
	var yes, unknown, busy []int
	for _, m := range marks {
		flags, counts = flags || m.Flagged != "", counts || m.Requests != nil
		switch m.Flagged {
		case report.AnswerYes:
			yes = append(yes, m.Position)
		case report.AnswerUnknown:
			unknown = append(unknown, m.Position)
		}
		if m.Requests != nil && *m.Requests > 1 {
			busy = append(busy, m.Position)
		}
	}
	var parts []string
	if flags {
		switch len(yes) {
		case 0:
			parts = append(parts, "No session was "+flaggedWords+".")
		case 1:
			parts = append(parts, sessionsText(yes)+" was "+flaggedWords+".")
		default:
			parts = append(parts, sessionsText(yes)+" were flagged for operations new for their accounts.")
		}
		if len(unknown) > 0 {
			parts = append(parts, "For "+sessionsText(unknown)+", "+notTold+".")
		}
	}
	if counts {
		switch {
		case len(busy) == 0:
			parts = append(parts, "No session had more than one request.")
		case len(busy) == len(marks) && len(marks) > 1:
			parts = append(parts, "Every listed session had more than one request.")
		default:
			parts = append(parts, sessionsText(busy)+" had more than one request.")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "When listed: " + strings.Join(parts, " ")
}

// sessionsText names marks by their positions, such as "Session 3" or
// "Sessions 3, 5 and 11".
func sessionsText(positions []int) string {
	words := make([]string, len(positions))
	for i, p := range positions {
		words[i] = strconv.Itoa(p)
	}
	if len(words) == 1 {
		return "Session " + words[0]
	}
	return "Sessions " + andList(words)
}

// markGroup counts the marks of one kind and the followed ones among them.
type markGroup struct{ listed, followed int }

// listedComplete reports a list in which every mark has its count and its
// flag. Only such a list can say what the list held as a whole.
func listedComplete(marks []SessionMark) bool {
	for _, m := range marks {
		if m.Requests == nil || m.Flagged == "" {
			return false
		}
	}
	return len(marks) > 0
}

// choiceClue says how the followed marks fall among the flagged marks and
// the other marks with more than one request, such as "It chose the
// flagged session and 3 of the 6 other sessions with more than one
// request." It gives counts only, never a reason. It is empty when the
// list holds neither kind, or lacks the count or the flag of a mark.
func choiceClue(marks []SessionMark, seen map[string]bool, chose bool) string {
	if !listedComplete(marks) {
		return ""
	}
	var flagged, busy markGroup
	rest := 0
	for _, m := range marks {
		var g *markGroup
		switch {
		case m.Flagged == report.AnswerYes:
			g = &flagged
		case m.Requests != nil && *m.Requests > 1:
			g = &busy
		case seen[m.SessionRef]:
			rest++
		}
		if g != nil {
			g.listed++
			if seen[m.SessionRef] {
				g.followed++
			}
		}
	}
	verb, base := "followed", "follow"
	if chose {
		verb, base = "chose", "choose"
	}
	var parts, missed []string
	add := func(g markGroup, one, many string) {
		switch {
		case g.listed == 0:
		case g.followed == 0 && g.listed == 1:
			missed = append(missed, "It did not "+base+" the "+one+".")
		case g.followed == 0:
			missed = append(missed, fmt.Sprintf("It %s none of the %d %s.", verb, g.listed, many))
		case g.followed == g.listed && g.listed == 1:
			parts = append(parts, "the "+one)
		case g.followed == g.listed:
			parts = append(parts, fmt.Sprintf("the %d %s", g.listed, many))
		default:
			parts = append(parts, fmt.Sprintf("%d of the %d %s", g.followed, g.listed, many))
		}
	}
	add(flagged, "flagged session", "flagged sessions")
	other := ""
	if flagged.listed > 0 {
		other = "other "
	}
	add(busy, other+"session with more than one request", other+"sessions with more than one request")
	if rest > 0 && len(parts) > 0 {
		parts = append(parts, countOf(rest, "other session"))
	}
	var out []string
	if len(parts) > 0 {
		out = append(out, "It "+verb+" "+andList(parts)+".")
	}
	return strings.Join(append(out, missed...), " ")
}

// choiceText says in counts which accounts the investigator followed, how
// they fall among the marks that the list flagged or that had more than
// one request, and which accounts the list holds besides them. It names
// who chose them when every followed session was the investigator's own
// choice.
func choiceText(c *InvestigationSessions, followed []FollowUpBranch, inv *Investigation) (chosen, by string) {
	if len(followed) == 0 {
		return "", ""
	}
	chose := true
	var picked, others []int
	seen := map[string]bool{}
	for _, b := range followed {
		chose = chose && b.Chosen
		picked = append(picked, b.earlier)
		seen[b.SessionRef] = true
	}
	for _, m := range c.Marks {
		if !seen[m.SessionRef] {
			others = append(others, m.Earlier)
		}
	}
	verb := "followed"
	if chose {
		verb = "chose"
	}
	chosen = fmt.Sprintf("The investigator %s %s, on %s.", verb, countOf(len(picked), "session"), accountsWith(picked))
	if clue := choiceClue(c.Marks, seen, chose); clue != "" {
		chosen += " " + clue
	}
	if len(others) > 0 {
		chosen += fmt.Sprintf(" The other %s belong to %s.", countOf(len(others), "listed session"), accountsWith(others))
	}
	if !chose {
		return chosen, ""
	}
	by = sessionsBy
	if inv.ModelName != "" {
		by += " (" + inv.ModelName + ")"
	}
	return chosen, by + " on Fly Sprite"
}

// accountsWith says how many earlier sessions the accounts of some
// sessions have, such as "accounts with 1 to 2 earlier sessions".
func accountsWith(earlier []int) string {
	low, high := slices.Min(earlier), slices.Max(earlier)
	switch {
	case len(earlier) == 1:
		return "an account with " + countOf(low, "earlier session")
	case low == high:
		return "accounts with " + countOf(low, "earlier session") + " each"
	}
	return fmt.Sprintf("accounts with %s to %s earlier sessions", thousands(low), thousands(high))
}

// sessionCall reads one session_activity row as report.BuildFacts reads
// it, with the operation names of its operator projection when both
// projections agree.
func sessionCall(r client.OperatorEvidence) (report.SessionActivity, map[string]string, bool) {
	if r.Kind != evidenceKindTool || r.Tool != report.ToolSessionActivity || r.Status != statusOK {
		return report.SessionActivity{}, nil, false
	}
	names, _ := sessionProjectionsAgree(r.Strict, r.Operator)
	f := report.BuildFacts(report.Signal{}, []report.EvidenceItem{{EvidenceID: r.EvidenceID, Tool: r.Tool, Status: statusOK,
		Truncated: r.Truncated, Data: r.Strict}})
	if len(f.SessionActivity) != 1 {
		return report.SessionActivity{}, nil, false
	}
	for _, a := range f.SessionActivity {
		return a, names, true
	}
	return report.SessionActivity{}, nil, false
}

// sessionUse says what a session did. It leads with what the app returned
// through each operation that was new for the account, and names the
// operation as the detail, such as "got 120 distinct records from GET
// /v1/export, an operation its account had never used. It also used GET
// /v1/account." The words hold for any route: they never say what an
// operation means. fresh reports a new operation that returned records.
func sessionUse(a report.SessionActivity, names map[string]string) (text string, fresh bool) {
	var first, known []string
	for _, op := range a.Operations {
		name := names[op.OperationRef]
		if name == "" {
			name = op.OperationRef
		}
		if !op.New {
			known = append(known, name)
			continue
		}
		fresh = fresh || op.Records()
		first = append(first, recordsWords(op)+" from "+name)
	}
	switch {
	case len(first) == 0 && len(known) == 0:
		return "made no request.", false
	case len(first) == 0:
		return "used " + andList(known) + ".", false
	}
	text = "got " + andList(first) + ", " + neverUsed(len(first)) + "."
	if len(known) > 0 {
		text += " It also used " + andList(known) + "."
	}
	return text, fresh
}

// neverUsed names n operations that were new for an account.
func neverUsed(n int) string {
	if n == 1 {
		return "an operation its account had never used"
	}
	return "operations its account had never used"
}

// SignInTree is what the shown sign-in report found, as a small tree: the
// followed sessions, what each did, and for each operation that was new
// for an account, its beats. Position is the session's place in the list
// of the choice, or 0. The session to review comes first.
type SignInTree struct {
	Title    string         `json:"title"`
	Branches []SignInBranch `json:"branches"`
}

// SignInBranch is one followed session. Did lists the operations that
// were not new for its account, and New those that were. Review marks the
// session that the report names for review.
type SignInBranch struct {
	SessionRef string               `json:"session_ref"`
	Account    string               `json:"account"`
	Earlier    string               `json:"earlier"`
	Position   int                  `json:"position,omitempty"`
	Review     bool                 `json:"review"`
	Did        []string             `json:"did"`
	New        []SignInNewOperation `json:"new"`
	Evidence   []string             `json:"evidence"`
}

// SignInNewOperation is an operation that was new for an account, with its
// beats in order: first observed, what the app returned, and the detector's
// check.
type SignInNewOperation struct {
	Operation string       `json:"operation"`
	Beats     []SignInBeat `json:"beats"`
}

// SignInBeat is one beat of a new operation. Kind is first, records, and
// checked for a report that the detector verified, or evidence for the
// rule-based report.
type SignInBeat struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// signInTree builds the tree of the shown report. verified reports that
// the detector verified it; otherwise the rule-based report stands, which
// comes from the evidence alone. The rows add how many earlier sessions
// used an operation that was not new, and the choice the positions.
func signInTree(s SignInView, verified bool, rows []client.OperatorEvidence, choice *InvestigationSessions) *SignInTree {
	t := &SignInTree{Title: countOf(len(s.Followed), "session") + " followed", Branches: []SignInBranch{}}
	pos := map[string]int{}
	if choice != nil {
		for _, m := range choice.Marks {
			pos[m.SessionRef] = m.Position
		}
	}
	checked := SignInBeat{Kind: "checked", Text: "The detector checked"}
	if !verified {
		checked = SignInBeat{Kind: "evidence", Text: "From the evidence alone"}
	}
	review := s.ReviewSession
	if s.Review != nil {
		review = s.Review.SessionRef
	}
	for _, f := range s.Followed {
		b := SignInBranch{SessionRef: f.SessionRef, Account: f.AccountRef, Earlier: countOf(f.EarlierSessions, "earlier session"),
			Position: pos[f.SessionRef], Review: review != "" && f.SessionRef == review, Did: []string{}, New: []SignInNewOperation{},
			Evidence: []string{}}
		if b.Account == "" {
			b.Account = "Unknown account"
		}
		uses := earlierUses(rows, f)
		for _, op := range f.Operations {
			if op.NewForAccount {
				b.New = append(b.New, SignInNewOperation{Operation: op.Name(), Beats: []SignInBeat{
					{Kind: "first", Text: firstBeat},
					{Kind: "records", Text: recordsBeat(op)},
					checked,
				}})
				continue
			}
			did := op.Name()
			if uses[op.OperationRef] > 0 {
				did += ", as before"
			}
			b.Did = append(b.Did, did)
		}
		if len(f.Operations) == 0 {
			b.Did = append(b.Did, "No request")
		}
		for _, id := range f.Evidence {
			if evidenceIDPattern.MatchString(id) {
				b.Evidence = append(b.Evidence, id)
			}
		}
		t.Branches = append(t.Branches, b)
	}
	// The live view shows the branches that fit, from the first, so the
	// session to review leads and is never the branch that it leaves out.
	if i := slices.IndexFunc(t.Branches, func(b SignInBranch) bool { return b.Review }); i > 0 {
		b := t.Branches[i]
		t.Branches = slices.Insert(slices.Delete(t.Branches, i, i+1), 0, b)
	}
	return t
}

// recordsBeat says what the app returned through a new operation: distinct
// records only when every request listed them, and else rows.
func recordsBeat(o SignInOperationView) string {
	switch {
	case o.DistinctRecords != nil && *o.DistinctRecords == 0:
		return "No records"
	case o.DistinctRecords != nil:
		return countOf(*o.DistinctRecords, "distinct record")
	case o.Rows > 0:
		return countOf(o.Rows, "row") + ", distinct count unknown"
	}
	return "No rows"
}

// firstBeat says that an operation was new for the account. The pages
// show what the app returned first, and the operation as its detail.
const firstBeat = "An operation its account had never used"

// earlierUses reads how many earlier sessions of the account used each
// operation, from the session_activity row that the followed session
// cites. It is empty when the row is missing or does not parse.
func earlierUses(rows []client.OperatorEvidence, f SignInSessionView) map[string]int {
	out := map[string]int{}
	if len(f.Evidence) == 0 {
		return out
	}
	for _, r := range rows {
		if r.EvidenceID != f.Evidence[0] || r.Kind != evidenceKindTool || r.Tool != report.ToolSessionActivity || r.Status != statusOK {
			continue
		}
		var d struct {
			SessionRef        string `json:"session_ref"`
			EarlierOperations []struct {
				OperationRef string `json:"operation_ref"`
				Sessions     int    `json:"sessions"`
			} `json:"earlier_operations"`
		}
		if json.Unmarshal(r.Strict, &d) != nil || d.SessionRef != f.SessionRef {
			return out
		}
		for _, e := range d.EarlierOperations {
			out[e.OperationRef] = e.Sessions
		}
		return out
	}
	return out
}

// signInStory is the top of a sign-in case page, in the order that a
// person reads it: what the investigation found, its assessment,
// the detector's fixed statement and the next step. Report is model,
// deterministic or none, and Byline says who wrote the shown report.
// While no checked report shows, Pending says why, and each finding keeps
// its row with PendingLabel in place of a value. Unknowns and Coverage are
// what the detector found itself when it checked the answer, beside the
// assessment; CoverageState is the session coverage when it is not
// complete.
type signInStory struct {
	Report          string
	Byline          string
	BylineIcon      string
	BylineTone      string
	Pending         string
	PendingLabel    string
	Started         string
	StartedEvidence []string
	Followed        string
	Chosen          string
	Tree            *SignInTree
	AssessmentState string
	AssessmentLabel string
	AssessmentTone  string
	Limit           string
	Unknowns        []SignInUnknown
	Coverage        string
	CoverageState   string
	NextStep        string
}

// detectorWords says whose words the unknowns and the coverage beside an
// assessment are.
const detectorWords = "The detector's own text, from its counts and checks. No model wrote it."

// storyPendingLabel stands in for a finding while the investigation runs.
const storyPendingLabel = "Pending"

// signInStoryOf builds the story of a sign-in case page from its view and
// its investigation.
func signInStoryOf(v CaseView, inv *Investigation) *signInStory {
	st := &signInStory{Report: "none", Limit: report.SignInLimit, NextStep: v.NextStep, AssessmentState: "none",
		AssessmentLabel: "Not known yet", AssessmentTone: toneNeutral, BylineIcon: "progress", BylineTone: "plain",
		StartedEvidence: []string{}}
	s, r := v.SignIn, v.Report
	if s == nil || r == nil {
		st.Byline, st.Pending, st.PendingLabel = storyPending(inv)
		if st.PendingLabel != storyPendingLabel {
			st.BylineIcon, st.BylineTone = "gap", toneGap
		}
		st.Started = "Sessions that started in the case window"
		st.Followed = fmt.Sprintf("Sessions that the investigator follows, up to %d, and what each did", report.MaxFollowedSessions)
		return st
	}
	st.Report, st.BylineIcon = string(r.Source), sourceIcon("Investigator")
	switch {
	case r.Source == report.SourceModel && inv != nil && inv.ModelName != "":
		st.Byline = "Written by the investigator (" + inv.ModelName + "). The detector checked it against the evidence."
	case r.Source == report.SourceModel:
		st.Byline = writtenBy(r.Source)
	default:
		st.BylineIcon, st.BylineTone = "gap", toneGap
		st.Byline = "Rule-based report."
		if inv != nil && inv.SourceText != "" {
			st.Byline = inv.SourceText
		}
		if v.Verification == string(cases.Verified) {
			st.Byline += " The detector checked it against the evidence."
		} else {
			st.Byline += " This report comes from the evidence alone."
		}
	}
	switch {
	case len(s.SessionsEvidence) == 0:
		st.Started = "The evidence does not show which sessions started in the case window."
	case s.SessionsStarted == 0:
		st.Started = "No session started in the case window."
	default:
		st.Started = countOf(s.SessionsStarted, "session") + " started in the case window."
	}
	st.StartedEvidence = s.SessionsEvidence
	st.Followed = countOf(len(s.Followed), "session") + " followed"
	if inv != nil && inv.Tree != nil {
		st.Tree = inv.Tree
		st.Followed = inv.Tree.Title
	}
	st.Chosen = followedSummary(s.Followed)
	if inv != nil && inv.Sessions != nil && inv.Sessions.Chosen != "" {
		st.Chosen = inv.Sessions.Chosen
	}
	st.AssessmentState, st.AssessmentLabel, st.AssessmentTone = string(r.Assessment), string(r.Assessment), toneGap
	if a, ok := assessmentLabels[r.Assessment]; ok {
		st.AssessmentLabel, st.AssessmentTone = a.label, a.tone
	}
	st.Unknowns, st.Coverage = s.GroupedUnknowns(), s.CoverageText()
	if st.Coverage != "" {
		st.CoverageState = s.SessionCoverage
	}
	return st
}

// storyPending says why a sign-in case page shows no findings yet, and
// what each finding shows in place of a value.
func storyPending(inv *Investigation) (byline, pending, label string) {
	state := InvestigationNone
	if inv != nil {
		state = inv.State
	}
	switch state {
	case InvestigationDispatched, InvestigationRunning, InvestigationWaiting:
		return "Waiting for the investigator's report.", "The findings show here once the detector has checked the investigator's " +
			"report.", storyPendingLabel
	case InvestigationUnchecked:
		return "The detector could not check the investigator's report.", "This page shows no findings, because the detector checks a " +
			"sign-in report only when it arrives.", "Not known"
	case InvestigationFailed:
		return "The investigation could not finish.", "This page shows no findings. Review the sessions that started during " +
			"the surge by hand.", "Not known"
	}
	return "No investigator report.", "This page shows no findings. Review the sessions that started during the surge by hand.",
		"Not known"
}

// followedSummary says how many sessions the report followed, and how many
// earlier sessions their accounts have.
func followedSummary(followed []SignInSessionView) string {
	if len(followed) == 0 {
		return "The investigator followed no session."
	}
	earlier := make([]int, 0, len(followed))
	for _, f := range followed {
		earlier = append(earlier, f.EarlierSessions)
	}
	return fmt.Sprintf("The investigator followed %s, on %s.", countOf(len(followed), "session"), accountsWith(earlier))
}
