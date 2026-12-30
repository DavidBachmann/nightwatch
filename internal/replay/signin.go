package replay

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// The sign-in story of a public frame: the sessions that started in the
// case window, the ones that the investigator followed, and what the shown
// report found. A session or an account shows only by its replay-local
// name. An operation is public only when the route list holds it. Every
// text is rebuilt here from checked counts, flags and allowlisted names.

const countWords = `([0-9]{1,3}(?:,[0-9]{3}){0,5})`

var (
	// earlierPattern matches Watchman's count of a session's earlier
	// sessions, such as "2 earlier sessions".
	earlierPattern = regexp.MustCompile(`^` + countWords + ` earlier sessions?$`)
	// usePattern matches the head of Watchman's list of the operations
	// that a session used: a name, the records of a new operation, and
	// the separator to the next name. A name that the pattern splits
	// wrongly only becomes the fixed word for an unlisted operation.
	usePattern = regexp.MustCompile(`^(.+?)(?: \(new for the account, (no records|no rows|` + countWords + ` distinct records?|` +
		countWords + ` rows?, distinct count unknown)\))?(, | and |$)`)
	recordsPattern = regexp.MustCompile(`^` + countWords + ` (distinct records?|rows?, distinct count unknown)$`)
)

// The fixed words of the sign-in story, as Watchman writes them.
const (
	sessionsByText  = "Chosen by the investigator on Fly Sprite"
	sessionsViaText = "Its model calls go through a Sprites connector."
	noRequestText   = "made no request."
	unknownAccount  = "Unknown account"
	asBefore        = ", as before"
	treeNoRequest   = "No request"
)

var (
	beatKindSet = []string{"first", "records", "checked", "evidence"}
	beatTexts   = map[string]string{"first": "First observed for this account", "checked": "Watchman checked",
		"evidence": "From the evidence alone"}
)

// parseCount reads a count with commas between groups, such as 2,844.
func parseCount(s string) (int, bool) {
	n, err := strconv.Atoi(strings.ReplaceAll(s, ",", ""))
	return n, err == nil && n >= 0 && n <= maxCount
}

// Refs maps the session and account references of a capture to
// replay-local names, such as "Session 3" and "Account 1". The names count
// up in the order in which the mapping first meets each reference, so no
// part of a reference shapes its name. The mapping stays with the
// publisher: no public file holds it.
type Refs struct {
	sessions, accounts map[string]string
}

func newRefs() *Refs { return &Refs{sessions: map[string]string{}, accounts: map[string]string{}} }

func localName(m map[string]string, noun, ref string) string {
	if n, ok := m[ref]; ok {
		return n
	}
	n := fmt.Sprintf("%s %d", noun, len(m)+1)
	m[ref] = n
	return n
}

// sessionRef returns the replay-local name of a session. While the
// renderer checks the public frames, the name is local already.
func (c *conv) sessionRef(f, v string, optional bool) string {
	switch {
	case v == "" && optional:
		return ""
	case c.s.local:
		return c.match(f, v, localSessionPattern, "Session 3")
	case c.match(f, v, sessionRefPattern, "sess- and 16 hex digits") == "":
		return ""
	}
	return localName(c.refs.sessions, "Session", v)
}

// accountRef returns the replay-local name of an account, and empty for
// an unknown account.
func (c *conv) accountRef(f, v string) string {
	switch {
	case v == "":
		return ""
	case c.s.local:
		return c.match(f, v, localAccountPattern, "Account 1")
	case c.match(f, v, accountRefPattern, "acct- and 4 digits") == "":
		return ""
	}
	return localName(c.refs.accounts, "Account", v)
}

// earlier reads and rewrites Watchman's count of earlier sessions. Empty
// stays empty: Watchman leaves it so when the session's row did not parse.
func (c *conv) earlier(f, v string) (string, int) {
	if v == "" {
		return "", 0
	}
	m := earlierPattern.FindStringSubmatch(v)
	n, ok := 0, m != nil
	if ok {
		n, ok = parseCount(m[1])
	}
	if !ok {
		c.fail(f, "not a count of earlier sessions")
		return "", 0
	}
	return countOf(n, "earlier session"), n
}

// records rewrites what an app returned through a new operation from its
// count, in the case that Watchman wrote it.
func (c *conv) records(f, v string) string {
	switch v {
	case "no records", "no rows", "No records", "No rows":
		return v
	}
	if m := recordsPattern.FindStringSubmatch(v); m != nil {
		if n, ok := parseCount(m[1]); ok {
			if strings.HasPrefix(m[2], "distinct") {
				return countOf(n, "distinct record")
			}
			return countOf(n, "row") + ", distinct count unknown"
		}
	}
	c.fail(f, "not a count of records or rows")
	return ""
}

// useText rebuilds what a followed session did. Watchman writes "used A,
// B (new for the account, 847 distinct records) and C." or "made no
// request."; the public text keeps the structure and the counts, and names
// only allowlisted operations.
func (c *conv) useText(f, text, result string) string {
	if result != "ok" {
		return callLabel(report.ToolSessionActivity, result) + "."
	}
	if text == noRequestText {
		return text
	}
	body, okPrefix := strings.CutPrefix(text, "used ")
	body, okSuffix := strings.CutSuffix(body, ".")
	if !okPrefix || !okSuffix || body == "" {
		c.fail(f, "not the words of a followed session")
		return ""
	}
	var uses []string
	for body != "" {
		m := usePattern.FindStringSubmatch(body)
		if m == nil || len(uses) >= maxList {
			c.fail(f, "not a list of operations")
			return ""
		}
		use := c.s.Routes.shown(m[1])
		if m[2] != "" {
			use += " (new for the account, " + c.records(f, m[2]) + ")"
		}
		uses = append(uses, use)
		body = body[len(m[0]):]
		if m[len(m)-1] != "" && body == "" {
			c.fail(f, "a list of operations that ends in a separator")
			return ""
		}
	}
	return "used " + andWords(uses) + "."
}

// andWords joins words as "a", "a and b" or "a, b and c".
func andWords(words []string) string {
	if n := len(words); n > 1 {
		return strings.Join(words[:n-1], ", ") + " and " + words[n-1]
	}
	return strings.Join(words, "")
}

// sessions converts the choice of a sign-in investigation. batches are
// the converted batches of the same investigation, whose headings the
// follow-up steps share.
func (c *conv) sessions(f string, v *watchman.InvestigationSessions, batches []Batch) *Sessions {
	if v == nil {
		return nil
	}
	o := &Sessions{EvidenceID: c.evidenceID(f+".evidence_id", v.EvidenceID), At: c.at(f+".at", v.At),
		Started: c.countInt(f+".started", v.Started), Marks: []Mark{}, Steps: []FollowUp{}, Unlisted: c.countInt(f+".unlisted", v.Unlisted)}
	o.StartedText = countOf(o.Started, "session") + " started"
	if v.LimitText != "" {
		o.LimitText = fmt.Sprintf("Up to %d follow-ups", report.MaxFollowedSessions)
	}
	for i, m := range list(c, f+".marks", v.Marks) {
		p := fmt.Sprintf("%s.marks[%d]", f, i)
		mk := Mark{Position: c.countInt(p+".position", m.Position), SessionRef: c.sessionRef(p+".session_ref", m.SessionRef, false),
			AccountRef: c.accountRef(p+".account_ref", m.AccountRef), Earlier: c.countInt(p+".earlier_sessions", m.Earlier),
			Followed: m.Followed, New: m.New}
		mk.Label = markLabel(mk)
		o.Marks = append(o.Marks, mk)
	}
	if o.Unlisted > 0 {
		o.UnlistedText = fmt.Sprintf("%s more started. The list shows the first %d.", thousands(o.Unlisted), len(o.Marks))
	}
	var followed []Branch
	var picked []int
	for i, s := range list(c, f+".steps", v.Steps) {
		p := fmt.Sprintf("%s.steps[%d]", f, i)
		st := FollowUp{Turn: c.turn(p+".turn", s.Turn), At: c.at(p+".at", s.At), Branches: []Branch{}}
		for j, b := range list(c, p+".branches", s.Branches) {
			q := fmt.Sprintf("%s.branches[%d]", p, j)
			br := Branch{Position: c.countInt(q+".position", b.Position), SessionRef: c.sessionRef(q+".session_ref", b.SessionRef, true),
				Account: c.accountRef(q+".account", b.Account), New: b.New, Chosen: b.Chosen,
				Result: c.oneOf(q+".result", b.Result, callResults), EvidenceID: c.optionalEvidenceID(q+".evidence_id", b.EvidenceID)}
			var n int
			br.Earlier, n = c.earlier(q+".earlier", b.Earlier)
			br.Text = c.useText(q+".text", b.Text, br.Result)
			st.Branches = append(st.Branches, br)
			if br.Result == "ok" {
				followed, picked = append(followed, br), append(picked, n)
			}
		}
		st.Heading = followHeading(st, batches)
		o.Steps = append(o.Steps, st)
	}
	if v.Chosen != "" {
		o.Chosen = choiceText(o.Marks, followed, picked)
	}
	if v.By != "" {
		o.By, o.Via = sessionsByText, sessionsViaText
	}
	return o
}

// followHeading is the heading of the batch that holds the step's calls,
// or the heading that such a batch would get.
func followHeading(st FollowUp, batches []Batch) string {
	for _, b := range batches {
		if !b.Earlier && b.Turn == st.Turn && b.At.Equal(st.At) {
			return b.Heading
		}
	}
	b := Batch{Kind: "checks", Turn: st.Turn}
	if st.Turn > 0 {
		b.Kind = "turn"
	}
	for _, br := range st.Branches {
		origin := "further"
		if br.Chosen {
			origin = "chosen"
		}
		b.Calls = append(b.Calls, Call{Origin: origin})
	}
	return batchHeading(b)
}

// markLabel describes one mark in words, as Watchman does, with the
// replay-local names.
func markLabel(m Mark) string {
	account := "an unknown account"
	if m.AccountRef != "" {
		account = m.AccountRef
	}
	text := fmt.Sprintf("%s: %s, %s", m.SessionRef, account, countOf(m.Earlier, "earlier session"))
	switch {
	case m.New:
		return text + ", followed, used an operation new for its account."
	case m.Followed:
		return text + ", followed."
	}
	return text + ", not followed."
}

// choiceText says in counts which accounts the investigator followed and
// which the list holds besides them, as Watchman does.
func choiceText(marks []Mark, followed []Branch, picked []int) string {
	if len(followed) == 0 {
		return ""
	}
	chose := true
	seen := map[string]bool{}
	for _, b := range followed {
		chose = chose && b.Chosen
		seen[b.SessionRef] = true
	}
	var others []int
	for _, m := range marks {
		if !seen[m.SessionRef] {
			others = append(others, m.Earlier)
		}
	}
	verb := "followed"
	if chose {
		verb = "chose"
	}
	text := fmt.Sprintf("The investigator %s %s, on %s.", verb, countOf(len(picked), "session"), accountsWith(picked))
	if len(others) > 0 {
		text += fmt.Sprintf(" The other %s belong to %s.", countOf(len(others), "listed session"), accountsWith(others))
	}
	return text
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

// tree converts what a shown sign-in report found.
func (c *conv) tree(f string, v *watchman.SignInTree) *Tree {
	if v == nil {
		return nil
	}
	o := &Tree{Branches: []TreeBranch{}}
	for i, b := range list(c, f+".branches", v.Branches) {
		p := fmt.Sprintf("%s.branches[%d]", f, i)
		tb := TreeBranch{SessionRef: c.sessionRef(p+".session_ref", b.SessionRef, false), Account: unknownAccount,
			Position: c.countInt(p+".position", b.Position), Review: b.Review, Did: []string{}, New: []NewOperation{},
			Evidence: c.evidenceIDs(p+".evidence", b.Evidence)}
		if b.Account != unknownAccount {
			if tb.Account = c.accountRef(p+".account", b.Account); tb.Account == "" {
				c.fail(p+".account", "empty")
			}
		}
		tb.Earlier, _ = c.earlier(p+".earlier", b.Earlier)
		for _, d := range list(c, p+".did", b.Did) {
			tb.Did = append(tb.Did, c.did(d))
		}
		for j, n := range list(c, p+".new", b.New) {
			q := fmt.Sprintf("%s.new[%d]", p, j)
			op := NewOperation{Operation: c.s.Routes.shown(n.Operation), Beats: []Beat{}}
			for k, bt := range list(c, q+".beats", n.Beats) {
				op.Beats = append(op.Beats, c.beat(fmt.Sprintf("%s.beats[%d]", q, k), bt))
			}
			tb.New = append(tb.New, op)
		}
		o.Branches = append(o.Branches, tb)
	}
	o.Title = countOf(len(o.Branches), "session") + " followed"
	return o
}

// did rewrites one operation that a followed session used that was not
// new for its account.
func (c *conv) did(v string) string {
	if v == treeNoRequest {
		return v
	}
	if name, ok := strings.CutSuffix(v, asBefore); ok {
		return c.s.Routes.shown(name) + asBefore
	}
	return c.s.Routes.shown(v)
}

func (c *conv) beat(f string, b watchman.SignInBeat) Beat {
	o := Beat{Kind: c.oneOf(f+".kind", b.Kind, beatKindSet)}
	if o.Kind == "records" {
		o.Text = c.records(f+".text", b.Text)
		return o
	}
	o.Text = beatTexts[o.Kind]
	return o
}

// operation returns an allowlisted operation, or empty.
func (c *conv) operation(v string) string {
	if c.s.Routes.Allows(v) {
		return v
	}
	return ""
}
