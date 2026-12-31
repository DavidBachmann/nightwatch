package report

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// AnswerVerdict says how an answer to a person's question relates to it.
type AnswerVerdict string

// The verdicts of an answer.
const (
	AnswerGiven       AnswerVerdict = "answered"
	AnswerCannotTell  AnswerVerdict = "cannot_tell"
	AnswerNotPossible AnswerVerdict = "not_possible"
)

// Answer is a model's answer to a person's question about a surge case.
type Answer struct {
	Verdict  AnswerVerdict `json:"verdict"`
	Text     string        `json:"answer"`
	Evidence []string      `json:"evidence"`
}

const (
	cannotTellOpening  = "I cannot tell."
	notPossibleOpening = "I cannot do that. I can only read the logs of this case."
	// gapsNote comes after an answer that rests on an incomplete history.
	gapsNote = "The earlier logs have gaps."
)

var (
	repeatedOpening = regexp.MustCompile(`^(I c|C)annot (tell|do that)[.:]\s*`)
	rowWord         = regexp.MustCompile(`\b([0-9]+) row(s?)\b`)
	ownOpening      = regexp.MustCompile(`^(I c|C)annot tell\b`)
)

// Shown is the answer as people read it: the fixed opening of the verdict
// and the text. A definite answer from an incomplete history says so.
func (a Answer) Shown(f WatchFacts) string {
	text := strings.TrimSpace(repeatedOpening.ReplaceAllString(a.Text, ""))
	// The tools count rows. A person reads about records.
	text = rowWord.ReplaceAllString(text, "$1 record$2")
	if first, size := utf8.DecodeRuneInString(text); size > 0 && text != a.Text {
		text = strings.ToUpper(string(first)) + text[size:]
	}
	switch {
	case a.Verdict == AnswerNotPossible:
		return strings.TrimSpace(notPossibleOpening + " " + text)
	case a.Verdict == AnswerCannotTell:
		if at := ownOpening.FindStringIndex(text); at != nil {
			return "I cannot tell" + text[at[1]:]
		}
		return strings.TrimSpace(cannotTellOpening + " " + text)
	case a.Verdict == AnswerGiven && slices.ContainsFunc(f.Comparisons, func(c WatchComparison) bool {
		return slices.Contains(a.Evidence, c.EvidenceID) && c.incompleteHistory()
	}):
		return text + " " + gapsNote
	}
	return text
}

func (c WatchComparison) incompleteHistory() bool {
	for i, p := range c.Stated.Periods {
		if c.Stated.Earlier(i) && p.Coverage != requestset.Complete {
			return true
		}
	}
	return false
}

var (
	answerClock = regexp.MustCompile(`(?:^|[^0-9:])(([01][0-9]|2[0-3]):[0-5][0-9](:[0-5][0-9])?)`)
	countWord   = regexp.MustCompile(`(?i)\b(two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|twenty|thirty|forty|fifty|dozens?|hundreds?|thousands?|millions?|half|double|twice|triple)\b`)
	neverWord   = regexp.MustCompile(`(?i)\bnever\b`)
	// allClear finds what no log shows: that all is well, that somebody
	// approved it or acted on it, or what the reader should leave alone.
	allClear = regexp.MustCompile(`(?i)\b(all is well|all (is )?(good|clear)|nothing to (worry|do)|false alarm|(no|not an?|not any) (sign of an? |sign of )?(attack|threat|breach|problem|issue)|` +
		`(do|does|did) not (show|see|find) (an?|any) (attack|threat|breach|problem|issue)|no (action|need)|ignore|` +
		`(is|are|was|were|looks?|seems?|appears?|as) (all |quite |completely |perfectly |just |only )?(fine|safe|harmless|benign|okay|ok|normal|expected|routine)|` +
		`legitimate|approved|authori[sz]ed|planned|scheduled|revoked|disabled|deactivated|suspended|rotated|resolved)\b`)
	dayCount   = regexp.MustCompile(`(?i)\b([0-9]+) (?:(?:earlier|previous|prior|past|last|complete|other|preceding) )*days?\b`)
	openClause = regexp.MustCompile(`(?i)\b(cannot|can't|whether|if|not (say|tell|show))\b[^.!?]*$`)
	// newClause starts a statement of its own after an open one.
	newClause = regexp.MustCompile(`(?i)(,|;|:|\b(and|but|so)\b)\s*((and|but|so)\s+)?(it|this|that|these|they|the|there|no|you|your|nothing|everything|all)\b`)
	// webAddress finds a host without a scheme, which a chat can make a link.
	webAddress = regexp.MustCompile(`(?i)[a-z0-9-]\.[a-z]{2,}`)
	notHourAgo = regexp.MustCompile(`(?i)\bnot in the hour before\b`)
)

// ValidateAnswer checks an answer against the facts of its question: every
// number, time, date and name must be in the results. The answer can also
// name a ref of the question. The check proves the numbers, and not that the
// answer means what the person asked.
func ValidateAnswer(question string, a Answer, f WatchFacts) []Problem {
	c := newChecker(Facts{EvidenceIDs: f.EvidenceIDs})
	names := f.names()
	for _, ref := range refsPattern.FindAllString(question, -1) {
		names.refs[ref] = true
	}
	rest := names.withoutRoutes(a.Text)
	c.proseNaming("answer", a.Text, rest, MaxTextChars)
	for _, problem := range names.check(rest) {
		c.add("answer", "%s", problem)
	}
	clocks := f.clocks()
	for _, m := range answerClock.FindAllStringSubmatch(rest, -1) {
		if !clocks[m[1]] {
			c.add("answer", "states the time %s, but no result holds it. Copy times from the results, to the second", m[1])
		}
	}
	if w := countWord.FindString(rest); w != "" {
		c.add("answer", "says %q. Write a count in digits, copied from a result, or leave it out", strings.ToLower(w))
	}
	if neverWord.MatchString(rest) {
		c.add("answer", "says never, but the logs hold only about one hour of each earlier day. Name the time that you looked at, such as: not in the hour before, and not at the same time on the 7 days before")
	}
	for _, m := range allClear.FindAllStringIndex(rest, -1) {
		if open := openClause.FindString(rest[:m[0]]); open == "" || newClause.MatchString(open) {
			c.add("answer", "says %q. The logs show requests, and not intent, an approval or what a person did, so leave that out", strings.ToLower(rest[m[0]:m[1]]))
			break
		}
	}
	if webAddress.MatchString(rest) {
		c.add("answer", "must not hold a web address")
	}
	if notHourAgo.MatchString(rest) && f.namesRegionOfHourBefore(rest) {
		c.add("answer", "says not in the hour before, but a region that it names has requests in P1")
	}
	days := f.earlierDays()
	for _, m := range dayCount.FindAllStringSubmatch(rest, -1) {
		if n, err := strconv.Atoi(m[1]); err != nil || !days[n] {
			c.add("answer", "states %s earlier days, but no result covers that many days. Leave the number of days out, or write the 7 days before", m[1])
		}
	}
	c.watchCites("evidence", a.Evidence)
	switch a.Verdict {
	case AnswerCannotTell, AnswerNotPossible:
	case AnswerGiven:
		if !slices.ContainsFunc(a.Evidence, func(id string) bool { return id != f.Signal.EvidenceID }) {
			c.add("evidence", "must cite a tool result, not only the signal")
		}
	default:
		c.add("verdict", "must be answered, cannot_tell or not_possible")
	}
	return c.problems
}

// namesRegionOfHourBefore reports whether text names a region that has
// requests in the hour before the alert.
func (f WatchFacts) namesRegionOfHourBefore(text string) bool {
	for _, c := range f.Comparisons {
		if c.Stated.GroupBy != requestset.ByRegion || len(c.Stated.Periods) < 2 {
			continue
		}
		for _, g := range c.Stated.Groups {
			if g.Requests[1] > 0 && slices.ContainsFunc(strings.FieldsFunc(text, notInRegion), func(w string) bool { return w == g.Key }) {
				return true
			}
		}
	}
	return false
}

func notInRegion(r rune) bool { return r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) }

// earlierDays lists the numbers of days that an answer may state: how many
// the results hold, how many of these are complete, and on how many a group
// has requests. The hour before is an earlier period too, and no day.
func (f WatchFacts) earlierDays() map[int]bool {
	out := map[int]bool{}
	for _, c := range f.Comparisons {
		day := func(i int) bool { return c.Stated.Periods[0].Start.Sub(c.Stated.Periods[i].Start) > 12*time.Hour }
		all, complete := 0, 0
		used := make([]int, len(c.Stated.Groups))
		for i, p := range c.Stated.Periods {
			if !day(i) {
				continue
			}
			all++
			if p.Coverage == requestset.Complete {
				complete++
			}
			for k, g := range c.Stated.Groups {
				if g.Requests[i] > 0 {
					used[k]++
				}
			}
		}
		out[all], out[complete] = true, true
		for _, n := range used {
			out[n] = true
		}
	}
	return out
}

// clocks lists every clock time that an answer may state, to the minute and
// to the second.
func (f WatchFacts) clocks() map[string]bool {
	out := map[string]bool{}
	add := func(ts ...time.Time) {
		for _, t := range ts {
			out[t.UTC().Format("15:04")], out[t.UTC().Format(time.TimeOnly)] = true, true
		}
	}
	add(f.Signal.WindowStart, f.Signal.WindowEnd)
	for _, s := range f.Summaries {
		add(s.Answer.Start, s.Answer.End)
		for _, g := range s.Answer.Groups {
			add(g.FirstAt, g.LastAt)
		}
	}
	for _, c := range f.Comparisons {
		for _, p := range c.Stated.Periods {
			add(p.Start, p.End)
		}
	}
	return out
}
