package report

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Text limits, in characters.
const (
	MaxSummaryChars = 400
	MaxTextChars    = 300
)

// List limits keep a report short enough for a person to read at 3 AM.
const (
	MaxObservations = 12
	MaxHypotheses   = 6
	MaxUnknowns     = 8
	MaxCitations    = 16
	MaxMissing      = 8
)

var evidenceIDPattern = regexp.MustCompile(`^E[1-9][0-9]{0,8}$`)

// Problem is one rule that a report breaks.
type Problem struct {
	// Field is the JSON path of the value, such as observations[1].evidence[0].
	Field   string `json:"field"`
	Message string `json:"message"`
}

func (p Problem) String() string { return p.Field + ": " + p.Message }

// Validate checks r against the facts of its case and returns every problem
// it finds. A valid report returns nil.
func Validate(r Report, f Facts) []Problem {
	c := newChecker(f)

	if !validAssessment(r.Assessment) {
		c.add("assessment", "must be one of suspected_misuse, attributed_to_approved_job, insufficient_evidence, no_issue_observed")
	}
	c.prose("summary", r.Summary, MaxSummaryChars)
	c.measured("summary", r.Summary)

	switch n := len(r.Observations); {
	case n == 0:
		c.add("observations", "must list at least one observation")
	case n > MaxObservations:
		c.add("observations", "has %d entries; the limit is %d", n, MaxObservations)
	}
	for i, o := range r.Observations {
		field := fmt.Sprintf("observations[%d]", i)
		c.prose(field+".text", o.Text, MaxTextChars)
		c.measured(field+".text", o.Text)
		c.cites(field+".evidence", o.Evidence, 1)
	}

	switch n := len(r.Hypotheses); {
	case n == 0:
		c.add("hypotheses", "must list at least one hypothesis, including a competing explanation")
	case n > MaxHypotheses:
		c.add("hypotheses", "has %d entries; the limit is %d", n, MaxHypotheses)
	}
	for i, h := range r.Hypotheses {
		field := fmt.Sprintf("hypotheses[%d]", i)
		c.prose(field+".text", h.Text, MaxTextChars)
		c.measured(field+".text", h.Text)
		minCites := 1
		switch h.Status {
		case HypothesisSupported, HypothesisContradicted:
		case HypothesisOpen:
			minCites = 0
		default:
			c.add(field+".status", "must be supported, contradicted or open")
		}
		c.cites(field+".evidence", h.Evidence, minCites)
		c.prose(field+".would_distinguish", h.WouldDistinguish, MaxTextChars)
	}

	switch n := len(r.Unknowns); {
	case n == 0:
		c.add("unknowns", "must list at least one thing the evidence cannot tell")
	case n > MaxUnknowns:
		c.add("unknowns", "has %d entries; the limit is %d", n, MaxUnknowns)
	}
	for i, u := range r.Unknowns {
		c.prose(fmt.Sprintf("unknowns[%d]", i), u, MaxTextChars)
	}

	a := r.RecommendedAction
	if !validActionType(a.Type) {
		c.add("recommended_action.type", "must be one of review_suspension_and_rotation, review_provider_guidance, preserve_evidence_and_escalate, observe")
	}
	c.prose("recommended_action.rationale", a.Rationale, MaxTextChars)
	c.prose("recommended_action.impact", a.Impact, MaxTextChars)
	c.cites("recommended_action.evidence", a.Evidence, 1)

	if r.Source != SourceModel && r.Source != SourceDeterministic {
		c.add("source", "must be model or deterministic")
	}

	c.consistency(r)
	return c.problems
}

// consistency checks the attribution, the assessment and the action against
// the facts.
func (c *checker) consistency(r Report) {
	want := c.facts.attribution()
	if r.Attribution != want {
		if c.facts.Jobs == nil {
			c.add("attribution", "no match_jobs result for the signal window exists, so it must be matched_requests 0, unmatched_requests 0, coverage none")
		} else {
			c.add("attribution", "must equal the match_jobs result for the signal window: matched_requests %d, unmatched_requests %d, coverage %s",
				want.MatchedRequests, want.UnmatchedRequests, want.Coverage)
		}
	}
	if !validAssessment(r.Assessment) {
		return
	}
	allowed, why := allowedAssessments(c.facts)
	if !slices.Contains(allowed, r.Assessment) {
		c.add("assessment", "must be %s, because %s", orList(allowed), why)
		return
	}
	if !validActionType(r.RecommendedAction.Type) {
		return
	}
	actions, why := allowedActions(r.Assessment, c.facts)
	if !slices.Contains(actions, r.RecommendedAction.Type) {
		c.add("recommended_action.type", "must be %s for %s, because %s", orList(actions), r.Assessment, why)
	}
}

// allowedAssessments returns the assessments that the facts permit, and the
// reason in words.
func allowedAssessments(f Facts) ([]Assessment, string) {
	attr := f.attribution()
	switch {
	case f.shortfall():
		return []Assessment{AssessmentInsufficientEvidence},
			"the evidence for the signal window holds fewer requests than the signal counted"
	case f.Jobs == nil:
		return []Assessment{AssessmentInsufficientEvidence},
			"no match_jobs result for the signal window exists, so attribution is unknown"
	case attr.Coverage == CoverageComplete && attr.UnmatchedRequests > 0:
		return []Assessment{AssessmentSuspectedMisuse, AssessmentInsufficientEvidence},
			fmt.Sprintf("coverage is complete and %d requests match no approved job", attr.UnmatchedRequests)
	case attr.Coverage == CoverageComplete:
		return []Assessment{AssessmentAttributed, AssessmentNoIssueObserved, AssessmentInsufficientEvidence},
			"coverage is complete and every request matches an approved job"
	case attr.UnmatchedRequests > 0:
		return []Assessment{AssessmentInsufficientEvidence},
			fmt.Sprintf("scheduler coverage is %s, so unmatched requests may belong to jobs that the scheduler has not reported yet", attr.Coverage)
	default:
		return []Assessment{AssessmentInsufficientEvidence},
			fmt.Sprintf("scheduler coverage is %s, so the scheduler has not vouched for every approved job in the window", attr.Coverage)
	}
}

// allowedActions returns the actions that an assessment permits under the
// facts, and the reason in words.
func allowedActions(a Assessment, f Facts) ([]ActionType, string) {
	switch a {
	case AssessmentSuspectedMisuse:
		return []ActionType{ActionReviewSuspension, ActionPreserveAndEscalate}, "requests may come from outside the approved jobs"
	case AssessmentInsufficientEvidence:
		return []ActionType{ActionPreserveAndEscalate, ActionReviewSuspension}, "the evidence cannot settle the case"
	case AssessmentAttributed:
		if f.advisoryRuledOut() {
			return []ActionType{ActionObserve, ActionReviewProviderGuidance}, "no provider advisory applies"
		}
		return []ActionType{ActionReviewProviderGuidance}, "a provider advisory applies or its check gave no clear answer"
	case AssessmentNoIssueObserved:
		if f.advisoryRuledOut() {
			return []ActionType{ActionObserve}, "no provider advisory applies"
		}
		return []ActionType{ActionReviewProviderGuidance}, "a provider advisory applies or its check gave no clear answer"
	}
	return nil, "the assessment is unknown"
}

// ValidateTriage checks a Guard triage against the facts of its case and
// returns every problem it finds. A valid triage returns nil.
func ValidateTriage(t Triage, f Facts) []Problem {
	c := newChecker(f)
	switch t.Decision {
	case DecisionObserve:
		if j := f.Jobs; j == nil || j.Coverage != CoverageComplete || j.Unmatched != 0 || f.shortfall() {
			c.add("decision", "observe needs a match_jobs result for the signal window with complete coverage, no unmatched requests and at least as many requests as the signal counted")
		}
	case DecisionEscalate, DecisionInsufficientEvidence:
	default:
		c.add("decision", "must be observe, escalate or insufficient_evidence")
	}
	c.prose("hypothesis", t.Hypothesis, MaxTextChars)
	if len(t.Missing) > MaxMissing {
		c.add("missing", "has %d entries; the limit is %d", len(t.Missing), MaxMissing)
	}
	for i, m := range t.Missing {
		c.prose(fmt.Sprintf("missing[%d]", i), m, MaxTextChars)
	}
	c.cites("evidence", t.Evidence, 1)
	return c.problems
}

type checker struct {
	facts    Facts
	known    map[string]bool
	problems []Problem
	// numbers turns on the number rule of measured.
	numbers bool
}

func newChecker(f Facts) *checker {
	known := make(map[string]bool, len(f.EvidenceIDs))
	for _, id := range f.EvidenceIDs {
		known[id] = true
	}
	return &checker{facts: f, known: known, numbers: f.Shape != nil}
}

func (c *checker) add(field, format string, args ...any) {
	c.problems = append(c.problems, Problem{Field: field, Message: fmt.Sprintf(format, args...)})
}

// prose checks a required free-text field: its length, its characters and
// the proof words.
func (c *checker) prose(field, s string, limit int) { c.proseNaming(field, s, s, limit) }

// proseNaming is prose for a text that may name a route, whose own words
// claim nothing: claims is the text without its route names.
func (c *checker) proseNaming(field, s, claims string, limit int) {
	switch {
	case blank(s):
		c.add(field, "is empty")
		return
	case !utf8.ValidString(s):
		c.add(field, "is not valid UTF-8")
		return
	}
	if n := utf8.RuneCountInString(s); n > limit {
		c.add(field, "has %d characters; the limit is %d", n, limit)
	}
	if hasControl(s) {
		c.add(field, "contains a control, format or line separator character")
	}
	if w := proofWord(claims); w != "" {
		c.add(field, "must not say %q; the evidence cannot prove misuse (\"not %s\" is fine)", w, w)
	}
	if hasLink(s) {
		c.add(field, "must not hold a link or web address")
	}
}

// hasLink reports text that a viewer could turn into a link: a scheme
// separator or a "www." host, in any letter case.
func hasLink(s string) bool {
	return strings.Contains(s, "://") || strings.Contains(strings.ToLower(s), "www.")
}

// proofWord returns the first of the words "confirmed", "proven", "proves"
// and "proof" in s, matched as whole words in any letter case, unless the
// word right before it is "not" or "no" and only whitespace separates the
// two. So "not confirmed", "no proof" and "unconfirmed" pass, and "breach
// confirmed" and "No. Confirmed theft." do not.
func proofWord(s string) string {
	ws := wordsOf(s)
	for i, w := range ws {
		switch w.lower {
		case "confirmed", "proven", "proves", "proof":
			if i > 0 && (ws[i-1].lower == "not" || ws[i-1].lower == "no") &&
				strings.TrimFunc(s[ws[i-1].end:w.start], unicode.IsSpace) == "" {
				continue
			}
			return w.lower
		}
	}
	return ""
}

// word is a run of letters and digits in a text, with its byte offsets.
type word struct {
	lower      string
	start, end int
}

func wordsOf(s string) []word {
	var out []word
	start := -1
	for i, r := range s {
		inWord := unicode.IsLetter(r) || unicode.IsDigit(r)
		switch {
		case inWord && start < 0:
			start = i
		case !inWord && start >= 0:
			out = append(out, word{lower: strings.ToLower(s[start:i]), start: start, end: i})
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, word{lower: strings.ToLower(s[start:]), start: start, end: len(s)})
	}
	return out
}

// cites checks a list of evidence IDs. An ID that does not look like one is
// not quoted back, so a problem never carries arbitrary model text.
func (c *checker) cites(field string, ids []string, min int) {
	if len(ids) < min {
		c.add(field, "must cite at least %d evidence ID", min)
	}
	if len(ids) > MaxCitations {
		c.add(field, "cites %d IDs; the limit is %d", len(ids), MaxCitations)
	}
	for i, id := range ids {
		switch {
		case !evidenceIDPattern.MatchString(id):
			c.add(fmt.Sprintf("%s[%d]", field, i), "is not an evidence ID such as E2")
		case !c.known[id]:
			c.add(fmt.Sprintf("%s[%d]", field, i), "%s does not exist in this case", id)
		}
	}
}

// hasControl reports a hidden character in s.
func hasControl(s string) bool {
	for _, r := range s {
		if hidden(r) {
			return true
		}
	}
	return false
}

// hidden reports control characters, including newlines and tabs, format
// characters such as bidirectional overrides, the Unicode line and
// paragraph separators, variation selectors and other characters that
// render as nothing, such as U+3164. Each can make text read differently on
// screen than it is stored, or look filled when it is blank.
func hidden(r rune) bool {
	return unicode.IsControl(r) ||
		unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// blank reports a text that holds nothing but whitespace and hidden
// characters.
func blank(s string) bool {
	for _, r := range s {
		if !unicode.IsSpace(r) && !hidden(r) {
			return false
		}
	}
	return true
}

func orList[T ~string](vs []T) string {
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = string(v)
	}
	switch len(parts) {
	case 0:
		return "nothing"
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " or " + parts[len(parts)-1]
}

func validAssessment(a Assessment) bool {
	switch a {
	case AssessmentSuspectedMisuse, AssessmentAttributed, AssessmentInsufficientEvidence, AssessmentNoIssueObserved:
		return true
	}
	return false
}

func validActionType(t ActionType) bool {
	switch t {
	case ActionReviewSuspension, ActionReviewProviderGuidance, ActionPreserveAndEscalate, ActionObserve:
		return true
	}
	return false
}
