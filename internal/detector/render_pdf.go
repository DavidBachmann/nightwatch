package detector

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/pdf"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Bounds on what one PDF shows. A checked report stays well inside them. A
// file that is longer than maxPDFBytes gets shorter texts, so it stays far
// below the notifier's limit for a case file.
const (
	maxPDFBytes      = 512 << 10
	maxPDFRunes      = 1200
	minPDFRunes      = 75
	maxPDFItems      = 20
	maxFrontGaps     = 2
	maxPDFLines      = 60
	maxPDFFirstSteps = 10
	maxPDFLastSteps  = 50
)

// Fixed texts of the PDF, which is a file and not a live page.
const (
	pdfUncheckedStep = "Open the operator page once the evidence service responds. Until then, review the evidence by hand."
	pdfIntro         = "Nightwatch watches the logs of an application and opens a case when it sees something unusual. " +
		"An AI investigator can look into a case. A separate program, the detector, checks its answer."
	pdfRuleReport    = "Fixed rules wrote this from the evidence alone. The AI investigator did not write it."
	pdfNoReport      = "This version holds no report."
	baselineStepLead = "Next step for the operator: "
)

// The severity colors of the pages, as text.
var (
	pdfCritical = pdf.Color{R: 0xb8, G: 0x32, B: 0x2a}
	pdfModerate = pdf.Color{R: 0xb4, G: 0x53, B: 0x09}
)

// casePDF writes one case into a document and remembers whether it cut
// anything.
type casePDF struct {
	*pdf.Doc
	v CaseView
	// limit is the most runes that one text shows.
	limit int
	short bool
	// first is what the first page holds, and firstCut says that it cut a
	// text.
	first    frontPage
	firstCut bool
	// names are the real names behind the aliases of the report, such as C1.
	// named holds the aliases that the current section already explained.
	names map[string]string
	named map[string]bool
}

// frontPage is one way to fill the first page, which must say on its own
// what happened, what was found and what to do next. intro explains
// Nightwatch, reasons adds why the next step is due and what it changes,
// tight saves room with plain headings, and runes bounds each text.
type frontPage struct {
	intro, reasons, unknowns, tight bool
	runes                           int
}

// frontPages go from the fullest page to the shortest one. The first that
// fits wins.
var frontPages = []frontPage{
	{intro: true, reasons: true, unknowns: true, runes: maxPDFRunes},
	{reasons: true, unknowns: true, runes: maxPDFRunes},
	{intro: true, reasons: true, runes: maxPDFRunes},
	{reasons: true, runes: maxPDFRunes},
	// Without the reasons, the rest can fit again.
	{intro: true, unknowns: true, runes: maxPDFRunes},
	{unknowns: true, runes: maxPDFRunes},
	{intro: true, runes: maxPDFRunes},
	{runes: maxPDFRunes},
	{tight: true, runes: maxPDFRunes},
	{tight: true, runes: 300},
	{tight: true, runes: 200},
	{tight: true, runes: 120},
}

// RenderPDF writes the case for a reader who may not run Nightwatch. The
// first page says what happened, what was found and what to do next. The
// details follow, and the timeline comes last. It leaves out the raw evidence, which the case page has. at is when
// this version was made, so the same view and time always give the same file.
func RenderPDF(v CaseView, at time.Time) ([]byte, error) {
	if v.CaseID == "" {
		return nil, fmt.Errorf("render the case PDF: the case has no ID")
	}
	return fitPDF("case", func(limit int) []byte { return renderPDF(v, at, limit) })
}

// fitPDF draws a file with shorter and shorter texts until it is at most
// maxPDFBytes long.
func fitPDF(what string, draw func(limit int) []byte) ([]byte, error) {
	for limit := maxPDFRunes; ; limit /= 2 {
		file := draw(limit)
		if len(file) <= maxPDFBytes {
			return file, nil
		}
		if limit <= minPDFRunes {
			return nil, fmt.Errorf("render the %s PDF: the file has %d bytes, and the limit is %d", what, len(file), maxPDFBytes)
		}
	}
}

func renderPDF(v CaseView, at time.Time, limit int) []byte {
	accent := pdfModerate
	if v.Severity == string(detect.Critical) {
		accent = pdfCritical
	}
	name := clip(printable(v.CaseID+" "+v.Title), maxValueRunes)
	c := &casePDF{v: v, limit: limit, names: aliasNames(v)}
	code := newCodeFinder(codeValues(v))
	for _, f := range frontPages {
		c.Doc, c.first, c.firstCut = pdf.New(name, v.CaseID, accent), f, false
		c.SplitCode(code.split)
		if c.firstPage(); c.PageCount() == 1 {
			break
		}
	}
	c.PageBreak()
	c.inFull()
	c.trigger()
	c.findings()
	c.moreUnknowns()
	c.questions()
	c.consequences()
	c.queries()
	c.baselineCounts()
	c.responses()
	c.timeline()
	c.ending(at)
	return c.Bytes()
}

// clip bounds one text of the file.
func (c *casePDF) clip(s string) string {
	return c.verbatim(c.plain(s))
}

// plain writes dates and aliases for a reader. It first drops what no text
// shows, so a long value costs little.
func (c *casePDF) plain(s string) string {
	return c.explain(oneDateForm(clip(s, 2*c.limit)))
}

// verbatim bounds the words of a person and leaves them as they are.
func (c *casePDF) verbatim(s string) string {
	out := clip(s, c.limit)
	c.short = c.short || out != s
	return out
}

func (c *casePDF) text(s string)             { c.Text(c.clip(s)) }
func (c *casePDF) row(label, value string)   { c.Row(label, c.clip(value)) }
func (c *casePDF) item(lead, s, tail string) { c.Item(c.clip(lead), c.clip(s), c.clip(tail)) }

func (c *casePDF) code(label, value string) {
	if value != "" {
		c.CodeRow(label, c.clip(value))
	}
}

// Section starts a section, which explains each alias again.
func (c *casePDF) Section(title string) {
	c.named = map[string]bool{}
	c.Doc.Section(title)
}

// aliasNames are the real names that the view knows: the callers and
// tenants behind the refs of a watch report, and the operations behind the
// refs of a sign-in report.
func aliasNames(v CaseView) map[string]string {
	names := map[string]string{}
	for _, e := range v.Evidence {
		if requestTool(e.Tool) {
			maps.Copy(names, requestNames(client.OperatorEvidence{Operator: e.Operator}))
		}
	}
	if v.SignIn != nil {
		for _, s := range v.SignIn.Followed {
			for _, op := range s.Operations {
				if op.Operation != "" {
					names[op.OperationRef] = op.Operation
				}
			}
		}
	}
	return names
}

var aliasPattern = regexp.MustCompile(`\b[A-Z][0-9]{1,6}\b`)

// explain adds the real name to the first mention of each alias in a
// section, such as C1 (int_7f3a).
func (c *casePDF) explain(s string) string {
	if len(c.names) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range aliasPattern.FindAllStringIndex(s, -1) {
		alias := s[m[0]:m[1]]
		name := c.names[alias]
		if name == "" || c.named[alias] {
			continue
		}
		c.named[alias] = true
		if strings.HasPrefix(s[m[1]:], " ("+name+")") {
			continue
		}
		b.WriteString(s[last:m[1]])
		b.WriteString(" (" + clip(name, maxValueRunes) + ")")
		last = m[1]
	}
	return b.String() + s[last:]
}

var datePattern = regexp.MustCompile(`\b(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d(?::\d\d)?)(?:\.\d+)?(Z| UTC)?\b`)

// oneDateForm writes the dates of the shared texts as longTime writes them.
func oneDateForm(s string) string {
	return datePattern.ReplaceAllStringFunc(s, func(at string) string {
		m := datePattern.FindStringSubmatch(at)
		day, err := time.Parse(time.DateOnly, m[1])
		if err != nil {
			return at
		}
		out := day.Format("2 Jan 2006") + ", " + m[2]
		if m[3] != "" {
			out += " UTC"
		}
		return out
	})
}

// firstOf returns the first n items of a list and says how many the file
// leaves out, in the words of noun.
func firstOf[T any](c *casePDF, items []T, n int, noun string) ([]T, func()) {
	if len(items) <= n {
		return items, func() {}
	}
	left := len(items) - n
	return items[:n], func() { c.Small(countOf(left, "more "+noun) + " not shown here. The operator page has the full list.") }
}

func (c *casePDF) firstPage() {
	v := c.v
	c.Head(v.CaseID, strings.ToUpper(v.Severity), c.brief(v.Title))
	c.Row("App", c.brief(appText(v)))
	c.Row("First seen", longTime(v.FirstSeen))
	c.Row("Status", caseStateOf(v.State).Label+", "+reportCheck(v))
	c.frontSection("What happened")
	c.Text(c.brief(c.happened()))
	c.found()
	c.frontSection("What to do next")
	c.Key(c.brief(c.next()))
	if c.first.reasons {
		c.reasons()
	}
	if c.first.unknowns {
		unknowns, gaps := c.unknownLists()
		c.unknowns(unknowns, gaps[:min(len(gaps), maxFrontGaps)])
	}
	if c.first.intro {
		c.Divider()
		c.Small(pdfIntro)
	}
}

// reportCheck says what the detector's check of the report found.
func reportCheck(v CaseView) string {
	switch {
	case v.Verification == string(cases.Verified), v.Verification == string(cases.Rejected):
		return "report " + v.Verification + " by the detector"
	case v.Verification != "", v.Report != nil:
		return "report not checked by the detector"
	}
	return "no report"
}

func (c *casePDF) frontSection(title string) {
	if c.first.tight {
		c.named = map[string]bool{}
		c.Heading(title)
		return
	}
	c.Section(title)
}

// brief bounds one text of the first page. It cuts between words, so half a
// key or an account never reads as a whole one.
func (c *casePDF) brief(s string) string {
	s = c.plain(s)
	out := clip(s, min(c.first.runes, c.limit))
	if out == s {
		return s
	}
	c.firstCut = true
	if i := strings.LastIndexByte(out, ' '); i > 0 {
		return out[:i] + " ..."
	}
	return out
}

// warning says what limits the trust in the report and in this file. It
// stands beside the finding.
func (c *casePDF) warning() string {
	v := c.v
	var parts []string
	switch {
	case v.Verification == string(cases.Rejected) && v.Report != nil:
		parts = append(parts, "The detector, a separate program, rejected the AI investigator's answer. "+
			"This report uses the evidence alone.")
	case v.Verification == string(cases.Rejected):
		parts = append(parts, "The detector, a separate program, rejected the AI investigator's answer. "+
			pdfNoReport)
	case v.Notice != "" && v.Report == nil:
		parts = append(parts, "The detector, a separate program, could not check the AI investigator's answer. "+pdfNoReport)
	}
	if v.Notice == linkChangedNotice {
		parts = append(parts, "The records that link the read to a job changed after the report.")
	} else if v.Notice != "" && v.Report != nil {
		parts = append(parts, c.brief(v.Notice))
	}
	if v.EvidenceError != "" {
		parts = append(parts, "The evidence service did not answer, so the evidence is missing from this file.")
	}
	return strings.Join(parts, " ")
}

func (c *casePDF) found() {
	v := c.v
	r := v.Report
	switch {
	case r != nil && r.Source == report.SourceDeterministic:
		c.frontSection("What the evidence shows")
	case r != nil, v.Triage != nil:
		c.frontSection("What the investigator found")
	default:
		c.frontSection("Investigation")
	}
	warning := c.warning()
	if warning != "" {
		c.Note("Read this first", warning)
	}
	switch {
	case r != nil:
		c.Key(c.brief(r.Summary))
		switch {
		case r.Source == report.SourceDeterministic && v.Verification != string(cases.Rejected):
			c.Small(pdfRuleReport)
		case r.Source != report.SourceDeterministic && v.Verification != string(cases.Verified):
			c.Small("Written by the investigator. The detector did not verify it.")
		}
	case v.Triage != nil:
		c.Key(c.brief(v.Triage.Hypothesis))
	case v.Verification == "" || warning == "":
		c.Text(c.brief(investigationText(v)))
	}
}

func (c *casePDF) next() string {
	switch c.v.NextStep {
	case uncheckedStep:
		return pdfUncheckedStep
	case baselineNextStep:
		return pdfBaselineStep
	}
	return c.v.NextStep
}

// reasons writes why the next step is due and what it changes.
func (c *casePDF) reasons() {
	v := c.v
	if v.Rationale != "" && v.Triage == nil {
		c.text(v.Rationale)
	}
	if v.Baseline != nil && v.Report == nil && v.Resolved == nil {
		_, rest := baselineParagraphs(v.Baseline)
		for _, p := range rest {
			if step, ok := strings.CutPrefix(p, baselineStepLead); ok {
				c.text(step)
			}
		}
	}
	if v.Impact != "" {
		c.row("Impact", v.Impact)
	}
}

// consequences has the reasons when the first page had no room for them.
func (c *casePDF) consequences() {
	v := c.v
	if c.first.reasons || v.Rationale == "" && v.Impact == "" && (v.Baseline == nil || v.Report != nil) {
		return
	}
	c.Section("About the next step")
	c.reasons()
}

// inFull repeats the texts that the first page cut.
func (c *casePDF) inFull() {
	if !c.firstCut {
		return
	}
	v := c.v
	c.Section("The first page in full")
	if utf8.RuneCountInString(v.Title) > c.first.runes {
		c.text(v.Title)
	}
	c.text(c.happened())
	switch {
	case v.Report != nil:
		c.text(v.Report.Summary)
	case v.Triage != nil:
		c.text(v.Triage.Hypothesis)
	}
	c.text(c.next())
}

func appText(v CaseView) string {
	app := orUnknown(v.Service)
	if v.Environment != "" {
		app += " in " + v.Environment
	}
	return app
}

// happened says in one or two sentences what opened the case.
func (c *casePDF) happened() string {
	v := c.v
	switch {
	case v.Watch != nil:
		return fmt.Sprintf("The watch %s matched %s: %s on %s.", v.Watch.Label(), countOf(v.Watch.Matches, "request"), v.Watch.Operation,
			orUnknown(cmp.Or(v.Watch.Service, v.Watch.Source)))
	case v.Baseline != nil && v.Baseline.SignIn:
		lead, _ := baselineParagraphs(v.Baseline)
		if lead == "" {
			lead = "Far more sign-ins failed than usual."
		}
		if v.Baseline.Operation != "" {
			lead += " The sign-ins went to " + v.Baseline.Operation + "."
		}
		return lead
	case v.Baseline != nil:
		return breakText(v)
	}
	return c.signalText()
}

func (c *casePDF) trigger() {
	v := c.v
	switch {
	case v.Watch != nil:
		wa := *v.Watch
		c.Section("What opened the case")
		c.row("Rule", capitalized(watchRuleText(wa))+".")
		c.row("Matches", matchesText(wa))
		if wa.Question != "" {
			c.Subheading(watchAsked)
			c.Text(c.verbatim(wa.Question))
		}
	case v.Baseline != nil:
		// The counts against the baseline say it.
	default:
		c.Section("What opened the case")
		c.row("Rule", title("", detect.Signal(v.Signal)))
		c.code("Integration", v.IntegrationRef)
		c.code("Credential", v.CredentialRef)
	}
}

// matchesText is watchMatchesText with one time for matches of one second.
func matchesText(wa WatchCaseView) string {
	first, last := longTime(wa.FirstMatchAt), longTime(wa.LastMatchAt)
	text := thousands(wa.Matches) + ", at " + first
	if first != last {
		text = thousands(wa.Matches) + ", from " + first + " to " + last
	}
	_, conflicted, _ := strings.Cut(watchMatchesText(wa), ", by completion time")
	return text + conflicted
}

// signalText says what a rule saw: the counts of the signal when the
// evidence has them, and else the name of the signal.
func (c *casePDF) signalText() string {
	v := c.v
	for _, e := range v.Evidence {
		if e.Kind == evidenceKindTool || e.Label != "Signal" {
			continue
		}
		if text := c.answerText(e.EvidenceID); text != "" && text != signalRegistered {
			return plainAnswer(text)
		}
	}
	text := title("", detect.Signal(v.Signal)) + "."
	if rc := v.RuleComparison; rc != nil {
		if k := cmp.Or(rc.AtDecision, rc.AtDetection); k != nil && k.Requests > 0 {
			text += " The case holds " + countOf(k.Requests, "request") + "."
		}
	}
	return text
}

// answerText is the timeline's text for one evidence row.
func (c *casePDF) answerText(evidenceID string) string {
	for _, e := range c.v.Timeline {
		if e.EvidenceID == evidenceID {
			return e.Text
		}
	}
	return ""
}

func (c *casePDF) findings() {
	v := c.v
	switch {
	case v.Report != nil:
		c.Section("The report in detail")
		c.report(*v.Report)
	case v.Verification == string(cases.Rejected) && len(v.Problems) > 0:
		c.Section("The rejected answer")
		c.row("Failed check", strings.Join(v.Problems, ", "))
	case v.Triage != nil:
		c.Section("The report in detail")
		c.row("Triage", strings.ReplaceAll(string(v.Triage.Decision), "_", " "))
		c.row("Evidence", strings.Join(v.Triage.Evidence, ", "))
	}
}

func (c *casePDF) report(r report.Report) {
	v := c.v
	c.row("Assessment", assessmentWords(string(r.Assessment)))
	if v.Verification == string(cases.Rejected) && len(v.Problems) > 0 {
		c.row("Failed check", strings.Join(v.Problems, ", "))
	}
	switch {
	case v.Access != nil:
		c.text(v.Access.LinkText())
	case v.SignIn != nil:
		if rv := v.SignIn.Review; rv != nil {
			c.code("Session", rv.SessionRef)
			c.code("Account", orUnknown(rv.AccountRef))
			c.code("Operation", orUnknown(rv.Operation))
		} else {
			c.code("Session", v.SignIn.ReviewSession)
		}
	case v.WatchReport != nil:
	case v.JobSourceMissing:
		c.row("Attribution", report.ApprovalUnknown)
	default:
		a := r.Attribution
		c.row("Attribution", fmt.Sprintf("%s matched approved jobs, and %s did not. %s",
			countOf(a.MatchedRequests, "request"), thousands(a.UnmatchedRequests), jobCoverageWords(string(a.Coverage))))
	}
	if v.Confidence != "" {
		c.row("Confidence", v.Confidence)
		c.Small(c.clip(confidenceNote + " " + answerWords.Replace(strings.Join(v.ConfidenceReasons, " "))))
	}
	observations, more := firstOf(c, c.newObservations(r.Observations), maxPDFItems, "observation")
	for _, o := range observations {
		text := o.Text
		if r.Source == report.SourceDeterministic {
			text = plainAnswer(text)
		}
		c.item("", text, cites(o.Evidence))
	}
	more()
	if len(r.Hypotheses) > 0 {
		c.Subheading("Explanations that it weighed")
	}
	hypotheses, more := firstOf(c, r.Hypotheses, maxPDFItems, "explanation")
	for _, h := range hypotheses {
		status := hypothesisLabels[h.Status].label
		if status == "" {
			status = string(h.Status)
		}
		c.item(status+":", h.Text, cites(h.Evidence))
		if h.WouldDistinguish != "" {
			c.Detail(c.clip("What would tell it apart: " + h.WouldDistinguish))
		}
	}
	more()
}

// newObservations leaves out what the answers to the queries say as well: an
// observation with the words of an answer, and in a sign-in report every
// observation that repeats one answer.
func (c *casePDF) newObservations(observations []report.Observation) []report.Observation {
	answers := map[string]string{}
	if c.v.WatchReport == nil {
		for _, e := range c.toolRows() {
			answers[e.EvidenceID] = c.toolAnswer(e)
		}
	}
	return slices.DeleteFunc(slices.Clone(observations), func(o report.Observation) bool {
		if len(o.Evidence) != 1 {
			return false
		}
		answer, ok := answers[o.Evidence[0]]
		return ok && (c.v.SignIn != nil || answer == o.Text)
	})
}

func assessmentWords(assessment string) string {
	return cmp.Or(assessmentLabels[report.Assessment(assessment)].label, strings.ReplaceAll(assessment, "_", " "))
}

func cites(evidence []string) string {
	if len(evidence) == 0 {
		return ""
	}
	return "(" + strings.Join(evidence, ", ") + ")"
}

// investigationText says why the case shows no report: the investigation
// still runs, it ended without a usable answer, or none runs.
func investigationText(v CaseView) string {
	if v.Watch != nil && v.Watch.NoInvestigation != "" {
		return strings.TrimPrefix(v.Watch.NoInvestigation, "None. ") + " No investigation runs for this case."
	}
	if len(v.Jobs) == 0 {
		switch {
		case v.Watch != nil:
			return "No investigation runs for this case. A watch starts one only when it has a question, and never in rules-only mode."
		case v.Baseline != nil && v.Baseline.CredentialRef == "" && !v.Baseline.SignIn:
			return "No investigation runs for this case, because the break names no credential."
		}
		return "No investigation runs for this case."
	}
	j := v.Jobs[len(v.Jobs)-1]
	switch {
	case j.Status == string(cases.JobPending) && j.Result == nil && j.Attempts == 0:
		return "An investigation is about to start. " + pdfNoReport
	case j.Status == string(cases.JobPending) && j.Result == nil && j.LastError != "":
		return "An investigation is running. An earlier attempt gave no usable answer. " + pdfNoReport
	case j.Status == string(cases.JobPending) && j.Result == nil:
		return "An investigation is running. " + pdfNoReport
	case j.Status == string(cases.JobCancelled):
		return "The investigation stopped when the case was resolved. " + pdfNoReport
	case j.Status == string(cases.JobFailed):
		return "The investigation could not finish. " + pdfNoReport
	case j.Result == nil:
		return "No investigation ran, because the detector decided this case by its fixed rule."
	case v.Verification == string(cases.Rejected):
		return "The investigator answered, but the detector could not use the answer. " + pdfNoReport
	}
	return "The investigator answered, but the detector could not check the answer. " + pdfNoReport
}

// unknownLists are what the report could not establish and the gaps of the
// evidence, in plain words.
func (c *casePDF) unknownLists() ([]string, []plainGap) {
	v := c.v
	gaps := plainGaps(v.Gaps)
	var list []string
	add := func(s string) {
		if s != "" && !slices.Contains(list, s) {
			list = append(list, s)
		}
	}
	noJobs := slices.ContainsFunc(gaps, func(g plainGap) bool { return g.text == gapSentences[report.CodeJobSourceNotConnected] })
	for _, u := range v.Unknowns {
		// The gap says the same in full.
		if u != report.ApprovalUnknown || !noJobs {
			add(u)
		}
	}
	if si := v.SignIn; si != nil {
		add(si.CoverageText())
		for _, u := range si.GroupedUnknowns() {
			add(u.Text)
		}
		add(si.Limit)
	}
	return list, gaps
}

func (c *casePDF) unknowns(list []string, gaps []plainGap) {
	if len(list) == 0 && len(gaps) == 0 && c.v.Report == nil && c.v.Triage == nil {
		return
	}
	c.Section("What it could not establish")
	if len(list) == 0 && len(gaps) == 0 {
		c.text("None recorded.")
	}
	shown, more := firstOf(c, list, maxPDFItems, "unknown")
	for _, s := range shown {
		c.item("", s, "")
	}
	more()
	c.gaps(gaps)
}

func (c *casePDF) gaps(gaps []plainGap) {
	shown, more := firstOf(c, gaps, maxPDFItems, "gap")
	for _, g := range shown {
		c.item("", g.text, cites(g.evidence))
	}
	more()
}

// moreUnknowns has what the first page had no room for.
func (c *casePDF) moreUnknowns() {
	unknowns, gaps := c.unknownLists()
	switch {
	case !c.first.unknowns:
		c.unknowns(unknowns, gaps)
	case len(gaps) > maxFrontGaps:
		c.Section("More that it could not establish")
		c.gaps(gaps[maxFrontGaps:])
	}
}

// queries lists what the investigator asked, with the answers, and what
// the detector checked.
func (c *casePDF) queries() {
	v := c.v
	if wr := v.WatchReport; wr != nil {
		c.Section("Queries that the investigator chose")
		c.Lead(c.clip(wr.CheckText))
		queries, more := firstOf(c, wr.Queries, maxPDFItems, "question")
		for _, q := range queries {
			c.item(q.EvidenceID+":", q.Question, "")
			c.Detail(c.clip("Answer: " + q.Finding))
			rows, more := firstOf(c, q.Rows, maxPDFItems, "group")
			for _, r := range rows {
				c.SubItem(c.clip(r.Key+":"), c.clip(r.Value))
			}
			more()
		}
		more()
		return
	}
	rows := c.toolRows()
	if len(rows) == 0 {
		return
	}
	c.Section("Queries and answers")
	check := "The detector has not checked a report against the answers."
	switch v.Verification {
	case string(cases.Verified):
		check = "The detector checked the report against the answers."
	case string(cases.Rejected):
		check = "The detector checked its report against the answers and rejected it."
	}
	c.Lead("The investigator asked the evidence service these questions. " + check)
	shown, more := firstOf(c, rows, maxPDFItems, "question")
	for _, e := range shown {
		c.item(e.EvidenceID+":", callQuestion(e.Tool, 0), "")
		c.Detail(c.clip("Answer: " + plainAnswer(c.toolAnswer(e))))
	}
	more()
}

// toolRows are the evidence rows that answer the investigator.
func (c *casePDF) toolRows() []EvidenceView {
	var out []EvidenceView
	for _, e := range c.v.Evidence {
		if e.Kind == evidenceKindTool && e.Label != ownCheckLabel && e.Label != linkCheckLabel {
			out = append(out, e)
		}
	}
	return out
}

func (c *casePDF) toolAnswer(e EvidenceView) string {
	text := c.answerText(e.EvidenceID)
	if e.Status != statusOK && e.Status != statusDiffers || text == "" || strings.HasPrefix(text, e.Tool+" answered") {
		label, _ := callLabel(e.Tool, e.Status, e.Coverage)
		text = label + "."
	}
	if e.Coverage != "" && e.Coverage != string(report.CoverageComplete) {
		text += " " + coverageWords(e.Coverage)
	}
	if e.Truncated {
		text += " The answer is not complete, because it was too long."
	}
	return text
}

// baselineParagraphs splits the text of a baseline case into the paragraph
// that says what happened and the others. It leaves out the details below
// the text's own rule.
func baselineParagraphs(b *BaselineCaseView) (lead string, rest []string) {
	text, _, _ := strings.Cut(b.Text, "\n"+strings.Repeat("-", 40))
	for _, p := range strings.Split(text, "\n\n") {
		if p = strings.Trim(p, "\n"); p != "" {
			rest = append(rest, p)
		}
	}
	// The text of a window that the detector counted in SQL starts with
	// how it counted.
	i := 0
	if b.Counted || b.SignIn {
		i = 1
	}
	if i >= len(rest) || strings.HasPrefix(rest[i], " ") {
		return "", rest
	}
	lead = rest[i]
	return lead, slices.Delete(rest, i, i+1)
}

func (c *casePDF) baselineCounts() {
	b := c.v.Baseline
	if b == nil {
		return
	}
	c.Section("Counts against the baseline")
	if len(b.Windows) > 1 {
		c.row("In the case", countOf(b.Members, map[bool]string{false: "request", true: "attempt"}[b.SignIn]))
	}
	c.row("Feed", orUnknown(b.Feed))
	windows, more := firstOf(c, b.Windows, maxPDFItems, "window")
	for _, w := range windows {
		text := fmt.Sprintf("%s, %s to %s UTC", w.Start.UTC().Format("2 Jan 2006"), w.Start.UTC().Format("15:04"), w.End.UTC().Format("15:04"))
		if len(b.Windows) > 1 {
			text += ", " + thousands(w.Members)
		}
		if w.Partial {
			text += ", partly observed"
		}
		c.row("Window", text)
	}
	more()
	if d, err := time.ParseDuration(b.Period); err == nil && d > 0 {
		c.row("Compared with", "earlier windows, "+windowWords(d)+" apart")
	}
	_, rest := baselineParagraphs(b)
	var lines []string
	for _, p := range rest {
		if !strings.HasPrefix(p, baselineStepLead) {
			lines = append(append(lines, strings.Split(p, "\n")...), "")
		}
	}
	shown, more := firstOf(c, lines, maxPDFLines, "line")
	for _, l := range shown {
		l = baselineWords.Replace(l)
		switch {
		case strings.HasPrefix(l, " "):
			// A day of one digit keeps the columns in line.
			l = c.clip(strings.TrimPrefix(l, "  "))
			if len(l) > 1 && l[1] == ' ' {
				l = " " + l
			}
			c.Table(l)
		case l != "":
			c.text(l)
		}
	}
	more()
}

func (c *casePDF) responses() {
	v := c.v
	c.Section("Responses and operator actions")
	switch a := v.Acknowledged; {
	case a != nil:
		c.row("Acknowledged", longTime(a.At)+" by "+a.By)
	case v.Resolved == nil:
		c.row("Acknowledged", "not yet")
	}
	if r := v.Resolved; r != nil {
		c.row("Resolved", longTime(r.At)+" by "+r.By)
		c.Row("Reason", c.verbatim(r.Reason))
	} else {
		c.row("Resolved", "not yet")
	}
	page := pageStateLabels[casePageState(v)]
	if v.PageHold != nil {
		// The text of a page that went out starts with the same word.
		page = strings.Replace(page+". "+PageHoldText(*v.PageHold), "Sent. Sent ", "Sent ", 1)
	}
	c.row("First alert", ruleWords.Replace(page))
	c.lateAlerts()
	if r := v.RuleComparison; r != nil {
		c.Subheading("Fixed rule")
		for _, text := range r.Texts() {
			c.item("", ruleWords.Replace(text), "")
		}
		c.Small(pdfRuleNote)
	}
	if v.Containment != nil {
		c.containment(*v.Containment)
	}
}

// lateAlerts names the alerts that failed or that wait. Any other result
// changes nothing for a reader. The file is a copy, so it leaves out what
// can change without the case: the mode of the watch and why it holds.
func (c *casePDF) lateAlerts() {
	var late []string
	for _, d := range c.v.Deliveries {
		switch {
		case d.Kind != string(cases.KindPage):
		case d.Status == string(cases.DeliveryFailed):
			late = append(late, fmt.Sprintf("Alert %d to %s failed.", d.UpdateNo, d.Destination))
		case len(d.Holds) > 0:
			late = append(late, fmt.Sprintf("Alert %d to %s is held.", d.UpdateNo, d.Destination))
		}
	}
	shown, more := firstOf(c, late, maxPDFItems, "alert")
	for _, text := range shown {
		c.item("", text, "")
	}
	more()
}

const questionsNote = "People asked these questions in the chat, and the AI investigator answered them. The detector checked only that the numbers come from the logs."

func (c *casePDF) questions() {
	if len(c.v.Questions) == 0 {
		return
	}
	c.Section("Questions and answers")
	c.Small(questionsNote)
	for _, q := range c.v.Questions {
		c.Row("Question", c.verbatim(q.Question))
		c.Row("Answer", c.verbatim(q.Answer))
	}
}

func (c *casePDF) containment(ct ContainmentView) {
	c.Subheading(c.clip(ct.Title))
	c.row("Action", ct.ActionText)
	c.code("Session", ct.SessionRef)
	c.code("Account", ct.AccountRef)
	c.row("Application", ct.Application)
	c.row("Affects", ct.Affects)
	c.row("Proposed by", strings.TrimPrefix(ct.ProposedText, "Proposed by "))
	switch {
	case len(ct.Steps) > 0:
		for _, s := range ct.Steps {
			lead := ""
			if s.State == StepFailed {
				lead = "Failed:"
			}
			c.item(lead, strings.TrimPrefix(s.Text, "Failed: "), "")
		}
	case ct.StatusText != "":
		c.text(ct.StatusText)
	default:
		c.text("No operator has approved it yet.")
	}
	if ct.State == ContainmentDone {
		c.Small(ct.Note)
	}
}

// timeline words the steps for a person and leaves out the attempts. A step
// that stepText does not know shows with its shared text.
func (c *casePDF) timeline() {
	var steps []TimelineEntry
	for _, e := range c.v.Timeline {
		text, _ := stepText(c.v, e)
		// The detector can set the same state again.
		if text == "" || len(steps) > 0 && steps[len(steps)-1].Text == text {
			continue
		}
		e.Text = text
		steps = append(steps, e)
	}
	if len(steps) == 0 {
		return
	}
	c.Section("Timeline")
	left := len(steps) - maxPDFFirstSteps - maxPDFLastSteps
	day := ""
	for i, e := range steps {
		if left > 0 && i == maxPDFFirstSteps {
			c.Small(countOf(left, "step") + " not shown here. The operator page has the full timeline.")
		}
		if left > 0 && i >= maxPDFFirstSteps && i < maxPDFFirstSteps+left {
			continue
		}
		if d := e.At.UTC().Format("2 Jan 2006"); d != day {
			day = d
			c.Subheading(d + ", UTC")
		}
		c.Event(clockSecond(e.At), c.clip(e.Source+":"), c.clip(e.Text))
	}
}

var alertStep = regexp.MustCompile(`^Page (\d+)(?:: | )(accepted by ([a-z0-9_-]+)|failed|cancelled|dropped|held|released|uncertain)\b`)

// stepText words one timeline entry for a person. The text is "" for an
// entry that the file leaves out: a queued job, an attempt that decided
// nothing, a case file delivery, and what another part of the file says.
// known is false for an entry that it does not recognise, which keeps its
// shared text, so a new kind of step never goes missing.
func stepText(v CaseView, e TimelineEntry) (text string, known bool) {
	if e.EvidenceID != "" || strings.HasSuffix(e.Text, ", as the investigator reports it.") {
		return "", true
	}
	if m := alertStep.FindStringSubmatch(e.Text); m != nil {
		alert := "Alert " + m[1]
		switch m[2] {
		case "failed":
			return alert + " failed.", true
		case "cancelled", "dropped":
			return alert + " was not sent.", true
		case "held":
			return alert + " waits, because a late receipt can still explain the requests.", true
		case "released":
			return alert + " no longer waits.", true
		case "uncertain":
			return "", true
		}
		return alert + " sent through " + m[3] + ".", true
	}
	head, rest, _ := strings.Cut(strings.TrimSuffix(e.Text, "."), ": ")
	action, _, _ := strings.Cut(rest, ",")
	switch head {
	case "Opened the case":
		return "Case opened: " + title("", detect.Signal(v.Signal)) + ".", true
	case "Updated the case":
		return "More activity joined the case, or its severity rose.", true
	case "Case state":
		return stateStep(rest), true
	case "Acknowledged the case":
		return "Acknowledged the case.", true
	case "Resolved the case":
		return "Resolved the case.", true
	case "Proposed containment":
		return "Proposed an action: " + action + ".", true
	case "Approved containment":
		return "Approved the action: " + action + ".", true
	case "Cancelled containment":
		return "Cancelled the action.", true
	case "Containment accepted by the application":
		return "The application accepted the action.", true
	case "Containment failed":
		return "The action failed.", true
	case "Effect verified":
		return "Checked the effect of the action: verified.", true
	case "Effect failed":
		return "Checked the effect of the action: it failed.", true
	case "Started no investigation":
		return "No investigation started: " + rest + ".", true
	case "Job ended":
		return "The investigation ended without a report.", true
	case "Checked the scheduler itself":
		return "Checked the requests against the scheduler's receipts.", true
	case "Decided":
		return "The fixed rule decided about the first alert.", true
	case "Woke the investigator", "Cancelled a job", "Case file export":
		return "", true
	case "Rejected the investigator's report and showed the deterministic report. Fields that failed":
		// The result of the job says it.
		return "", true
	}
	switch {
	case strings.HasPrefix(head, "Queued the ") && strings.HasSuffix(head, " job"),
		strings.HasPrefix(head, "Rule check "), strings.HasSuffix(head, " more rule checks ran"), head == "1 more rule check ran":
		return "", true
	case !strings.HasPrefix(head, "Job attempt "):
		return e.Text, false
	case strings.HasSuffix(e.Text, "check: "+string(cases.Verified)+"."):
		return "Reported. The detector verified the report.", true
	case strings.HasSuffix(e.Text, "check: "+string(cases.Rejected)+"."):
		return "Reported. The detector rejected the report.", true
	case strings.HasSuffix(e.Text, "check: "+string(cases.Unverified)+"."):
		return "Reported. The detector could not check the report.", true
	case strings.Contains(head, " failed, no attempts left"):
		return "The investigation could not finish.", true
	case strings.Contains(head, " failed, retry at "):
		return "An attempt of the investigation failed.", true
	case strings.Contains(head, " not counted"):
		return "", true
	}
	return e.Text, false
}

// stateStep words a state change, such as "needs_human, assessment
// suspected_misuse" or "needs_human: why".
func stateStep(result string) string {
	result, why, _ := strings.Cut(result, ": ")
	result, _, _ = strings.Cut(result, "; ")
	state, assessment, _ := strings.Cut(result, ", assessment ")
	text := "Case state: " + caseStateOf(state).Label + "."
	if assessment != "" {
		text += " Assessment: " + assessmentWords(assessment) + "."
	}
	if why != "" {
		text += " " + capitalized(why) + "."
	}
	return text
}

// cutNotes says when the file cut a text or lacks a character.
func (c *casePDF) cutNotes() {
	if c.short {
		c.Small("Some texts were too long for this file. They end in \"...\" where it cuts them.")
	}
	if c.Replaced() {
		c.Small("A question mark can stand for a character that this file cannot show.")
	}
}

func (c *casePDF) ending(at time.Time) {
	c.Divider()
	c.cutNotes()
	c.Small("This version was made on " + longTime(at) + ". Nightwatch updates this file when the case changes. The live case is on the operator " +
		"page, which opens only on the operator's computer. Actions such as acknowledging the case happen there.")
}
