package detector

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

//go:embed templates/*.html
var templateFiles embed.FS

// Bounds on what a page or file shows of one value. Checked reports stay
// well inside them; they protect the views from an unchecked report and
// from large evidence values.
const (
	maxShownRunes  = 600
	maxValueRunes  = 200
	maxShownFields = 60
)

var pageTemplates = template.Must(template.New("").Funcs(template.FuncMap{
	"stamp":          stamp,
	"clock":          func(t time.Time) string { return t.UTC().Format("15:04:05") },
	"join":           strings.Join,
	"clip":           func(s string) string { return clip(s, maxShownRunes) },
	"fields":         fields,
	"confidenceNote": func() string { return confidenceNote },
	"mappingNote":    func() string { return mappingNote },
	"questionsNote":  func() string { return questionsNote },
	"approvalText":   func() string { return report.ApprovalUnknown },
	"watchStatus":    WatchStatusText,
	"watchRule":      watchRuleText,
	"watchMatches":   watchMatchesText,
	"watchAsked":     func() string { return watchAsked },
	"pageHold":       PageHoldText,
	"ruleNote":       func() string { return ruleNote },
	"deliveryStatus": deliveryStatus,
	"breakText":      baselineBreakText,
	"breakWindows":   baselineWindowsText,
	"caseLabel":      baselineCaseLabel,
	"lead":           caseLeadOf,
	"pageState":      casePageState,
	"pageLabel":      func(state string) string { return pageStateLabels[state] },
	"writtenBy":      writtenBy,
	"navGroups":      func() []navGroup { return navGroups },
	"icon":           icon,
	"caseState":      caseStateOf,
	"caseKind":       caseKind,
	"pageTone":       pageTone,
	"sourceIcon":     sourceIcon,
	"longTime":       longTime,
	"shortTime":      shortTime,
	"minute":         func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
	"iso":            func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
	"formTokenField": func() string { return formTokenField },
	"stepLabel":      func(name string) string { return liveStepLabels[name] },
	"pillIcon":       pillIcon,
	"next":           func(i int) int { return i + 1 },
	"count":          templateCount,
	"countFace":      countFace,
	"detectorWords":  func() string { return detectorWords },
	"liveContainment": func(token string) containmentCardData {
		return containmentCardData{FormToken: token, Return: "live"}
	},
	// public is true only in the public demo's set, which replaces it, so
	// a page can leave out a prompt that only an operator can act on.
	// Where a page script expects the prompt's element, an empty one stays.
	"public": func() bool { return false },
}).ParseFS(templateFiles, "templates/*.html"))

// templateCount writes a count of the page data for a person, as
// thousands does.
func templateCount(n any) (string, error) {
	switch n := n.(type) {
	case int:
		return thousands(n), nil
	case int64:
		return cases.Thousands(n), nil
	}
	return "", fmt.Errorf("count: %T is not an int", n)
}

// countFace is the class of a value in a count tile. A value with a letter
// and no digit, such as a coverage word, is a word. In the face of a number
// it looked like a broken number. case.js applies the same rule.
func countFace(v string) string {
	letter := strings.ContainsFunc(v, func(r rune) bool { return r < utf8.RuneSelf && unicode.IsLetter(r) })
	if letter && !strings.ContainsFunc(v, unicode.IsDigit) {
		return "word"
	}
	return "data"
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// clip shortens s to at most n runes.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "..."
}

// field is one value of an evidence projection, with its JSON path as the
// key.
type field struct {
	Key   string
	Value string
}

// fields flattens a JSON object into sorted key and value pairs. A list of
// plain values becomes one comma-separated value.
func fields(raw json.RawMessage) []field {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	var out []field
	flatten("", v, &out)
	if len(out) > maxShownFields {
		out = append(out[:maxShownFields], field{Key: "...", Value: fmt.Sprintf("%d more values", len(out)-maxShownFields)})
	}
	return out
}

func flatten(prefix string, v any, out *[]field) {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			flatten(key, x[k], out)
		}
	case []any:
		if plain := plainList(x); plain != nil {
			*out = append(*out, field{Key: prefix, Value: clip(strings.Join(plain, ", "), maxValueRunes)})
			return
		}
		for i, e := range x {
			flatten(prefix+"["+strconv.Itoa(i)+"]", e, out)
		}
	default:
		*out = append(*out, field{Key: prefix, Value: clip(scalar(x), maxValueRunes)})
	}
}

// plainList returns the values of a list without objects or lists, or nil.
func plainList(list []any) []string {
	out := make([]string, 0, len(list))
	for _, e := range list {
		switch e.(type) {
		case map[string]any, []any:
			return nil
		}
		out = append(out, scalar(e))
	}
	if len(out) == 0 {
		return []string{"none"}
	}
	return out
}

func scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

// WatchStatusText names a watch status for a person.
func WatchStatusText(status string) string {
	if status == WatchStatusObserveOnly {
		return "observe only"
	}
	return status
}

// RuleText says what the watch matches.
func (v WatchView) RuleText() string {
	return ruleText(v.Source, v.Service, v.Environment, v.Operation, v.CredentialRef, v.Outcome, v.Count, v.Within)
}

func watchRuleText(v WatchCaseView) string {
	return ruleText(v.Source, v.Service, v.Environment, v.Operation, v.CredentialRef, v.Outcome, v.Count, v.Within)
}

// ruleText says what a watch rule matches. An empty credential makes the
// rule route-only, and the text says so.
func ruleText(source, service, environment, operation, credential, outcome string, count *int, within requestset.Minutes) string {
	caller := "credential " + credential
	if credential == "" {
		caller = "any caller (route only)"
	}
	app := service
	if app == "" {
		app = source
	}
	if environment != "" {
		app += " in " + environment
	}
	// The detector made these fields from a valid rule.
	trigger, _ := requestset.NewTrigger(outcome, count, within)
	return trigger.Sentence(caller, operation+" on "+app)
}

// watchMatchesText gives the stored match count with the completion times
// of the first and last match, and the matches that later conflicted. The
// times keep the conflicted matches, and the text says so.
func watchMatchesText(v WatchCaseView) string {
	text := fmt.Sprintf("%s, first %s, last %s, by completion time", thousands(v.Matches), stamp(v.FirstMatchAt), stamp(v.LastMatchAt))
	switch v.LaterConflicted {
	case 0:
		return text
	case 1:
		return text + ". 1 match later conflicted: the count leaves it out, and the times include it"
	}
	return text + fmt.Sprintf(". %s matches later conflicted: the count leaves them out, and the times include them", thousands(v.LaterConflicted))
}

// baselineBreakText says what broke the baseline, such as "volume_surge of
// credential cred_vendor on GET /v1/records, feed nw-demo". A public
// replay leaves out an operation or a feed that it does not publish.
func baselineBreakText(b *BaselineCaseView) string {
	where := ""
	if b.Operation != "" {
		where = " on " + b.Operation
	}
	if b.Feed != "" {
		where += ", feed " + b.Feed
	}
	if b.SignIn {
		return "failed sign-ins" + where
	}
	who := "any credential"
	switch {
	case b.CredentialRef != "":
		who = "credential " + b.CredentialRef
	case b.NoCredential:
		who = "completions without a credential"
	}
	return fmt.Sprintf("%s of %s%s", b.Kind, who, where)
}

// baselineCaseLabel heads the case of the latest window.
func baselineCaseLabel(b *BaselineCaseView) string {
	if b.SignIn {
		return "Sign-in counts of the latest window, taken in SQL; no checked case stands behind them"
	}
	if b.Counted {
		return "Counts of the latest window, taken in SQL because it held too many rows; no checked case stands behind them"
	}
	return "Checked case of the latest window"
}

// baselineWindowsText lists the windows that a baseline case holds.
func baselineWindowsText(b *BaselineCaseView) string {
	parts := make([]string, 0, len(b.Windows))
	for _, w := range b.Windows {
		text := fmt.Sprintf("%s to %s UTC, %s members", w.Start.UTC().Format("2006-01-02 15:04"), w.End.UTC().Format("15:04"), thousands(w.Members))
		if w.Partial {
			text += ", partly observed"
		}
		parts = append(parts, text)
	}
	return fmt.Sprintf("%d, compared with earlier windows %s apart: %s", len(b.Windows), b.Period, strings.Join(parts, "; "))
}

// caseHeader is the line under a case's title: its severity and signal,
// and what the signal belongs to.
func caseHeader(v CaseView, t func(string) string) string {
	switch {
	case v.Watch != nil:
		return fmt.Sprintf("%s %s of watch %s, %s/%s", t(v.Severity), t(v.Signal), t(v.Watch.WatchID), t(v.Service), t(v.Environment))
	case v.Baseline != nil:
		return fmt.Sprintf("%s %s of feed %s, %s/%s", t(v.Severity), t(v.Signal), t(v.Baseline.Feed), t(v.Service), t(v.Environment))
	}
	return fmt.Sprintf("%s %s on %s (%s), %s/%s", t(v.Severity), t(v.Signal), t(v.IntegrationRef), t(v.CredentialRef),
		t(v.Service), t(v.Environment))
}

// renderPage writes the page template name inside the shared shell. A
// shell of the public demo renders in the demo's set, after a check of
// what the demo adds.
func renderPage(w io.Writer, name string, s shell, data any) error {
	if s.Demo != nil {
		return renderPublicPage(w, name, s, data)
	}
	return pageTemplates.ExecuteTemplate(w, name, page{Shell: s, Data: data})
}

// renderPublicPage refuses a page of the public demo that holds a form.
// The demo's shell has no form token, but page data can carry one, such
// as a case page built for a session; the page then fails instead.
func renderPublicPage(w io.Writer, name string, s shell, data any) error {
	if err := s.Demo.check(); err != nil {
		return err
	}
	var b bytes.Buffer
	if err := publicTemplates.ExecuteTemplate(&b, name, page{Shell: s, Data: data}); err != nil {
		return err
	}
	if bytes.Contains(b.Bytes(), []byte("<form")) {
		return fmt.Errorf("demo: the %s page holds a form", name)
	}
	_, err := w.Write(b.Bytes())
	return err
}

// printable replaces control and format characters, so text from evidence
// or a report cannot move the cursor in a terminal or break a Markdown
// line.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, s)
}

// markdownEscaper escapes the characters that Markdown or embedded HTML
// would read as markup. The renderer also never starts a line with field
// text, so a value cannot open a heading, a list or a fenced block.
var markdownEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "~", `\~`, "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`,
	"<", "&lt;", ">", "&gt;", "&", "&amp;", "|", `\|`, "#", `\#`,
)

func md(s string) string { return markdownEscaper.Replace(printable(s)) }

func mdClip(s string) string { return md(clip(s, maxShownRunes)) }

// RenderMarkdown writes the case file: the same content as the case page,
// in Markdown.
func RenderMarkdown(w io.Writer, v CaseView) {
	p := func(format string, args ...any) { fmt.Fprintf(w, format, args...) }

	p("# %s %s\n\n", md(v.CaseID), md(v.Title))
	switch {
	case v.Watch != nil:
		p("**%s** - %s %s of watch %s, %s/%s\n\n", md(v.StatusLabel), md(v.Severity), md(v.Signal),
			md(v.Watch.WatchID), md(v.Service), md(v.Environment))
	case v.Baseline != nil:
		p("**%s** - %s %s of feed %s, %s/%s\n\n", md(v.StatusLabel), md(v.Severity), md(v.Signal),
			md(v.Baseline.Feed), md(v.Service), md(v.Environment))
	default:
		p("**%s** - %s %s on %s (%s), %s/%s\n\n", md(v.StatusLabel), md(v.Severity), md(v.Signal),
			md(v.IntegrationRef), md(v.CredentialRef), md(v.Service), md(v.Environment))
	}
	impact := "Not known yet."
	if v.Impact != "" {
		impact = mdClip(v.Impact)
	}
	p("- **Impact:** %s\n", impact)
	status := md(v.StatusLabel)
	if v.Verification != "" {
		status += ", report " + md(v.Verification) + " by the detector"
	}
	p("- **Status:** %s\n", status)
	p("- **Next step:** %s", md(v.NextStep))
	if v.Rationale != "" {
		p(" %s", mdClip(v.Rationale))
	}
	p("\n- **First seen:** %s\n", stamp(v.FirstSeen))
	if a := v.Acknowledged; a != nil {
		p("- **Acknowledged:** %s by %s\n", stamp(a.At), md(a.By))
	}
	if r := v.Resolved; r != nil {
		p("- **Resolved:** %s by %s: %s\n", stamp(r.At), md(r.By), md(r.Reason))
	}
	if ph := v.PageHold; ph != nil {
		p("- **Page:** %s\n", md(PageHoldText(*ph)))
	}
	if r := v.RuleComparison; r != nil {
		p("- **Rule comparison:** %s %s\n", md(strings.Join(r.Texts(), " ")), ruleNote)
	}
	if v.Verification == "rejected" {
		p("\nThe detector rejected the investigator's answer, because it does not match the evidence. "+
			"This file shows the deterministic report, built from the evidence alone. Fields that failed: %s.\n",
			md(strings.Join(v.Problems, ", ")))
	}
	if v.Notice != "" {
		p("\nNote: %s\n", md(v.Notice))
	}
	if v.EvidenceError != "" {
		p("\nNote: %s\n", md(v.EvidenceError))
	}
	if dw := v.DeliveryWarning; dw != nil {
		p("\nDelivery warning: %s\n", md(dw.Text))
	}
	if wa := v.Watch; wa != nil {
		p("\n## Watch\n\n")
		p("- **Watch:** %s, %s\n", md(wa.Label()), md(WatchStatusText(wa.Status)))
		p("- **When:** %s\n", md(watchRuleText(*wa)))
		p("- **Matches:** %s\n", md(watchMatchesText(*wa)))
		if wa.Question != "" {
			p("- **%s:** %s\n", watchAsked, md(wa.Question))
		}
		if wa.NoInvestigation != "" {
			p("- **Investigation:** %s\n", md(wa.NoInvestigation))
		}
	}
	if b := v.Baseline; b != nil {
		p("\n## Baseline\n\n")
		p("- **Break:** %s\n", md(baselineBreakText(b)))
		p("- **Windows:** %s\n", md(baselineWindowsText(b)))
		p("- **Members:** %s\n", thousands(b.Members))
		// Indented lines are a code block, so the case text can never
		// open a heading or a list.
		p("\n%s:\n\n", baselineCaseLabel(b))
		for _, l := range strings.Split(strings.TrimRight(b.Text, "\n"), "\n") {
			p("    %s\n", printable(l))
		}
	}

	if r := v.Report; r != nil {
		p("\n## Report\n\nSummary: %s\n\n", mdClip(r.Summary))
		if a := v.Access; a != nil {
			p("Assessment %s. %s Written by: %s.\n\n", md(string(r.Assessment)), md(a.LinkText()), md(string(r.Source)))
		} else if si := v.SignIn; si != nil {
			p("Assessment %s. %s Written by: %s.\n\n", md(string(r.Assessment)), md(si.Text()), md(string(r.Source)))
		} else if wr := v.WatchReport; wr != nil {
			p("Assessment %s. %s Written by: %s.\n\n", md(string(r.Assessment)), md(wr.Text()), md(string(r.Source)))
		} else if v.JobSourceMissing {
			p("Assessment %s%s. Attribution: %s Written by: %s.\n\n", md(string(r.Assessment)), confidenceClause(v.Confidence),
				report.ApprovalUnknown, md(string(r.Source)))
		} else {
			p("Assessment %s%s. Attribution: %s requests matched approved jobs, %s did not, scheduler coverage %s. Written by: %s.\n\n",
				md(string(r.Assessment)), confidenceClause(v.Confidence), thousands(r.Attribution.MatchedRequests), thousands(r.Attribution.UnmatchedRequests),
				md(string(r.Attribution.Coverage)), md(string(r.Source)))
		}
		if v.Confidence != "" {
			p("Confidence: %s %s\n\n", confidenceNote, md(strings.Join(v.ConfidenceReasons, " ")))
		}
		p("### Observations\n\n")
		for _, o := range r.Observations {
			p("- Observation (%s): %s\n", md(strings.Join(o.Evidence, ", ")), mdClip(o.Text))
			if v.WatchReport == nil {
				continue
			}
			for _, q := range v.WatchReport.Cited(o.Evidence) {
				p("  - %s: %s\n", md(q.EvidenceID), md(q.Question))
				for _, r := range q.Rows {
					p("    - %s: %s\n", md(r.Key), md(r.Value))
				}
			}
		}
		if len(r.Hypotheses) > 0 {
			p("\n### Hypotheses\n\n")
		}
		for _, h := range r.Hypotheses {
			p("- Hypothesis, %s (%s): %s What would tell it apart: %s\n", md(string(h.Status)),
				md(strings.Join(h.Evidence, ", ")), mdClip(h.Text), mdClip(h.WouldDistinguish))
		}
	}
	if wr := v.WatchReport; wr != nil && len(wr.Queries) > 0 {
		p("\n### Queries that the investigator chose\n\n")
		for _, q := range wr.Queries {
			p("- %s: %s %s\n", md(q.EvidenceID), md(q.Question), md(q.Finding))
		}
	}
	if t := v.Triage; t != nil {
		p("\n## Triage\n\nDecision: **%s** (%s). Hypothesis: %s\n", md(string(t.Decision)),
			md(strings.Join(t.Evidence, ", ")), mdClip(t.Hypothesis))
	}
	if len(v.Techniques) > 0 {
		p("\n## Rule mapping (MITRE ATT&CK)\n\n%s\n\n", mappingNote)
		for _, tech := range v.Techniques {
			p("- %s %s\n", md(tech.ID), md(tech.Name))
		}
	}

	p("\n## Timeline\n\n| Time (UTC) | Source | What happened | Evidence |\n|---|---|---|---|\n")
	for _, e := range v.Timeline {
		ref := e.EvidenceID
		if e.Status != "" {
			ref = strings.TrimSpace(ref + " " + e.Status)
		}
		p("| %s | %s | %s | %s |\n", e.At.UTC().Format("15:04:05"), md(e.Source), mdClip(e.Text), md(ref))
	}

	p("\n## Evidence\n\n")
	switch {
	case v.EvidenceError != "":
		p("No evidence. The note at the top says why.\n")
	case len(v.Evidence) == 0:
		p("No evidence yet.\n")
	default:
		p("| ID | Source | Status | Seen by the model (strict) | Private (operator, never sent to a model) |\n|---|---|---|---|---|\n")
		for _, e := range v.Evidence {
			status := e.Status
			if e.Coverage != "" {
				status += ", coverage " + e.Coverage
			}
			p("| %s | %s | %s | %s | %s |\n", md(e.EvidenceID), md(e.Label), md(status),
				mdFields(fields(e.Strict)), mdFields(fields(e.Operator)))
		}
	}

	p("\n## Gaps and unknowns\n\n")
	if len(v.Gaps) == 0 && len(v.Unknowns) == 0 {
		p("None recorded.\n")
	}
	for _, g := range v.Gaps {
		p("- Gap: %s\n", md(g))
	}
	for _, u := range v.Unknowns {
		p("- Unknown: %s\n", mdClip(u))
	}

	p("\n## Pages and exports\n\n")
	if len(v.Deliveries) == 0 {
		p("No pages yet.\n")
		return
	}
	for _, d := range v.Deliveries {
		p("- Update %d, %s to %s: %s. %s\n", d.UpdateNo, md(d.Kind), md(d.Destination), md(deliveryStatus(d)), md(d.Symptom))
	}
}

// deliveryStatus is the status of a delivery with the holds that keep it.
func deliveryStatus(d DeliveryView) string {
	if len(d.Holds) == 0 {
		return d.Status
	}
	return d.Status + ", held: " + strings.Join(d.Holds, ", ")
}

// PageHoldText says what became of a first page under the triage hold.
func PageHoldText(ph PageHoldView) string {
	switch {
	case ph.Outcome == OutcomeNoPage:
		return ph.Text + " Evidence: " + strings.Join(ph.Evidence, ", ") + "."
	case ph.Outcome == OutcomePage && ph.Reason == cases.TriageDeadline:
		return "Sent at the triage deadline. " + ph.Text
	case ph.Outcome == OutcomePage:
		return "Sent at once after triage. " + ph.Text
	}
	return ph.Text
}

// Fixed texts that the case file and the terminal view share with the case
// page template.
const (
	confidenceNote = "The detector sets it from the evidence, not the model."
	mappingNote    = "The rule that opened this case watches for these techniques. " +
		"The mapping describes what the rule looks for. It is not a finding about this case."
)

// confidenceClause returns ", confidence high" for a known level and "" for
// none.
func confidenceClause(level string) string {
	switch report.Level(level) {
	case report.LevelHigh, report.LevelMedium, report.LevelLow:
		return ", confidence " + level
	}
	return ""
}

func mdFields(fs []field) string {
	if len(fs) == 0 {
		return "none"
	}
	parts := make([]string, len(fs))
	for i, f := range fs {
		parts[i] = md(f.Key) + ": " + md(f.Value)
	}
	return strings.Join(parts, "<br>")
}

// Terminal layout: time, source and text columns, as in the README.
const (
	termTimeWidth   = 8
	termSourceWidth = 21
	termTextWidth   = 51
)

// RenderTerminal writes the case view for a terminal.
func RenderTerminal(w io.Writer, v CaseView) {
	t := func(s string) string { return printable(s) }
	fmt.Fprintf(w, "%-8s%-49s%s\n", t(v.CaseID), t(v.Title), t(v.StatusLabel))
	fmt.Fprintf(w, "%s%s\n\n", strings.Repeat(" ", termTimeWidth), caseHeader(v, t))

	last := ""
	for _, e := range v.Timeline {
		at := e.At.UTC().Format("15:04")
		if at == last {
			at = ""
		} else {
			last = at
		}
		text := t(e.Text)
		if e.EvidenceID != "" {
			text = e.EvidenceID + " " + text
		}
		lines := wrap(text, termTextWidth)
		fmt.Fprintf(w, "%-8s%-21s%s\n", at, t(clip(e.Source, termSourceWidth-1)), lines[0])
		for _, l := range lines[1:] {
			fmt.Fprintf(w, "%s%s\n", strings.Repeat(" ", termTimeWidth+termSourceWidth), l)
		}
	}
	fmt.Fprintln(w)

	block := func(label string, texts ...string) {
		for i, text := range texts {
			if i > 0 {
				label = ""
			}
			lines := wrap(t(clip(text, maxShownRunes)), termTimeWidth+termSourceWidth+termTextWidth-11)
			fmt.Fprintf(w, "%-11s%s\n", label, lines[0])
			for _, l := range lines[1:] {
				fmt.Fprintf(w, "%-11s%s\n", "", l)
			}
		}
	}
	if v.EvidenceError != "" {
		block("Evidence", v.EvidenceError)
	}
	if dw := v.DeliveryWarning; dw != nil {
		block("Delivery", dw.Text)
	}
	if v.Verification == "rejected" {
		block("Check", "The detector rejected the investigator's answer and shows the deterministic report.")
	}
	if v.Notice != "" {
		block("Check", v.Notice)
	}
	if v.Assessment != "" {
		block("Assessment", v.Assessment+confidenceClause(v.Confidence))
	}
	if a := v.Access; a != nil {
		block("Link", a.LinkText())
	}
	if si := v.SignIn; si != nil {
		block("Sessions", si.Text())
	}
	if wr := v.WatchReport; wr != nil {
		block("Report", v.Report.Summary, wr.Text())
		for i, o := range v.Report.Observations {
			label := "Findings"
			if i > 0 {
				label = ""
			}
			block(label, o.Text+" ("+strings.Join(o.Evidence, ", ")+")")
			for _, q := range wr.Cited(o.Evidence) {
				for _, r := range q.Rows {
					block("", "- "+q.EvidenceID+", "+r.Key+": "+r.Value)
				}
			}
		}
		for i, q := range wr.Queries {
			label := "Queries"
			if i > 0 {
				label = ""
			}
			block(label, q.EvidenceID+": "+q.Question+" "+q.Finding)
		}
	}
	if v.Confidence != "" {
		block("Confidence", confidenceNote+" "+strings.Join(v.ConfidenceReasons, " "))
	}
	if len(v.Unknowns) > 0 {
		block("Unknown", v.Unknowns...)
	}
	if wa := v.Watch; wa != nil {
		block("Watch", wa.Label()+", "+WatchStatusText(wa.Status)+": "+watchRuleText(*wa))
		block("Matches", watchMatchesText(*wa))
		if wa.Question != "" {
			block("Question", watchAsked+": "+wa.Question)
		}
		if wa.NoInvestigation != "" {
			block("Inquiry", wa.NoInvestigation)
		}
	}
	if b := v.Baseline; b != nil {
		block("Break", baselineBreakText(b))
		block("Windows", baselineWindowsText(b))
		block("Members", thousands(b.Members))
	}
	block("Decision", v.NextStep)
	if v.Impact != "" {
		block("Impact", v.Impact)
	}
	if a := v.Acknowledged; a != nil {
		block("Acked", fmt.Sprintf("%s by %s", stamp(a.At), a.By))
	}
	if r := v.Resolved; r != nil {
		block("Resolved", fmt.Sprintf("%s by %s: %s", stamp(r.At), r.By, r.Reason))
	}
	if ph := v.PageHold; ph != nil {
		block("Page", PageHoldText(*ph))
	}
	if r := v.RuleComparison; r != nil {
		block("Rule", append(r.Texts(), ruleNote)...)
	}
	if len(v.Techniques) > 0 {
		mapping := []string{mappingNote}
		for _, tech := range v.Techniques {
			mapping = append(mapping, tech.ID+" "+tech.Name)
		}
		block("ATT&CK", mapping...)
	}
	if b := v.Baseline; b != nil && b.Text != "" {
		fmt.Fprint(w, "\n"+baselineCaseLabel(b)+"\n\n")
		for _, l := range strings.Split(strings.TrimRight(b.Text, "\n"), "\n") {
			fmt.Fprintln(w, "  "+t(l))
		}
	}
}

// wrap breaks text into lines of at most width runes at spaces. A longer
// word gets a line of its own.
func wrap(text string, width int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	line := words[0]
	for _, word := range words[1:] {
		if utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) > width {
			lines = append(lines, line)
			line = word
			continue
		}
		line += " " + word
	}
	return append(lines, line)
}
