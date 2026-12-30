package simulate

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/demo"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The layout of the story: a time column, then text.
const (
	indent    = "        "
	textWidth = 72
)

func scenarioTitle(s Scenario) string {
	if v, ok := lookupVariant(s); ok {
		if v.id != "" {
			return v.id + ": " + v.title
		}
		return v.title
	}
	if v, ok := lookupSurgeVariant(s); ok {
		return v.title
	}
	switch s {
	case Control:
		return "the same crawl as an approved backfill"
	case ModelOff:
		return "the attack while the model provider is down"
	case InvestigatorDown:
		return "the attack while the investigator cannot be woken"
	case LateReceipt:
		return "the approved backfill, with its receipt late"
	case LateReceiptRulesOnly:
		return "the late backfill receipt, with the fixed rule alone"
	case VendorNoReceipts:
		return "a surge on a vendor key, while no job history is connected"
	case VendorNoReceiptsRulesOnly:
		return "a surge on a vendor key, while no job history is connected, with the fixed rule alone"
	}
	return "a crawl that no approved job explains"
}

// modelLine says who plays the model, so the output never suggests that a
// language model ran when none did.
func modelLine(cfg Config, s Scenario) string {
	switch {
	case s == ModelOff:
		return "Model: offline. Every model call fails, as in a provider outage."
	case s == InvestigatorDown:
		return "Model: not reached. The investigator Sprite does not wake."
	case rulesOnly(s):
		return "Model: none. The detector runs in rules-only mode: its own scheduler check alone decides the page."
	case cfg.Model == Off:
		return "Model: off. Every model call fails, so the shipped rule-based fallback gathers the evidence and writes the report."
	case cfg.realModel():
		return fmt.Sprintf("Model: %s, expert %s, guard %s. The investigator sends strict-projection evidence to the provider.",
			cfg.Model, cfg.ExpertModel, cfg.GuardModel)
	}
	if accessScenario(s) {
		return "Model: scripted. The owner's flowchart plays the investigator's model. No language model runs."
	}
	return "Model: scripted. Fixed rules play the investigator's model. No language model runs."
}

// author names who wrote the report that operators see.
func author(cfg Config, r RunResult) string {
	switch {
	case r.RuleBased():
		return "the rule-based templates"
	case r.Scenario == ModelOff:
		return "the offline model"
	case cfg.realModel():
		return "the model " + cfg.ExpertModel
	}
	return "the scripted model, with no language model"
}

// entry is one timed step of the story.
type entry struct {
	at    time.Time
	lines []string
}

// writeStory writes what happened in one run, in time order: the traffic,
// the investigator's steps, the report, the detector's decision about the first
// page, the emails, then the time to the page or to the explanation, the
// fixed rule next to the detector, the case view as nightwatch inspect shows
// it, and the case-closed email.
func writeStory(w io.Writer, cfg Config, r RunResult) {
	fmt.Fprintf(w, "== %s: %s ==\n%s\n\n", r.Scenario, scenarioTitle(r.Scenario), modelLine(cfg, r.Scenario))
	switch {
	case r.minute.IsZero():
	case accessScenario(r.Scenario):
		writeAccessTraffic(w, cfg, r)
	case vendorScenario(r.Scenario):
		writeVendorTraffic(w, r)
	default:
		writeTraffic(w, cfg, r)
	}

	var entries []entry
	for _, m := range r.emails {
		lines := []string{"email sent"}
		if i := slices.IndexFunc(r.view.Deliveries, func(d detector.DeliveryView) bool { return d.ProviderRef == m.ID }); i >= 0 {
			if n := r.view.Deliveries[i].UpdateNo; n == 1 {
				lines[0] = "page sent by email (update 1)"
			} else {
				lines[0] = fmt.Sprintf("update %d sent by email", n)
			}
		}
		var b strings.Builder
		m.render(&b, "  ")
		lines = append(lines, strings.Split(strings.TrimRight(b.String(), "\n"), "\n")...)
		entries = append(entries, entry{at: m.At, lines: lines})
	}
	if ph := r.view.PageHold; ph != nil && ph.DecidedAt != nil {
		entries = append(entries, entry{at: *ph.DecidedAt, lines: holdLines(*ph)})
	}
	if !r.lateAt.IsZero() {
		entries = append(entries, entry{at: r.lateAt, lines: []string{"the signed backfill receipt reached the evidence service"}})
	}
	for _, j := range r.view.Jobs {
		if j.Result == nil {
			continue
		}
		for _, t := range j.Result.Trace {
			entries = append(entries, entry{at: t.At, lines: []string{traceText(t)}})
		}
		if r.view.Report != nil {
			entries = append(entries, entry{at: j.Result.ReceivedAt, lines: reportLines(cfg, r, j.Result.Verification)})
		}
	}
	slices.SortStableFunc(entries, func(a, b entry) int { return a.at.Compare(b.at) })
	for _, e := range entries {
		for i, l := range e.lines {
			stamp := indent
			if i == 0 {
				stamp = fmt.Sprintf("%-8s", r.stamp(e.at))
			}
			fmt.Fprintln(w, strings.TrimRight(stamp+l, " "))
		}
	}
	rule := ruleLine(r)
	if accessScenario(r.Scenario) {
		rule = "Rule versus the detector: no fixed rule decides an access case. An access report never explains the access away, so the page always goes out."
	}
	fmt.Fprintf(w, "\n%s\n%s\n", pageLine(r), rule)
	if r.Error != "" {
		fmt.Fprintf(w, "\nThe run did not finish: %s\n", printable(r.Error))
	}
	if r.CaseID != "" {
		fmt.Fprintf(w, "\nCase view, as nightwatch inspect %s shows it:\n\n", r.CaseID)
		detector.RenderTerminal(w, r.view)
	}
	if line := caseFileLine(r); line != "" {
		fmt.Fprintf(w, "\n%s\n", line)
	}
	fmt.Fprintln(w)
}

// holdLines say what the detector decided about the first page.
func holdLines(ph detector.PageHoldView) []string {
	first := "page released: "
	if ph.Outcome == detector.OutcomeNoPage {
		first = "page dropped: "
	}
	lines := wrap(printable(detector.PageHoldText(ph)), textWidth-len(first))
	out := []string{first + lines[0]}
	for _, l := range lines[1:] {
		out = append(out, strings.Repeat(" ", len(first))+l)
	}
	return out
}

// pageLine says how long the run took to page, or to explain the activity
// without a page, against the triage deadline.
func pageLine(r RunResult) string {
	if line := vendorPageLine(r); line != "" {
		return line
	}
	switch {
	case r.Explained && !r.Paged:
		return fmt.Sprintf("Page: none. The detector explained the activity %s after the events.",
			r.explainedAt.Sub(r.trafficIn).Round(time.Millisecond))
	case r.Paged && r.PageCheck:
		finding := ""
		if r.PageFinding {
			finding = ", with the checked finding"
		}
		hold := fmt.Sprintf(", when the %s triage hold ended", r.triage)
		if r.view.PageHold == nil {
			hold = ", without a triage hold"
		}
		return fmt.Sprintf("Page: the first page reached the email stand-in %s after the events%s%s.",
			r.pageAt.Sub(r.trafficIn).Round(time.Millisecond), hold, finding)
	case r.Paged:
		return fmt.Sprintf("Page: late. The first page reached the email stand-in %s after the events, after the %s triage deadline.",
			r.pageAt.Sub(r.trafficIn).Round(time.Millisecond), r.triage)
	}
	return "Page: none, and the detector explained nothing. The run is wrong."
}

// ruleLine says what the fixed rule decided, beside a rule that never
// waits, and when the investigator's report was ready.
func ruleLine(r RunResult) string {
	word := func(outcome string) string {
		switch outcome {
		case detector.OutcomePage:
			return "page"
		case detector.OutcomeNoPage:
			return "no page"
		}
		return "unknown"
	}
	ready := "no report"
	switch {
	case r.ReportSource != reportNone && r.ReportBeforePage:
		ready = r.ReportSource + " report, ready before the page decision"
	case r.ReportSource != reportNone:
		ready = r.ReportSource + " report, ready after the page decision"
	}
	return fmt.Sprintf("Rule: a fixed rule at detection: %s; the detector's fixed rule after the hold: %s. Investigator: %s.",
		word(r.RuleAtDetection), word(r.Agent), ready)
}

// caseFileLine says when the case-closed email arrived and what it carried.
// It is empty when the email did not arrive.
func caseFileLine(r RunResult) string {
	m := r.caseFile
	if m.At.IsZero() {
		return ""
	}
	files := []string{}
	for _, a := range m.Attachments {
		files = append(files, fmt.Sprintf("%s (%s bytes)", printable(a.Filename), count(len(a.Content))))
	}
	if len(files) == 0 {
		files = append(files, "no attachment")
	}
	return fmt.Sprintf("Case closed: the case-closed email arrived %s after the resolution, with %s.",
		m.At.Sub(r.resolvedAt).Round(time.Millisecond), strings.Join(files, ", "))
}

func writeTraffic(w io.Writer, cfg Config, r RunResult) {
	crawl := demo.PageCount(crawlPageSize) + crawlRetries
	fmt.Fprintf(w, "Traffic for the minute %s UTC, sent through the real APIs with the real tokens:\n", r.minute.Format("15:04"))
	fmt.Fprintf(w, "  sync job   %d requests from %s, listed in a signed scheduler receipt\n", syncRequests, homeRegion)
	fmt.Fprintf(w, "  crawl      %d requests from %s: all %s records, %d pages read twice\n",
		crawl, strings.Join(crawlRegions, ", "), count(demo.DatasetSize), crawlRetries)
	switch {
	case r.Scenario == Control:
		fmt.Fprintf(w, "  backfill   a signed receipt approves all %d crawl requests\n", crawl)
	case r.Scenario == LateReceipt:
		fmt.Fprintf(w, "  backfill   a signed receipt approves all %d crawl requests, after the detector recorded the investigator's\n"+
			"             answer and %s after detection at the earliest\n", crawl, cmp.Or(cfg.lateDelay, lateReceiptDelay))
	case r.Scenario == LateReceiptRulesOnly:
		fmt.Fprintf(w, "  backfill   a signed receipt approves all %d crawl requests, after the fixed rule's check at detection\n"+
			"             and %s after detection at the earliest\n", crawl, cmp.Or(cfg.lateDelay, lateReceiptDelay))
	}
	if v, ok := lookupSurgeVariant(r.Scenario); ok {
		switch {
		case v.releaseAt > 0:
			fmt.Fprintf(w, "  release    a release of the %s service went out %s into the minute\n", service, v.releaseAt)
		case v.noDeployments:
			fmt.Fprintf(w, "  releases   the deployment history does not know the %s service\n", service)
		case v.coverageThrough > 0:
			fmt.Fprintf(w, "  scheduler  the sync receipt covers only the first %s of the minute\n", v.coverageThrough)
		}
	}
	fmt.Fprintf(w, "  advisory   a fictional provider notice overlaps the minute\n\n")
}

// stamp shows a time as seconds after the detector took the events.
func (r RunResult) stamp(t time.Time) string {
	if r.trafficIn.IsZero() || t.IsZero() {
		return t.UTC().Format("15:04:05")
	}
	return fmt.Sprintf("+%.1fs", t.Sub(r.trafficIn).Seconds())
}

func traceText(t detector.TraceView) string {
	switch t.Kind {
	case investigator.TraceRecipe:
		return "investigator woke: recipe " + t.Name
	case investigator.TraceModel:
		name := t.Name
		if name == scriptedModelID {
			name += " (fixed rules, no language model)"
		}
		return fmt.Sprintf("model call to %s: %s", name, t.Status)
	case investigator.TraceTool:
		return fmt.Sprintf("%-21s %-4s %s", t.Name, t.EvidenceID, t.Status)
	case investigator.TraceValidation:
		return fmt.Sprintf("%s %s by the investigator", t.Name, t.Status)
	case investigator.TraceFallback:
		return fmt.Sprintf("no usable model answer (%s): the rule-based report takes over", t.Status)
	}
	return t.Kind + " " + t.Name + " " + t.Status
}

func reportLines(cfg Config, r RunResult, verification string) []string {
	rep := r.view.Report
	lines := []string{fmt.Sprintf("report by %s, %s by the detector", author(cfg, r), verification)}
	if verification == "rejected" {
		lines[0] = "The detector rejected the investigator's report and shows the rule-based report"
	}
	field := func(label, text string) {
		for i, l := range wrap(printable(text), textWidth-16) {
			if i > 0 {
				label = ""
			}
			lines = append(lines, fmt.Sprintf("  %-15s %s", label, l))
		}
	}
	field("Assessment", string(rep.Assessment))
	field("Summary", rep.Summary)
	if a := r.view.Access; a != nil {
		field("Link", a.LinkText())
		if r.LinkCheck != "" {
			field("Link check", "The detector's own link check found the request "+r.LinkCheck+" to the same job.")
		}
	} else if vendorScenario(r.Scenario) {
		field("Attribution", report.ApprovalUnknown)
	} else {
		field("Attribution", fmt.Sprintf("%s requests matched approved jobs, %s did not, scheduler coverage %s",
			count(rep.Attribution.MatchedRequests), count(rep.Attribution.UnmatchedRequests), rep.Attribution.Coverage))
	}
	field("Recommendation", string(rep.RecommendedAction.Type))
	field("Usage", fmt.Sprintf("%s, %s, $%.4f", plural(r.ModelCalls, "model call"), plural(r.ToolCalls, "tool call"), r.CostUSD))
	if r.PromptVersion != "" {
		field("Choices", fmt.Sprintf("prompt %s, optional calls: %s", r.PromptVersion, optionalText(r.OptionalCalls)))
	}
	return lines
}

// writeRunLine writes one line per run for a repeated scenario.
func writeRunLine(w io.Writer, r RunResult) {
	outcome := "correct"
	switch {
	case r.Error != "":
		outcome = "FAILED: " + printable(r.Error)
	case !r.PageCheck && r.Explained:
		outcome = "WRONG: a page went out for a checked explanation"
	case !r.PageCheck:
		outcome = "WRONG: no page within the triage deadline"
	case !r.Correct:
		outcome = "WRONG"
	}
	writer := "model"
	switch {
	case r.RuleBased():
		writer = "rule-based"
	case r.Assessment == "":
		writer = "no report"
	}
	timing := fmt.Sprintf("page      %5.1fs", r.PageSeconds)
	if r.Explained {
		timing = fmt.Sprintf("explained %5.1fs", r.ExplainedSeconds)
	}
	fmt.Fprintf(w, "%-26s run %-3d %-27s %-13s %-10s %s  rule %-7s/%-7s  case file %5.2fs  $%.4f  calls %2d, optional %s  %s\n",
		r.Scenario, r.Run, r.Assessment, r.State, writer, timing, r.RuleAtDetection, r.RuleAtDecision, r.CaseFileSeconds,
		r.CostUSD, r.EvidenceCalls, optionalText(r.OptionalCalls), outcome)
}

// wrap breaks text into lines of at most width runes at spaces.
func wrap(text string, width int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	line := words[0]
	for _, word := range words[1:] {
		if len([]rune(line))+1+len([]rune(word)) > width {
			lines = append(lines, line)
			line = word
			continue
		}
		line += " " + word
	}
	return append(lines, line)
}

// plural writes a count and a noun, as in "1 model call" or "3 model calls".
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
