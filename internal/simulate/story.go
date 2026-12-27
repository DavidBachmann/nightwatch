package simulate

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/demo"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// The layout of the story: a time column, then text.
const (
	indent    = "        "
	textWidth = 72
)

func scenarioTitle(s Scenario) string {
	switch s {
	case Control:
		return "the same crawl as an approved backfill"
	case ModelOff:
		return "the attack while the model provider is down"
	}
	return "a crawl that no approved job explains"
}

// modelLine says who plays the model, so the output never suggests that a
// language model ran when none did.
func modelLine(cfg Config, s Scenario) string {
	switch {
	case s == ModelOff:
		return "Model: offline. Every model call fails, as in a provider outage."
	case cfg.realModel():
		return fmt.Sprintf("Model: %s, expert %s, guard %s. The investigator sends strict-projection evidence to the provider.",
			cfg.Model, cfg.ExpertModel, cfg.GuardModel)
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
// the first page, the investigator's steps, the report, update 2, whether
// the page came before the model, the case view as nightwatch inspect shows
// it, and the case-closed email.
func writeStory(w io.Writer, cfg Config, r RunResult) {
	fmt.Fprintf(w, "== %s: %s ==\n%s\n\n", r.Scenario, scenarioTitle(r.Scenario), modelLine(cfg, r.Scenario))
	if !r.minute.IsZero() {
		writeTraffic(w, r)
	}

	var entries []entry
	for _, m := range r.emails {
		lines := []string{"email sent"}
		if i := slices.IndexFunc(r.view.Deliveries, func(d watchman.DeliveryView) bool { return d.ProviderRef == m.ID }); i >= 0 {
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
	if line := orderLine(r); line != "" {
		fmt.Fprintf(w, "\n%s\n", line)
	}
	if r.Error != "" {
		fmt.Fprintf(w, "\nThe run did not finish: %s\n", printable(r.Error))
	}
	if r.CaseID != "" {
		fmt.Fprintf(w, "\nCase view, as nightwatch inspect %s shows it:\n\n", r.CaseID)
		watchman.RenderTerminal(w, r.view)
	}
	if line := caseFileLine(r); line != "" {
		fmt.Fprintf(w, "\n%s\n", line)
	}
	fmt.Fprintln(w)
}

// orderLine says whether the first page reached the gateway before the
// first model call. It is empty when either one did not happen.
func orderLine(r RunResult) string {
	if r.pageAt.IsZero() || r.firstModelCall.IsZero() {
		return ""
	}
	if r.PageBeforeModel {
		return fmt.Sprintf("Page before model: the page reached the email stand-in %s before the first model call.",
			r.firstModelCall.Sub(r.pageAt).Round(time.Millisecond))
	}
	return fmt.Sprintf("Page before model: no. The first model call came %s before the page reached the email stand-in.",
		r.pageAt.Sub(r.firstModelCall).Round(time.Millisecond))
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

func writeTraffic(w io.Writer, r RunResult) {
	crawl := demo.PageCount(crawlPageSize) + crawlRetries
	fmt.Fprintf(w, "Traffic for the minute %s UTC, sent through the real APIs with the real tokens:\n", r.minute.Format("15:04"))
	fmt.Fprintf(w, "  sync job   %d requests from %s, listed in a signed scheduler receipt\n", syncRequests, homeRegion)
	fmt.Fprintf(w, "  crawl      %d requests from %s: all %s records, %d pages read twice\n",
		crawl, strings.Join(crawlRegions, ", "), count(demo.DatasetSize), crawlRetries)
	if r.Scenario == Control {
		fmt.Fprintf(w, "  backfill   a signed receipt approves all %d crawl requests\n", crawl)
	}
	fmt.Fprintf(w, "  advisory   a fictional provider notice overlaps the minute\n\n")
}

// stamp shows a time as seconds after Watchman took the events.
func (r RunResult) stamp(t time.Time) string {
	if r.trafficIn.IsZero() || t.IsZero() {
		return t.UTC().Format("15:04:05")
	}
	return fmt.Sprintf("+%.1fs", t.Sub(r.trafficIn).Seconds())
}

func traceText(t watchman.TraceView) string {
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
	lines := []string{fmt.Sprintf("report by %s, %s by Watchman", author(cfg, r), verification)}
	if verification == "rejected" {
		lines[0] = "Watchman rejected the investigator's report and shows the rule-based report"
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
	field("Attribution", fmt.Sprintf("%s requests matched approved jobs, %s did not, scheduler coverage %s",
		count(rep.Attribution.MatchedRequests), count(rep.Attribution.UnmatchedRequests), rep.Attribution.Coverage))
	field("Recommendation", string(rep.RecommendedAction.Type))
	field("Usage", fmt.Sprintf("%s, %s, $%.4f", plural(r.ModelCalls, "model call"), plural(r.ToolCalls, "tool call"), r.CostUSD))
	return lines
}

// writeRunLine writes one line per run for a repeated scenario.
func writeRunLine(w io.Writer, r RunResult) {
	outcome := "correct"
	switch {
	case r.Error != "":
		outcome = "FAILED: " + printable(r.Error)
	case !r.PageBeforeModel:
		outcome = "WRONG: a model call came before the page"
	case !r.Correct:
		outcome = "WRONG"
	}
	writer := "model"
	if r.RuleBased() {
		writer = "rule-based"
	}
	fmt.Fprintf(w, "%-10s run %-3d %-27s %-12s %-11s page %5.1fs  update %5.1fs  case file %5.2fs  $%.4f  %s\n",
		r.Scenario, r.Run, r.Assessment, r.State, writer, r.PageSeconds, r.UpdateSeconds, r.CaseFileSeconds, r.CostUSD, outcome)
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
