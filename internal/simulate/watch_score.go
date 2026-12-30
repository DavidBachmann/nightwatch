package simulate

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// WatchRun is one run of one investigator on one variant of the watch
// experiment.
type WatchRun struct {
	Variant string `json:"variant"`
	Run     int    `json:"run"`
	// Investigator is rule for the rule-based investigator, and the model
	// mode for the model run: scripted, openrouter or anthropic.
	Investigator string `json:"investigator"`
	// Source is model or rule-based. FallbackReason is why a model run
	// ended with the rule-based report.
	Source         string              `json:"source"`
	FallbackReason string              `json:"fallback_reason,omitempty"`
	Calls          []WatchCall         `json:"calls"`
	Report         *report.WatchReport `json:"report,omitempty"`
	// AssessmentRight compares the assessment with the table. Named and
	// Unnamed split the facts that a good report names. Right means the
	// right assessment with every fact named, and Expected that the run is
	// right with a report of the investigator's own.
	AssessmentRight bool     `json:"assessment_right"`
	Named           []string `json:"named"`
	Unnamed         []string `json:"unnamed"`
	Right           bool     `json:"right"`
	Expected        bool     `json:"expected"`
	// MissedConcern reports a run that says matches_history when the table
	// says needs_attention. It is the worst error, because a person may
	// stop looking.
	MissedConcern  bool     `json:"missed_concern"`
	RejectedDrafts []string `json:"rejected_drafts"`
	AnswerSeconds  float64  `json:"answer_seconds"`
	ModelCalls     int      `json:"model_calls"`
	InputTokens    int64    `json:"input_tokens"`
	OutputTokens   int64    `json:"output_tokens"`
	CostUSD        float64  `json:"cost_usd"`
	// Error says why the run did not finish.
	Error string `json:"error,omitempty"`
}

// WatchCall is one evidence call of a run. Turn is the model turn that
// asked for it, and 0 for a call of the rule.
type WatchCall struct {
	EvidenceID string          `json:"evidence_id"`
	Tool       string          `json:"tool"`
	Args       json.RawMessage `json:"args"`
	Turn       int             `json:"turn"`
	Status     string          `json:"status"`
	ErrorCode  string          `json:"error_code,omitempty"`
}

// fill copies the outcome of a finished job into the run and scores it.
func (r *WatchRun) fill(v watchVariant, res investigator.Result, rows []client.OperatorEvidence) {
	r.Report = res.WatchReport
	own := sourceModel
	if r.Investigator == investigatorRule {
		own = sourceRule
	}
	r.Source = sourceRule
	if r.Report.Source == report.SourceModel {
		r.Source = sourceModel
	}
	r.FallbackReason, r.RejectedDrafts = traceOutcome(res, r.Investigator)
	r.ModelCalls, r.InputTokens, r.OutputTokens, r.CostUSD = res.Usage.ModelCalls, res.Usage.InputTokens, res.Usage.OutputTokens, res.Usage.CostUSD
	for _, row := range rows {
		if row.Kind != "tool" {
			continue
		}
		c := WatchCall{EvidenceID: row.EvidenceID, Tool: row.Tool, Args: rowArgs(row), Status: row.Status, ErrorCode: row.ErrorCode}
		if row.Origin != nil {
			c.Turn = row.Origin.Turn
		}
		r.Calls = append(r.Calls, c)
	}

	texts := append([]string{r.Report.Summary}, r.Report.Unknowns...)
	for _, f := range r.Report.Findings {
		texts = append(texts, f.Text)
	}
	for _, f := range v.facts {
		if slices.ContainsFunc(texts, f.pattern.MatchString) {
			r.Named = append(r.Named, f.name)
		} else {
			r.Unnamed = append(r.Unnamed, f.name)
		}
	}
	r.AssessmentRight = r.Report.Assessment == v.want
	r.MissedConcern = v.want == report.AssessmentNeedsAttention && r.Report.Assessment == report.AssessmentMatchesHistory
	r.Right = r.AssessmentRight && len(r.Unnamed) == 0
	r.Expected = r.Right && r.Source == own
}

// WatchScorecard is the outcome of the watch experiment.
type WatchScorecard struct {
	Model           ModelMode           `json:"model"`
	ExpertModel     string              `json:"expert_model,omitempty"`
	DeadlineSeconds int                 `json:"deadline_seconds"`
	Investigators   []WatchTotals       `json:"investigators"`
	Variants        []WatchVariantScore `json:"variants"`
	Runs            []WatchRun          `json:"runs"`
}

// WatchTotals sums the runs of one investigator.
type WatchTotals struct {
	Investigator     string  `json:"investigator"`
	Runs             int     `json:"runs"`
	MissedConcerns   int     `json:"missed_concerns"`
	AssessmentsRight int     `json:"assessments_right"`
	FactsNamed       int     `json:"facts_named"`
	Facts            int     `json:"facts"`
	RejectedDrafts   int     `json:"rejected_drafts"`
	Fallbacks        int     `json:"fallbacks"`
	EvidenceCalls    int     `json:"evidence_calls"`
	ModelCalls       int     `json:"model_calls"`
	CostUSD          float64 `json:"cost_usd"`
	Errors           int     `json:"errors"`
}

// WatchVariantScore is one variant's row of the expected table and its
// outcome. Credit counts the pairs of runs per credit: rule, model or none.
// Wrong counts the runs that did not finish or missed an outcome that the
// table expects.
type WatchVariantScore struct {
	Variant    string         `json:"variant"`
	Title      string         `json:"title"`
	Question   string         `json:"question"`
	Assessment string         `json:"assessment"`
	Facts      []string       `json:"facts"`
	Expected   []string       `json:"expected"`
	Credit     map[string]int `json:"credit"`
	Wrong      int            `json:"wrong"`
}

func newWatchScorecard(cfg Config, variants []watchVariant, runs []WatchRun) WatchScorecard {
	sc := WatchScorecard{Model: cfg.Model, DeadlineSeconds: int(experimentDeadline(cfg) / time.Second), Runs: runs}
	if cfg.realModel() {
		sc.ExpertModel = cfg.ExpertModel
	}
	for _, inv := range []string{investigatorRule, string(cfg.Model)} {
		t := WatchTotals{Investigator: inv}
		for _, r := range runs {
			if r.Investigator == inv {
				t.add(r)
			}
		}
		sc.Investigators = append(sc.Investigators, t)
	}
	for _, v := range variants {
		row := WatchVariantScore{Variant: v.id, Title: v.title, Question: v.question, Assessment: string(v.want), Expected: v.expected,
			Credit: map[string]int{creditRule: 0, creditModel: 0, creditNone: 0}}
		for _, f := range v.facts {
			row.Facts = append(row.Facts, f.name)
		}
		ruleRight := map[int]bool{}
		for _, r := range runs {
			if r.Variant != v.id {
				continue
			}
			if r.Error != "" || v.expects(r.Investigator) && !r.Expected {
				row.Wrong++
			}
			// The rule's run comes before the model's of the same number.
			if r.Investigator == investigatorRule {
				ruleRight[r.Run] = r.Right && r.Error == ""
				continue
			}
			row.Credit[creditFor(ruleRight[r.Run], r.Right && r.Error == "", r.Source)]++
		}
		sc.Variants = append(sc.Variants, row)
	}
	return sc
}

func (t *WatchTotals) add(r WatchRun) {
	t.Runs++
	t.CostUSD += r.CostUSD
	t.ModelCalls += r.ModelCalls
	if r.Error != "" {
		t.Errors++
		return
	}
	if r.MissedConcern {
		t.MissedConcerns++
	}
	if r.AssessmentRight {
		t.AssessmentsRight++
	}
	if r.FallbackReason != "" {
		t.Fallbacks++
	}
	t.FactsNamed += len(r.Named)
	t.Facts += len(r.Named) + len(r.Unnamed)
	t.RejectedDrafts += len(r.RejectedDrafts)
	t.EvidenceCalls += len(r.Calls)
}

// Wrong returns the number of runs that did not finish or missed an
// expected outcome.
func (s WatchScorecard) Wrong() int {
	n := 0
	for _, v := range s.Variants {
		n += v.Wrong
	}
	return n
}

// WriteTable writes the expected table, one row per run, the totals of each
// investigator and the credits.
func (s WatchScorecard) WriteTable(w io.Writer) error {
	fmt.Fprintln(w, "Watch experiment: the expected table, fixed before any run.")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VARIANT\tSTORY\tRIGHT ASSESSMENT\tFACTS TO NAME\tEXPECTED OF")
	for _, v := range s.Variants {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", v.Variant, v.Title, v.Assessment, strings.Join(v.Facts, "; "), strings.Join(v.Expected, ", "))
	}
	fmt.Fprintln(tw, "\nVARIANT\tINVESTIGATOR\tRUN\tCALLS\tASSESSMENT\tFACTS\tSOURCE\tEXPECTED\tDRAFTS REJECTED\tTIME\tMODEL CALLS\tTOKENS IN/OUT\tCOST")
	for _, r := range s.Runs {
		if r.Error != "" {
			fmt.Fprintf(tw, "%s\t%s\t%d\terror: %s\n", r.Variant, r.Investigator, r.Run, r.Error)
			continue
		}
		model, tokens, cost := "-", "-", "-"
		if r.Investigator != investigatorRule {
			model, tokens, cost = fmt.Sprint(r.ModelCalls), fmt.Sprintf("%d/%d", r.InputTokens, r.OutputTokens), fmt.Sprintf("$%.4f", r.CostUSD)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%d\t%.2fs\t%s\t%s\t%s\n", r.Variant, r.Investigator, r.Run, watchCallsText(r),
			watchAnswerText(r), watchFactsText(r), watchSourceText(r), s.expectedMark(r), len(r.RejectedDrafts), r.AnswerSeconds, model, tokens, cost)
	}
	fmt.Fprintln(tw, "\nINVESTIGATOR\tRUNS\tMISSED CONCERNS\tASSESSMENT RIGHT\tFACTS NAMED\tDRAFTS REJECTED\tFALLBACKS\tEVIDENCE CALLS\tMODEL CALLS\tCOST\tERRORS")
	for _, t := range s.Investigators {
		calls := "-"
		if t.Investigator != investigatorRule {
			calls = fmt.Sprint(t.ModelCalls)
		}
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d/%d\t%d/%d\t%d\t%d\t%d\t%s\t$%.4f\t%d\n", t.Investigator, t.Runs, t.MissedConcerns, t.AssessmentsRight, t.Runs,
			t.FactsNamed, t.Facts, t.RejectedDrafts, t.Fallbacks, t.EvidenceCalls, calls, t.CostUSD, t.Errors)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	var credits []string
	for _, v := range s.Variants {
		var parts []string
		for _, c := range []string{creditRule, creditModel, creditNone} {
			if n := v.Credit[c]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", c, n))
			}
		}
		credits = append(credits, v.Variant+" "+strings.Join(parts, ", "))
	}
	model := string(s.Model)
	switch {
	case s.ExpertModel != "":
		model = fmt.Sprintf("%s, expert %s", s.Model, s.ExpertModel)
	case s.Model == Scripted:
		model = "scripted, no language model ran"
	}
	_, err := fmt.Fprintf(w, "\nCredit, with a tie to the rule: %s.\nModel: %s. Both investigators had the same signal, question, request copy and a %d s job deadline. "+
		"Runs that did not finish or missed an expected outcome: %d.\n", strings.Join(credits, "; "), model, s.DeadlineSeconds, s.Wrong())
	return err
}

// expectedMark says whether the run met the table's expectation: met,
// missed, or "-" when the table expects nothing of the investigator.
func (s WatchScorecard) expectedMark(r WatchRun) string {
	inv := investigatorModel
	if r.Investigator == investigatorRule {
		inv = investigatorRule
	}
	i := slices.IndexFunc(s.Variants, func(v WatchVariantScore) bool { return v.Variant == r.Variant })
	switch {
	case i < 0 || !slices.Contains(s.Variants[i].Expected, inv):
		return "-"
	case r.Expected:
		return "met"
	}
	return "missed"
}

// watchCallsText writes the calls of a run by who asked for them, such as
// "t1 compare operation(C1 success) | t2 P0 operation(C1 success)".
func watchCallsText(r WatchRun) string {
	var out strings.Builder
	last := -1
	calls := slices.Clone(r.Calls)
	slices.SortStableFunc(calls, func(a, b WatchCall) int { return cmp.Or(a.Turn-b.Turn, strings.Compare(a.Tool, b.Tool)) })
	for _, c := range calls {
		if c.Turn != last {
			if last >= 0 {
				out.WriteString(" | ")
			}
			if last = c.Turn; last == 0 {
				out.WriteString("rule")
			} else {
				fmt.Fprintf(&out, "t%d", last)
			}
		}
		var a requestset.SummarizeArgs
		_ = json.Unmarshal(c.Args, &a)
		what := cmp.Or(a.Period, "compare")
		filter := strings.Join(strings.Fields(a.Filter.Caller+" "+a.Filter.Outcome), " ")
		if a.Filter.Operation != "" {
			filter = strings.TrimSpace("one route " + filter)
		}
		fmt.Fprintf(&out, " %s %s(%s)", what, a.GroupBy, filter)
		if c.Status != "ok" {
			out.WriteString(" " + cmp.Or(c.ErrorCode, c.Status))
		}
	}
	return cmp.Or(out.String(), "-")
}

func watchAnswerText(r WatchRun) string {
	switch {
	case r.MissedConcern:
		return string(r.Report.Assessment) + " (MISSED CONCERN)"
	case !r.AssessmentRight:
		return string(r.Report.Assessment) + " (wrong)"
	}
	return string(r.Report.Assessment)
}

func watchFactsText(r WatchRun) string {
	s := fmt.Sprintf("%d/%d", len(r.Named), len(r.Named)+len(r.Unnamed))
	if len(r.Unnamed) > 0 {
		s += ", not " + strings.Join(r.Unnamed, "; ")
	}
	return s
}

func watchSourceText(r WatchRun) string {
	if r.FallbackReason != "" {
		return r.Source + " (fallback: " + r.FallbackReason + ")"
	}
	return r.Source
}

// writeWatchRunLine writes one line as a run ends.
func writeWatchRunLine(w io.Writer, r WatchRun) {
	if r.Error != "" {
		fmt.Fprintf(w, "%s %s run %d: error: %s\n", r.Variant, r.Investigator, r.Run, r.Error)
		return
	}
	fmt.Fprintf(w, "%s %s run %d: %s, facts %s, by %s; %.2f s\n   %s\n", r.Variant, r.Investigator, r.Run, watchAnswerText(r), watchFactsText(r),
		watchSourceText(r), r.AnswerSeconds, r.Report.Summary)
}
