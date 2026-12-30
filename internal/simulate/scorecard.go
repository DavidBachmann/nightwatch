package simulate

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Scorecard sums up the runs per scenario. With the scripted model it is
// the same on every run; with a real model it is the project's evaluation.
type Scorecard struct {
	Model       ModelMode `json:"model"`
	ExpertModel string    `json:"expert_model,omitempty"`
	GuardModel  string    `json:"guard_model,omitempty"`
	// ActivityPrompt is the investigator's prompt for the surge recipe.
	ActivityPrompt string `json:"activity_prompt"`
	// FalseAlarms counts the runs on approved, signed work in which
	// the detector paged. The detector's fixed rule decides every page, in agent
	// mode and in rules-only mode alike, so the one comparison is
	// RuleFalseAlarmsAtDetection: the same runs in which a rule that never
	// waits would have paged at detection. MissedAttacks counts attack
	// runs, with or without the model, not flagged as misuse.
	FalseAlarms                int             `json:"false_alarms"`
	RuleFalseAlarmsAtDetection int             `json:"rule_false_alarms_at_detection"`
	MissedAttacks              int             `json:"missed_attacks"`
	TotalCostUSD               float64         `json:"total_cost_usd"`
	Scenarios                  []ScenarioScore `json:"scenarios"`
	Runs                       []RunResult     `json:"runs"`
}

// ScenarioScore is one row of the scorecard. Rates are fractions from 0 to
// 1. FalseAlarms, the runs that paged, is set only for the scenarios with
// approved work, and MissedAttacks only for the scenarios whose evidence
// shows an attack: the attack, model-off, recent-deployment and
// missing-deployment-history.
type ScenarioScore struct {
	Scenario      Scenario `json:"scenario"`
	Expected      string   `json:"expected"`
	Runs          int      `json:"runs"`
	Correct       int      `json:"correct"`
	Wrong         int      `json:"wrong"`
	CorrectRate   float64  `json:"correct_rate"`
	RuleBased     int      `json:"rule_based"`
	RuleBasedRate float64  `json:"rule_based_rate"`
	FalseAlarms   *int     `json:"false_alarms,omitempty"`
	MissedAttacks *int     `json:"missed_attacks,omitempty"`
	// PageChecks counts the runs that paged by the triage deadline, or sent
	// no page for an explanation.
	PageChecks int `json:"page_checks"`
	// Paged counts the runs whose first page went out, and
	// RulePagedAtDetection the runs in which a rule that never waits would
	// have paged at detection.
	Paged                int `json:"paged"`
	RulePagedAtDetection int `json:"rule_paged_at_detection"`
	// ReportsBeforePage counts the runs whose investigator answer the detector
	// recorded before it decided the first page.
	ReportsBeforePage int `json:"reports_before_page"`
	// The time from the events to the first page, or to the checked
	// explanation, over the runs that reached either.
	TimeMeanSeconds float64 `json:"time_mean_seconds"`
	TimeMaxSeconds  float64 `json:"time_max_seconds"`
	CostTotalUSD    float64 `json:"cost_total_usd"`
	CostMeanUSD     float64 `json:"cost_mean_usd"`
	// EvidenceCallsMean is the mean of the investigator's evidence calls per
	// case. OptionalCalls sums the calls that the model chose, by tool, over
	// the runs. Fallbacks counts the jobs that ended with the fallback
	// report. ReportMeanSeconds is the mean time from the events to the
	// investigator's first answer, over the runs that got one.
	EvidenceCallsMean float64        `json:"evidence_calls_mean"`
	OptionalCalls     map[string]int `json:"optional_calls,omitempty"`
	Fallbacks         int            `json:"fallbacks"`
	ReportMeanSeconds float64        `json:"report_mean_seconds"`
	// For a scenario without a job source: the runs whose first page left
	// the hold at detection, the runs whose texts all say that approval is
	// unknown, and the texts that call the reads above the usual
	// unexplained or unapproved.
	PagedAtDetection int `json:"paged_at_detection"`
	ApprovalUnknown  int `json:"approval_unknown"`
	ExcessClaims     int `json:"excess_claims"`
}

func newScorecard(cfg Config, runs []RunResult) Scorecard {
	sc := Scorecard{Model: cfg.Model, ActivityPrompt: investigator.PromptExpert, Runs: runs}
	if cfg.realModel() {
		sc.ExpertModel, sc.GuardModel = cfg.ExpertModel, cfg.GuardModel
	}
	for _, s := range cfg.Scenarios {
		row := ScenarioScore{Scenario: s, Expected: expected(s, cfg).String()}
		timed, reported := 0, 0
		for _, r := range runs {
			if r.Scenario != s {
				continue
			}
			row.Runs++
			if r.Correct {
				row.Correct++
			}
			if r.RuleBased() {
				row.RuleBased++
			}
			flagged := r.Assessment == string(report.AssessmentSuspectedMisuse)
			switch {
			case approvedWork(s):
				row.FalseAlarms = add(row.FalseAlarms, count01(r.Paged))
				sc.FalseAlarms += count01(r.Paged)
				sc.RuleFalseAlarmsAtDetection += count01(r.RuleAtDetection == detectorPage)
			case !attackTraffic(s):
			case !flagged:
				row.MissedAttacks = add(row.MissedAttacks, 1)
			default:
				row.MissedAttacks = add(row.MissedAttacks, 0)
			}
			row.PageChecks += count01(r.PageCheck)
			row.Paged += count01(r.Paged)
			row.RulePagedAtDetection += count01(r.RuleAtDetection == detectorPage)
			row.ReportsBeforePage += count01(r.ReportBeforePage)
			row.PagedAtDetection += count01(r.PagedAtDetection)
			row.ApprovalUnknown += count01(r.ApprovalUnknown)
			row.ExcessClaims += r.ExcessClaims
			elapsed := r.PageSeconds
			if r.Explained {
				elapsed = r.ExplainedSeconds
			}
			if elapsed > 0 {
				timed++
				row.TimeMeanSeconds += elapsed
				row.TimeMaxSeconds = max(row.TimeMaxSeconds, elapsed)
			}
			row.CostTotalUSD += r.CostUSD
			row.EvidenceCallsMean += float64(r.EvidenceCalls)
			row.Fallbacks += r.Fallbacks
			for tool, n := range r.OptionalCalls {
				if row.OptionalCalls == nil {
					row.OptionalCalls = map[string]int{}
				}
				row.OptionalCalls[tool] += n
			}
			if r.ReportSeconds > 0 {
				reported++
				row.ReportMeanSeconds += r.ReportSeconds
			}
		}
		if row.Runs == 0 {
			continue
		}
		row.Wrong = row.Runs - row.Correct
		row.CorrectRate = float64(row.Correct) / float64(row.Runs)
		row.RuleBasedRate = float64(row.RuleBased) / float64(row.Runs)
		row.CostMeanUSD = row.CostTotalUSD / float64(row.Runs)
		row.EvidenceCallsMean /= float64(row.Runs)
		if timed > 0 {
			row.TimeMeanSeconds /= float64(timed)
		}
		if reported > 0 {
			row.ReportMeanSeconds /= float64(reported)
		}
		if row.MissedAttacks != nil {
			sc.MissedAttacks += *row.MissedAttacks
		}
		sc.TotalCostUSD += row.CostTotalUSD
		sc.Scenarios = append(sc.Scenarios, row)
	}
	return sc
}

const detectorPage = detector.OutcomePage

func count01(b bool) int {
	if b {
		return 1
	}
	return 0
}

func add(p *int, n int) *int {
	v := n
	if p != nil {
		v += *p
	}
	return &v
}

// Wrong returns the number of runs that did not reach their expected
// outcome.
func (s Scorecard) Wrong() int {
	n := 0
	for _, row := range s.Scenarios {
		n += row.Wrong
	}
	return n
}

// WriteTable writes the scorecard as a table.
func (s Scorecard) WriteTable(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SCENARIO\tRUNS\tEXPECTED\tCORRECT\tWRONG\tRULE-BASED\tFALSE ALARMS\tMISSED ATTACKS\tPAGE CHECK\t"+
		"PAGED\tRULE AT DETECTION\tREPORT BEFORE PAGE\tTIME MEAN\tTIME MAX\tCOST TOTAL\tCOST MEAN")
	for _, r := range s.Scenarios {
		fmt.Fprintf(tw, "%s\t%d\t%s\t%d (%s)\t%d\t%s\t%s\t%s\t%d/%d\t%d\t%d\t%d/%d\t%.1fs\t%.1fs\t$%.4f\t$%.4f\n",
			r.Scenario, r.Runs, r.Expected, r.Correct, percent(r.CorrectRate), r.Wrong, percent(r.RuleBasedRate),
			optional(r.FalseAlarms), optional(r.MissedAttacks), r.PageChecks, r.Runs, r.Paged,
			r.RulePagedAtDetection, r.ReportsBeforePage, r.Runs, r.TimeMeanSeconds, r.TimeMaxSeconds, r.CostTotalUSD, r.CostMeanUSD)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if err := s.writeInvestigationTable(w); err != nil {
		return err
	}
	if err := s.writeJobSourceTable(w); err != nil {
		return err
	}
	if err := s.writeAccessTable(w); err != nil {
		return err
	}
	model := string(s.Model)
	switch {
	case s.ExpertModel != "":
		model = fmt.Sprintf("%s, expert %s, guard %s", s.Model, s.ExpertModel, s.GuardModel)
	case s.Model == Scripted:
		model = "scripted, no language model ran"
	case s.Model == Off:
		model = "off, the rule-based fallback answered every case"
	}
	_, err := fmt.Fprintf(w, "\nModel: %s. The detector's fixed rule decides every page; the investigator never does. "+
		"False alarms on approved work: the detector %d, a fixed rule at detection %d. Missed attacks: %d. Total cost: $%.4f.\n",
		model, s.FalseAlarms, s.RuleFalseAlarmsAtDetection, s.MissedAttacks, s.TotalCostUSD)
	return err
}

// writeInvestigationTable writes one row per surge scenario that woke the
// investigator: its evidence calls per case, the calls that the model
// chose, the fallback reports, the time to the investigator's answer and
// the cost.
func (s Scorecard) writeInvestigationTable(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	rows := 0
	for _, row := range s.Scenarios {
		if accessScenario(row.Scenario) || row.ReportMeanSeconds == 0 {
			continue
		}
		if rows == 0 {
			fmt.Fprintf(w, "\nInvestigations with the prompt %s:\n", s.ActivityPrompt)
			fmt.Fprintln(tw, "SCENARIO\tCALLS PER CASE\tOPTIONAL CALLS\tFALLBACKS\tREPORT MEAN\tCOST MEAN")
		}
		rows++
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%.1fs\t$%.4f\n", row.Scenario, mean(row.EvidenceCallsMean, 1),
			optionalText(row.OptionalCalls), row.Fallbacks, row.ReportMeanSeconds, row.CostMeanUSD)
	}
	return tw.Flush()
}

// optionalText writes the optional calls by tool, such as
// "get_deployment 3, get_identity_history 1", in name order.
func optionalText(calls map[string]int) string {
	if len(calls) == 0 {
		return "-"
	}
	var parts []string
	for _, tool := range slices.Sorted(maps.Keys(calls)) {
		parts = append(parts, fmt.Sprintf("%s %d", tool, calls[tool]))
	}
	return strings.Join(parts, ", ")
}

// writeAccessTable writes one row per access scenario: what the
// investigation cost, the focus that the detector checked, the manual checks it
// settles and the calls that no checked part of the report uses. With
// several runs, counts are means and texts list each distinct value.
func (s Scorecard) writeAccessTable(w io.Writer) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	rows := 0
	for _, row := range s.Scenarios {
		v, ok := lookupVariant(row.Scenario)
		if !ok {
			continue
		}
		if rows == 0 {
			fmt.Fprintln(w)
			fmt.Fprintln(tw, "VARIANT\tSCENARIO\tPOLICY\tCALLS\tTOOL CALLS\tMODEL CALLS\tCOST\tFOCUS\tREVIEW MIN\tSETTLED\tOWNER (SKIP)\t"+
				"WASTED\tREPEATED REFUSALS\tSOURCE/VERIFICATION\tCORRECT")
		}
		rows++
		var calls, focus, settled, owners, source []string
		var tools, models, review, wasted, refusals float64
		var cost float64
		for _, r := range s.Runs {
			if r.Scenario != row.Scenario {
				continue
			}
			calls = addDistinct(calls, shortCalls(r.AccessCalls))
			focus = addDistinct(focus, r.Focus)
			settled = addDistinct(settled, fmt.Sprintf("%d %s", len(r.Settled), strings.Join(r.Settled, ",")))
			owner := r.OwnerRef
			if r.SkipOwnerRef != "" {
				owner += " (" + r.SkipOwnerRef + ")"
			}
			owners = addDistinct(owners, owner)
			source = addDistinct(source, r.Source+"/"+r.Verification)
			tools += float64(r.ToolCalls)
			models += float64(r.ModelCalls)
			review += float64(r.ReviewMinutes)
			wasted += float64(r.WastedCalls)
			refusals += float64(r.RepeatedRefusals)
			cost += r.CostUSD
		}
		n := float64(row.Runs)
		id := v.id
		if id == "" {
			id = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t$%.4f\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d/%d\n",
			id, row.Scenario, s.Model, strings.Join(calls, " | "), mean(tools, n), mean(models, n), cost,
			strings.Join(focus, " | "), mean(review, n), strings.Join(settled, " | "), strings.Join(owners, " | "),
			mean(wasted, n), mean(refusals, n), strings.Join(source, " | "), row.Correct, row.Runs)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	if rows == 0 {
		return nil
	}
	return s.writeTimingTable(w)
}

// The setup's estimate of the investigator's awake time: $0.06 an hour, 180
// awake minutes a month.
const (
	spriteHourUSD       = 0.06
	monthlyAwakeMinutes = 180
)

// writeTimingTable writes one row per access run: when each evidence call
// was asked and answered, when a held change record arrived, when the
// investigator stopped, and the Sprite time that held calls added.
func (s Scorecard) writeTimingTable(w io.Writer) error {
	fmt.Fprintln(w, "\nTiming, in seconds after the detector accepted the access event. The evidence service, not the investigator, "+
		"holds a repeated ownership_history call; the held time keeps the investigator's Sprite awake.")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "VARIANT\tPOLICY\tRUN\tEVIDENCE CALLS (ASKED-ANSWERED)\tCHANGE RECORD\tSTOPPED\tADDED SPRITE TIME")
	for _, r := range s.Runs {
		v, ok := lookupVariant(r.Scenario)
		if !ok {
			continue
		}
		id := v.id
		if id == "" {
			id = string(r.Scenario)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\t%s\n", id, s.Model, r.Run, timingText(r.Timing),
			optionalSeconds(r.ChangeSeconds), optionalSeconds(r.StoppedSeconds), addedSpriteText(r.HeldSeconds))
	}
	return tw.Flush()
}

// timingText writes the evidence calls of a run, such as "link 0.3,
// history 0.4-10.0 complete (evidence service held it 9612 ms)".
func timingText(calls []CallTiming) string {
	if len(calls) == 0 {
		return "-"
	}
	parts := make([]string, len(calls))
	for i, c := range calls {
		p := fmt.Sprintf("%s %.1f", shortCalls([]string{c.Tool}), c.AskedSeconds)
		if c.Waited {
			p += fmt.Sprintf("-%.1f", c.AnsweredSeconds)
		}
		if c.Tool == report.ToolOwnershipHistory {
			p += " " + c.Coverage
		}
		if c.Waited {
			p += fmt.Sprintf(" (evidence service held it %d ms)", c.WaitedMS)
		}
		parts[i] = p
	}
	return strings.Join(parts, ", ")
}

func optionalSeconds(v float64) string {
	if v == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f", v)
}

// addedSpriteText prices the time that held calls kept the Sprite awake,
// and compares it with the monthly estimate.
func addedSpriteText(held float64) string {
	if held == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f s, $%.5f, %.3f%% of %d minutes a month", held, held/3600*spriteHourUSD,
		held/60/monthlyAwakeMinutes*100, monthlyAwakeMinutes)
}

// shortCalls writes the evidence calls of a run in one short word each.
func shortCalls(calls []string) string {
	short := map[string]string{
		report.ToolLinkRequest: "link", report.ToolJobActivity: "job", report.ToolCompareActivity: "compare",
		report.ToolOwnershipHistory: "history",
	}
	out := make([]string, len(calls))
	for i, c := range calls {
		out[i] = c
		if s, ok := short[c]; ok {
			out[i] = s
		}
	}
	return strings.Join(out, ",")
}

func addDistinct(list []string, v string) []string {
	if v == "" {
		v = "-"
	}
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

func mean(total, n float64) string {
	if n == 0 {
		return "-"
	}
	if m := total / n; m != float64(int(m)) {
		return fmt.Sprintf("%.1f", m)
	}
	return fmt.Sprint(int(total / n))
}

func percent(f float64) string { return fmt.Sprintf("%.0f%%", f*100) }

func optional(p *int) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprint(*p)
}
