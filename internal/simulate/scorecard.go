package simulate

import (
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Scorecard sums up the runs per scenario. With the scripted model it is
// the same on every run; with a real model it is the project's evaluation.
type Scorecard struct {
	Model       ModelMode `json:"model"`
	ExpertModel string    `json:"expert_model,omitempty"`
	GuardModel  string    `json:"guard_model,omitempty"`
	// FalseAlarms counts control runs flagged as misuse, and MissedAttacks
	// attack runs, with or without the model, not flagged as misuse.
	FalseAlarms   int             `json:"false_alarms"`
	MissedAttacks int             `json:"missed_attacks"`
	TotalCostUSD  float64         `json:"total_cost_usd"`
	Scenarios     []ScenarioScore `json:"scenarios"`
	Runs          []RunResult     `json:"runs"`
}

// ScenarioScore is one row of the scorecard. Rates are fractions from 0 to
// 1. FalseAlarms is set only for the control scenario, and MissedAttacks
// only for the scenarios with attack traffic.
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
	// The time from the events to update 2, over the runs that sent it.
	UpdateMeanSeconds float64 `json:"update_mean_seconds"`
	UpdateMaxSeconds  float64 `json:"update_max_seconds"`
	CostTotalUSD      float64 `json:"cost_total_usd"`
	CostMeanUSD       float64 `json:"cost_mean_usd"`
}

func newScorecard(cfg Config, runs []RunResult) Scorecard {
	sc := Scorecard{Model: cfg.Model, Runs: runs}
	if cfg.realModel() {
		sc.ExpertModel, sc.GuardModel = cfg.ExpertModel, cfg.GuardModel
	}
	for _, s := range cfg.Scenarios {
		row := ScenarioScore{Scenario: s, Expected: expected(s).String()}
		updates := 0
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
			case s == Control && flagged:
				row.FalseAlarms = add(row.FalseAlarms, 1)
			case s == Control:
				row.FalseAlarms = add(row.FalseAlarms, 0)
			case !flagged:
				row.MissedAttacks = add(row.MissedAttacks, 1)
			default:
				row.MissedAttacks = add(row.MissedAttacks, 0)
			}
			if r.UpdateSeconds > 0 {
				updates++
				row.UpdateMeanSeconds += r.UpdateSeconds
				row.UpdateMaxSeconds = max(row.UpdateMaxSeconds, r.UpdateSeconds)
			}
			row.CostTotalUSD += r.CostUSD
		}
		if row.Runs == 0 {
			continue
		}
		row.Wrong = row.Runs - row.Correct
		row.CorrectRate = float64(row.Correct) / float64(row.Runs)
		row.RuleBasedRate = float64(row.RuleBased) / float64(row.Runs)
		row.CostMeanUSD = row.CostTotalUSD / float64(row.Runs)
		if updates > 0 {
			row.UpdateMeanSeconds /= float64(updates)
		}
		if row.FalseAlarms != nil {
			sc.FalseAlarms += *row.FalseAlarms
		}
		if row.MissedAttacks != nil {
			sc.MissedAttacks += *row.MissedAttacks
		}
		sc.TotalCostUSD += row.CostTotalUSD
		sc.Scenarios = append(sc.Scenarios, row)
	}
	return sc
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
	fmt.Fprintln(tw, "SCENARIO\tRUNS\tEXPECTED\tCORRECT\tWRONG\tRULE-BASED\tFALSE ALARMS\tMISSED ATTACKS\tUPDATE MEAN\tUPDATE MAX\tCOST TOTAL\tCOST MEAN")
	for _, r := range s.Scenarios {
		fmt.Fprintf(tw, "%s\t%d\t%s\t%d (%s)\t%d\t%s\t%s\t%s\t%.1fs\t%.1fs\t$%.4f\t$%.4f\n",
			r.Scenario, r.Runs, r.Expected, r.Correct, percent(r.CorrectRate), r.Wrong, percent(r.RuleBasedRate),
			optional(r.FalseAlarms), optional(r.MissedAttacks), r.UpdateMeanSeconds, r.UpdateMaxSeconds,
			r.CostTotalUSD, r.CostMeanUSD)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	model := string(s.Model)
	switch {
	case s.ExpertModel != "":
		model = fmt.Sprintf("%s, expert %s, guard %s", s.Model, s.ExpertModel, s.GuardModel)
	case s.Model == Scripted:
		model = "scripted, no language model ran"
	}
	_, err := fmt.Fprintf(w, "\nModel: %s. False alarms: %d. Missed attacks: %d. Total cost: $%.4f.\n",
		model, s.FalseAlarms, s.MissedAttacks, s.TotalCostUSD)
	return err
}

func percent(f float64) string { return fmt.Sprintf("%.0f%%", f*100) }

func optional(p *int) string {
	if p == nil {
		return "-"
	}
	return fmt.Sprint(*p)
}
