package simulate

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// Under expert.v6 the scripted model chooses its optional calls from what
// the opening showed, and the scorecard counts them.
func TestSurgeScenariosUnderV6(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system ten times")
	}
	var out bytes.Buffer
	sc, err := Run(context.Background(), Config{Scenarios: SurgeScenarios(), Repeat: 2, ActivityPrompt: investigator.PromptExpertV6, Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.Runs) != 10 || sc.Wrong() != 0 || sc.MissedAttacks != 0 || sc.FalseAlarms != 0 {
		t.Fatalf("runs %d, wrong %d, missed attacks %d, false alarms %d; want 10 correct runs\n%s",
			len(sc.Runs), sc.Wrong(), sc.MissedAttacks, sc.FalseAlarms, out.String())
	}
	deployment, identity := report.ToolGetDeployment, report.ToolIdentityHistory
	want := map[Scenario]struct {
		calls    int
		optional map[string]int
	}{
		Attack: {5, map[string]int{deployment: 1}},
		// The detector's own check explains the control at detection, so no
		// investigator runs.
		Control:                  {0, nil},
		RecentDeployment:         {6, map[string]int{deployment: 1, identity: 1}},
		MissingDeploymentHistory: {6, map[string]int{deployment: 1, identity: 1}},
		PartialCoverage:          {4, nil},
	}
	for _, r := range sc.Runs {
		w := want[r.Scenario]
		if r.Error != "" || !r.Correct || !r.PageCheck {
			t.Errorf("%s run %d: error %q, correct %v, page check %v", r.Scenario, r.Run, r.Error, r.Correct, r.PageCheck)
		}
		if r.PromptVersion != investigator.PromptExpertV6 || r.EvidenceCalls != w.calls || !maps.Equal(r.OptionalCalls, w.optional) ||
			r.Fallbacks != 0 || r.FallbackCalls != 0 || (r.ReportSeconds <= 0) != (r.Scenario == Control) {
			t.Errorf("%s run %d: prompt %s, calls %d, optional %v, fallbacks %d, report after %.3fs; want %d calls and %v",
				r.Scenario, r.Run, r.PromptVersion, r.EvidenceCalls, r.OptionalCalls, r.Fallbacks, r.ReportSeconds, w.calls, w.optional)
		}
		if r.ModelCalls > 5 || r.ToolCalls > 12 || r.ToolCalls != r.EvidenceCalls {
			t.Errorf("%s run %d: %d model calls and %d tool calls; the recipe allows 5 and 12", r.Scenario, r.Run, r.ModelCalls, r.ToolCalls)
		}
	}
	for _, row := range sc.Scenarios {
		w := want[row.Scenario]
		doubled := map[string]int{}
		for tool, n := range w.optional {
			doubled[tool] = 2 * n
		}
		if len(w.optional) == 0 {
			doubled = nil
		}
		if row.EvidenceCallsMean != float64(w.calls) || !maps.Equal(row.OptionalCalls, doubled) || row.Fallbacks != 0 ||
			(row.ReportMeanSeconds <= 0) != (row.Scenario == Control) {
			t.Errorf("%s row: calls %.1f, optional %v, fallbacks %d, report %.3fs", row.Scenario, row.EvidenceCallsMean,
				row.OptionalCalls, row.Fallbacks, row.ReportMeanSeconds)
		}
	}

	raw, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		ActivityPrompt string `json:"activity_prompt"`
		Scenarios      []struct {
			Scenario          string         `json:"scenario"`
			EvidenceCallsMean float64        `json:"evidence_calls_mean"`
			OptionalCalls     map[string]int `json:"optional_calls"`
			Fallbacks         *int           `json:"fallbacks"`
			ReportMeanSeconds float64        `json:"report_mean_seconds"`
			CostMeanUSD       *float64       `json:"cost_mean_usd"`
		} `json:"scenarios"`
		Runs []map[string]any `json:"runs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if s := parsed.Scenarios[2]; parsed.ActivityPrompt != "expert.v6" || s.Scenario != "recent-deployment" || s.EvidenceCallsMean != 6 ||
		s.OptionalCalls[deployment] != 2 || s.Fallbacks == nil || s.ReportMeanSeconds <= 0 || s.CostMeanUSD == nil {
		t.Errorf("scorecard JSON = %s", raw)
	}
	for _, key := range []string{"prompt_version", "evidence_calls", "fallback_calls", "fallbacks", "report_seconds", "cost_usd"} {
		if _, ok := parsed.Runs[0][key]; !ok {
			t.Errorf("run JSON lacks %s: %v", key, parsed.Runs[0])
		}
	}

	var table bytes.Buffer
	if err := sc.WriteTable(&table); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"Investigations with the prompt expert.v6:", "get_deployment 2, get_identity_history 2",
		"optional get_deployment+get_identity_history"} {
		if !strings.Contains(table.String(), s) {
			t.Errorf("table lacks %q:\n%s", s, table.String())
		}
	}
	if !strings.Contains(out.String(), "calls  5, optional get_deployment 1  correct") {
		t.Errorf("run lines:\n%s", out.String())
	}
}

// expert.v5 names every call, so its model makes the same six calls with and
// without job history, and chooses none.
func TestScenariosUnderV5(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system twice")
	}
	var out bytes.Buffer
	sc, err := Run(context.Background(), Config{Scenarios: []Scenario{Attack, VendorNoReceipts},
		ActivityPrompt: investigator.PromptExpertV5, Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.Runs) != 2 || sc.Wrong() != 0 {
		t.Fatalf("runs %d, wrong %d; want 2 correct runs\n%s", len(sc.Runs), sc.Wrong(), out.String())
	}
	for _, r := range sc.Runs {
		if r.PromptVersion != investigator.PromptExpertV5 || r.EvidenceCalls != 6 || r.FallbackCalls != 0 || r.Fallbacks != 0 ||
			len(r.OptionalCalls) != 0 || r.ReportSeconds <= 0 || r.ReportSource != "model" ||
			r.ReportBeforePage != (r.Scenario == Attack) {
			t.Errorf("%s: prompt %s, calls %d, fallback calls %d, fallbacks %d, optional %v, report %s after %.3fs, before the page %v; "+
				"want expert.v5 with its 6 calls and no choice", r.Scenario, r.PromptVersion, r.EvidenceCalls, r.FallbackCalls,
				r.Fallbacks, r.OptionalCalls, r.ReportSource, r.ReportSeconds, r.ReportBeforePage)
		}
	}
}

func TestDeploymentsFixture(t *testing.T) {
	type doc struct {
		Services []struct {
			Service  string `json:"service"`
			Releases []struct {
				ReleaseRef string `json:"release_ref"`
				DeployedAt string `json:"deployed_at"`
			} `json:"releases"`
		} `json:"services"`
	}
	read := func(s string) doc {
		var d doc
		if err := json.Unmarshal([]byte(s), &d); err != nil {
			t.Fatalf("fixture does not parse: %v\n%s", err, s)
		}
		return d
	}
	at := time.Date(2026, 12, 29, 0, 46, 20, 0, time.UTC)
	d := read(deploymentsFixture(stackOptions{release: at}))
	rels := d.Services[0].Releases
	if d.Services[0].Service != service || len(rels) != 3 || rels[2].DeployedAt != "2026-12-29T00:46:20Z" {
		t.Errorf("fixture with a release = %+v", d)
	}
	if d := read(deploymentsFixture(stackOptions{noDeployments: true})); len(d.Services) != 1 || d.Services[0].Service == service {
		t.Errorf("fixture without the case service = %+v", d)
	}
	if deploymentsFixture(stackOptions{}) != repositoryDeployments {
		t.Error("the default fixture is not the repository's")
	}
}

func TestScriptedChoices(t *testing.T) {
	for _, tt := range []struct {
		scenario Scenario
		prompt   string
		want     []string
		ok       bool
	}{
		{Attack, investigator.PromptExpertV6, []string{report.ToolGetDeployment}, true},
		{Attack, investigator.PromptExpertV5, nil, true},
		{Control, investigator.PromptExpertV6, nil, true},
		{RecentDeployment, investigator.PromptExpertV6, []string{report.ToolGetDeployment, report.ToolIdentityHistory}, true},
		{PartialCoverage, investigator.PromptExpertV6, nil, true},
		{VendorNoReceipts, investigator.PromptExpertV7, []string{report.ToolCompareResponseShape}, true},
		{VendorNoReceiptsRulesOnly, investigator.PromptExpertV7, nil, true},
		{LateReceipt, investigator.PromptExpertV6, nil, false},
		{UploadWorker, investigator.PromptExpertV6, nil, false},
	} {
		got, ok := scriptedChoices(tt.scenario, tt.prompt)
		if ok != tt.ok || strings.Join(got, ",") != strings.Join(tt.want, ",") {
			t.Errorf("%s under %s = %v, %v; want %v, %v", tt.scenario, tt.prompt, got, ok, tt.want, tt.ok)
		}
	}
	// Every choice is an optional tool of expert.v6, in the need table's
	// order, so a run's optionalTools can match it.
	for _, v := range surgeVariants {
		r := RunResult{PromptVersion: investigator.PromptExpertV6, OptionalCalls: map[string]int{}}
		for _, tool := range v.choices {
			r.OptionalCalls[tool] = 1
		}
		if strings.Join(r.optionalTools(), ",") != strings.Join(v.choices, ",") {
			t.Errorf("%s: choices %v are not optional tools in table order", v.scenario, v.choices)
		}
	}
}
