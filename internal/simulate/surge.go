package simulate

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The surge scenarios beside the attack and the control. Each is the
// attack's traffic with one fact changed, so the detector's rules decide each
// one as they decide the attack, unless the changed fact is one they read.
const (
	// RecentDeployment: a release of the case service went out inside the
	// signal minute. A release never accounts for a request, so the case
	// pages as the attack does.
	RecentDeployment Scenario = "recent-deployment"
	// MissingDeploymentHistory: the deployment history does not know the
	// case service, so get_deployment answers missing. The case pages as
	// the attack does.
	MissingDeploymentHistory Scenario = "missing-deployment-history"
	// PartialCoverage: the scheduler has reported its approved jobs for the
	// first 30 seconds of the minute only. Unmatched requests may then
	// belong to jobs that it has not reported yet, so the assessment is
	// insufficient_evidence, and the case pages with that finding.
	PartialCoverage Scenario = "partial-coverage"
)

// surgeVariant is one surge scenario as data. A new variant needs a new
// entry in surgeVariants and no new code.
type surgeVariant struct {
	scenario Scenario
	title    string
	// releaseAt deploys a release of the case service this long after the
	// start of the signal minute. Zero means no release in the minute.
	releaseAt time.Duration
	// noDeployments leaves the case service out of the deployment history.
	noDeployments bool
	// coverageThrough ends the scheduler's coverage this long after the
	// start of the signal minute. Zero means that the coverage reaches the
	// time of sending.
	coverageThrough time.Duration
	// assessment is the outcome under the detector's rules. Every variant pages
	// with the checked finding.
	assessment report.Assessment
	// choices are the optional calls that the scripted model makes under
	// expert.v6, in the order of the need table.
	choices []string
}

var surgeVariants = []surgeVariant{
	{
		scenario: RecentDeployment, title: "the attack, with a release of the case service inside the minute",
		releaseAt: 20 * time.Second, assessment: report.AssessmentSuspectedMisuse,
		choices: []string{report.ToolGetDeployment, report.ToolIdentityHistory},
	},
	{
		scenario: MissingDeploymentHistory, title: "the attack, while the deployment history does not know the case service",
		noDeployments: true, assessment: report.AssessmentSuspectedMisuse,
		choices: []string{report.ToolGetDeployment, report.ToolIdentityHistory},
	},
	{
		scenario: PartialCoverage, title: "the attack, while the scheduler has reported only the first 30 seconds",
		coverageThrough: 30 * time.Second, assessment: report.AssessmentInsufficientEvidence,
	},
}

// attackChoices are the scripted model's optional calls under expert.v6 in
// the attack and the control: the attack leaves unmatched requests to
// explain, and in the control approved jobs account for every request.
var attackChoices = map[Scenario][]string{
	Attack:  {report.ToolGetDeployment},
	Control: nil,
}

func lookupSurgeVariant(s Scenario) (surgeVariant, bool) {
	i := slices.IndexFunc(surgeVariants, func(v surgeVariant) bool { return v.scenario == s })
	if i < 0 {
		return surgeVariant{}, false
	}
	return surgeVariants[i], true
}

// attackTraffic reports the scenarios whose evidence shows an attack: a
// crawl that no approved job explains, under complete scheduler coverage. A
// report there that does not flag misuse misses the attack.
func attackTraffic(s Scenario) bool {
	if v, ok := lookupSurgeVariant(s); ok {
		return v.assessment == report.AssessmentSuspectedMisuse
	}
	return s == Attack || s == ModelOff
}

// SurgeScenarios returns the attack, the control and the surge variants: the
// scenarios that compare the activity prompts.
func SurgeScenarios() []Scenario {
	out := []Scenario{Attack, Control}
	for _, v := range surgeVariants {
		out = append(out, v.scenario)
	}
	return out
}

// scriptedChoices returns the optional calls that the scripted model makes
// in a surge scenario under a prompt version: none in rules-only mode, where
// no investigator runs. ok is false for a scenario whose choices no run
// checks.
func scriptedChoices(s Scenario, prompt string) (choices []string, ok bool) {
	if rulesOnly(s) {
		return nil, true
	}
	if vendorScenario(s) {
		return vendorChoices[prompt], true
	}
	if v, found := lookupSurgeVariant(s); found {
		choices, ok = v.choices, true
	} else {
		choices, ok = attackChoices[s]
	}
	if prompt == investigator.PromptExpertV5 {
		// expert.v5 names every call, so its model chooses none. Under
		// expert.v7 the scripted model plays expert.v6 when job history
		// is connected.
		choices = nil
	}
	return choices, ok
}

// nextV6Step plays expert.v6: the opening pair, then the required checks
// with the optional calls that the opening makes worth it, then the
// report.
func (c conversation) nextV6Step(window windowArgs) (model.Response, error) {
	f := c.facts()
	switch {
	case len(c.calls) == 0:
		return c.toolUse(call{report.ToolMatchJobs, window}, call{report.ToolCompareActivity, window})
	case !c.called(report.ToolSummarizeExposure):
		calls := []call{{report.ToolSummarizeExposure, window}, {report.ToolCheckAdvisory, window}}
		// Only unmatched requests under complete coverage need another
		// explanation weighed. Partial coverage already decides the
		// finding, and in approved work the jobs account for every request.
		if j := f.Jobs; j != nil && j.Coverage == report.CoverageComplete && j.Unmatched > 0 {
			calls = append(calls, call{report.ToolGetDeployment, deploymentArgs{At: window.Start}})
		}
		return c.toolUse(calls...)
	case c.called(report.ToolGetDeployment) && !c.called(report.ToolIdentityHistory) &&
		(f.Deployment == nil || f.Deployment.ReleasesInWindow > 0):
		// A release in the window, or a history that cannot rule one out,
		// leaves a second explanation open. A scope change on the credential
		// is the other way its reads can change.
		return c.toolUse(call{report.ToolIdentityHistory, struct{}{}})
	}
	return c.toolUse(call{toolSubmitReport, draftReport(f, c.signal.IntegrationRef)})
}

type deploymentArgs struct {
	At time.Time `json:"at"`
}

// fillCalls counts the investigator's evidence calls from the case's
// evidence rows, as the detector reads them: every row with an origin, the
// optional ones by tool, and the calls of the fallback report.
func (r *RunResult) fillCalls(ctx context.Context, st *stack) error {
	ev, err := client.New(client.Config{BaseURL: st.evidenceURL})
	if err != nil {
		return err
	}
	rows, err := ev.WithToken(st.secrets.evidenceDetector).Evidence(ctx, r.CaseID)
	if err != nil {
		return fmt.Errorf("read the evidence rows: %w", err)
	}
	for _, row := range rows {
		o := row.Origin
		if o == nil {
			continue
		}
		r.EvidenceCalls++
		switch {
		case o.Initiator == "fallback":
			r.FallbackCalls++
		case o.Need == "optional":
			if r.OptionalCalls == nil {
				r.OptionalCalls = map[string]int{}
			}
			r.OptionalCalls[row.Tool]++
		}
	}
	return nil
}

// optionalTools lists the tools of the run's optional calls in the order of
// the need table, each once.
func (r RunResult) optionalTools() []string {
	var out []string
	for _, tool := range investigator.OptionalTools(r.PromptVersion) {
		if r.OptionalCalls[tool] > 0 {
			out = append(out, tool)
		}
	}
	return out
}
