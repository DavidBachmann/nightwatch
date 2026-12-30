package investigator

import (
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
)

// The prompt versions of the recipes. The activity recipe runs
// PromptExpertV5, PromptExpertV6 or PromptExpertV7, as Config.ActivityPrompt
// selects.
const (
	PromptExpertV5 = "expert.v5"
	PromptExpertV6 = "expert.v6"
	PromptExpertV7 = "expert.v7"
	PromptSignIn   = "signin.v2"
	PromptWatch    = "watch.v1"
	promptAccess   = "access.v4"
	promptGuard    = "guard.v4"
	// promptSignInV1 is the sign-in prompt whose model copied every count.
	// Evidence rows of earlier jobs still name it.
	promptSignInV1 = "signin.v1"
)

// The needs of an evidence tool in a recipe, as an evidence call's origin
// names them. A required tool must answer before the recipe accepts a
// submission. The prompt names a prescribed call, but nothing enforces it.
// The model chooses an optional call.
const (
	needRequired   = "required"
	needPrescribed = "prescribed"
	needOptional   = "optional"
)

// The initiators of an evidence call.
const (
	initiatorModel    = "model"
	initiatorFallback = "fallback"
)

type toolNeed struct {
	tool string
	need string
}

// toolNeeds holds, per prompt version, the need of every tool that the
// recipe offers. It decides each recipe's required tools, the need in each
// evidence call's origin and OptionalTools, so they always agree. Required
// tools come in the order that a submission before them lists them.
var toolNeeds = map[string][]toolNeed{
	PromptExpertV5: {
		{toolMatchJobs, needRequired},
		{toolSummarizeExposure, needRequired},
		{toolCheckAdvisory, needRequired},
		{toolIdentityHistory, needPrescribed},
		{toolCompareActivity, needPrescribed},
		{toolGetDeployment, needPrescribed},
	},
	PromptExpertV6: {
		{toolMatchJobs, needRequired},
		{toolCompareActivity, needRequired},
		{toolSummarizeExposure, needRequired},
		{toolCheckAdvisory, needRequired},
		{toolGetDeployment, needOptional},
		{toolIdentityHistory, needOptional},
	},
	PromptExpertV7: {
		{toolMatchJobs, needRequired},
		{toolCompareActivity, needRequired},
		{toolSummarizeExposure, needRequired},
		{toolCheckAdvisory, needRequired},
		{toolGetDeployment, needOptional},
		{toolIdentityHistory, needOptional},
		{toolCompareResponseShape, needOptional},
	},
	promptAccess: {
		{toolLinkRequest, needRequired},
		{toolJobActivity, needOptional},
		{toolCompareActivity, needOptional},
		{toolOwnershipHistory, needOptional},
	},
	promptGuard: {
		{toolCompareActivity, needOptional},
		{toolMatchJobs, needOptional},
	},
	PromptSignIn: {
		{toolSessionsStarted, needRequired},
		{toolSessionActivity, needOptional},
	},
	PromptWatch: {
		{toolComparePeriods, needRequired},
		{toolSummarizeRequests, needOptional},
	},
	promptSignInV1: {
		{toolSessionsStarted, needRequired},
		{toolSessionActivity, needOptional},
	},
}

// OptionalTools lists the evidence tools that the model of a prompt version
// may choose to call or to leave out. It is empty for an unknown version.
func OptionalTools(promptVersion string) []string {
	return toolsWithNeed(promptVersion, needOptional)
}

func toolsWithNeed(promptVersion, need string) []string {
	var out []string
	for _, tn := range toolNeeds[promptVersion] {
		if tn.need == need {
			out = append(out, tn.tool)
		}
	}
	return out
}

// needOf returns the need of a tool under a prompt version, or "" for a
// tool that the recipe does not offer.
func needOf(promptVersion, tool string) string {
	for _, tn := range toolNeeds[promptVersion] {
		if tn.tool == tool {
			return tn.need
		}
	}
	return ""
}

// modelOrigin is the origin of a call that the model asked for in a turn.
func (j *jobRun) modelOrigin(turn int, tool string) client.Origin {
	return client.Origin{Turn: turn, Initiator: initiatorModel, Need: needOf(j.recipe.promptVersion, tool), Prompt: j.recipe.promptVersion}
}

// fallbackOrigin is the origin of a call for the deterministic report,
// which calls only the tools it needs.
func (j *jobRun) fallbackOrigin() client.Origin {
	return client.Origin{Initiator: initiatorFallback, Need: needRequired, Prompt: j.recipe.promptVersion}
}
