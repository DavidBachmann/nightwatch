package investigator

import (
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// The roles and their recipes.
const (
	RoleExpert     = "expert"
	RoleGuard      = "guard"
	RecipeActivity = "integration-activity.v1"
	RecipeTriage   = "integration-triage.v1"
	RecipeAccess   = "access.v1"
	RecipeSignIn   = "sign-in.v1"
	RecipeWatch    = "watch.v1"
	RecipeAsk      = "ask.v1"
)

// signInSignal is the code of the signal that a sign-in.v1 job follows.
const signInSignal = "baseline_sign_in_failures"

// watchSignal is the code of the signal that a watch.v1 job explains.
const watchSignal = "watch_match"

// QuestionSignal is the code of the signal that an ask.v1 job is about.
const QuestionSignal = "case_question"

// The job statuses.
const (
	// StatusReported means the model's report or triage passed validation.
	StatusReported = "reported"
	// StatusNeedsHuman means the answer is the deterministic fallback, so a
	// person must review the case.
	StatusNeedsHuman = "needs_human"
	// StatusFailed means there is no answer, because the evidence service
	// did not answer at all.
	StatusFailed = "failed"
)

// MaxDeadline is the longest time a job may run.
const MaxDeadline = 300 * time.Second

// maxGrantBytes matches the largest grant the evidence service reads.
const maxGrantBytes = 8 << 10

var (
	jobIDPattern      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	caseIDPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	signalCodePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)
	evidenceIDPattern = regexp.MustCompile(`^E[1-9][0-9]{0,8}$`)
	// refPattern keeps signal refs plain, because they reach the model.
	refPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
)

// Job is the body of POST /v1/jobs/run.
type Job struct {
	JobID  string `json:"job_id"`
	CaseID string `json:"case_id"`
	Role   string `json:"role"`
	Recipe string `json:"recipe"`
	Signal Signal `json:"signal"`
	// Question is the operator's question about a match of a watch, or a
	// person's question about a surge case. A watch.v1 and an ask.v1 job need
	// one, and every other job refuses it.
	Question string `json:"question,omitempty"`
	// Grant is the case grant, the bearer token for every tool call.
	Grant string `json:"grant"`
	// DeadlineSeconds bounds the job. Zero, or more than 300, means 300.
	DeadlineSeconds int `json:"deadline_seconds"`
}

// Signal is the window that opened the case, as the detector saw it.
type Signal struct {
	Code             string    `json:"code"`
	EvidenceID       string    `json:"evidence_id"`
	Service          string    `json:"service"`
	Environment      string    `json:"environment"`
	IntegrationRef   string    `json:"integration_ref"`
	CredentialRef    string    `json:"credential_ref"`
	WindowStart      time.Time `json:"window_start"`
	WindowEnd        time.Time `json:"window_end"`
	ObservedRequests int       `json:"observed_requests"`
	ExpectedRequests int       `json:"expected_requests"`
	RegionsObserved  int       `json:"regions_observed"`
	RegionsExpected  int       `json:"regions_expected"`
	// SuccessfulSignIns is the detector's count of the successful sign-ins in
	// the window of a sign-in.v1 job, from the logs. It is absent for every
	// other recipe, and when the detector could not count them.
	SuccessfulSignIns *int `json:"successful_sign_ins,omitempty"`
	// Operation is the watched operation of a watch.v1 job, or the operation
	// of the surge of an ask.v1 job. Every other job refuses it.
	Operation string `json:"operation,omitempty"`
	// Rule is what opened the case of a watch.v1 job. It is missing for one
	// successful request. Every other job refuses it.
	Rule requestset.Trigger `json:"rule,omitzero"`
}

// Result is the response to a job.
type Result struct {
	JobID  string `json:"job_id"`
	Status string `json:"status"`
	// Report is set for an integration-activity.v1 job unless the status is
	// failed.
	Report *report.Report `json:"report"`
	// Triage is set for a Guard job.
	Triage *report.Triage `json:"triage"`
	// AccessReport is set for an access.v1 job unless the status is failed.
	AccessReport *report.AccessReport `json:"access_report,omitempty"`
	// SignInReport is set for a sign-in.v1 job unless the status is failed.
	SignInReport *report.SignInReport `json:"sign_in_report,omitempty"`
	// WatchReport is set for a watch.v1 job unless the status is failed.
	WatchReport *report.WatchReport `json:"watch_report,omitempty"`
	// Answer is set for an ask.v1 job unless the status is failed.
	Answer *report.Answer `json:"answer,omitempty"`
	Trace  []TraceEntry   `json:"trace"`
	Usage  Usage          `json:"usage"`
	// ResponseModel is the model that the provider named in the response
	// whose submission the investigator accepted. It is empty for a
	// fallback answer, and when the provider named no plain model ID.
	ResponseModel string `json:"response_model,omitempty"`
}

// The trace entry kinds.
const (
	TraceRecipe     = "recipe"
	TraceModel      = "model"
	TraceTool       = "tool"
	TraceValidation = "validation"
	TraceFallback   = "fallback"
)

// TraceEntry is one step of a job. It never holds model text or reasoning:
// only tool calls, model calls with their token counts and stop reasons,
// validation outcomes and the reason for a fallback.
type TraceEntry struct {
	At         time.Time `json:"at"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	Status     string    `json:"status"`
	EvidenceID string    `json:"evidence_id"`
	Detail     string    `json:"detail"`
}

// Usage is what a job consumed.
type Usage struct {
	ModelCalls   int     `json:"model_calls"`
	ToolCalls    int     `json:"tool_calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
	// Model is the model that served the last call. It is empty when no
	// call ran.
	Model string `json:"model"`
}

// deadline returns the time the job may run.
func (j Job) deadline() time.Duration {
	d := time.Duration(j.DeadlineSeconds) * time.Second
	if d <= 0 || d > MaxDeadline {
		return MaxDeadline
	}
	return d
}

// validate checks every field. The messages name fields and never quote a
// value, so they are safe to return and to log.
func (j Job) validate() error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	if !jobIDPattern.MatchString(j.JobID) {
		add("job_id must be 1 to 128 letters, digits, '.', ':', '-' or '_'")
	}
	if !caseIDPattern.MatchString(j.CaseID) {
		add("case_id must be 1 to 64 letters, digits, '-' or '_'")
	}
	switch {
	case j.Role == RoleExpert && (j.Recipe == RecipeActivity || j.Recipe == RecipeAccess || j.Recipe == RecipeSignIn || j.Recipe == RecipeWatch || j.Recipe == RecipeAsk):
	case j.Role == RoleGuard && j.Recipe == RecipeTriage:
	case j.Role != RoleExpert && j.Role != RoleGuard:
		add("role must be expert or guard")
	default:
		add("recipe must be %s, %s, %s, %s or %s for the expert and %s for the guard", RecipeActivity, RecipeAccess, RecipeSignIn, RecipeWatch, RecipeAsk, RecipeTriage)
	}
	switch {
	case j.Grant == "":
		add("grant is required")
	case len(j.Grant) > maxGrantBytes:
		add("grant exceeds %d bytes", maxGrantBytes)
	case !visibleASCII(j.Grant):
		add("grant must be visible ASCII")
	}
	if j.DeadlineSeconds < 0 {
		add("deadline_seconds must not be negative")
	}

	s := j.Signal
	if !signalCodePattern.MatchString(s.Code) {
		add("signal.code must be 1 to 64 lowercase letters or '_'")
	}
	if !evidenceIDPattern.MatchString(s.EvidenceID) {
		add("signal.evidence_id must be an evidence ID such as E1")
	}
	refs := []struct{ name, value string }{{"service", s.Service}, {"environment", s.Environment}}
	// A case about failed sign-ins names no credential and no integration.
	signIn, watch, ask := j.Recipe == RecipeSignIn, j.Recipe == RecipeWatch, j.Recipe == RecipeAsk
	switch {
	case watch:
		// A watch that matches any caller names none.
		if s.CredentialRef != "" {
			refs = append(refs, struct{ name, value string }{"credential_ref", s.CredentialRef})
		}
		for _, err := range j.watchProblems() {
			add("%w", err)
		}
	case ask:
		refs = append(refs, struct{ name, value string }{"credential_ref", s.CredentialRef})
		for _, err := range j.askProblems() {
			add("%w", err)
		}
	case signIn && s.Code != signInSignal:
		add("signal.code must be %s for %s", signInSignal, RecipeSignIn)
	case signIn && (s.IntegrationRef != "" || s.CredentialRef != ""):
		add("signal.integration_ref and signal.credential_ref must be empty for %s", RecipeSignIn)
	case !signIn:
		refs = append(refs, struct{ name, value string }{"integration_ref", s.IntegrationRef},
			struct{ name, value string }{"credential_ref", s.CredentialRef})
	}
	for _, f := range refs {
		if !refPattern.MatchString(f.value) {
			add("signal.%s must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'", f.name)
		}
	}
	if s.WindowStart.IsZero() || !s.WindowEnd.After(s.WindowStart) {
		add("signal.window_end must be after signal.window_start")
	}
	if s.ObservedRequests < 0 || s.ExpectedRequests < 0 || s.RegionsObserved < 0 || s.RegionsExpected < 0 {
		add("signal counts must not be negative")
	}
	switch n := s.SuccessfulSignIns; {
	case n != nil && !signIn:
		add("signal.successful_sign_ins is only for %s", RecipeSignIn)
	case n != nil && *n < 0:
		add("signal counts must not be negative")
	}
	if !watch && !ask && j.Question != "" {
		add("question is only for %s and %s", RecipeWatch, RecipeAsk)
	}
	if !watch && !ask && s.Operation != "" {
		add("signal.operation is only for %s and %s", RecipeWatch, RecipeAsk)
	}
	if !watch && s.Rule != (requestset.Trigger{}) {
		add("signal.rule is only for %s", RecipeWatch)
	}

	if len(problems) > 0 {
		return errors.Join(problems...)
	}
	return nil
}

func visibleASCII(s string) bool {
	for _, c := range []byte(s) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}
