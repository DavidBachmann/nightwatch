package simulate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/model/anthropic"
	"github.com/DavidBachmann/nightwatch/internal/model/openrouter"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The model IDs of the two stand-ins. They label the trace and the output.
const (
	scriptedModelID = "scripted"
	offlineModelID  = "offline"
)

// The direct API base URLs of the real providers.
const (
	openRouterBaseURL = "https://openrouter.ai/api/v1"
	anthropicBaseURL  = "https://api.anthropic.com"
)

// The terminal tool of the expert recipe.
const toolSubmitReport = "submit_report"

// realProvider returns the client for a real model in dev mode: it calls the
// provider directly with cfg.APIKey.
func realProvider(cfg Config) (model.Provider, error) {
	switch cfg.Model {
	case OpenRouter:
		base := cfg.ModelBaseURL
		if base == "" {
			base = openRouterBaseURL
		}
		return openrouter.New(openrouter.Config{BaseURL: base, Mode: connector.ModeDev, APIKey: cfg.APIKey, HTTPClient: cfg.ModelHTTPClient})
	case Anthropic:
		base := cfg.ModelBaseURL
		if base == "" {
			base = anthropicBaseURL
		}
		return anthropic.New(anthropic.Config{BaseURL: base, Mode: connector.ModeDev, APIKey: cfg.APIKey, HTTPClient: cfg.ModelHTTPClient})
	}
	return nil, fmt.Errorf("model %q is not a real model", cfg.Model)
}

// offline is a provider that is always down, as during a provider outage.
type offline struct{}

func (offline) Complete(context.Context, model.Request) (model.Response, error) {
	return model.Response{}, &model.Error{
		Kind:       model.ErrUnavailable,
		Provider:   offlineModelID,
		StatusCode: http.StatusServiceUnavailable,
		Message:    "the model is switched off for this scenario",
	}
}

// scripted is a model.Provider that plays the expert without a language
// model. For the activity recipe under expert.v5 it follows the steps of the
// prompt: the scope tools, then the investigation tools for the signal
// window, then a report built from the tool results in the conversation.
// Under expert.v6 and expert.v7 it chooses its optional calls from the
// results; see nextV6Step and nextV7Step. For the access recipe it plays the
// owner's flowchart. It keeps no state, so each answer follows from the
// request and the prompt version alone.
type scripted struct {
	// activityPrompt is the investigator's prompt for the activity recipe.
	activityPrompt string
}

func (s scripted) Complete(ctx context.Context, req model.Request) (model.Response, error) {
	if err := req.Validate(); err != nil {
		return model.Response{}, err
	}
	refuse := func(msg string) (model.Response, error) {
		return model.Response{}, &model.Error{Kind: model.ErrRejected, Provider: scriptedModelID, Message: msg}
	}
	offers := func(name string) bool {
		return slices.ContainsFunc(req.Tools, func(t model.Tool) bool { return t.Name == name })
	}
	access, signIn, watch := offers(toolSubmitAccessReport), offers(toolSubmitSignInReport), offers(toolSubmitWatchReport)
	if !access && !signIn && !watch && !offers(toolSubmitReport) {
		return refuse("the scripted investigator plays only the expert recipes")
	}
	c, err := readConversation(req.Messages)
	if err != nil {
		return refuse(err.Error())
	}
	switch {
	case access:
		return c.nextAccessStep()
	case signIn:
		return c.nextSignInStep()
	case watch:
		return c.nextWatchStep()
	}
	window := windowArgs{Start: c.signal.WindowStart.UTC(), End: c.signal.WindowEnd.UTC()}
	switch {
	case c.rejected:
		// The draft passed report.Validate here, so the investigator saw
		// other facts. A second draft would fail the same way.
		return refuse("the investigator rejected the scripted report")
	case s.activityPrompt == investigator.PromptExpertV6:
		return c.nextV6Step(window)
	case s.activityPrompt == investigator.PromptExpertV7:
		return c.nextV7Step(window)
	case len(c.calls) == 0:
		return c.toolUse(
			call{report.ToolIdentityHistory, struct{}{}},
			call{report.ToolCompareActivity, window},
			call{report.ToolGetDeployment, struct {
				At time.Time `json:"at"`
			}{window.Start}},
		)
	case !c.called(report.ToolMatchJobs):
		return c.toolUse(
			call{report.ToolMatchJobs, window},
			call{report.ToolSummarizeExposure, window},
			call{report.ToolCheckAdvisory, window},
		)
	default:
		return c.toolUse(call{toolSubmitReport, draftReport(c.facts(), c.signal.IntegrationRef)})
	}
}

type windowArgs struct {
	Start time.Time `json:"window_start"`
	End   time.Time `json:"window_end"`
}

// call is one tool call that the script makes.
type call struct {
	tool string
	args any
}

// answered is a tool call of an earlier turn with its result.
type answered struct {
	tool    string
	args    json.RawMessage
	content json.RawMessage
	isError bool
}

type conversation struct {
	signal investigator.Signal
	// callerWatched reports a watch signal that names a caller.
	callerWatched bool
	// matching is the count of a watch signal, under its own name.
	matching int
	calls    []answered
	rejected bool
}

// readConversation reads the signal from the first message and pairs each
// earlier tool call with its result.
func readConversation(msgs []model.Message) (conversation, error) {
	var c conversation
	first, ok := msgs[0].Parts[0].(model.Text)
	if !ok {
		return c, errors.New("the first message is not the signal")
	}
	var opening struct {
		Signal investigator.Signal `json:"signal"`
	}
	if err := json.Unmarshal([]byte(first.Text), &opening); err != nil || opening.Signal.EvidenceID == "" {
		return c, errors.New("the first message holds no signal")
	}
	c.signal = opening.Signal
	var watch struct {
		Signal struct {
			WatchedCaller    string `json:"watched_caller"`
			MatchingRequests int    `json:"matching_requests"`
		} `json:"signal"`
	}
	if json.Unmarshal([]byte(first.Text), &watch) == nil {
		c.callerWatched, c.matching = watch.Signal.WatchedCaller == report.WatchedCallerRef, watch.Signal.MatchingRequests
	}

	pending := map[string]model.ToolCall{}
	for _, m := range msgs[1:] {
		for _, p := range m.Parts {
			switch p := p.(type) {
			case model.ToolCall:
				pending[p.ID] = p
			case model.ToolResult:
				tc := pending[p.CallID]
				c.calls = append(c.calls, answered{tool: tc.Name, args: tc.Arguments, content: p.Content, isError: p.IsError})
				if slices.Contains([]string{toolSubmitReport, toolSubmitAccessReport, toolSubmitSignInReport, toolSubmitWatchReport}, tc.Name) && p.IsError {
					c.rejected = true
				}
			}
		}
	}
	return c, nil
}

func (c conversation) called(tool string) bool {
	return slices.ContainsFunc(c.calls, func(a answered) bool { return a.tool == tool })
}

// toolUse returns a reply that makes the given calls. Call IDs count on from
// the calls already in the conversation, so they stay unique.
func (c conversation) toolUse(calls ...call) (model.Response, error) {
	resp := model.Response{
		StopReason: model.StopToolUse,
		Model:      scriptedModelID,
		Usage:      model.Usage{CostKnown: true},
	}
	for i, tc := range calls {
		args, err := json.Marshal(tc.args)
		if err != nil {
			return model.Response{}, fmt.Errorf("scripted: encode %s arguments: %w", tc.tool, err)
		}
		resp.ToolCalls = append(resp.ToolCalls, model.ToolCall{
			ID:        "call_" + strconv.Itoa(len(c.calls)+i+1),
			Name:      tc.tool,
			Arguments: args,
		})
	}
	return resp, nil
}

// toolResult is the part of a tool result that the investigator shows the
// model.
type toolResult struct {
	Status     string          `json:"status"`
	EvidenceID string          `json:"evidence_id"`
	Coverage   string          `json:"coverage"`
	Data       json.RawMessage `json:"data"`
	Gaps       []string        `json:"gaps"`
	ErrorCode  string          `json:"error_code"`
}

// facts decides what the tool results establish, with the rules that the
// investigator and the detector apply.
func (c conversation) facts() report.Facts {
	s := c.signal
	var items []report.EvidenceItem
	for _, a := range c.calls {
		var r toolResult
		if a.tool == toolSubmitReport || json.Unmarshal(a.content, &r) != nil || r.EvidenceID == "" {
			continue
		}
		it := report.EvidenceItem{EvidenceID: r.EvidenceID, Tool: a.tool, Status: r.Status, Coverage: r.Coverage,
			ErrorCode: r.ErrorCode, Data: r.Data}
		var w windowArgs
		// A clamped window is not the window the tool used.
		if json.Unmarshal(a.args, &w) == nil && !slices.Contains(r.Gaps, "window_clamped") {
			it.WindowStart, it.WindowEnd = w.Start, w.End
		}
		items = append(items, it)
	}
	return report.BuildFacts(report.Signal{
		EvidenceID:       s.EvidenceID,
		IntegrationRef:   s.IntegrationRef,
		WindowStart:      s.WindowStart,
		WindowEnd:        s.WindowEnd,
		ObservedRequests: s.ObservedRequests,
		ExpectedRequests: s.ExpectedRequests,
		RegionsObserved:  s.RegionsObserved,
		RegionsExpected:  s.RegionsExpected,
	}, items)
}

// submission is the argument object of submit_report. The investigator sets
// the source itself, so the object has none.
type submission struct {
	Assessment        report.Assessment    `json:"assessment"`
	Summary           string               `json:"summary"`
	Observations      []report.Observation `json:"observations"`
	Hypotheses        []report.Hypothesis  `json:"hypotheses"`
	Unknowns          []string             `json:"unknowns"`
	RecommendedAction report.Action        `json:"recommended_action"`
	Attribution       report.Attribution   `json:"attribution"`
}

// draftReport writes the scripted report. It has its own wording for the
// two outcomes of the demo: requests that no approved job explains, and
// requests that approved jobs explain. It checks the draft with
// report.Validate, and in every other case, or when the draft breaks a
// rule, it submits the rule-based report.Deterministic text instead.
func draftReport(f report.Facts, integration string) submission {
	var r report.Report
	if j := f.Jobs; j != nil && j.Coverage == report.CoverageComplete {
		switch {
		case j.Unmatched > 0:
			r = misuseDraft(f, integration)
		case j.Matched > 0:
			r = attributedDraft(f, integration)
		}
		r.Attribution = report.Attribution{MatchedRequests: j.Matched, UnmatchedRequests: j.Unmatched, Coverage: j.Coverage}
		r.Source = report.SourceModel
	}
	if r.Assessment == "" || report.Validate(r, f) != nil {
		r = report.Deterministic(f)
	}
	return submission{
		Assessment:        r.Assessment,
		Summary:           r.Summary,
		Observations:      r.Observations,
		Hypotheses:        r.Hypotheses,
		Unknowns:          r.Unknowns,
		RecommendedAction: r.RecommendedAction,
		Attribution:       r.Attribution,
	}
}

func misuseDraft(f report.Facts, integration string) report.Report {
	j := f.Jobs
	total := j.Matched + j.Unmatched
	summary := fmt.Sprintf("No approved job accounts for %s of the %s requests through %s in one minute.", count(j.Unmatched), count(total), integration)
	if e := f.Exposure; e != nil && e.DistinctRecords != nil {
		summary = fmt.Sprintf("%s returned %s distinct records in one minute, and no approved job accounts for %s of its %s requests.",
			integration, count(*e.DistinctRecords), count(j.Unmatched), count(total))
	}
	if a := f.Advisory; a != nil && a.Applies {
		summary += " A provider incident overlaps the activity, but the evidence cannot identify the caller."
	} else {
		summary += " The evidence cannot identify the caller."
	}

	outsider := report.Hypothesis{
		Text:             "Someone outside the approved jobs used the credential.",
		Status:           report.HypothesisSupported,
		Evidence:         ids(f.Signal.EvidenceID, j.EvidenceID),
		WouldDistinguish: "Provider access logs that name the client behind the unmatched requests.",
	}
	if a := f.Advisory; a != nil && a.Applies {
		outsider.Evidence = append(outsider.Evidence, a.EvidenceID)
	}
	hypotheses := []report.Hypothesis{outsider, {
		Text:             "An approved job ran without a signed receipt.",
		Status:           report.HypothesisContradicted,
		Evidence:         ids(j.EvidenceID),
		WouldDistinguish: "A signed scheduler receipt that lists the unmatched requests.",
	}}
	if d := f.Deployment; d != nil && d.ReleasesInWindow == 0 {
		hypotheses = append(hypotheses, report.Hypothesis{
			Text:             "A new release changed how the integration reads data.",
			Status:           report.HypothesisContradicted,
			Evidence:         ids(d.EvidenceID),
			WouldDistinguish: "A release deployed shortly before the spike.",
		})
	} else if d != nil {
		hypotheses = append(hypotheses, report.Hypothesis{
			Text:             "A release inside the window changed how the integration reads data.",
			Status:           report.HypothesisOpen,
			Evidence:         ids(d.EvidenceID),
			WouldDistinguish: "Requests from the new release that the unmatched requests share, such as their regions.",
		})
	}

	action := report.Action{
		Type:      report.ActionReviewSuspension,
		Rationale: fmt.Sprintf("%s requests match no approved job, and the scheduler has reported every approved job for the window.", count(j.Unmatched)),
		Impact:    fmt.Sprintf("Pausing %s delays the work that depends on it until a new credential is in place.", integration),
		Evidence:  ids(j.EvidenceID),
	}
	if e := f.Exposure; e != nil {
		action.Evidence = append(action.Evidence, e.EvidenceID)
	}
	return report.Report{
		Assessment:        report.AssessmentSuspectedMisuse,
		Summary:           summary,
		Observations:      observations(f),
		Hypotheses:        hypotheses,
		Unknowns:          []string{"Who sent the unmatched requests.", "Whether the caller kept the returned records."},
		RecommendedAction: action,
	}
}

func attributedDraft(f report.Facts, integration string) report.Report {
	j := f.Jobs
	a := f.Advisory
	ruledOut := a != nil && !a.Applies && !a.Several
	summary := fmt.Sprintf("Signed scheduler receipts account for all %s requests through %s, so approved work explains the spike.", count(j.Matched), integration)
	action := report.Action{
		Type:      report.ActionReviewProviderGuidance,
		Rationale: "Approved jobs account for every request, but a provider advisory overlaps the window.",
		Impact:    "A review of the provider guidance does not change the integration unless the provider asks for a new credential.",
		Evidence:  ids(j.EvidenceID),
	}
	switch {
	case ruledOut:
		summary += " No provider advisory overlaps the window."
		action.Type = report.ActionObserve
		action.Rationale = "Approved jobs account for every request, and no provider advisory overlaps the window."
		action.Impact = "Observing changes nothing. A person still reviews the case."
	case a == nil:
		summary += " The advisory check gave no clear answer, so the provider guidance needs a review."
		action.Rationale = "Approved jobs account for every request, but the advisory check gave no clear answer."
	default:
		summary += " A provider incident overlaps the window, so its guidance still needs a review."
	}
	if a != nil {
		action.Evidence = append(action.Evidence, a.EvidenceID)
	}
	return report.Report{
		Assessment:   report.AssessmentAttributed,
		Summary:      summary,
		Observations: observations(f),
		Hypotheses: []report.Hypothesis{
			{
				Text:             "An approved job sent every request in the window.",
				Status:           report.HypothesisSupported,
				Evidence:         ids(j.EvidenceID),
				WouldDistinguish: "Requests in the window that no signed receipt lists.",
			},
			{
				Text:             "Someone outside the approved jobs used the credential in the window.",
				Status:           report.HypothesisContradicted,
				Evidence:         ids(j.EvidenceID),
				WouldDistinguish: "Provider access logs that show another client using the credential.",
			},
		},
		Unknowns: []string{
			"Whether the provider incident exposed the credential to anyone else.",
			"Whether the provider will ask for a new credential.",
		},
		RecommendedAction: action,
	}
}

// observations states one fact per evidence item, each with its own ID.
func observations(f report.Facts) []report.Observation {
	var out []report.Observation
	add := func(id, format string, args ...any) {
		out = append(out, report.Observation{Text: fmt.Sprintf(format, args...), Evidence: ids(id)})
	}
	s := f.Signal
	add(s.EvidenceID, "The detector counted %s requests from %d regions in the signal window, against a baseline of %s requests from %d.",
		count(s.ObservedRequests), s.RegionsObserved, count(s.ExpectedRequests), s.RegionsExpected)
	if a := f.Activity; a != nil {
		add(a.EvidenceID, "The evidence service counted %s requests from %d regions on the credential, against %s from %d expected.",
			count(a.Observed), a.RegionsObserved, count(a.Expected), a.RegionsExpected)
	}
	if i := f.Identity; i != nil {
		scopes := "its scopes did not change in the case window"
		if i.ScopeChanges > 0 {
			scopes = "its scopes changed in the case window: " + plural(i.ScopeChanges, "change")
		}
		add(i.EvidenceID, "The credential is %d days old, its status is %s, and %s.", i.AgeDays, i.Status, scopes)
	}
	if d := f.Deployment; d != nil {
		if d.ReleasesInWindow == 0 {
			add(d.EvidenceID, "No release was deployed in the case window.")
		} else {
			add(d.EvidenceID, "The case window holds %s.", plural(d.ReleasesInWindow, "release"))
		}
	}
	if j := f.Jobs; j != nil {
		add(j.EvidenceID, "Signed scheduler receipts account for %s requests, %s requests match no approved job, and scheduler coverage is %s.",
			count(j.Matched), count(j.Unmatched), j.Coverage)
	}
	if e := f.Exposure; e != nil {
		if e.DistinctRecords != nil {
			add(e.EvidenceID, "Successful responses returned %s distinct records in %s rows.", count(*e.DistinctRecords), count(e.RowsReturned))
		} else {
			add(e.EvidenceID, "Successful responses returned %s rows, and the distinct record count is unknown.", count(e.RowsReturned))
		}
	}
	if a := f.Advisory; a != nil {
		switch {
		case a.Several:
			add(a.EvidenceID, "More than one provider advisory for this integration overlaps the window.")
		case a.Applies:
			add(a.EvidenceID, "A provider advisory for this integration overlaps the window.")
		default:
			add(a.EvidenceID, "No provider advisory for this integration overlaps the window.")
		}
	}
	return out
}

// ids returns the non-empty evidence IDs as a new list.
func ids(list ...string) []string {
	out := []string{}
	for _, id := range list {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

// count writes n with a comma between thousands, as in 84,291.
func count(n int) string {
	if n < 0 {
		return "-" + count(-n)
	}
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
