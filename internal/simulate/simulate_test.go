package simulate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// TestRun runs every scenario twice with the scripted model, end to end on
// loopback, and checks each case, the scorecard and the outputs. The late
// receipt waits for its event only, not for the 30-second delay, so no
// check depends on how fast the run is.
func TestRun(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system twice for every scenario")
	}
	var out bytes.Buffer
	dir := t.TempDir()
	start := time.Now()
	sc, err := Run(context.Background(), Config{Repeat: 2, Out: &out, OutDir: dir, lateDelay: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	scenarios := len(Scenarios())
	runs := 2 * scenarios
	t.Logf("%d runs took %s", runs, time.Since(start).Round(time.Millisecond))
	if len(sc.Runs) != runs {
		t.Fatalf("runs = %d, want %d", len(sc.Runs), runs)
	}

	deployment, identity, shape := report.ToolGetDeployment, report.ToolIdentityHistory, report.ToolCompareResponseShape
	investigated := map[Scenario]struct {
		calls    int
		optional map[string]int
	}{
		Attack:                   {5, map[string]int{deployment: 1}},
		LateReceipt:              {5, map[string]int{deployment: 1}},
		RecentDeployment:         {6, map[string]int{deployment: 1, identity: 1}},
		MissingDeploymentHistory: {6, map[string]int{deployment: 1, identity: 1}},
		PartialCoverage:          {4, nil},
		VendorNoReceipts:         {5, map[string]int{shape: 1}},
	}
	for _, r := range sc.Runs {
		t.Run(string(r.Scenario), func(t *testing.T) {
			if r.Error != "" {
				t.Fatalf("run failed: %s", r.Error)
			}
			if !r.PageCheck {
				t.Errorf("page check failed: paged %v after %.3fs, explained %v", r.Paged, r.PageSeconds, r.Explained)
			}
			switch {
			case r.Explained && (r.State != "resolved" || r.CaseFileSeconds != 0):
				t.Errorf("explained run: state %s, case file after %.3fs; want it resolved by the detector with no email", r.State, r.CaseFileSeconds)
			case !r.Explained && (r.CaseFileSeconds <= 0 || checkCaseFile(r.caseFile, r.CaseID) != nil):
				t.Errorf("case-closed email after %.3fs: %+v", r.CaseFileSeconds, r.caseFile.Attachments)
			}
			if r.CostUSD != 0 {
				t.Errorf("cost = %f, want 0 without a real model", r.CostUSD)
			}
			switch r.Scenario {
			case Attack:
				want := RunResult{Assessment: "suspected_misuse", State: "needs_human", Source: "model",
					Recommendation: "review_suspension_and_rotation", Matched: 12, Unmatched: 847, Coverage: "complete"}
				checkOutcome(t, r, want)
				if r.DistinctRecords == nil || *r.DistinctRecords != 84_291 {
					t.Errorf("distinct records = %v, want 84,291", r.DistinctRecords)
				}
			case Control:
				// The detector's own check explains every request at detection,
				// so the rule drops the page and no investigator runs.
				if r.Paged || !r.Explained || r.ExplainedSeconds <= 0 || r.Agent != "no_page" || r.State != "resolved" ||
					r.Assessment != "" || r.ReportSource != "none" || r.ModelCalls != 0 {
					t.Errorf("control: paged %v, explained %v after %.3fs, state %s, report %s; want the rule's drop at detection",
						r.Paged, r.Explained, r.ExplainedSeconds, r.State, r.ReportSource)
				}
			case ModelOff:
				checkOutcome(t, r, RunResult{Assessment: "suspected_misuse", State: "needs_human", Source: "deterministic",
					Recommendation: "review_suspension_and_rotation", Matched: 12, Unmatched: 847, Coverage: "complete"})
			case InvestigatorDown:
				if r.Assessment != "" || !r.Paged || r.PageFinding || r.ModelCalls != 0 ||
					!strings.Contains(r.view.Deliveries[0].Symptom, "The detector's receipt check: signed job receipts account for") {
					t.Errorf("investigator down: assessment %q, paged %v, finding %v, page %+v; want the page with the detector's counts",
						r.Assessment, r.Paged, r.PageFinding, r.view.Deliveries[0])
				}
			case LateReceipt, LateReceiptRulesOnly:
				if r.lateAt.IsZero() {
					t.Error("the late receipt was never sent")
				}
				if r.Paged || !r.Explained || !r.explainedAt.After(r.lateAt) || r.RuleAtDetection != "page" || r.RuleAtDecision != "no_page" {
					t.Errorf("%s: paged %v, explained at %v after the receipt at %v, rule %s then %s; want no page after the late receipt",
						r.Scenario, r.Paged, r.explainedAt, r.lateAt, r.RuleAtDetection, r.RuleAtDecision)
				}
			case UploadWorker:
				checkOutcome(t, r, RunResult{Assessment: "linked_unexpected_access", State: "needs_human", Source: "model",
					Recommendation: "review_permissions_and_job_access"})
				if !slices.Equal(r.AccessCalls, []string{"link_request", "job_activity"}) || r.LinkCheck != "linked" ||
					len(r.MissingEvidence) != 0 || !strings.Contains(r.PageText, "linked to a job") {
					t.Errorf("upload worker: calls %v, link check %q, missing %v, page %q", r.AccessCalls, r.LinkCheck, r.MissingEvidence, r.PageText)
				}
			case UploadWorkerUnlinked:
				checkOutcome(t, r, RunResult{Assessment: "unlinked_unexpected_access", State: "needs_human", Source: "model",
					Recommendation: "investigate_credential_use"})
				if !slices.Equal(r.AccessCalls, []string{"link_request", "compare_activity", "ownership_history"}) || r.LinkCheck != "" ||
					!slices.Equal(r.MissingEvidence, []string{"link_missing"}) || !strings.Contains(r.PageText, "Missing evidence: link_missing") {
					t.Errorf("unlinked upload worker: calls %v, link check %q, missing %v, page %q", r.AccessCalls, r.LinkCheck, r.MissingEvidence, r.PageText)
				}
			case RecentDeployment, MissingDeploymentHistory:
				checkOutcome(t, r, RunResult{Assessment: "suspected_misuse", State: "needs_human", Source: "model",
					Recommendation: "review_suspension_and_rotation", Matched: 12, Unmatched: 847, Coverage: "complete"})
			case PartialCoverage:
				checkOutcome(t, r, RunResult{Assessment: "insufficient_evidence", State: "needs_human", Source: "model",
					Recommendation: "preserve_evidence_and_escalate", Matched: 12, Unmatched: 847, Coverage: "partial"})
			}
			want := investigated[r.Scenario]
			switch {
			case accessScenario(r.Scenario):
			case r.Scenario == InvestigatorDown || rulesOnly(r.Scenario) || r.Scenario == Control:
				if r.EvidenceCalls != 0 || r.ReportSeconds != 0 {
					t.Errorf("calls %d, report after %.3fs; want neither without an investigator", r.EvidenceCalls, r.ReportSeconds)
				}
			case r.Scenario == VendorNoReceipts:
				// The page goes out at detection, so the report follows it.
				if r.PromptVersion != "expert.v7" || r.EvidenceCalls != want.calls || !maps.Equal(r.OptionalCalls, want.optional) ||
					r.ReportSource != "model" || r.ReportBeforePage || !r.PagedAtDetection || !r.ApprovalUnknown || r.ExcessClaims != 0 {
					t.Errorf("vendor: prompt %s, calls %d, optional %v, report %s before the page %v, at detection %v, "+
						"approval unknown %v, excess claims %d", r.PromptVersion, r.EvidenceCalls, r.OptionalCalls, r.ReportSource,
						r.ReportBeforePage, r.PagedAtDetection, r.ApprovalUnknown, r.ExcessClaims)
				}
			case r.Scenario == ModelOff:
				if r.EvidenceCalls != 3 || r.FallbackCalls != 3 || r.Fallbacks != 1 || len(r.OptionalCalls) != 0 {
					t.Errorf("model off: calls %d, fallback calls %d, fallbacks %d, optional %v; want the fallback's 3 calls",
						r.EvidenceCalls, r.FallbackCalls, r.Fallbacks, r.OptionalCalls)
				}
			default:
				if r.PromptVersion != "expert.v7" || r.EvidenceCalls != want.calls || r.FallbackCalls != 0 || r.Fallbacks != 0 ||
					!maps.Equal(r.OptionalCalls, want.optional) || r.ReportSeconds <= 0 || r.ReportSource != "model" || !r.ReportBeforePage {
					t.Errorf("prompt %s: calls %d, fallback calls %d, fallbacks %d, optional %v, report after %.3fs; "+
						"want expert.v7 with %d calls and %v", r.PromptVersion, r.EvidenceCalls, r.FallbackCalls,
						r.Fallbacks, r.OptionalCalls, r.ReportSeconds, want.calls, want.optional)
				}
			}

			if !r.Correct {
				t.Error("run is not counted as correct")
			}
		})
	}

	rows := map[Scenario]ScenarioScore{}
	for _, row := range sc.Scenarios {
		rows[row.Scenario] = row
	}
	for _, s := range Scenarios() {
		want := 0.0
		if s == ModelOff {
			want = 1
		}
		row := rows[s]
		if row.Runs != 2 || row.CorrectRate != 1 || row.RuleBasedRate != want || row.PageChecks != 2 {
			t.Errorf("%s: runs %d, correct %.2f, rule-based %.2f, page checks %d; want 2 runs, 1.00 correct, %.2f rule-based, 2 checks",
				s, row.Runs, row.CorrectRate, row.RuleBasedRate, row.PageChecks, want)
		}
	}
	// The fixed rule decides the late backfill the same in both modes: no
	// page. A rule that never waits would have paged it, in both modes.
	if l, r := rows[LateReceipt], rows[LateReceiptRulesOnly]; l.Paged != 0 || r.Paged != 0 || l.RulePagedAtDetection != 2 ||
		r.RulePagedAtDetection != 2 || l.ReportsBeforePage != 2 {
		t.Errorf("late receipt rows = %+v and %+v; want no page in either mode", l, r)
	}
	if sc.FalseAlarms != 0 || sc.RuleFalseAlarmsAtDetection != 4 || sc.MissedAttacks != 0 || sc.Wrong() != 0 {
		t.Errorf("false alarms %d, rule %d at detection, missed attacks %d, wrong %d; want 0, 4, 0, 0",
			sc.FalseAlarms, sc.RuleFalseAlarmsAtDetection, sc.MissedAttacks, sc.Wrong())
	}

	raw, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Model     string `json:"model"`
		Scenarios []struct {
			Scenario      string  `json:"scenario"`
			CorrectRate   float64 `json:"correct_rate"`
			RuleBasedRate float64 `json:"rule_based_rate"`
			FalseAlarms   *int    `json:"false_alarms"`
		} `json:"scenarios"`
		Runs []map[string]any `json:"runs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("scorecard JSON does not parse: %v", err)
	}
	if parsed.Model != "scripted" || len(parsed.Scenarios) != scenarios || len(parsed.Runs) != runs {
		t.Errorf("scorecard JSON = model %q, %d scenarios, %d runs", parsed.Model, len(parsed.Scenarios), len(parsed.Runs))
	}
	if s := parsed.Scenarios[1]; s.Scenario != "control" || s.FalseAlarms == nil || *s.FalseAlarms != 0 {
		t.Errorf("control row in JSON = %+v, want a false_alarms count of 0", s)
	}
	if run := parsed.Runs[0]; run["page_check"] != true || run["rule_at_detection"] != "page" || run["rule_at_decision"] != "page" ||
		run["case_file_seconds"] == nil || run["page_seconds"] == nil || run["explained_seconds"] == nil ||
		run["report_source"] != "model" || run["report_before_page"] != true || run["report_seconds"] == nil {
		t.Errorf("run in JSON = %v, want the page check, both rule outcomes, the report and the times", run)
	}

	var table bytes.Buffer
	if err := sc.WriteTable(&table); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(table.String(), "no language model ran") || strings.Count(table.String(), "2 (100%)") != scenarios {
		t.Errorf("table:\n%s", table.String())
	}
	if got := strings.Count(out.String(), " correct\n"); got != runs {
		t.Errorf("run lines say correct %d times, want %d:\n%s", got, runs, out.String())
	}

	files, err := filepath.Glob(filepath.Join(dir, "NW-42-*-run*.md"))
	if err != nil || len(files) != runs {
		t.Fatalf("case files = %v, %v; want %d", files, err, runs)
	}
	b, err := os.ReadFile(filepath.Join(dir, "NW-42-control-run1.md"))
	if err != nil || !bytes.HasPrefix(b, []byte("# NW-42 ")) {
		t.Errorf("control case file starts %.60q, %v", b, err)
	}
	if !bytes.Contains(b, []byte("Explained by the fixed rule")) {
		t.Error("the control case file does not say that the detector's rule explained the case")
	}

	var story bytes.Buffer
	writeStory(&story, Config{Model: Scripted}, sc.Runs[0])
	checkOrder(t, story.String(),
		"No language model runs.",
		"investigator woke",
		"match_jobs",
		"report by the scripted model",
		"page sent by email (update 1)",
		"Subject: NW-42",
		"Investigation finished: suspected misuse",
		"Page: the first page reached the email stand-in",
		"when the 20s triage hold ended, with the checked finding.",
		"Rule: a fixed rule at detection: page; the detector's fixed rule after the hold: page. "+
			"Investigator: model report, ready before the page decision.",
		"Case view, as nightwatch inspect NW-42 shows it:",
		"Suspected integration credential misuse",
		"Case closed: the case-closed email arrived",
		"with NW-42.md (",
	)

	story.Reset()
	writeStory(&story, Config{Model: Scripted}, sc.Runs[10])
	checkOrder(t, story.String(),
		"late-receipt-rules-only",
		"rules-only mode",
		"the signed backfill receipt reached the evidence service",
		"page dropped: Explained, no page sent",
		"Page: none. The detector explained the activity",
		"Rule: a fixed rule at detection: page; the detector's fixed rule after the hold: no page. Investigator: no report.",
	)

	story.Reset()
	writeStory(&story, Config{Model: Scripted}, sc.Runs[12])
	checkOrder(t, story.String(),
		"upload-worker",
		"the gateway attaches job 2 to that read",
		"recipe access.v1",
		"link_request",
		"job_activity",
		"report by the scripted model",
		"Link check",
		"Investigation finished: the read is linked to a job",
		"no fixed rule decides an access case",
		"Unexpected access linked to a job",
	)
}

func checkOutcome(t *testing.T, got, want RunResult) {
	t.Helper()
	if got.Assessment != want.Assessment || got.State != want.State || got.Source != want.Source ||
		got.Recommendation != want.Recommendation || got.Matched != want.Matched ||
		got.Unmatched != want.Unmatched || got.Coverage != want.Coverage {
		t.Errorf("outcome = %s, %s, %s, %s, %d matched, %d unmatched, coverage %s\nwant      %s, %s, %s, %s, %d matched, %d unmatched, coverage %s",
			got.Assessment, got.State, got.Source, got.Recommendation, got.Matched, got.Unmatched, got.Coverage,
			want.Assessment, want.State, want.Source, want.Recommendation, want.Matched, want.Unmatched, want.Coverage)
	}
	if got.Verification != "verified" {
		t.Errorf("verification = %q, want verified", got.Verification)
	}
}

// checkOrder fails unless every marker appears in text, in the given order.
func checkOrder(t *testing.T, text string, markers ...string) {
	t.Helper()
	at := 0
	for _, m := range markers {
		i := strings.Index(text[at:], m)
		if i < 0 {
			t.Fatalf("%q is missing or out of order in:\n%s", m, text)
		}
		at += i + len(m)
	}
}

// TestRealModelUsesTheStub runs the attack with each real provider mode
// against a local stub. The stub never calls a tool, so the investigator
// uses up its model calls and the rule-based report takes over.
func TestRealModelUsesTheStub(t *testing.T) {
	if testing.Short() {
		t.Skip("starts the whole system twice")
	}
	for _, tt := range []struct {
		mode     ModelMode
		path     string
		reply    string
		key      func(http.Header) string
		wantCost float64
	}{
		{
			mode: OpenRouter, path: "/api/v1/chat/completions",
			reply: `{"id":"gen-1","model":"stub/expert","choices":[{"finish_reason":"stop",
"message":{"role":"assistant","content":"I will look at the evidence."}}],"usage":{"prompt_tokens":100,"completion_tokens":10,"cost":0.001}}`,
			key: func(h http.Header) string { return strings.TrimPrefix(h.Get("Authorization"), "Bearer ") },
			// The stub reports the cost of each call.
			wantCost: 5 * 0.001,
		},
		{
			mode: Anthropic, path: "/v1/messages",
			reply: `{"id":"msg_1","type":"message","role":"assistant","model":"stub/expert",
"content":[{"type":"text","text":"I will look at the evidence."}],
"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":100,"output_tokens":10}}`,
			key: func(h http.Header) string {
				if k := h.Get("X-Api-Key"); k != "" {
					return k
				}
				return strings.TrimPrefix(h.Get("Authorization"), "Bearer ")
			},
			// The cost comes from the tokens and the price table.
			wantCost: 5 * (100*1 + 10*2) / 1e6,
		},
	} {
		t.Run(string(tt.mode), func(t *testing.T) {
			var (
				mu     sync.Mutex
				models []string
				keys   []string
			)
			stub := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body struct {
					Model string `json:"model"`
				}
				json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				models = append(models, body.Model)
				keys = append(keys, tt.key(r.Header))
				mu.Unlock()
				if r.URL.Path != tt.path {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, tt.reply)
			}))
			defer stub.Close()

			base := stub.URL
			if tt.mode == OpenRouter {
				base += "/api/v1"
			}
			sc, err := Run(context.Background(), Config{
				Scenarios:       []Scenario{Attack},
				Model:           tt.mode,
				APIKey:          "test-key",
				ExpertModel:     "stub/expert",
				GuardModel:      "stub/guard",
				Prices:          model.PriceTable{"stub/expert": {InputPerMTok: 1, OutputPerMTok: 2}, "stub/guard": {}},
				ModelBaseURL:    base,
				ModelHTTPClient: stub.Client(),
				// The stub answers at once, so a short hold is enough.
				TriageDeadline: scriptedTriageDeadline,
			})
			if err != nil {
				t.Fatal(err)
			}
			r := sc.Runs[0]
			if r.Error != "" {
				t.Fatalf("run failed: %s", r.Error)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(models) != 5 {
				t.Fatalf("stub got %d calls, want 5, the expert recipe's limit", len(models))
			}
			for i := range models {
				if models[i] != "stub/expert" || keys[i] != "test-key" {
					t.Errorf("call %d: model %q, key %q", i, models[i], keys[i])
				}
			}
			if r.Source != "deterministic" || r.State != "needs_human" || r.Assessment != "suspected_misuse" {
				t.Errorf("outcome = %s, %s, %s", r.Source, r.State, r.Assessment)
			}
			if r.ModelCalls != 5 || r.CostUSD < tt.wantCost*0.999 || r.CostUSD > tt.wantCost*1.001 {
				t.Errorf("usage = %d calls, $%f; want 5 calls, $%f", r.ModelCalls, r.CostUSD, tt.wantCost)
			}
			if r.Correct {
				t.Error("a run where the rule-based report took over counts as correct for the attack")
			}
			if sc.Model != tt.mode || sc.ExpertModel != "stub/expert" {
				t.Errorf("scorecard model = %s %s", sc.Model, sc.ExpertModel)
			}
		})
	}
}

func TestConfigChecks(t *testing.T) {
	priced := model.PriceTable{"a": {}, "b": {}}
	for _, tt := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"unknown scenario", Config{Scenarios: []Scenario{"drill"}}, `unknown scenario "drill"`},
		{"negative repeat", Config{Repeat: -1}, "repeat must be at least 1"},
		{"unknown model", Config{Model: "local"}, `unknown model "local"`},
		{"real model without a key", Config{Model: OpenRouter, ExpertModel: "a", GuardModel: "b", Prices: priced}, "needs an API key"},
		{"real model without a guard", Config{Model: Anthropic, APIKey: "k", ExpertModel: "a", Prices: priced}, "needs an expert and a guard model"},
		{"unpriced model", Config{Model: OpenRouter, APIKey: "k", ExpertModel: "a", GuardModel: "c", Prices: priced}, `no pinned price for model "c"`},
		{"off model on the crawl", Config{Model: Off, Scenarios: []Scenario{Attack}}, "runs only the access and vendor scenarios"},
		{"unknown activity prompt", Config{ActivityPrompt: "expert.v4"}, `unknown activity prompt "expert.v4"`},
		{"triage deadline too long", Config{TriageDeadline: 11 * time.Minute}, "the triage deadline must be between 1s and 10m"},
		{"triage deadline too short", Config{TriageDeadline: time.Millisecond}, "the triage deadline must be between 1s and 10m"},
	} {
		_, err := Run(context.Background(), tt.cfg)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.want)
		}
	}
}

func TestScriptedRefusesTheGuard(t *testing.T) {
	_, err := scripted{}.Complete(context.Background(), model.Request{
		Model:           scriptedModelID,
		MaxOutputTokens: 1024,
		Messages:        []model.Message{{Role: model.RoleUser, Parts: []model.Part{model.Text{Text: "{}"}}}},
		Tools:           []model.Tool{{Name: "submit_triage", Schema: json.RawMessage(`{"type":"object"}`)}},
	})
	if !errors.Is(err, model.ErrRejected) {
		t.Errorf("err = %v, want a rejection", err)
	}
}

// TestDraftReport checks that every draft passes report.Validate, and that
// a case without its own wording gets the rule-based text.
func TestDraftReport(t *testing.T) {
	start := time.Date(2026, 12, 27, 3, 41, 0, 0, time.UTC)
	signal := report.Signal{EvidenceID: "E1", IntegrationRef: integrationRef, WindowStart: start, WindowEnd: start.Add(time.Minute),
		ObservedRequests: 859, ExpectedRequests: 12, RegionsObserved: 4, RegionsExpected: 1}
	item := func(id, tool, data string) report.EvidenceItem {
		it := report.EvidenceItem{EvidenceID: id, Tool: tool, Status: "ok", Data: json.RawMessage(data),
			WindowStart: signal.WindowStart, WindowEnd: signal.WindowEnd}
		if tool == report.ToolMatchJobs {
			var d struct {
				Coverage string `json:"coverage"`
			}
			json.Unmarshal(it.Data, &d)
			it.Coverage = d.Coverage
		}
		return it
	}
	common := []report.EvidenceItem{
		item("E2", report.ToolIdentityHistory, `{"age_days":183,"status":"active","scope_changes_in_window":0}`),
		item("E3", report.ToolGetDeployment, `{"releases_in_window":0}`),
		item("E4", report.ToolCompareActivity, `{"observed_requests":859,"expected_requests":12,"regions_observed":4,"regions_expected":1}`),
		item("E5", report.ToolSummarizeExposure, `{"distinct_records":84291,"rows_returned":84931}`),
		item("E6", report.ToolCheckAdvisory, `{"applies":true}`),
	}
	for _, tt := range []struct {
		name, jobs string
		want       report.Assessment
		ownWords   bool
	}{
		{"misuse", `{"matched_requests":12,"unmatched_requests":847,"coverage":"complete"}`, report.AssessmentSuspectedMisuse, true},
		{"attributed", `{"matched_requests":859,"unmatched_requests":0,"coverage":"complete"}`, report.AssessmentAttributed, true},
		{"partial coverage", `{"matched_requests":12,"unmatched_requests":847,"coverage":"partial"}`, report.AssessmentInsufficientEvidence, false},
		{"fewer requests than the signal", `{"matched_requests":12,"unmatched_requests":800,"coverage":"complete"}`, report.AssessmentInsufficientEvidence, false},
	} {
		f := report.BuildFacts(signal, append(common, item("E7", report.ToolMatchJobs, tt.jobs)))
		s := draftReport(f, integrationRef)
		r := report.Report{Assessment: s.Assessment, Summary: s.Summary, Observations: s.Observations, Hypotheses: s.Hypotheses,
			Unknowns: s.Unknowns, RecommendedAction: s.RecommendedAction, Attribution: s.Attribution, Source: report.SourceModel}
		if problems := report.Validate(r, f); problems != nil {
			t.Errorf("%s: draft breaks rules: %v", tt.name, problems)
		}
		if r.Assessment != tt.want {
			t.Errorf("%s: assessment = %s, want %s", tt.name, r.Assessment, tt.want)
		}
		if own := r.Summary != report.Deterministic(f).Summary; own != tt.ownWords {
			t.Errorf("%s: own wording = %t, want %t: %q", tt.name, own, tt.ownWords, r.Summary)
		}
	}
}

func TestGatewayAnswersLikeResend(t *testing.T) {
	g := newGateway()
	srv := httptest.NewServer(g)
	defer srv.Close()
	send := func(path, key, body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out.ID + out.Name
	}
	page := `{"from":"a@example.com","to":["b@example.com"],"subject":"NW-42","text":"hello"}`
	status, id := send("/emails", "k1", page)
	if status != http.StatusOK || id == "" {
		t.Fatalf("send = %d %q", status, id)
	}
	if status, again := send("/emails", "k1", page); status != http.StatusOK || again != id {
		t.Errorf("repeat = %d %q, want 200 %q", status, again, id)
	}
	if status, name := send("/emails", "k1", strings.Replace(page, "hello", "other", 1)); status != http.StatusConflict || name != "invalid_idempotent_request" {
		t.Errorf("other body, same key = %d %q", status, name)
	}
	if status, _ := send("/emails", "", `{"from":"a@example.com","to":["b@example.com"],"text":"x"}`); status != http.StatusUnprocessableEntity {
		t.Errorf("no subject = %d, want 422", status)
	}
	if status, _ := send("/batch", "", page); status != http.StatusNotFound {
		t.Errorf("unknown path = %d, want 404", status)
	}
	closed := `{"from":"a@example.com","to":["b@example.com"],"subject":"NW-42 closed","text":"x",
		"attachments":[{"filename":"NW-42.md","content":"IyBOVy00Mgo="}]}`
	if status, _ := send("/emails", "k2", closed); status != http.StatusOK {
		t.Errorf("email with attachment = %d", status)
	}
	sent := g.emails()
	if len(sent) != 2 || len(sent[1].Attachments) != 1 || sent[1].Attachments[0].Filename != "NW-42.md" ||
		string(sent[1].Attachments[0].Content) != "# NW-42\n" {
		t.Errorf("emails = %+v", sent)
	}
}

func TestFixturesMatchTheRepository(t *testing.T) {
	for name, content := range map[string]string{"identities.json": identitiesFixture, "deployments.json": repositoryDeployments} {
		repo, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "evidence", name))
		if err != nil {
			t.Fatal(err)
		}
		var a, b any
		if err := json.Unmarshal(repo, &a); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(content), &b); err != nil {
			t.Fatal(err)
		}
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if !bytes.Equal(ja, jb) {
			t.Errorf("%s differs from fixtures/evidence/%s", name, name)
		}
	}
}

func TestCount(t *testing.T) {
	for n, want := range map[int]string{0: "0", 12: "12", 847: "847", 1000: "1,000", 84291: "84,291", 1234567: "1,234,567", -4321: "-4,321"} {
		if got := count(n); got != want {
			t.Errorf("count(%d) = %q, want %q", n, got, want)
		}
	}
}

// TestAccessFinished checks that the wait ends at an access answer that
// the detector could not check, as it ends at a report, and not before the
// answer or the page.
func TestAccessFinished(t *testing.T) {
	answered := []detector.JobView{{Result: &detector.JobResultView{}}}
	paged := []detector.DeliveryView{{Kind: "page", Status: "accepted",
		Symptom: "Investigation finished, but the detector could not check the report. Human review needed."}}
	for _, c := range []struct {
		name string
		v    detector.CaseView
		want bool
	}{
		{"report", detector.CaseView{Report: &report.Report{}, Verification: "verified", Jobs: answered, Deliveries: paged}, true},
		{"unchecked", detector.CaseView{Verification: "unverified", Jobs: answered, Deliveries: paged}, true},
		{"no answer", detector.CaseView{Deliveries: paged}, false},
		{"no page", detector.CaseView{Verification: "unverified", Jobs: answered}, false},
	} {
		if got := accessFinished(c.v); got != c.want {
			t.Errorf("%s: accessFinished = %v, want %v", c.name, got, c.want)
		}
	}
}
