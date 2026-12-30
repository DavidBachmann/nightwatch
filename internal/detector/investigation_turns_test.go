package detector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The signal window of the turn tests: one minute that ends a minute
// before the job.
var (
	sigStart = invAt.Add(-2 * time.Minute)
	sigEnd   = sigStart.Add(time.Minute)
)

// surgeRecord is invRecord for a baseline case of 512 reads against a
// usual 12.
func surgeRecord(status cases.JobStatus, audit ...cases.AuditEntry) cases.CaseRecord {
	rec := invRecord(status, audit...)
	rec.Incident.Fingerprint.BaselineFeed = "demo"
	rec.Jobs[0].Signal = &cases.JobSignal{WindowStart: sigStart, Window: time.Minute, Reads: 512, ExpectedRequests: 12}
	return rec
}

func surgeHead() InvestigationHead {
	usual := 12
	return investigationHead(512, &usual, time.Minute)
}

func signalRow() client.OperatorEvidence {
	return client.OperatorEvidence{EvidenceID: "E1", Kind: "signal", Status: "ok", CollectedAt: invAt}
}

// answers are strict answers of each tool that make facts.
var answers = map[string]any{
	report.ToolMatchJobs: map[string]any{"matched_requests": 12, "unmatched_requests": 500, "coverage": "complete",
		"job_refs": []string{"J1"}},
	report.ToolCompareActivity: map[string]any{"observed_requests": 512, "expected_requests": 12, "regions_observed": 1,
		"regions_expected": 1, "new_region_refs": []string{}},
	report.ToolGetDeployment:   map[string]any{"releases_in_window": 0, "last_release_age_minutes": 4320, "release_ref": "R1"},
	report.ToolIdentityHistory: map[string]any{"age_days": 183, "status": "active", "scope_changes_in_window": 0},
	report.ToolSummarizeExposure: map[string]any{"distinct_records": 40, "rows_returned": 512, "duplicate_rows": 472,
		"counting_method": "distinct_record_refs"},
	report.ToolCheckAdvisory: map[string]any{"applies": false, "overlap_minutes": 0, "issued_before_window": false},
}

func v6(turn int, need string) *client.Origin {
	return &client.Origin{Turn: turn, Initiator: "model", Need: need, Prompt: investigator.PromptExpertV6}
}

func v5(turn int, need string) *client.Origin {
	return &client.Origin{Turn: turn, Initiator: "model", Need: need, Prompt: investigator.PromptExpertV5}
}

func byRule() *client.Origin {
	return &client.Origin{Initiator: "fallback", Need: "required", Prompt: "expert.v6"}
}

// ledgerRow is an answered row of the first attempt, collected at after
// invAt. A tool with a window used the signal window; the others used the
// grant's window.
func ledgerRow(n int, tool string, o *client.Origin, at time.Duration) client.OperatorEvidence {
	request := windowRequest(sigStart, sigEnd)
	if tool == report.ToolGetDeployment || tool == report.ToolIdentityHistory {
		request = windowRequest(sigStart.Add(-time.Hour), sigEnd.Add(10*time.Minute))
	}
	return client.OperatorEvidence{EvidenceID: fmt.Sprintf("E%d", n), Kind: evidenceKindTool, Tool: tool, Status: "ok",
		Coverage: "complete", CollectedAt: invAt.Add(at), GrantJTI: "jti-1", Origin: o, Request: request,
		Strict: rawJSON(answers[tool]), Operator: rawJSON(map[string]any{})}
}

func with(r client.OperatorEvidence, change func(*client.OperatorEvidence)) client.OperatorEvidence {
	change(&r)
	return r
}

func strictOf(v any) func(*client.OperatorEvidence) {
	return func(r *client.OperatorEvidence) { r.Strict = rawJSON(v) }
}

func statusOf(status string) func(*client.OperatorEvidence) {
	return func(r *client.OperatorEvidence) { r.Status = status }
}

// Each finding is a fixed template with counts. It tells a fact apart
// from no change, missing history, partial coverage, a failed query and an
// answer about another window.
func TestCallFindings(t *testing.T) {
	b := findingBasisOf(surgeRecord(cases.JobPending), []client.OperatorEvidence{signalRow()}, surgeHead())
	jobs := func(matched, unmatched int, coverage string) func(*client.OperatorEvidence) {
		return func(r *client.OperatorEvidence) {
			r.Coverage = coverage
			r.Strict = rawJSON(map[string]any{"matched_requests": matched, "unmatched_requests": unmatched, "coverage": coverage,
				"job_refs": []string{}})
		}
	}
	match := ledgerRow(2, report.ToolMatchJobs, nil, 0)
	for _, tt := range []struct {
		name            string
		row             client.OperatorEvidence
		finding, result string
	}{
		{"jobs partly", match, "Only 12 matched. The scheduler covered the whole minute.", "ok"},
		{"jobs all", with(match, jobs(512, 0, "complete")), "All 512 matched. The scheduler covered the whole minute.", "ok"},
		{"jobs none", with(match, jobs(0, 512, "complete")), "None matched. The scheduler covered the whole minute.", "ok"},
		{"jobs partial coverage", with(match, jobs(12, 500, "partial")),
			"Only 12 matched. The scheduler reported only part of the minute.", "partial"},
		{"jobs no coverage", with(match, jobs(0, 512, "none")), "None matched. The scheduler reported nothing for the minute.", "partial"},
		{"jobs missing", with(match, statusOf("missing")), "No job history is connected.", "missing"},
		{"jobs denied", with(match, statusOf("denied")), "The evidence service refused the query.", "failed"},
		{"jobs timeout", with(match, statusOf("timeout")), "The query timed out.", "failed"},
		{"jobs invalid", with(match, statusOf("invalid")), "The query got no usable answer.", "failed"},
		{"jobs no answer", with(match, statusOf("")), "The query got no usable answer.", "failed"},
		{"jobs other window", with(match, func(r *client.OperatorEvidence) {
			r.Request = windowRequest(sigStart.Add(time.Minute), sigEnd.Add(time.Minute))
		}), "This answer is for another window, not the signal minute.", "other"},
		{"jobs unreadable", with(match, strictOf("not an object")), "The answer could not be read.", "failed"},
		{"activity", ledgerRow(3, report.ToolCompareActivity, nil, 0),
			"The credential usually makes 12 requests a minute.", "ok"},
		{"deployment", ledgerRow(4, report.ToolGetDeployment, nil, 0), "No release from 20:30 to 21:41 UTC.", "ok"},
		{"deployment missing", with(ledgerRow(4, report.ToolGetDeployment, nil, 0), statusOf("missing")),
			"No deployment history available.", "missing"},
		{"identity", ledgerRow(5, report.ToolIdentityHistory, nil, 0), "No scope changes recorded.", "ok"},
		{"identity change", with(ledgerRow(5, report.ToolIdentityHistory, nil, 0),
			strictOf(map[string]any{"age_days": 3, "status": "active", "scope_changes_in_window": 2})),
			"2 scope changes from 20:30 to 21:41 UTC.", "ok"},
		{"identity missing", with(ledgerRow(5, report.ToolIdentityHistory, nil, 0), statusOf("missing")),
			"No credential history available.", "missing"},
		{"exposure", ledgerRow(6, report.ToolSummarizeExposure, nil, 0),
			"40 distinct records in the minute, approved requests included.", "ok"},
		{"exposure unlisted", with(ledgerRow(6, report.ToolSummarizeExposure, nil, 0),
			strictOf(map[string]any{"distinct_records": nil, "rows_returned": 512, "counting_method": "rows_only"})),
			"Some responses did not list their records.", "partial"},
		{"advisory none", ledgerRow(7, report.ToolCheckAdvisory, nil, 0), "No provider notice applies.", "ok"},
		{"advisory applies", with(ledgerRow(7, report.ToolCheckAdvisory, nil, 0), strictOf(map[string]any{"applies": true})),
			"A provider notice applies.", "ok"},
		{"advisory several", with(ledgerRow(7, report.ToolCheckAdvisory, nil, 0), func(r *client.OperatorEvidence) {
			r.Status, r.Strict = "ambiguous", rawJSON(map[string]any{"applies": true})
		}), "Several notices may apply.", "partial"},
		{"access tool", with(ledgerRow(8, report.ToolLinkRequest, nil, 0), strictOf(map[string]any{})), "", "ok"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			finding, result := rowFinding(tt.row, b)
			if finding != tt.finding || result != tt.result {
				t.Errorf("finding = %q, %s; want %q, %s", finding, result, tt.finding, tt.result)
			}
		})
	}
}

// running is the investigation of a running job with the rows after the
// signal.
func running(t *testing.T, rows ...client.OperatorEvidence) *Investigation {
	t.Helper()
	rec := surgeRecord(cases.JobPending, claimed(invAt.Add(time.Second)))
	return investigationOf(rec, CaseView{}, append([]client.OperatorEvidence{signalRow()}, rows...), surgeHead(), spriteNames{})
}

func origins(inv *Investigation) (headings, calls []string) {
	for _, b := range inv.Batches {
		headings = append(headings, b.Heading)
		for _, c := range b.Calls {
			calls = append(calls, c.Tool+":"+c.Origin)
		}
	}
	return headings, calls
}

// Only an optional call that the model chose, of a tool that the prompt
// version leaves to it, counts as a choice. Turns come from the record,
// not from timing.
func TestOnlyAChosenOptionalCallCredits(t *testing.T) {
	const (
		mj, ca, gd, ih = report.ToolMatchJobs, report.ToolCompareActivity, report.ToolGetDeployment, report.ToolIdentityHistory
		se, ck         = report.ToolSummarizeExposure, report.ToolCheckAdvisory
	)
	ms := time.Millisecond
	for _, tt := range []struct {
		name     string
		rows     []client.OperatorEvidence
		chosen   int
		headings string
		calls    string
	}{
		{"v6 optional model call", []client.OperatorEvidence{
			ledgerRow(2, mj, v6(1, "required"), 5*time.Second), ledgerRow(3, ca, v6(1, "required"), 5*time.Second+40*ms),
			ledgerRow(4, gd, v6(2, "optional"), 9*time.Second),
		}, 1, "[First checks Follow-up - 1 chosen by the investigator]",
			"[match_jobs:first compare_activity:first get_deployment:chosen]"},
		{"v5 rows", []client.OperatorEvidence{
			ledgerRow(2, ih, v5(1, "prescribed"), 5*time.Second), ledgerRow(3, ca, v5(1, "prescribed"), 5*time.Second),
			ledgerRow(4, gd, v5(1, "prescribed"), 5*time.Second), ledgerRow(5, mj, v5(2, "required"), 9*time.Second),
			ledgerRow(6, gd, v5(2, "optional"), 9*time.Second),
		}, 0, "[Checks the recipe names Further checks]",
			"[get_identity_history:first compare_activity:first get_deployment:first match_jobs:required get_deployment:further]"},
		{"rows without an origin", []client.OperatorEvidence{
			ledgerRow(2, mj, nil, 5*time.Second), ledgerRow(3, gd, nil, 9*time.Second),
		}, 0, "[Checks Checks]", "[match_jobs:unknown get_deployment:unknown]"},
		{"fast consecutive turns", []client.OperatorEvidence{
			ledgerRow(2, mj, v6(1, "required"), 5*time.Second), ledgerRow(3, ca, v6(1, "required"), 5*time.Second+100*ms),
			ledgerRow(4, se, v6(2, "required"), 5*time.Second+300*ms), ledgerRow(5, ck, v6(2, "required"), 5*time.Second+400*ms),
		}, 0, "[First checks Further checks]",
			"[match_jobs:first compare_activity:first summarize_exposure:required check_advisory:required]"},
		{"slow call after the next turn began", []client.OperatorEvidence{
			ledgerRow(2, mj, v6(1, "required"), 5*time.Second), ledgerRow(3, se, v6(2, "required"), 8*time.Second),
			ledgerRow(4, ca, v6(1, "required"), 9*time.Second),
		}, 0, "[First checks Further checks]", "[match_jobs:first compare_activity:first summarize_exposure:required]"},
		{"retry of a failed call", []client.OperatorEvidence{
			with(ledgerRow(2, mj, v6(1, "required"), 5*time.Second), statusOf("timeout")),
			ledgerRow(3, mj, v6(2, "required"), 9*time.Second),
			with(ledgerRow(4, ih, v6(2, "optional"), 9*time.Second), statusOf("timeout")),
			ledgerRow(5, ih, v6(3, "optional"), 12*time.Second),
		}, 1, "[First checks Follow-up - 1 chosen by the investigator Further checks]",
			"[match_jobs:first match_jobs:required get_identity_history:chosen get_identity_history:further]"},
		{"required calls of a later turn", []client.OperatorEvidence{
			ledgerRow(2, se, v6(3, "required"), 5*time.Second), ledgerRow(3, ck, v6(3, "required"), 5*time.Second),
		}, 0, "[Further checks]", "[summarize_exposure:required check_advisory:required]"},
		{"fallback calls", []client.OperatorEvidence{
			ledgerRow(2, mj, byRule(), 5*time.Second), ledgerRow(3, gd, byRule(), 5*time.Second),
		}, 0, "[Checks by the fixed rule]", "[match_jobs:fallback get_deployment:fallback]"},
		{"bad origin values", []client.OperatorEvidence{
			ledgerRow(2, gd, &client.Origin{Turn: 2, Initiator: "human", Need: "optional", Prompt: "expert.v6"}, 5*time.Second),
			ledgerRow(3, gd, &client.Origin{Turn: 2, Initiator: "model", Need: "Optional", Prompt: "expert.v6"}, 5*time.Second),
			ledgerRow(4, gd, &client.Origin{Turn: 2, Initiator: "model", Need: "optional", Prompt: "expert.v9"}, 5*time.Second),
			ledgerRow(5, gd, &client.Origin{Turn: -1, Initiator: "model", Need: "optional", Prompt: "expert.v6"}, 5*time.Second),
			ledgerRow(6, gd, &client.Origin{Turn: 0, Initiator: "model", Need: "optional", Prompt: "expert.v6"}, 5*time.Second),
			ledgerRow(7, gd, &client.Origin{Turn: 0, Initiator: "fallback", Need: "optional", Prompt: "expert.v6"}, 5*time.Second),
			ledgerRow(8, gd, &client.Origin{Turn: 99, Initiator: "model", Need: "optional", Prompt: "expert.v6"}, 5*time.Second),
		}, 0, "[Checks]", "[" + strings.TrimSpace(strings.Repeat("get_deployment:unknown ", 7)) + "]"},
		{"optional call of a required tool", []client.OperatorEvidence{
			ledgerRow(2, se, v6(2, "optional"), 5*time.Second),
		}, 0, "[Further checks]", "[summarize_exposure:further]"},
		{"a turn with a required call and two choices", []client.OperatorEvidence{
			ledgerRow(2, mj, v6(1, "required"), 5*time.Second), ledgerRow(3, se, v6(2, "required"), 9*time.Second),
			ledgerRow(4, gd, v6(2, "optional"), 9*time.Second), ledgerRow(5, ih, v6(2, "optional"), 9*time.Second),
		}, 2, "[First checks Follow-up - 2 chosen by the investigator]",
			"[match_jobs:first summarize_exposure:required get_deployment:chosen get_identity_history:chosen]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := running(t, tt.rows...)
			headings, calls := origins(inv)
			if inv.Chosen != tt.chosen || fmt.Sprint(headings) != tt.headings || fmt.Sprint(calls) != tt.calls {
				t.Errorf("chosen %d, headings %v, calls %v; want %d, %s, %s", inv.Chosen, headings, calls, tt.chosen, tt.headings,
					tt.calls)
			}
		})
	}
}

// Under the access prompt, link_request is required and opens the job.
// The other tools are the model's choice, so a later turn of them earns
// credit, but a retry and an optional call of the required tool do not.
func TestAccessChoicesCredit(t *testing.T) {
	access := func(turn int, need string) *client.Origin {
		return &client.Origin{Turn: turn, Initiator: "model", Need: need, Prompt: "access.v4"}
	}
	link := func(n int, tool string, o *client.Origin, at time.Duration) client.OperatorEvidence {
		return with(ledgerRow(n, tool, o, at), strictOf(map[string]any{}))
	}
	inv := running(t,
		link(2, report.ToolLinkRequest, access(1, "required"), 5*time.Second),
		link(3, report.ToolJobActivity, access(2, "optional"), 9*time.Second),
		link(4, report.ToolCompareActivity, access(2, "optional"), 9*time.Second),
		link(5, report.ToolOwnershipHistory, access(3, "optional"), 12*time.Second),
		link(6, report.ToolJobActivity, access(3, "optional"), 12*time.Second),
		link(7, report.ToolLinkRequest, access(4, "optional"), 15*time.Second),
	)
	headings, calls := origins(inv)
	if want := "[First checks Follow-up - 2 chosen by the investigator Follow-up - 1 chosen by the investigator Further checks]"; fmt.Sprint(headings) != want {
		t.Errorf("headings = %v, want %s", headings, want)
	}
	if want := "[link_request:first job_activity:chosen compare_activity:chosen ownership_history:chosen job_activity:further " +
		"link_request:further]"; fmt.Sprint(calls) != want {
		t.Errorf("calls = %v, want %s", calls, want)
	}
	if inv.Chosen != 3 || inv.Question != "Can a scheduled job account for this request?" || inv.Findings {
		t.Errorf("chosen %d, question %q, findings %v", inv.Chosen, inv.Question, inv.Findings)
	}
}

// Until the current attempt's first call, nothing says that the
// investigator runs: the runner row says woken and the case badge says
// starting.
func TestDispatchedSaysDispatched(t *testing.T) {
	rec := surgeRecord(cases.JobPending, claimed(invAt.Add(time.Second)))
	p := casePageOf(rec, CaseView{State: string(cases.StateInvestigating)}, []client.OperatorEvidence{signalRow()}, spriteNames{})
	if inv := p.Investigation; inv.State != InvestigationDispatched || inv.RunnerText != "Woken at 21:32:01 UTC" ||
		p.Badge().Label != "Investigator starting" {
		t.Errorf("dispatched: state %s, runner %q, badge %q", inv.State, inv.RunnerText, p.Badge().Label)
	}
	rows := []client.OperatorEvidence{signalRow(), ledgerRow(2, report.ToolMatchJobs, v6(1, "required"), 5*time.Second)}
	p = casePageOf(rec, CaseView{State: string(cases.StateInvestigating)}, rows, spriteNames{})
	if inv := p.Investigation; inv.State != InvestigationRunning || inv.RunnerText != "Working since 21:32:01 UTC" ||
		p.Badge().Label != "Investigating" {
		t.Errorf("running: state %s, runner %q, badge %q", inv.State, inv.RunnerText, p.Badge().Label)
	}
}

// The live view shows the latest attempt, and an earlier attempt's choice
// never counts for the current one. A claim after the latest attempt's
// first call starts an attempt without calls: it is dispatched.
func TestEarlierAttemptsNeverCredit(t *testing.T) {
	first := []client.OperatorEvidence{
		signalRow(),
		ledgerRow(2, report.ToolMatchJobs, v6(1, "required"), 5*time.Second),
		ledgerRow(3, report.ToolGetDeployment, v6(2, "optional"), 8*time.Second),
	}
	ended := cases.AuditEntry{At: invAt.Add(20 * time.Second), Action: cases.AuditJobResult}
	rec := surgeRecord(cases.JobPending, claimed(invAt.Add(time.Second)), ended, claimed(invAt.Add(30*time.Second)))

	inv := investigationOf(rec, CaseView{}, first, surgeHead(), spriteNames{})
	if inv.State != InvestigationDispatched || inv.StatusLabel != "Starting" || inv.Calls != 0 || inv.Chosen != 0 ||
		inv.Awaiting != "" || len(inv.Topics) != 0 {
		t.Errorf("new attempt without calls = %s (%s), %d calls, %d chosen, awaiting %q, topics %v", inv.State, inv.StatusLabel,
			inv.Calls, inv.Chosen, inv.Awaiting, inv.Topics)
	}
	if len(inv.Batches) != 2 || !inv.Batches[0].Earlier || inv.Batches[1].Heading != "Earlier attempt - Further checks" {
		t.Errorf("earlier batches = %+v", inv.Batches)
	}

	second := []client.OperatorEvidence{
		with(ledgerRow(4, report.ToolMatchJobs, v6(1, "required"), 35*time.Second), func(r *client.OperatorEvidence) { r.GrantJTI = "jti-2" }),
	}
	inv = investigationOf(rec, CaseView{}, append(first, second...), surgeHead(), spriteNames{})
	if inv.State != InvestigationRunning || inv.StatusLabel != "Investigating" || inv.Calls != 1 || inv.Chosen != 0 {
		t.Errorf("second attempt = %s (%s), %d calls, %d chosen", inv.State, inv.StatusLabel, inv.Calls, inv.Chosen)
	}
	inv.dropEarlierAttempts()
	if headings, calls := origins(inv); fmt.Sprint(headings) != "[First checks]" || fmt.Sprint(calls) != "[match_jobs:first]" {
		t.Errorf("live attempt = %v %v", headings, calls)
	}
}

// While the job runs without a result, the state row waits for the
// investigator's next step until every required check answered for the
// signal window, and then for its assessment. No timer shows.
func TestWaitStates(t *testing.T) {
	mj := ledgerRow(2, report.ToolMatchJobs, v6(1, "required"), 5*time.Second)
	ca := ledgerRow(3, report.ToolCompareActivity, v6(1, "required"), 5*time.Second)
	se := ledgerRow(4, report.ToolSummarizeExposure, v6(2, "required"), 9*time.Second)
	ck := ledgerRow(5, report.ToolCheckAdvisory, v6(2, "required"), 9*time.Second)
	for _, tt := range []struct {
		name     string
		rows     []client.OperatorEvidence
		awaiting string
		pending  string
	}{
		{"required checks open", []client.OperatorEvidence{mj, ca, se}, awaitingNext,
			"3 checks completed - Waiting for the investigator's next step"},
		{"required checks answered", []client.OperatorEvidence{mj, ca, se, ck}, awaitingAssessment,
			"4 checks completed - Awaiting investigator assessment"},
		{"advisory for another window", []client.OperatorEvidence{mj, ca, se, with(ck, func(r *client.OperatorEvidence) {
			r.Request = windowRequest(sigStart.Add(time.Minute), sigEnd.Add(time.Minute))
		})}, awaitingNext, "4 checks completed - Waiting for the investigator's next step"},
		{"advisory missing", []client.OperatorEvidence{mj, ca, se, with(ck, statusOf("missing"))}, awaitingNext,
			"4 checks completed - Waiting for the investigator's next step"},
		{"advisory failed", []client.OperatorEvidence{mj, ca, se, with(ck, statusOf("timeout"))}, awaitingNext,
			"4 checks completed - Waiting for the investigator's next step"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := running(t, tt.rows...)
			if inv.State != InvestigationRunning || inv.Awaiting != tt.awaiting || inv.Pending != tt.pending {
				t.Errorf("state %s, awaiting %q, pending %q; want %q, %q", inv.State, inv.Awaiting, inv.Pending, tt.awaiting, tt.pending)
			}
		})
	}
	rec := surgeRecord(cases.JobDone, claimed(invAt.Add(time.Second)))
	rec.Jobs[0].Result = &cases.JobResult{}
	if inv := investigationOf(rec, CaseView{}, []client.OperatorEvidence{signalRow(), mj, ca, se, ck}, surgeHead(),
		spriteNames{}); inv.Awaiting != "" || inv.Pending != "" {
		t.Errorf("answered job: awaiting %q, pending %q", inv.Awaiting, inv.Pending)
	}
}

// Topics show once their call finished, from the facts of the current
// attempt only.
func TestInvestigationTopics(t *testing.T) {
	inv := running(t, ledgerRow(2, report.ToolMatchJobs, v6(1, "required"), 5*time.Second))
	if got := fmt.Sprint(inv.Topics); got != "[{topic-backfill Scheduled backfill Only partly explains the surge "+
		"500 requests have no matching receipt. unexplained}]" {
		t.Errorf("topics after match_jobs = %s", got)
	}
	inv = running(t,
		with(ledgerRow(2, report.ToolMatchJobs, v6(1, "required"), 5*time.Second), func(r *client.OperatorEvidence) {
			r.Coverage = "partial"
			r.Strict = rawJSON(map[string]any{"matched_requests": 12, "unmatched_requests": 500, "coverage": "partial"})
		}),
		ledgerRow(3, report.ToolCompareActivity, v6(1, "required"), 5*time.Second),
		with(ledgerRow(4, report.ToolGetDeployment, v6(2, "optional"), 9*time.Second), statusOf("missing")),
		ledgerRow(5, report.ToolIdentityHistory, v6(2, "optional"), 9*time.Second),
	)
	want := []string{
		"Scheduled backfill|Not settled|500 requests have no receipt yet. The scheduler reported only part of the minute.",
		"Usual activity|Above the usual|512 requests against a usual 12.",
		"Recent deployment|Unknown|No deployment history available.",
		"Credential permissions|No change recorded|No scope changes recorded.",
	}
	var got []string
	for _, tp := range inv.Topics {
		got = append(got, tp.Topic+"|"+tp.Verdict+"|"+tp.Text)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("topics =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The head leads with the case's question and the detector's own counts.
func TestInvestigationHead(t *testing.T) {
	rec := surgeRecord(cases.JobPending)
	rec.DetectionCheck = &cases.SchedulerCheck{Stage: cases.StageDetection, CheckedAt: invAt, Status: statusOK, Coverage: "complete",
		Requests: 512, Reads: 512, WithReceipt: 12, Signed: 12}
	inv := investigationOf(rec, CaseView{}, nil, surgeHead(), spriteNames{})
	if inv.Question != "Could a scheduled backfill explain the surge?" || inv.Detector != "The detector found 512 successful requests "+
		"in one minute. 12 matched signed receipts. 500 remain unexplained." || inv.StatusLabel != "Starting" {
		t.Errorf("head = %q, %q, %q", inv.Question, inv.Detector, inv.StatusLabel)
	}
	access := running(t, ledgerRow(2, report.ToolLinkRequest, v6(1, "required"), 5*time.Second))
	if access.Question != "Can a scheduled job account for this request?" || len(access.Topics) != 0 {
		t.Errorf("access head = %q, topics %v", access.Question, access.Topics)
	}
}

// The handoff says the detector's count in a sentence, names a known model
// by its short name, and keeps the first competing explanation and the
// first unknown whole.
func TestInvestigationHandoffSentenceAndModelName(t *testing.T) {
	rec := doneRecord(cases.StateNeedsHuman, cases.JobResult{ResponseModel: "deepseek/deepseek-v4.1-flash-1214"})
	rec.DecisionCheck = &cases.SchedulerCheck{Stage: cases.StageDecision, CheckedAt: invAt, Status: statusOK, Coverage: "complete",
		Requests: 512, Reads: 512, WithReceipt: 12, Signed: 12}
	rep := modelReport()
	long := strings.Repeat("word ", 55) + "end."
	rep.Hypotheses[0].Text, rep.Unknowns = long, []string{long}
	inv := investigationOf(rec, CaseView{Report: rep, Verification: "verified"}, nil, surgeHead(), spriteNames{})
	h := inv.Handoff
	if h.Sentence != "Signed jobs account for 12 of 512 requests. The remaining 500 need investigation." ||
		h.Hypotheses[0].Text != long || h.Unknown != long {
		t.Errorf("handoff = %q, %q, %q", h.Sentence, h.Hypotheses[0].Text, h.Unknown)
	}
	if inv.Model != "deepseek/deepseek-v4.1-flash-1214" || inv.ModelName != "DeepSeek V4.1 Flash" {
		t.Errorf("model %q named %q", inv.Model, inv.ModelName)
	}
	rec.Jobs[0].Result.ResponseModel = "vendor/other-model-1"
	if inv := investigationOf(rec, CaseView{Report: rep, Verification: "verified"}, nil, surgeHead(), spriteNames{}); inv.ModelName != "vendor/other-model-1" {
		t.Errorf("other model named %q", inv.ModelName)
	}
}

// No ref, request argument, operator value or unverified model text
// reaches the investigation's JSON or its HTML.
func TestInvestigationShowsNoRefsArgumentsOrUncheckedText(t *testing.T) {
	marked := func(r client.OperatorEvidence, strict map[string]any) client.OperatorEvidence {
		r.Strict = rawJSON(strict)
		r.Operator = rawJSON(map[string]any{"credential_ref": "OPERATORMARK"})
		var req map[string]any
		json.Unmarshal(r.Request, &req)
		req["args"].(map[string]any)["note"] = "ARGMARK"
		r.Request = rawJSON(req)
		return r
	}
	rows := []client.OperatorEvidence{
		signalRow(),
		marked(ledgerRow(2, report.ToolMatchJobs, v6(1, "required"), 5*time.Second),
			map[string]any{"matched_requests": 12, "unmatched_requests": 500, "coverage": "complete", "job_refs": []string{"REFMARK"}}),
		marked(ledgerRow(3, report.ToolCompareActivity, v6(1, "required"), 5*time.Second),
			map[string]any{"observed_requests": 512, "expected_requests": 12, "new_region_refs": []string{"REGIONMARK"}}),
		marked(ledgerRow(4, report.ToolGetDeployment, v6(2, "optional"), 9*time.Second),
			map[string]any{"releases_in_window": 1, "release_ref": "RELEASEMARK"}),
		marked(ledgerRow(5, report.ToolCheckAdvisory, v6(2, "required"), 9*time.Second),
			map[string]any{"applies": true, "advisory_ref": "ADVISORYMARK"}),
	}
	unchecked := json.RawMessage(`{"assessment":"suspected_misuse","summary":"MODELMARK","unknowns":["MODELMARK"],` +
		`"hypotheses":[{"text":"MODELMARK","status":"open"}]}`)
	for _, tt := range []struct {
		name string
		v    CaseView
	}{
		{"unverified answer", CaseView{Verification: "unverified"}},
		{"rejected answer", CaseView{Verification: "rejected", Report: &report.Report{Assessment: report.AssessmentInsufficientEvidence,
			Source: report.SourceDeterministic, Unknowns: []string{"Who sent the requests."}}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rec := surgeRecord(cases.JobDone, claimed(invAt.Add(time.Second)))
			rec.Jobs[0].Result = &cases.JobResult{Report: unchecked, DisplayedReport: unchecked, ResponseModel: "claude-opus-5-5"}
			inv := investigationOf(rec, tt.v, rows, surgeHead(), spriteNames{})
			body, err := json.Marshal(inv)
			if err != nil {
				t.Fatal(err)
			}
			var page bytes.Buffer
			if err := pageTemplates.ExecuteTemplate(&page, "investigation", inv); err != nil {
				t.Fatal(err)
			}
			for _, out := range []string{string(body), page.String()} {
				for _, mark := range []string{"REFMARK", "REGIONMARK", "RELEASEMARK", "ADVISORYMARK", "ARGMARK", "OPERATORMARK",
					"MODELMARK", "J1", "R1"} {
					if strings.Contains(out, mark) {
						t.Errorf("the investigation shows %s", mark)
					}
				}
			}
			if !strings.Contains(page.String(), `data-finding="true"`) || !strings.Contains(page.String(), `data-origin="chosen"`) ||
				!strings.Contains(page.String(), `id="inv-record"`) {
				t.Errorf("the HTML lacks the call hooks or the record: %s", page.String())
			}
		})
	}
}
