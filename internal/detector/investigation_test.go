package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

var invAt = time.Date(2026, 12, 28, 21, 32, 0, 0, time.UTC)

// invRecord is a case whose one job was created at invAt, with a held page.
func invRecord(status cases.JobStatus, audit ...cases.AuditEntry) cases.CaseRecord {
	page := cases.Delivery{ID: 1, IncidentID: 42, UpdateNo: 1, Kind: cases.KindPage, Destination: "primary",
		Status: cases.DeliveryPending, TriageHold: cases.TriageHeld, TriageUntil: invAt.Add(2 * time.Minute)}
	return cases.CaseRecord{
		Incident:   cases.Incident{ID: 42, State: cases.StateInvestigating},
		Jobs:       []cases.JobRecord{{Job: cases.Job{ID: 1, IncidentID: 42, CreatedAt: invAt}, Status: status}},
		Deliveries: []cases.Delivery{page},
		Audit:      audit,
	}
}

func claimed(at time.Time) cases.AuditEntry {
	return cases.AuditEntry{At: at, Action: cases.AuditJobClaimed, Target: "NW-42"}
}

// toolRow is a ledger row of the first attempt's grant, without an origin.
func toolRow(id int, tool, status string, at time.Time) client.OperatorEvidence {
	return client.OperatorEvidence{EvidenceID: fmt.Sprintf("E%d", id), Kind: evidenceKindTool, Tool: tool, Status: status,
		Coverage: "complete", CollectedAt: at, GrantJTI: "jti-1"}
}

// The labels come from a fixed table keyed by the tool. A call that
// answered without evidence gets a label of its own, and a tool that the
// table does not know never shows its name.
func TestCallLabels(t *testing.T) {
	for _, tt := range []struct{ tool, status, coverage, label, result string }{
		{report.ToolIdentityHistory, "ok", "", "Checked credential history", "ok"},
		{report.ToolGetDeployment, "missing", "", "No deployment history available", "missing"},
		{report.ToolMatchJobs, "ok", "complete", "Matched requests to scheduled jobs", "ok"},
		{report.ToolMatchJobs, "ok", "partial", "Matched requests to scheduled jobs", "partial"},
		{report.ToolCheckAdvisory, "denied", "", "Provider notice: refused", "failed"},
		{report.ToolSummarizeExposure, "timeout", "", "Access ledger: timed out", "failed"},
		{report.ToolCompareActivity, "invalid", "", "Activity: no usable answer", "failed"},
		{"read_secrets", "ok", "", "Ran an evidence query", "ok"},
		{"read_secrets", "missing", "", "An evidence query found no evidence", "missing"},
	} {
		label, result := callLabel(tt.tool, tt.status, tt.coverage)
		if label != tt.label || result != tt.result {
			t.Errorf("callLabel(%s, %s, %s) = %q, %q; want %q, %q", tt.tool, tt.status, tt.coverage, label, result, tt.label, tt.result)
		}
	}
}

// Calls without an origin that reached the evidence service together form
// one batch. The detector's own check and the signal are not calls of the
// investigator.
func TestInvestigationGroupsCallsIntoBatches(t *testing.T) {
	first, second := invAt.Add(5*time.Second), invAt.Add(12*time.Second)
	rows := []client.OperatorEvidence{
		{EvidenceID: "E1", Kind: "signal", CollectedAt: invAt},
		{EvidenceID: "E2", Kind: evidenceKindCheck, Tool: "match_requests", Status: "ok", CollectedAt: invAt},
		toolRow(3, report.ToolIdentityHistory, "ok", first),
		toolRow(4, report.ToolCompareActivity, "ok", first.Add(40*time.Millisecond)),
		toolRow(5, report.ToolGetDeployment, "missing", first.Add(900*time.Millisecond)),
		toolRow(6, report.ToolMatchJobs, "ok", second),
		toolRow(7, report.ToolSummarizeExposure, "ok", second.Add(30*time.Millisecond)),
	}
	inv := investigationOf(invRecord(cases.JobPending, claimed(invAt.Add(time.Second))), CaseView{}, rows, InvestigationHead{},
		spriteNames{})
	if inv.State != InvestigationRunning || inv.Calls != 5 || len(inv.Batches) != 2 {
		t.Fatalf("investigation = %s with %d calls in %d batches", inv.State, inv.Calls, len(inv.Batches))
	}
	b := inv.Batches
	if !b[0].At.Equal(first) || len(b[0].Calls) != 3 || !b[1].At.Equal(second) || len(b[1].Calls) != 2 {
		t.Errorf("batches = %+v", b)
	}
	if c := b[0].Calls[2]; c.Label != "No deployment history available" || c.Result != "missing" || c.EvidenceID != "E5" ||
		c.Finding != "No deployment history available." || c.Origin != originUnknown {
		t.Errorf("missing call = %+v", c)
	}
	if b[0].Heading != "Checks" || b[1].Heading != "Checks" || inv.Chosen != 0 {
		t.Errorf("headings %q and %q, %d chosen", b[0].Heading, b[1].Heading, inv.Chosen)
	}
	if inv.Pending != "5 checks completed - Waiting for the investigator's next step" || inv.Awaiting != awaitingNext {
		t.Errorf("pending = %q, awaiting %q", inv.Pending, inv.Awaiting)
	}
}

// A job runs only after its first evidence call. Before it, the job is
// dispatched, whether queued or claimed. The pending line turns its ring
// only while the investigator works: a queued job shows a still circle,
// and a next attempt the clock.
func TestInvestigationStatesWhileTheJobRuns(t *testing.T) {
	calls := []client.OperatorEvidence{toolRow(2, report.ToolIdentityHistory, "ok", invAt.Add(5*time.Second))}
	for _, tt := range []struct {
		name                string
		rec                 cases.CaseRecord
		rows                []client.OperatorEvidence
		state, runner, icon string
	}{
		{"queued", invRecord(cases.JobPending), nil, InvestigationDispatched, "Queued", "circle"},
		{"claimed", invRecord(cases.JobPending, claimed(invAt.Add(time.Second))), nil, InvestigationDispatched,
			"Woken at 21:32:01 UTC", "working"},
		{"first call", invRecord(cases.JobPending, claimed(invAt.Add(time.Second))), calls, InvestigationRunning,
			"Working since 21:32:01 UTC", "working"},
		{"next attempt", invRecord(cases.JobPending, claimed(invAt.Add(time.Second)),
			cases.AuditEntry{At: invAt.Add(time.Minute), Action: cases.AuditJobResult}), calls, InvestigationWaiting, "Next attempt due",
			"clock"},
		{"failed", invRecord(cases.JobFailed), calls, InvestigationFailed, "Could not finish", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := investigationOf(tt.rec, CaseView{}, tt.rows, InvestigationHead{}, spriteNames{investigator: "nw-investigator"})
			if inv.State != tt.state || inv.RunnerText != tt.runner || inv.Model != "" || inv.Handoff != nil {
				t.Errorf("investigation = %+v, want %s and %q without a model", inv, tt.state, tt.runner)
			}
			if inv.PendingIcon != tt.icon || (inv.Pending == "") != (tt.icon == "") {
				t.Errorf("pending %q with icon %q, want icon %q", inv.Pending, inv.PendingIcon, tt.icon)
			}
			if inv.Runner != "LLM investigator on Fly Sprite" || inv.Sprite != "nw-investigator" {
				t.Errorf("runner = %q on %q", inv.Runner, inv.Sprite)
			}
		})
	}
	if inv := investigationOf(cases.CaseRecord{}, CaseView{}, nil, InvestigationHead{}, spriteNames{}); inv != nil {
		t.Errorf("a case without a job has investigation %+v", inv)
	}
}

// doneRecord is invRecord after the job answered, with the stored answer.
func doneRecord(state cases.State, res cases.JobResult) cases.CaseRecord {
	rec := invRecord(cases.JobDone, claimed(invAt.Add(time.Second)))
	rec.Incident.State = state
	rec.Jobs[0].Result = &res
	d := &rec.Deliveries[0]
	d.TriageHold, d.TriageDecidedAt, d.Status = cases.TriageReleased, invAt.Add(20*time.Second), cases.DeliveryPending
	return rec
}

func modelReport() *report.Report {
	return &report.Report{Assessment: report.AssessmentSuspectedMisuse, Source: report.SourceModel,
		Summary:      "SUMMARYMARK the crawl looks like theft.",
		Observations: []report.Observation{{Text: "OBSERVATIONMARK 500 reads.", Evidence: []string{"E6"}}},
		Hypotheses: []report.Hypothesis{
			{Text: "An approved backfill explains the reads.", Status: report.HypothesisContradicted, Evidence: []string{"E6", "javascript:x"}},
			{Text: strings.Repeat("long ", 60), Status: report.HypothesisOpen, Evidence: []string{"E2"},
				WouldDistinguish: "DISTINGUISHMARK"},
			{Text: "A third.", Status: report.HypothesisSupported},
			{Text: "FOURTHMARK", Status: report.HypothesisSupported},
		},
		Unknowns: []string{"UNKNOWNMARK"},
		RecommendedAction: report.Action{Type: report.ActionReviewSuspension, Rationale: "RATIONALEMARK",
			Impact: "IMPACTMARK"}}
}

// Only a model report that passed the detector's check credits a model, and
// only by a name that passes the detector's own check. A dispatched job, a
// rule-based report and a rejected answer credit none.
func TestInvestigationCreditsTheModelOnlyForAVerifiedModelReport(t *testing.T) {
	deterministic := modelReport()
	deterministic.Source = report.SourceDeterministic
	fallbackTrace := json.RawMessage(`[{"at":"2026-12-28T21:32:10Z","kind":"fallback","name":"deterministic","status":"deadline"}]`)
	for _, tt := range []struct {
		name       string
		res        cases.JobResult
		v          CaseView
		state      string
		model      string
		sourceText string
	}{
		{"verified model report", cases.JobResult{ResponseModel: "claude-opus-5-5"},
			CaseView{Report: modelReport(), Verification: "verified"}, InvestigationReported, "claude-opus-5-5", ""},
		{"untrusted name", cases.JobResult{ResponseModel: "https://evil.example/x"},
			CaseView{Report: modelReport(), Verification: "verified"}, InvestigationReported, "", ""},
		{"fallback report", cases.JobResult{ResponseModel: "claude-opus-5-5", Trace: fallbackTrace},
			CaseView{Report: deterministic, Verification: "verified"}, InvestigationFallback, "",
			"Rule-based report: the model did not answer in time."},
		{"rejected answer", cases.JobResult{ResponseModel: "claude-opus-5-5"},
			CaseView{Report: deterministic, Verification: "rejected"}, InvestigationFallback, "",
			"Rule-based report: the detector rejected the model's answer."},
		{"unchecked answer", cases.JobResult{ResponseModel: "claude-opus-5-5"},
			CaseView{Verification: "unverified"}, InvestigationUnchecked, "",
			"The detector could not check the answer, so this view shows no report."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			inv := investigationOf(doneRecord(cases.StateNeedsHuman, tt.res), tt.v, nil, InvestigationHead{}, spriteNames{})
			if inv.State != tt.state || inv.Model != tt.model || inv.SourceText != tt.sourceText {
				t.Errorf("investigation = %s, model %q, source %q; want %s, %q, %q", inv.State, inv.Model, inv.SourceText,
					tt.state, tt.model, tt.sourceText)
			}
		})
	}
	// Rules-only mode decides without an answer, so no model ran.
	rec := invRecord(cases.JobDone)
	if inv := investigationOf(rec, CaseView{}, nil, InvestigationHead{}, spriteNames{}); inv.State != InvestigationFallback || inv.Model != "" ||
		!strings.HasPrefix(inv.SourceText, "Rules-only mode") {
		t.Errorf("rules-only investigation = %+v", inv)
	}
}

func TestCreditedModel(t *testing.T) {
	for name, want := range map[string]string{
		"claude-opus-5-5":           "claude-opus-5-5",
		"anthropic/claude-opus-5.5": "anthropic/claude-opus-5.5",
		"":                          "",
		"Claude-Opus":               "",
		"<b>claude</b>":             "",
		"https://evil.example":      "",
		"www.evil.example":          "",
		"claude opus":               "",
		strings.Repeat("a", 65):     "",
		strings.Repeat("a", 64):     strings.Repeat("a", 64),
	} {
		if got := creditedModel(name); got != want {
			t.Errorf("creditedModel(%q) = %q, want %q", name, got, want)
		}
	}
}

// afterCheck is invRecord with a claimed job and the detector's check at
// detection, with status. An answered check found 60 of 660 requests
// signed.
func afterCheck(status string) cases.CaseRecord {
	rec := invRecord(cases.JobPending, claimed(invAt.Add(time.Second)))
	rec.DetectionCheck = &cases.SchedulerCheck{Stage: cases.StageDetection, CheckedAt: invAt.Add(2 * time.Second), Status: status,
		Requests: 660, Reads: 660}
	if status == statusOK {
		rec.DetectionCheck.Coverage, rec.DetectionCheck.WithReceipt, rec.DetectionCheck.Signed = "complete", 660, 60
	}
	return rec
}

// While the page is held, the hold carries its deadline for the page's
// countdown. After the hold, it carries the release time instead.
func TestInvestigationHold(t *testing.T) {
	held := investigationHold(afterCheck(statusOK))
	if held.State != "held" || held.Until == nil || !held.Until.Equal(invAt.Add(2*time.Minute)) || held.At != nil ||
		held.Label != "The detector holds the page" || held.Text != "until 21:34:00 UTC" {
		t.Errorf("held = %+v", held)
	}
	released := investigationHold(doneRecord(cases.StateNeedsHuman, cases.JobResult{}))
	if released.State != "released" || released.Until != nil || released.At == nil || released.Text != "at 21:32:20 UTC" {
		t.Errorf("released = %+v", released)
	}
	if none := investigationHold(cases.CaseRecord{}); none.State != "none" {
		t.Errorf("no page = %+v", none)
	}
}

// Before the detector's first scheduler check of a case, no view shows the
// deadline of the held page or a countdown to it, because without a job
// source the page goes out at once. After a check that finds no job
// source, the views show the release at detection. After a check that
// finds a connected job source, or a check without an answer, they show the
// hold with its deadline.
func TestHoldViewsWaitForTheFirstCheck(t *testing.T) {
	deadline := invAt.Add(2 * time.Minute)

	t.Run("before the first check", func(t *testing.T) {
		rec := invRecord(cases.JobPending, claimed(invAt.Add(time.Second)))
		d, ok := firstPage(rec.Deliveries)
		if h := investigationHold(rec); h.State != "checking" || h.Until != nil || h.At != nil ||
			h.Label != "The detector checks for job history" || h.Text != "in progress" || h.Icon() != "working" {
			t.Errorf("hold = %+v, want checking without a deadline", h)
		}
		// The hold row shows the work, so the rule line waits with a
		// hollow circle and does not name the check again.
		if r := investigationRule(rec); r == nil || r.State != RuleChecking || r.Until != nil || r.Icon() != "circle" ||
			r.Text != "The page waits for this check. Without job history, it goes out at once." {
			t.Errorf("rule = %+v, want checking without a deadline", r)
		}
		if s := holdStep(rec, d, ok); s.State != LiveStepActive || s.Until != nil || s.Short != "checking" || s.Text != checkingText ||
			s.Label != "Alert held" {
			t.Errorf("hold step = %+v, want it checking without a deadline", s)
		}
		if s := pageStep(rec, d, ok); s.State != LiveStepPending || s.Short != "held" ||
			s.Text != "Waits until the detector knows whether job history is connected." {
			t.Errorf("page step = %+v, want it held without a deadline", s)
		}
		if p := livePage(rec); p.State != "held" || p.Deadline != nil ||
			p.Text != "Held while the detector checks whether job history is connected." {
			t.Errorf("live page = %+v, want it held without a deadline", p)
		}
		if p := pageHoldView(rec); p == nil || p.State != "held" || p.Outcome != "" ||
			p.Text != "The page waits while the detector checks whether job history is connected." {
			t.Errorf("page hold = %+v, want it held without a deadline in its text", p)
		}
	})

	t.Run("no job source", func(t *testing.T) {
		rec := afterCheck(cases.CheckNotConnected)
		decision := *rec.DetectionCheck
		decision.Stage = cases.StageDecision
		rec.DecisionCheck = &decision
		page := &rec.Deliveries[0]
		page.TriageHold, page.TriageReason, page.TriageDecidedAt = cases.TriageReleased, cases.TriageNoJobSource, invAt.Add(2*time.Second)
		d, ok := firstPage(rec.Deliveries)
		if h := investigationHold(rec); h.State != "released" || h.Until != nil || h.Label != "The detector released the page" ||
			h.Text != "at 21:32:02 UTC" || h.Icon() != "send" {
			t.Errorf("hold = %+v, want it released at the check", h)
		}
		if r := investigationRule(rec); r == nil || r.State != RuleNoJobSource || r.Until != nil ||
			r.Text != "No job history is connected. The detector paged at detection." {
			t.Errorf("rule = %+v, want no_job_source at detection", r)
		}
		if s := holdStep(rec, d, ok); s.State != LiveStepDone || s.Until != nil || s.Short != "released" {
			t.Errorf("hold step = %+v, want it released", s)
		}
		if s := pageStep(rec, d, ok); s.State != LiveStepActive || s.Short != "sending" {
			t.Errorf("page step = %+v, want the page sending", s)
		}
		if p := livePage(rec); p.State != "sending" || p.Deadline != nil {
			t.Errorf("live page = %+v, want it sending", p)
		}
		if p := pageHoldView(rec); p == nil || p.State != "released" || p.Outcome != OutcomePage || p.Reason != cases.TriageNoJobSource {
			t.Errorf("page hold = %+v, want it released because no job source is connected", p)
		}
	})

	for name, status := range map[string]string{"connected job source": statusOK, "check without an answer": cases.CheckNoAnswer} {
		t.Run(name, func(t *testing.T) {
			rec := afterCheck(status)
			d, ok := firstPage(rec.Deliveries)
			if h := investigationHold(rec); h.State != "held" || h.Until == nil || !h.Until.Equal(deadline) ||
				h.Label != "The detector holds the page" || h.Text != "until 21:34:00 UTC" || h.Icon() != "clock" {
				t.Errorf("hold = %+v, want held with the deadline", h)
			}
			if r := investigationRule(rec); r == nil || r.State != RuleHeld || r.Until == nil || !r.Until.Equal(deadline) ||
				r.Text != "The detector holds the page until 21:34:00 UTC, so a late receipt can still explain the requests." {
				t.Errorf("rule = %+v, want held with the deadline", r)
			}
			if s := holdStep(rec, d, ok); s.State != LiveStepActive || s.Until == nil || !s.Until.Equal(deadline) ||
				s.Short != "until 21:34:00" {
				t.Errorf("hold step = %+v, want the deadline", s)
			}
			if s := pageStep(rec, d, ok); s.Text != "Goes out at the deadline, unless a late receipt explains every request." {
				t.Errorf("page step = %+v, want it held until the deadline", s)
			}
			if p := livePage(rec); p.State != "held" || p.Deadline == nil || !p.Deadline.Equal(deadline) {
				t.Errorf("live page = %+v, want it held with the deadline", p)
			}
			if p := pageHoldView(rec); p == nil || p.State != "held" ||
				p.Text != "The page waits so that a late receipt can still explain the requests, until 2026-12-28 21:34:00 UTC at the latest." {
				t.Errorf("page hold = %+v, want the deadline in its text", p)
			}
		})
	}
}

// The handoff shows the checked enums through fixed labels, the detector's own
// counts of the case and the page. It stays after the page goes out, with
// the time the provider accepted it.
func TestInvestigationHandoffAfterThePage(t *testing.T) {
	rec := doneRecord(cases.StateNeedsHuman, cases.JobResult{ResponseModel: "claude-opus-5-5"})
	rec.DecisionCheck = &cases.SchedulerCheck{Stage: cases.StageDecision, CheckedAt: invAt.Add(20 * time.Second), Status: statusOK,
		Coverage: "partial", Requests: 504, Reads: 512, WithReceipt: 12, Signed: 12}
	v := CaseView{Report: modelReport(), Verification: "verified"}
	sprites := spriteNames{investigator: "nw-investigator", notifier: "nw-notifier"}

	inv := investigationOf(rec, v, nil, investigationHead(512, nil, time.Minute), sprites)
	h := inv.Handoff
	if h == nil || h.State != HandoffReady || h.AssessmentLabel != "Suspected misuse" || h.Tone != toneUnexplained ||
		h.ActionLabel != "Review suspending and rotating the credential." || h.Checked != "The detector independently verified the findings." {
		t.Fatalf("handoff = %+v", h)
	}
	if got := fmt.Sprint(h.Counts); got != "[{handoff-requests 512 requests plain} {handoff-matched 12 matched explained} "+
		"{handoff-unexplained 500 unexplained unexplained}]" {
		t.Errorf("counts = %s", got)
	}
	if p := inv.Page; p.State != pageSending || p.Text != "Sending page on Fly Sprite" || p.Sprite != "nw-notifier" {
		t.Errorf("page while sending = %+v", p)
	}
	notes := fmt.Sprint(inv.Notes)
	for _, want := range []string{"The scheduler has not reported the full minute yet",
		"492 requests were checked and matched no signed receipt. 8 requests were never checked by request ID."} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes = %s, want %q", notes, want)
		}
	}

	rec.Deliveries[0].Status = cases.DeliveryAccepted
	rec.Audit = append(rec.Audit, cases.AuditEntry{At: invAt.Add(37 * time.Second), Action: cases.AuditDeliveryResult,
		Target: rec.Deliveries[0].Key(), Result: "accepted by slack"})
	inv = investigationOf(rec, v, nil, InvestigationHead{}, sprites)
	if inv.Handoff.State != HandoffPaged || inv.Page.Text != "Page accepted 21:32:37 UTC" || inv.Page.At == nil ||
		inv.Page.Sprite != "" {
		t.Errorf("after the page: handoff %s, page %+v", inv.Handoff.State, inv.Page)
	}
	rec.Incident.State = cases.StateResolved
	if inv = investigationOf(rec, v, nil, InvestigationHead{}, sprites); inv.Handoff.State != HandoffReport {
		t.Errorf("after the resolution: handoff %s, want report", inv.Handoff.State)
	}
}

// The view shows the verified report's hypotheses, clipped, with their
// statuses and plain evidence IDs. It shows no other text of the report,
// and nothing of a report that the detector rejected.
func TestInvestigationShowsOnlyHypothesesOfACheckedReport(t *testing.T) {
	rec := doneRecord(cases.StateNeedsHuman, cases.JobResult{})
	inv := investigationOf(rec, CaseView{Report: modelReport(), Verification: "verified"}, nil, InvestigationHead{}, spriteNames{})
	body, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	for _, mark := range []string{"SUMMARYMARK", "OBSERVATIONMARK", "RATIONALEMARK", "IMPACTMARK",
		"DISTINGUISHMARK", "FOURTHMARK", "javascript"} {
		if strings.Contains(string(body), mark) {
			t.Errorf("the investigation shows %s: %s", mark, body)
		}
	}
	hs := inv.Handoff.Hypotheses
	if len(hs) != maxHypotheses || hs[0].StatusLabel != "Contradicted" || fmt.Sprint(hs[0].Evidence) != "[E6]" ||
		len([]rune(hs[1].Text)) > maxHypothesisRunes+2 || !strings.HasSuffix(hs[1].Text, "...") || hs[1].Tone != toneGap {
		t.Errorf("hypotheses = %+v", hs)
	}
	if inv.Handoff.Words != "The investigator's words, checked by the detector." || inv.Handoff.Unknown != "UNKNOWNMARK" {
		t.Errorf("words = %q, unknown %q", inv.Handoff.Words, inv.Handoff.Unknown)
	}
}

// The live view and the case page carry the investigation, with the
// Sprite names from the config, and the detector stores the response model of
// the accepted answer after its own check of the name.
func TestLiveViewShowsTheInvestigation(t *testing.T) {
	for _, served := range []string{"claude-opus-5-5", "Claude <b>5</b>"} {
		p := newPagingHarness(t, []string{recordsRoute}, func(c *config.Config) {
			withLive(c)
			c.Investigator.Sprite, c.Notifier.Sprite = "nw-investigator", "nw-notifier"
		})
		p.nineHours()
		p.sync(7, signed)
		p.reads(recordsRoute, vendorCred, 600, hourAt(7), time.Minute, unsigned)
		p.evaluateAt(afterWindow(hourAt(7)))
		v, body := p.liveJSON()
		inv := v.Case.Investigation
		// No scheduler check is on record yet, so the view shows no deadline.
		if inv == nil || inv.State != InvestigationDispatched || inv.Hold.State != "checking" || inv.Hold.Until != nil ||
			inv.Rule == nil || inv.Rule.State != RuleChecking ||
			inv.Head.Observed != 660 || inv.Head.Usual == nil || *inv.Head.Usual != 60 || inv.Head.Text != "successful requests in 5 minutes" ||
			inv.Sprite != "nw-investigator" || !strings.Contains(body, `"investigation":{"state":"dispatched"`) {
			t.Fatalf("investigation before the job = %+v", inv)
		}
		_, _, checking := p.operatorCall(http.MethodGet, "/cases/"+v.Case.CaseID, "basic "+operatorToken, "")
		if !strings.Contains(checking, `id="inv-hold" class="inv-row" data-hold="checking"`) ||
			!strings.Contains(checking, `data-rule="checking"`) || strings.Contains(checking, "data-until=") {
			t.Errorf("served %q: the case page before the job lacks the checking hold, or shows a countdown", served)
		}
		if n := inv.Notes; len(n) == 0 || n[0].Tone != toneHealthy || !strings.HasPrefix(n[0].Text, "Feed: ") {
			t.Errorf("notes = %+v, want the feed first", n)
		}

		p.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
			res := p.ev.investigate(job)
			res.ResponseModel = served
			json.NewEncoder(w).Encode(res)
		})
		p.clock.Advance(3 * time.Second)
		p.dispatch()
		v, _ = p.liveJSON()
		inv = v.Case.Investigation
		want := ""
		if served == "claude-opus-5-5" {
			want = served
		}
		if inv.State != InvestigationReported || inv.Model != want || inv.Calls != 6 || inv.Handoff == nil ||
			inv.Handoff.State != HandoffWaiting || inv.Rule == nil || inv.Rule.State != RuleHeld || inv.Page.State != pageHeld {
			t.Errorf("served %q: investigation after the report = %+v, page %+v", served, inv, inv.Page)
		}
		// The case page and live.json agree on the waiting handoff and the rule.
		_, _, held := p.operatorCall(http.MethodGet, "/cases/"+v.Case.CaseID, "basic "+operatorToken, "")
		_, _, heldJSON := p.operatorCall(http.MethodGet, "/live.json", "basic "+operatorToken, "")
		for _, want := range []string{`data-handoff="waiting"`, `data-rule="held"`} {
			if !strings.Contains(held, want) {
				t.Errorf("served %q: the case page lacks %s", served, want)
			}
		}
		for _, want := range []string{`"handoff":{"state":"waiting"`, `"rule":{"state":"held","text":"The detector holds the page until 07:18:00 UTC`} {
			if !strings.Contains(heldJSON, want) {
				t.Errorf("served %q: live.json lacks %s", served, want)
			}
		}

		// The fixed rule releases the page at the deadline.
		p.clock.Set(afterWindow(hourAt(7)).Add(2 * time.Minute))
		p.dispatch()
		v, _ = p.liveJSON()
		if inv = v.Case.Investigation; inv.Handoff == nil || inv.Handoff.State != HandoffReady || inv.Page.Sprite != "nw-notifier" ||
			inv.Rule == nil || inv.Rule.State != RuleReleased {
			t.Errorf("served %q: investigation at the deadline = %+v, page %+v", served, inv, inv.Page)
		}
		rec, err := p.store.CaseRecord(ctx, 42)
		if err != nil {
			t.Fatal(err)
		}
		if got := rec.Jobs[0].Result.ResponseModel; got != want {
			t.Errorf("served %q: stored response model %q, want %q", served, got, want)
		}

		p.w.deliverDue(ctx)
		status, _, page := p.operatorCall(http.MethodGet, "/cases/"+v.Case.CaseID, "basic "+operatorToken, "")
		if status != http.StatusOK || !strings.Contains(page, `data-handoff="paged"`) || !strings.Contains(page, `id="handoff-page"`) ||
			strings.Contains(page, "Claude &lt;b&gt;") || strings.Contains(page, "Claude <b>") {
			t.Errorf("case page = %d, want the paged handoff and no untrusted name", status)
		}
		if want != "" && !strings.Contains(page, `data-model="claude-opus-5-5"`) {
			t.Error("the case page does not credit the model")
		}
		_, _, cl := p.operatorCall(http.MethodGet, "/cases/"+v.Case.CaseID+"/live.json", "basic "+operatorToken, "")
		if !strings.Contains(cl, `"investigation":{"state":"reported"`) {
			t.Errorf("case live JSON lacks the investigation: %s", cl)
		}
	}
	_, _, script := newHarness(t, alwaysAccept, withLive).operatorCall(http.MethodGet, "/live.js", "basic "+operatorToken, "")
	if !strings.Contains(script, "var nwInvestigation") || !strings.Contains(script, `fetch("/live.json"`) {
		t.Error("the live script lacks the investigation region")
	}
}
