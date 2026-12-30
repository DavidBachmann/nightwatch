package detector

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// noJobSourceRows are the attack's rows from an evidence service without a
// scheduler: match_jobs answers that no job source is connected.
func noJobSourceRows() []client.OperatorEvidence {
	rows := demoRows(false)
	i := slices.IndexFunc(rows, func(r client.OperatorEvidence) bool { return r.Tool == report.ToolMatchJobs })
	rows[i] = row(6, report.ToolMatchJobs, "missing", "none", windowRequest(minute, signalEnd), map[string]any{},
		map[string]any{"reason": "No job history is connected."})
	rows[i].ErrorCode = report.CodeJobSourceNotConnected
	rows[i].Gaps = []client.Gap{{Code: report.CodeJobSourceNotConnected, Detail: "No job history is connected."}}
	return rows
}

// noJobSourceReport is the rule-based report of those rows, as the model
// would submit it.
func noJobSourceReport(t *testing.T) map[string]any {
	t.Helper()
	sig := report.Signal{EvidenceID: "E1", IntegrationRef: cred.IntegrationRef, WindowStart: minute, WindowEnd: signalEnd,
		ObservedRequests: spikeReads, ExpectedRequests: 12, RegionsObserved: 3, RegionsExpected: 1}
	f := report.BuildFacts(sig, evidenceItems(noJobSourceRows()))
	if !f.JobSourceMissing {
		t.Fatal("the rows do not mark a missing job source")
	}
	r := report.Deterministic(f)
	r.Source = report.SourceModel
	var m map[string]any
	if err := json.Unmarshal(rawJSON(r), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func noJobSourceHarness(t *testing.T, held func(*testing.T) *harness) *harness {
	t.Helper()
	h := held(t)
	h.evidence.setRows(noJobSourceRows())
	h.evidence.mu.Lock()
	h.evidence.notConnected = true
	h.evidence.mu.Unlock()
	return h
}

// Without a job source, the fixed rule pages at detection: no receipt can
// ever arrive, so the hold has no use. The investigator then runs without
// a held page, and its report updates the case. The release is stored, so
// a later claim never holds the page again.
func TestNoJobSourcePagesAtDetection(t *testing.T) {
	h := noJobSourceHarness(t, func(t *testing.T) *harness { return heldHarness(t, false) })
	var holdAtWake cases.TriageHold
	send := answer(modelAnswer("needs_human", noJobSourceReport(t)))
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		holdAtWake = h.record(42).Deliveries[0].TriageHold
		send(n, job, w, r)
	})
	h.dispatch()
	h.w.deliverDue(ctx)

	if holdAtWake != cases.TriageReleased {
		t.Errorf("hold when the investigator woke = %q, want the page released already", holdAtWake)
	}
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageReason != cases.TriageNoJobSource || !d.TriageDecidedAt.Equal(complete) {
		t.Fatalf("first page = %+v, want it released at detection because no job source is connected", d)
	}
	_, msgs := h.notifier.calls()
	if len(msgs) != 2 || msgs[0].UpdateNo != 1 || msgs[0].Symptom != openSymptom || msgs[1].UpdateNo != 2 {
		t.Errorf("pages = %+v, want the first page at detection and the report as update 2", msgs)
	}
	if calls := h.investigator.received(); len(calls) != 1 || calls[0].job.DeadlineSeconds != 300 {
		t.Errorf("investigator calls = %+v, want one job with the configured deadline, not the hold's", calls)
	}
	if k := rec.DetectionCheck; k == nil || k.Status != cases.CheckNotConnected || k.EvidenceID == "" {
		t.Errorf("detection check = %+v, want the not-connected answer on record", k)
	}
	if k := rec.DecisionCheck; k == nil || k.Status != cases.CheckNotConnected {
		t.Errorf("decision check = %+v, want the not-connected answer", k)
	}
	if rec.Incident.State != cases.StateNeedsHuman || rec.Jobs[0].Status != cases.JobDone {
		t.Errorf("incident %s, job %+v; want the case for a person and the job done", rec.Incident.State, rec.Jobs[0])
	}
	if r := rec.Jobs[0].Result; r == nil || r.Verification != cases.Verified {
		t.Errorf("result = %+v, want the report verified", r)
	}
	audit := strings.Join(actionResults(rec), "\n")
	if !strings.Contains(audit, "no job history is connected, so the fixed rule pages without waiting for the deadline; the investigation follows") {
		t.Errorf("audit lacks the rule's decision at detection:\n%s", audit)
	}

	inv := h.caseInvestigation()
	if inv.Rule == nil || inv.Rule.State != RuleNoJobSource || inv.Rule.Text != "No job history is connected. The detector paged at detection." {
		t.Errorf("rule = %+v, want the no-job-source line", inv.Rule)
	}
	if inv.Page == nil || inv.Page.State != pageAccepted {
		t.Errorf("page = %+v, want it sent", inv.Page)
	}
	if !strings.HasSuffix(inv.Detector, report.ApprovalUnknown) || strings.Contains(inv.Detector, "unexplained") {
		t.Errorf("the detector's count = %q, want approval unknown and no unexplained count", inv.Detector)
	}
	var jobsCall *InvestigationCall
	for _, b := range inv.Batches {
		for i, c := range b.Calls {
			if c.Tool == report.ToolMatchJobs {
				jobsCall = &b.Calls[i]
			}
		}
	}
	if jobsCall == nil || jobsCall.Finding != "No job history is connected." || jobsCall.Result != "missing" || jobsCall.Icon() == "x-circle" {
		t.Errorf("match_jobs row = %+v, want one quiet not-connected row", jobsCall)
	}
	counts := "859 successful reads in one minute. Usually 12."
	if h := inv.Handoff; h == nil || h.Title != noSourceTitle || h.Sentence != counts+" "+report.ApprovalUnknown || len(h.Counts) != 1 {
		t.Errorf("handoff = %+v, want the neutral title, the counts, approval unknown and no receipt count", h)
	}
	page := h.mustOperatorPage("/cases/NW-42")
	if !strings.Contains(page, `id="inv-rule" class="inv-rule" data-rule="no_job_source"`) {
		t.Error(`case page lacks the rule line with data-rule="no_job_source"`)
	}
	// The case header leads with the detector's count and the usual count, and
	// the report's attribution says that approval is unknown.
	for _, want := range []string{
		`<div id="count-requests" class="count tone-plain"><dt>successful reads in one minute</dt><dd class="data">859</dd>`,
		`<div id="count-usual" class="count tone-plain"><dt>usual for one minute</dt><dd class="data">12</dd>`,
		`<div id="count-approval" class="count tone-gap"><dt>approval</dt><dd class="word">unknown</dd>`,
		"The detector&#39;s own count of the case window. " + report.ApprovalUnknown,
		". " + report.ApprovalUnknown + "</p>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("case page lacks %s", want)
		}
	}
	for _, unwanted := range []string{"count-matched", "count-unexplained", "matched approved jobs", "got no answer"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("case page shows %q without a job source", unwanted)
		}
	}
	v, err := h.w.caseView(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	var md strings.Builder
	RenderMarkdown(&md, v)
	if !v.JobSourceMissing || !strings.Contains(md.String(), "Attribution: "+report.ApprovalUnknown+" Written by: model.") ||
		strings.Contains(md.String(), "matched approved jobs") {
		t.Errorf("case file attribution without a job source:\n%s", md.String())
	}

	th, raw := h.threadJSON("NW-42")
	if !strings.Contains(raw, report.ApprovalUnknown) || strings.Contains(raw, "unexplained") {
		t.Errorf("thread = %q, want approval unknown and no unexplained count", threadLines(th))
	}
	excess := strconv.Itoa(spikeReads - 12)
	for _, text := range append([]string{raw, inv.Detector}, actionResults(rec)...) {
		if strings.Contains(text, excess) {
			t.Errorf("text %q claims %s requests above the baseline", text, excess)
		}
	}

	// A later claim finds no held page, so it never holds the page again.
	h.clock.Advance(time.Minute)
	h.dispatch()
	if n := len(h.investigator.received()); n != 1 {
		t.Errorf("investigator calls = %d after the job finished, want 1", n)
	}
}

// In rules-only mode, the fixed rule pages at detection too, and no
// investigator runs.
func TestNoJobSourceRulesOnlyPagesAtDetection(t *testing.T) {
	h := noJobSourceHarness(t, rulesOnlyHarness)
	h.dispatch()
	h.w.deliverDue(ctx)
	h.requirePage(openSymptom)
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageReason != cases.TriageNoJobSource || !d.TriageDecidedAt.Equal(complete) {
		t.Errorf("first page = %+v, want it released at detection", d)
	}
	if rec.Incident.State != cases.StateNeedsHuman || rec.Jobs[0].Status != cases.JobDone {
		t.Errorf("incident %s, job %+v; want the case for a person and the job done", rec.Incident.State, rec.Jobs[0])
	}
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("investigator calls = %d, want none in rules-only mode", n)
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	if r := v.RuleComparison; r == nil || r.AtDetection == nil || r.AtDetection.Outcome != OutcomePage ||
		!strings.Contains(r.AtDetection.Text, "no job history is connected") {
		t.Errorf("rule comparison = %+v, want a page at detection with the reason", r)
	}
	if ph := v.PageHold; ph == nil || ph.Reason != cases.TriageNoJobSource || !strings.HasPrefix(PageHoldText(*ph), "Sent at once") {
		t.Errorf("page hold = %+v, want it sent at once", ph)
	}
}

// When the evidence service gives no answer, the detector cannot know whether a
// job source exists, so the page stays held for the rule.
func TestNoAnswerKeepsTheHold(t *testing.T) {
	h := heldHarness(t, false)
	rows := slices.DeleteFunc(demoRows(false), func(r client.OperatorEvidence) bool { return r.Tool == report.ToolMatchJobs })
	h.evidence.setRows(rows)
	h.investigator.setRespond(answer(modelAnswer("needs_human", attackReport())))
	h.dispatch()
	h.requireNoPageSent("after a check without an answer")
	rec := h.record(42)
	if d := rec.Deliveries[0]; d.TriageHold != cases.TriageHeld {
		t.Errorf("first page = %+v, want it still held", d)
	}
	if k := rec.DetectionCheck; k == nil || k.Status != cases.CheckNoAnswer {
		t.Errorf("detection check = %+v, want no answer", k)
	}
}

// An attempt that found no job source at detection but ended before it
// released the page leaves the page held. The next attempt asks again and
// pages at once.
func TestNoJobSourceAfterACrashPagesAtOnce(t *testing.T) {
	h := noJobSourceHarness(t, func(t *testing.T) *harness { return heldHarness(t, false) })
	h.investigator.setRespond(answer(modelAnswer("needs_human", noJobSourceReport(t))))
	c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	if det := h.w.checkAtDetection(ctx, c); det == nil || det.Status != cases.CheckNotConnected {
		t.Fatalf("check at detection = %+v, want not connected", det)
	}
	if err := h.store.ReleaseJob(ctx, c, "crash", h.clock.Now(), h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if d := h.record(42).Deliveries[0]; d.TriageHold != cases.TriageHeld {
		t.Fatalf("first page = %+v, want it still held after the crash", d)
	}
	h.dispatch()
	if d := h.record(42).Deliveries[0]; d.TriageReason != cases.TriageNoJobSource {
		t.Errorf("first page = %+v, want it released by the next attempt", d)
	}
	if calls := h.investigator.received(); len(calls) != 1 || calls[0].job.DeadlineSeconds != 300 {
		t.Errorf("investigator calls = %+v, want one job without the hold", calls)
	}
}

// Only the exact answer counts as not connected. Anything else is no
// answer, and the hold stays.
func TestNotConnectedAnswerIsStrict(t *testing.T) {
	exact := client.RequestCheckResult{EvidenceID: "E2", Status: "missing", ErrorCode: report.CodeJobSourceNotConnected, Coverage: "none"}
	if !notConnected(exact) {
		t.Fatal("the exact answer is not read as not connected")
	}
	for name, edit := range map[string]func(*client.RequestCheckResult){
		"status ok":     func(r *client.RequestCheckResult) { r.Status = "ok" },
		"other code":    func(r *client.RequestCheckResult) { r.ErrorCode = "evidence_unavailable" },
		"coverage":      func(r *client.RequestCheckResult) { r.Coverage = "complete" },
		"counts":        func(r *client.RequestCheckResult) { r.Data.Requests = 3 },
		"signed counts": func(r *client.RequestCheckResult) { r.Data.Signed = 1 },
	} {
		r := exact
		edit(&r)
		if notConnected(r) {
			t.Errorf("%s: read as not connected", name)
		}
	}
}

// The thread of a case without a job source says that approval is
// unknown, with or without progress messages, and never counts the reads
// above the usual as unexplained.
func TestThreadWithoutJobSource(t *testing.T) {
	rec := misuseRecord(t)
	detected := threadOpened.Add(4 * time.Second)
	rec.Jobs[0].Result = nil
	rec.Deliveries[0].TriageReason, rec.Deliveries[0].TriageDecidedAt = cases.TriageNoJobSource, detected
	rec.DetectionCheck = &cases.SchedulerCheck{Stage: cases.StageDetection, CheckedAt: detected, EvidenceID: "E2",
		Status: cases.CheckNotConnected, Requests: 512, Reads: 512}
	rec.DecisionCheck = &cases.SchedulerCheck{Stage: cases.StageDecision, CheckedAt: detected, EvidenceID: "E3",
		Status: cases.CheckNotConnected, Requests: 512, Reads: 512}
	decision := "NW-44/decision decision 21:31:04 Nightwatch: Volume surge against the baseline. " + report.ApprovalUnknown +
		" I paged at once, because no signed job receipt can arrive. [View investigation NW-44 /cases/NW-44]"
	th := buildThread(rec, cases.Refusals{}, withProgress)
	requireThread(t, th,
		"NW-44/investigating progress 21:31:00 Nightwatch: I'm investigating the Analytics sync key. 512 successful reads in one minute. Usually 12.",
		decision)
	requireThread(t, buildThread(rec, cases.Refusals{}, threadOptions{keyName: "cred_xa"}), decision)
	for _, m := range th.Messages {
		if strings.Contains(m.Text, "500") || strings.Contains(m.Text, "unexplained") {
			t.Errorf("message %q counts reads above the usual", m.Text)
		}
	}
}

func actionResults(rec cases.CaseRecord) []string {
	var out []string
	for _, a := range rec.Audit {
		out = append(out, a.Result)
	}
	return out
}
