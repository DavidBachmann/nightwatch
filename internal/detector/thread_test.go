package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// threadOpened is when the misuse case of these tests opens.
var threadOpened = time.Date(2026, 12, 28, 21, 31, 0, 0, time.UTC)

// modelMarker stands for free text that a model wrote. It must never reach
// a thread.
const modelMarker = "MODEL-PROSE-7f3a"

// misuseRecord is a baseline case of 512 reads in one minute against a
// usual 12: the page waits under the triage hold while the detector checks the
// scheduler at detection, and the checked report then releases it with
// suspected misuse.
func misuseRecord(t *testing.T) cases.CaseRecord {
	t.Helper()
	inc := cases.Incident{ID: 44, Severity: detect.Critical, State: cases.StateNeedsHuman, OpenedAt: threadOpened,
		Fingerprint: cases.Fingerprint{Signal: detect.BaselineVolumeSurge, BaselineFeed: "api", Operation: "GET /v1/records",
			Key: detect.CredentialKey{CredentialRef: "cred_xa"}}}
	rep := report.Report{Assessment: report.AssessmentSuspectedMisuse, Summary: modelMarker, Source: report.SourceModel,
		Observations: []report.Observation{{Text: modelMarker, Evidence: []string{"E4"}}},
		Unknowns:     []string{modelMarker},
		RecommendedAction: report.Action{Type: report.ActionPreserveAndEscalate, Rationale: modelMarker, Impact: modelMarker,
			Evidence: []string{"E4"}}}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	decided := threadOpened.Add(70 * time.Second)
	page := cases.Delivery{InstallationID: "i1", IncidentID: 44, UpdateNo: 1, Kind: cases.KindPage, Destination: "primary",
		Status: cases.DeliveryAccepted, TriageHold: cases.TriageReleased, TriageReason: cases.TriageNotExplained,
		TriageUntil: threadOpened.Add(2 * time.Minute), TriageDecidedAt: decided}
	return cases.CaseRecord{
		Incident: inc,
		Jobs: []cases.JobRecord{{
			Job:    cases.Job{ID: 1, IncidentID: 44, Step: cases.StepInvestigate, CreatedAt: threadOpened},
			Status: cases.JobDone,
			Signal: &cases.JobSignal{Signal: detect.BaselineVolumeSurge, Key: inc.Fingerprint.Key, WindowStart: threadOpened.Add(-2 * time.Minute),
				Window: time.Minute, Operation: "GET /v1/records", Reads: 512, ExpectedRequests: 12},
			Result: &cases.JobResult{Attempt: 1, Status: investigator.StatusReported, Report: raw, DisplayedReport: raw,
				Verification: cases.Verified, ReceivedAt: decided},
		}},
		Deliveries: []cases.Delivery{page},
		DetectionCheck: &cases.SchedulerCheck{Stage: cases.StageDetection, CheckedAt: threadOpened.Add(4 * time.Second), Status: statusOK,
			Coverage: "complete", Requests: 512, Reads: 512, WithReceipt: 512, Signed: 12},
		DecisionCheck: &cases.SchedulerCheck{Stage: cases.StageDecision, CheckedAt: decided, Status: statusOK,
			Coverage: "complete", Requests: 512, Reads: 512, WithReceipt: 512, Signed: 12},
	}
}

var withProgress = threadOptions{progress: true, keyName: "Analytics sync"}

func threadLines(th Thread) []string {
	out := make([]string, len(th.Messages))
	for i, m := range th.Messages {
		link := ""
		if m.Link != nil {
			link = " [" + m.Link.Text + " " + m.Link.Path + "]"
		}
		out[i] = fmt.Sprintf("%s %s %s %s: %s%s", m.ID, m.Kind, m.At.Format("15:04:05"), m.Author, m.Text, link)
	}
	return out
}

func requireThread(t *testing.T, th Thread, want ...string) {
	t.Helper()
	got := threadLines(th)
	if !reflect.DeepEqual(got, want) && !(len(got) == 0 && len(want) == 0) {
		t.Errorf("thread =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The whole rhythm of a misuse case: two progress messages in the thread
// while the page waits, the paging decision with its link, and one
// follow-up for the key's refused requests after the page.
func TestThreadFollowsAMisuseCase(t *testing.T) {
	rec := misuseRecord(t)
	refused := cases.Refusals{Requests: 2, First: threadOpened.Add(140 * time.Second)}
	requireThread(t, buildThread(rec, refused, withProgress),
		"NW-44/investigating progress 21:31:00 Nightwatch: I'm investigating the Analytics sync key. 512 successful reads in one minute. Usually 12.",
		"NW-44/receipts progress 21:31:04 Nightwatch: Signed job receipts account for 12 reads. 500 remain unexplained.",
		"NW-44/decision decision 21:32:10 Nightwatch: Suspected integration credential misuse. I recommend preserving the evidence "+
			"and escalating to the integration owner. [View investigation NW-44 /cases/NW-44]",
		"NW-44/refused follow_up 21:33:20 Nightwatch: 2 requests using that key have been refused since 21:33:20 UTC.")

	// By default the thread starts with the paging decision.
	requireThread(t, buildThread(rec, refused, threadOptions{keyName: "cred_xa"}),
		"NW-44/decision decision 21:32:10 Nightwatch: Suspected integration credential misuse. I recommend preserving the evidence "+
			"and escalating to the integration owner. [View investigation NW-44 /cases/NW-44]",
		"NW-44/refused follow_up 21:33:20 Nightwatch: 2 requests using that key have been refused since 21:33:20 UTC.")
}

// While the page waits under the triage hold, only progress messages
// exist, and only when the setting asks for them.
func TestThreadStaysQuietWhileThePageIsHeld(t *testing.T) {
	rec := misuseRecord(t)
	rec.Deliveries[0].Status, rec.Deliveries[0].TriageHold, rec.Deliveries[0].TriageReason = cases.DeliveryPending, cases.TriageHeld, ""
	rec.Deliveries[0].TriageDecidedAt = time.Time{}
	rec.Jobs[0].Result, rec.DecisionCheck = nil, nil
	requireThread(t, buildThread(rec, cases.Refusals{}, threadOptions{keyName: "cred_xa"}))
	requireThread(t, buildThread(rec, cases.Refusals{}, withProgress),
		"NW-44/investigating progress 21:31:00 Nightwatch: I'm investigating the Analytics sync key. 512 successful reads in one minute. Usually 12.",
		"NW-44/receipts progress 21:31:04 Nightwatch: Signed job receipts account for 12 reads. 500 remain unexplained.")
}

// With partial scheduler coverage, the reads without a receipt are not
// called unexplained: the scheduler has not reported the whole window.
func TestThreadSaysWhenTheSchedulerHasNotReported(t *testing.T) {
	rec := misuseRecord(t)
	rec.DetectionCheck.Coverage = "partial"
	th := buildThread(rec, cases.Refusals{}, withProgress)
	if got := th.Messages[1].Text; got != "Signed job receipts account for 12 reads. The scheduler hasn't reported the full minute yet." {
		t.Errorf("receipts = %q", got)
	}
	rec.DetectionCheck.Signed = 0
	th = buildThread(rec, cases.Refusals{}, withProgress)
	if got := th.Messages[1].Text; got != "Signed job receipts account for none of the 512 reads. The scheduler hasn't reported the full minute yet." {
		t.Errorf("receipts without any signed one = %q", got)
	}
}

// An approved backfill lets the team sleep: the receipts explain every
// request, so the dropped page leaves no decision in the channel.
func TestThreadOfAnApprovedBackfillHasNoDecision(t *testing.T) {
	rec := misuseRecord(t)
	rec.Incident.State = cases.StateResolved
	p := &rec.Deliveries[0]
	p.Status, p.TriageHold, p.TriageReason = cases.DeliveryFailed, cases.TriageDropped, cases.TriageExplained
	for _, c := range []*cases.SchedulerCheck{rec.DetectionCheck, rec.DecisionCheck} {
		c.Signed = 512
	}
	refused := cases.Refusals{Requests: 3, First: threadOpened.Add(3 * time.Minute)}
	requireThread(t, buildThread(rec, refused, threadOptions{keyName: "cred_xa"}))
	requireThread(t, buildThread(rec, refused, withProgress),
		"NW-44/investigating progress 21:31:00 Nightwatch: I'm investigating the Analytics sync key. 512 successful reads in one minute. Usually 12.",
		"NW-44/receipts progress 21:31:04 Nightwatch: Signed job receipts account for all 512 reads.",
		"NW-44/no-page progress 21:32:10 Nightwatch: Approved, signed work accounts for every request, so I did not page anyone.")
}

// When the receipt result arrives with the recommendation, the decision
// holds both, and no separate receipts message comes before it.
func TestThreadJoinsReceiptsThatArriveWithTheDecision(t *testing.T) {
	rec := misuseRecord(t)
	rec.DetectionCheck = nil
	requireThread(t, buildThread(rec, cases.Refusals{}, withProgress),
		"NW-44/investigating progress 21:31:00 Nightwatch: I'm investigating the Analytics sync key. 512 successful reads in one minute. Usually 12.",
		"NW-44/decision decision 21:32:10 Nightwatch: Suspected integration credential misuse. I recommend preserving the evidence "+
			"and escalating to the integration owner. Signed job receipts account for 12 reads. 500 remain unexplained. "+
			"[View investigation NW-44 /cases/NW-44]")

	// A detection check at the same instant as the decision arrives with it.
	rec = misuseRecord(t)
	rec.DetectionCheck.CheckedAt = rec.Deliveries[0].TriageDecidedAt
	th := buildThread(rec, cases.Refusals{}, withProgress)
	if len(th.Messages) != 2 || !strings.HasSuffix(th.Messages[1].Text, "500 remain unexplained.") {
		t.Errorf("thread = %q, want the receipts in the decision", threadLines(th))
	}
}

// Later refusals update the one follow-up: its ID, time and place stay,
// and only its count grows.
func TestThreadFollowUpCountUpdates(t *testing.T) {
	rec := misuseRecord(t)
	first := threadOpened.Add(140 * time.Second)
	before := buildThread(rec, cases.Refusals{Requests: 1, First: first}, withProgress)
	after := buildThread(rec, cases.Refusals{Requests: 5, First: first}, withProgress)
	if len(before.Messages) != 4 || len(after.Messages) != 4 {
		t.Fatalf("threads = %q and %q, want four messages each", threadLines(before), threadLines(after))
	}
	b, a := before.Messages[3], after.Messages[3]
	if b.ID != "NW-44/refused" || a.ID != b.ID || !a.At.Equal(b.At) || a.Kind != ThreadFollowUp ||
		b.Text != "1 request using that key has been refused since 21:33:20 UTC." ||
		a.Text != "5 requests using that key have been refused since 21:33:20 UTC." {
		t.Errorf("follow-up before = %+v, after = %+v", b, a)
	}
	if !reflect.DeepEqual(before.Messages[:3], after.Messages[:3]) {
		t.Errorf("the other messages changed: %q, %q", threadLines(before), threadLines(after))
	}
}

// A thread is a function of the stored case: the same record gives the
// same messages, IDs and order. Messages at the same instant keep a fixed
// order, as in a run where every step happens at one clock time.
func TestThreadIsStable(t *testing.T) {
	rec := misuseRecord(t)
	refused := cases.Refusals{Requests: 2, First: threadOpened.Add(time.Minute)}
	if a, b := buildThread(rec, refused, withProgress), buildThread(rec, refused, withProgress); !reflect.DeepEqual(a, b) {
		t.Errorf("two builds differ:\n%q\n%q", threadLines(a), threadLines(b))
	}
	same := rec.Jobs[0].CreatedAt
	rec.DetectionCheck.CheckedAt = same.Add(-time.Second)
	rec.Deliveries[0].TriageDecidedAt, rec.Jobs[0].Result.ReceivedAt = same, same
	th := buildThread(rec, cases.Refusals{Requests: 1, First: same}, withProgress)
	var ids []string
	for _, m := range th.Messages {
		ids = append(ids, m.ID)
	}
	if want := []string{"NW-44/receipts", "NW-44/investigating", "NW-44/decision", "NW-44/refused"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("ids = %q, want %q", ids, want)
	}
}

// No free model text reaches a thread. The model's assessment and action
// appear only through fixed labels, and an answer that reached the detector
// after the decision does not change the decision.
func TestThreadHoldsNoModelText(t *testing.T) {
	rec := misuseRecord(t)
	body, err := json.Marshal(buildThread(rec, cases.Refusals{Requests: 1, First: threadOpened.Add(time.Hour)}, withProgress))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), modelMarker) {
		t.Errorf("thread holds model text: %s", body)
	}
	// The deadline released the page before the answer came.
	rec.Deliveries[0].TriageReason = cases.TriageDeadline
	rec.Jobs[0].Result.ReceivedAt = rec.Deliveries[0].TriageDecidedAt.Add(time.Second)
	th := buildThread(rec, cases.Refusals{}, threadOptions{keyName: "cred_xa"})
	if len(th.Messages) != 1 || th.Messages[0].Text != "Volume surge against the baseline. "+cases.TriageText(cases.TriageDeadline) {
		t.Errorf("thread = %q, want the decision without the later answer", threadLines(th))
	}
	// An answer that the detector could not check shows nothing of it.
	rec.Deliveries[0].TriageReason = cases.TriageUnverified
	rec.Jobs[0].Result.ReceivedAt, rec.Jobs[0].Result.Verification = rec.Deliveries[0].TriageDecidedAt, cases.Unverified
	th = buildThread(rec, cases.Refusals{}, threadOptions{keyName: "cred_xa"})
	if len(th.Messages) != 1 || th.Messages[0].Text != "Volume surge against the baseline. The detector could not check the investigator's answer." {
		t.Errorf("thread = %q, want the decision without the unchecked answer", threadLines(th))
	}
}

// threadPatternText is the fixed text of a response pattern in which the
// usual reads went on beside the burst.
const threadPatternText = "12 reads of 20 records continued, 2 of them during the new reads. 500 reads of 1 record arrived in 10 seconds."

// A checked response pattern that arrives after the paging decision adds
// one follow-up from its fixed text. It comes after the decision, and every
// earlier message stays as it was.
func TestThreadAddsTheCheckedPattern(t *testing.T) {
	rec := misuseRecord(t)
	detected := threadOpened.Add(4 * time.Second)
	rec.Deliveries[0].TriageReason, rec.Deliveries[0].TriageDecidedAt = cases.TriageNoJobSource, detected
	rec.DetectionCheck = &cases.SchedulerCheck{Stage: cases.StageDetection, CheckedAt: detected, EvidenceID: "E2",
		Status: cases.CheckNotConnected, Requests: 512, Reads: 512}
	rec.DecisionCheck = nil
	rec.Jobs[0].Result.ReceivedAt = threadOpened.Add(30 * time.Second)
	pattern := &InvestigationPattern{IntervalSeconds: 60, Text: threadPatternText, Verified: true}

	before := buildThread(rec, cases.Refusals{}, withProgress)
	opts := withProgress
	opts.pattern = pattern
	after := buildThread(rec, cases.Refusals{}, opts)
	requireThread(t, after, append(threadLines(before),
		"NW-44/pattern follow_up 21:31:30 Nightwatch: I compared the responses with the minute before. "+threadPatternText)...)
	if len(before.Messages) != 2 || !reflect.DeepEqual(after.Messages[:2], before.Messages) {
		t.Errorf("the earlier messages changed: %q, then %q", threadLines(before), threadLines(after))
	}

	// A later refusal joins after the pattern, and the pattern stays.
	refused := cases.Refusals{Requests: 1, First: threadOpened.Add(time.Minute)}
	ids := []string{}
	for _, m := range buildThread(rec, refused, opts).Messages {
		ids = append(ids, slotOf(m.ID))
	}
	if want := []string{"investigating", "decision", "pattern", "refused"}; !reflect.DeepEqual(ids, want) {
		t.Errorf("slots = %q, want %q", ids, want)
	}

	// A pattern that the detector's check did not pass, or no pattern, adds
	// nothing.
	pattern.Verified = false
	requireThread(t, buildThread(rec, cases.Refusals{}, opts), threadLines(before)...)

	// An answer that the detector held when it decided gives no follow-up: the
	// pattern did not arrive after the decision.
	pattern.Verified = true
	rec.Jobs[0].Result.ReceivedAt = detected.Add(-time.Second)
	th := buildThread(rec, cases.Refusals{}, opts)
	for _, m := range th.Messages {
		if slotOf(m.ID) == "pattern" {
			t.Errorf("thread = %q, want no pattern message for an answer before the decision", threadLines(th))
		}
	}
}

// Through the whole path: the page goes out at detection, the
// investigator's checked report rests on a compare_response_shape result,
// and the thread ends with the pattern. No message counts the reads above
// the usual as unexplained.
func TestThreadOfAPatternWithoutJobSource(t *testing.T) {
	h := noJobSourceHarness(t, func(t *testing.T) *harness { return heldHarness(t, false) })
	shape := row(20, report.ToolCompareResponseShape, "ok", "complete", windowRequest(minute, signalEnd), continuing,
		map[string]any{"credential_ref": cred.CredentialRef, "scope": "credential"})
	rows := append(noJobSourceRows(), shape)
	h.evidence.setRows(rows)
	sig := report.Signal{EvidenceID: "E1", IntegrationRef: cred.IntegrationRef, WindowStart: minute, WindowEnd: signalEnd,
		ObservedRequests: spikeReads, ExpectedRequests: 12, RegionsObserved: 3, RegionsExpected: 1}
	rep := report.Deterministic(report.BuildFacts(sig, evidenceItems(rows)))
	rep.Source = report.SourceModel
	var m map[string]any
	if err := json.Unmarshal(rawJSON(rep), &m); err != nil {
		t.Fatal(err)
	}
	h.investigator.setRespond(answer(modelAnswer("needs_human", m)))
	h.dispatch()
	h.w.deliverDue(ctx)

	if r := h.record(42).Jobs[0].Result; r == nil || r.Verification != cases.Verified {
		t.Fatalf("result = %+v, want the report verified", r)
	}
	th, raw := h.threadJSON("NW-42")
	n := len(th.Messages)
	if n < 2 || th.Messages[n-2].Kind != ThreadDecision || th.Messages[n-1].ID != "NW-42/pattern" ||
		th.Messages[n-1].Kind != ThreadFollowUp || th.Messages[n-1].Text != "I compared the responses with the minute before. "+threadPatternText {
		t.Errorf("thread = %q, want the decision and then the pattern", threadLines(th))
	}
	if strings.Contains(raw, "unexplained") {
		t.Errorf("thread = %s, want no unexplained count", raw)
	}
}

// threadJSON reads the thread of a case through the operator API.
func (h *harness) threadJSON(caseID string) (Thread, string) {
	h.t.Helper()
	status, header, body := h.operatorCall(http.MethodGet, "/v1/incidents/"+caseID+"/thread", "bearer "+operatorToken, "")
	if status != http.StatusOK || !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
		h.t.Fatalf("GET thread of %s = %d %s %s", caseID, status, header.Get("Content-Type"), body)
	}
	var th Thread
	if err := json.Unmarshal([]byte(body), &th); err != nil {
		h.t.Fatal(err)
	}
	return th, body
}

// The thread route takes the operator token as a bearer token, like the
// other incident routes, and answers GET only. A case without messages
// returns an empty list.
func TestThreadRouteNeedsTheOperatorToken(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.evaluateSpike()
	for _, auth := range []string{"", "bearer wrong-token", "basic " + operatorToken} {
		if status, _, _ := h.operatorCall(http.MethodGet, "/v1/incidents/NW-42/thread", auth, ""); status != http.StatusUnauthorized {
			t.Errorf("GET thread with %q = %d, want 401", auth, status)
		}
	}
	if status, header, _ := h.operatorCall(http.MethodPost, "/v1/incidents/NW-42/thread", "bearer "+operatorToken, ""); status !=
		http.StatusMethodNotAllowed || header.Get("Allow") != http.MethodGet {
		t.Errorf("POST thread = %d, Allow %q; want 405", status, header.Get("Allow"))
	}
	for _, id := range []string{"NW-99", "NW-0", "42"} {
		if status, _, _ := h.operatorCall(http.MethodGet, "/v1/incidents/"+id+"/thread", "bearer "+operatorToken, ""); status != http.StatusNotFound {
			t.Errorf("GET thread of %s = %d, want 404", id, status)
		}
	}
	// The spike's page waits under the triage hold.
	th, body := h.threadJSON("NW-42")
	if th.CaseID != "NW-42" || len(th.Messages) != 0 || !strings.Contains(body, `"messages":[]`) {
		t.Errorf("thread of a held case = %s, want an empty list", body)
	}
}

// refusedLine is one completion of the demo API that got status.
func refusedLine(cred, id string, at time.Time, status int) string {
	return fmt.Sprintf(`{"time":%q,"msg":"request.completed","method":"GET","route":%q,"status":%d,"request_id":%q,"credential":%q}`,
		at.Format(time.RFC3339Nano), recordsRoute, status, id, cred)
}

// The misuse rhythm through the whole path: the baseline opens the crawl's
// case, the detector checks the scheduler at detection, the investigator
// answers 40 seconds later, the page goes out at the triage deadline with
// the decision, and the key's 401s after the page update one follow-up.
func TestThreadOfABaselineCrawl(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, func(c *config.Config) {
		withLive(c)
		c.Notifier.ThreadProgress = true
	})
	p.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		p.clock.Set(p.clock.Now().Add(40 * time.Second))
		json.NewEncoder(w).Encode(p.ev.investigate(job))
	})
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, unsigned)
	opened := afterWindow(hourAt(7))
	p.decideAt(opened)
	rec := p.caseAt(hourAt(7))
	p.requirePaged(rec, cases.TriageDeadline)
	caseID := rec.Incident.CaseID()
	decided := opened.Add(time.Duration(p.cfg.Notifier.TriageDeadline))

	progress := []string{
		caseID + "/investigating progress " + opened.Format("15:04:05") +
			" Nightwatch: I'm investigating the Report sync key. 919 successful reads in 5 minutes. Usually 60.",
		caseID + "/receipts progress " + opened.Format("15:04:05") +
			" Nightwatch: Signed job receipts account for 60 reads. 859 remain unexplained.",
	}
	decision := caseID + "/decision decision " + decided.Format("15:04:05") + " Nightwatch: Suspected integration credential misuse. " +
		"I recommend " + recommendations[report.ActionReviewSuspension] + ". [View investigation " + caseID + " /cases/" + caseID + "]"
	th, _ := p.threadJSON(caseID)
	requireThread(t, th, append(progress, decision)...)

	// Only the key's 401s after the page count: not one before it, not
	// another status and not another key.
	p.sendLine(refusedLine(vendorCred, "r-before", decided.Add(-time.Second), 401))
	p.sendLine(refusedLine(vendorCred, "r-1", decided.Add(2*time.Minute), 401))
	p.sendLine(refusedLine(vendorCred, "r-forbidden", decided.Add(2*time.Minute), 403))
	p.sendLine(refusedLine("cred_other", "r-other", decided.Add(2*time.Minute), 401))
	p.sendLine(refusedLine(vendorCred, "r-2", decided.Add(3*time.Minute), 401))
	first := decided.Add(2 * time.Minute).Format("15:04:05")
	th, body := p.threadJSON(caseID)
	requireThread(t, th, append(progress, decision,
		caseID+"/refused follow_up "+first+" Nightwatch: 2 requests using that key have been refused since "+first+" UTC.")...)
	if _, again := p.threadJSON(caseID); again != body {
		t.Errorf("a second read differs:\n%s\n%s", body, again)
	}

	p.sendLine(refusedLine(vendorCred, "r-3", decided.Add(5*time.Minute), 401))
	th, _ = p.threadJSON(caseID)
	requireThread(t, th, append(progress, decision,
		caseID+"/refused follow_up "+first+" Nightwatch: 3 requests using that key have been refused since "+first+" UTC.")...)
}

// A signed backfill through the whole path: the receipts explain every
// member, the page is dropped, and the thread holds no decision.
func TestThreadOfABaselineBackfill(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, func(c *config.Config) { c.Notifier.ThreadProgress = true })
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, signed)
	p.decideAt(afterWindow(hourAt(7)))
	rec := p.caseAt(hourAt(7))
	requireExplained(t, rec)
	p.sendLine(refusedLine(vendorCred, "r-1", afterWindow(hourAt(7)).Add(time.Minute), 401))

	th, _ := p.threadJSON(rec.Incident.CaseID())
	at := afterWindow(hourAt(7)).Format("15:04:05")
	caseID := rec.Incident.CaseID()
	requireThread(t, th,
		caseID+"/investigating progress "+at+" Nightwatch: I'm investigating the cred_vendor key. 919 successful reads in 5 minutes. Usually 60.",
		caseID+"/receipts progress "+at+" Nightwatch: Signed job receipts account for all 919 reads.",
		caseID+"/no-page progress "+at+" Nightwatch: Approved, signed work accounts for every request, so I did not page anyone.")
}
