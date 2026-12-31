package detector

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

var (
	pdfAt      = time.Date(2026, 12, 31, 3, 46, 0, 0, time.UTC)
	pdfStrings = regexp.MustCompile(`BT ([0-9. ]+) rg /F[0-2] [0-9.]+ Tf [0-9.]+ ([0-9.]+) Td \(((?:[^()\\]|\\.)*)\) Tj`)
	pdfEscapes = regexp.MustCompile(`\\([0-7]{3}|.)`)
)

// pdfText renders the case and returns the text of its pages in order,
// with one space between the pieces.
func pdfText(t *testing.T, v CaseView) string {
	t.Helper()
	file, err := RenderPDF(v, pdfAt)
	if err != nil {
		t.Fatal(err)
	}
	return fileText(file, v.CaseID)
}

// fileText is the text of a PDF file without its footers.
func fileText(file []byte, footer string) string {
	const gray = "0.357 0.392 0.451"
	var (
		b            strings.Builder
		color, place string
	)
	for _, m := range pdfStrings.FindAllSubmatch(file, -1) {
		// The parts of one sentence stand side by side. A label is gray, and
		// its value is not.
		if string(m[2]) != place || color == gray && string(m[1]) != gray {
			b.WriteByte(' ')
		}
		color, place = string(m[1]), string(m[2])
		b.WriteString(pdfEscapes.ReplaceAllStringFunc(string(m[3]), func(e string) string {
			var code rune
			if n, _ := fmt.Sscanf(e, `\%03o`, &code); n == 1 {
				return string(code)
			}
			return e[1:]
		}))
	}
	footers := regexp.MustCompile(regexp.QuoteMeta(footer) + ` ?Page \d+ of \d+ `)
	return footers.ReplaceAllString(strings.Join(strings.Fields(b.String()), " ")+" ", "")
}

// wantPDF checks that text holds the wanted texts in their order, and none
// of the unwanted ones.
func wantPDF(t *testing.T, text string, wanted, unwanted []string) {
	t.Helper()
	at := 0
	for _, w := range wanted {
		i := strings.Index(text[at:], w)
		if i < 0 {
			t.Errorf("the PDF lacks %q, or has it too early:\n%s", w, text)
			return
		}
		at += i + len(w)
	}
	for _, u := range unwanted {
		if strings.Contains(text, u) {
			t.Errorf("the PDF holds %q:\n%s", u, text)
		}
	}
}

func TestPDFOfARuleCase(t *testing.T) {
	h := reportedCase(t, false)
	h.clock.Set(minute.Add(4 * time.Minute))
	h.operatorCall(http.MethodPost, "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, `{"actor": "dana"}`)
	v := h.caseJSON("/v1/incidents/NW-42")
	text := pdfText(t, v)
	wantPDF(t, text, []string{
		"NW-42", "CRITICAL", "Suspected integration credential misuse", "analytics in demo", "Human review, report verified by the detector",
		"What happened", "analytics-sync made 859 requests",
		"What the investigator found", "No approved job accounts for 847 of 859 requests",
		"What to do next", "Review suspension and rotation with the integration owner.", "Impact",
		"What it could not establish", "Who sent the requests.", pdfIntro,
		"What opened the case", "cred-17", "The report in detail", "Suspected misuse", "12 requests matched", "(E6)",
		"Queries and answers", "The detector checked the report against the answers.", "E6: Could approved jobs explain the requests?",
		"Answer: The job system has reported every approved job",
		"Responses and operator actions", "27 Dec 2026, 03:45:00 UTC by dana", "Sent at the triage deadline.",
		"Timeline", "27 Dec 2026, UTC", "Case opened: Integration read surge.", "Reported. The detector verified the report.",
		"Case state: Human review. Assessment: Suspected misuse.", "Alert 1 sent through slack.", "dana: Acknowledged the case.",
		"This version was made on 31 Dec 2026, 03:46:00 UTC. Nightwatch updates this file when the case changes.", "which opens only on the operator's computer.", "acknowledging",
	}, []string{"http", "localhost", marker, "data-team@example.test", "Read this first", "too long",
		"needs_human", "integration_read_surge", "Queued", "attempt 1", "Update 1", "First page"})

	first, _ := RenderPDF(v, pdfAt)
	again, _ := RenderPDF(v, pdfAt)
	if !bytes.Equal(first, again) {
		t.Error("the same case and time gave another file")
	}
	if !bytes.Contains(first, []byte("/Title (NW-42 Suspected integration credential misuse)")) {
		t.Error("the file has no title")
	}
}

func TestPDFOfAResolvedCase(t *testing.T) {
	h := reportedCase(t, true)
	wantPDF(t, pdfText(t, h.caseJSON("/v1/incidents/NW-42")), []string{"Resolved", "What to do next",
		"None. The case is resolved.", "Approved job explains it", "by Detector", "Reason", "Explained by the fixed rule", "Not sent."}, []string{"Acknowledged", "not yet"})
}

// A rejected answer and a missing evidence service show before the report,
// and the report names its own source.
func TestPDFWarnsBeforeTheReport(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", hostileReports()["no_issue_observed on attack facts"])))
	h.dispatch()
	h.evidence.setDown(true)
	v, _ := h.views()
	if v.Verification != string(cases.Rejected) || v.Report == nil || v.EvidenceError == "" {
		t.Fatalf("view = %q, report %v, evidence error %q", v.Verification, v.Report != nil, v.EvidenceError)
	}
	wantPDF(t, pdfText(t, v), []string{"Human review, report rejected by the detector", "What happened", "What the evidence shows",
		"Read this first", "rejected the AI investigator's answer", "the evidence is missing from this file.",
		"No approved job accounts for", "What to do next", "Failed check", "assessment", "The detector rejected the report."}, []string{marker, "Nothing happened", "What the investigator found", "Queries and answers", evidenceUnavailable})
}

// An answer that the detector could not check shows nothing of itself, and
// the next step does not ask the reader to reload a file.
func TestPDFOfAnUncheckedAnswer(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setListDown(true)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	h.evidence.setDown(true)
	v, _ := h.views()
	if v.Notice != answerUnchecked || v.NextStep != uncheckedStep {
		t.Fatalf("view = %q, %q", v.Notice, v.NextStep)
	}
	wantPDF(t, pdfText(t, v), []string{"report not checked by the detector", "Investigation", "Read this first",
		"could not check the AI investigator's answer", pdfNoReport, "the evidence is missing from this file.", "What to do next", pdfUncheckedStep}, []string{"Reload", marker, "847"})
}

func TestPDFOfATriageCase(t *testing.T) {
	h := moderateCase(t)
	h.investigator.setRespond(triageAnswer("escalate", nil))
	h.dispatch()
	wantPDF(t, pdfText(t, h.caseJSON("/v1/incidents/NW-42")), []string{"MODERATE", "What the investigator found",
		"The sync job ran from a new region.", "What to do next", "The triage asks for a closer look.", "Triage", "escalate"}, nil)
}

func TestPDFOfAnAccessCase(t *testing.T) {
	h := accessCase(t)
	v := h.caseJSON("/v1/incidents/NW-42")
	wantPDF(t, pdfText(t, v), []string{"What happened", "Unusual integration activity", "Investigation", "An investigation is about to start.",
		"What to do next"}, []string{"What it could not establish"})

	r := report.AccessReport{Assessment: report.AssessmentLinkedAccess, Summary: "The read belongs to job W1.", Source: report.SourceModel,
		Link:     report.LinkClaim{Requests: 1, Linked: 1, JobRefs: []string{"W1"}, UploadRefs: []string{"U1"}},
		Unknowns: []string{"Why the job read the guest."}}
	v.Report, v.Access, v.Verification, v.Unknowns = accessText(r), accessView(r), string(cases.Verified), r.Unknowns
	wantPDF(t, pdfText(t, v), []string{"The read belongs to job W1.", "Why the job read the guest.",
		"Linked to a job, cause unknown", "linked to job W1, which upload U1 created"}, []string{"matched approved jobs"})
}

func TestPDFOfAWatchCase(t *testing.T) {
	h := newWatchHarness(t, hostileQuestion)
	h.enable()
	h.investigate(attention)
	h.matchNow(3)
	wantPDF(t, pdfText(t, h.caseJSON("/v1/incidents/NW-42")), []string{"The watch W-1 (Guest export) matched 3 requests: " + exportOp + " on fictionalco-api.",
		"Investigation", "An investigation is about to start."}, nil)
	h.toDue()
	h.dispatch()
	wantPDF(t, pdfText(t, h.caseJSON("/v1/incidents/NW-42")), []string{"Watch matched and needs attention",
		"The watch W-1 (Guest export) matched 3 requests: " + exportOp + " on fictionalco-api.",
		"What the investigator found", "The vendor key exported the guest list.",
		"What to do next", "Ask the owner of the caller whether this use is expected.", "What it could not establish", "Who started the export.",
		"What opened the case", "Credential " + vendorKey + " successfully calls", "Matches 3, at ", watchAsked, hostileQuestion, "Needs attention",
		"C1 (" + vendorKey + ") also used the export", "C1 sent every request",
		"Queries that the investigator chose", "The detector computed 2 answers again from its own copy of 17 requests, and all of them agree.",
		"E2: What is new against the earlier periods, by operation?", "Answer: Nothing is marked new", "14 at the same time on 7 of 7 earlier days",
		"E3: What happened in the minute of the first match, by caller?", "C1 (" + vendorKey + "): 3 requests", "Case opened: Watch matched.",
	}, []string{"matched approved jobs", "watch_match", "first 2026", vendorKey + ") (" + vendorKey})
}

func TestPDFOfABaselineSurge(t *testing.T) {
	b := newBaselineHarness(t, recordsRoute)
	for h := range 7 {
		b.steady(hourAt(h), 10)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.send(recordsRoute, vendorCred, 859, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))
	v, _ := b.checked("NW-42")
	wantPDF(t, pdfText(t, v), []string{"Volume surge against the baseline",
		"What happened", "The key " + vendorCred + " made 859 successful requests to GET /v1/records in 5 minutes. It usually makes 60.",
		"An investigation is about to start.", "What to do next", "Resolve the case when you know.", "Ask the credential's owner to reconcile",
		"Counts against the baseline", "20 Dec 2026, 07:10 to 07:15 UTC", "earlier windows, one hour apart",
	}, []string{"snapshot 1", "----", "Next step for the operator", "prior window", "broke its baseline", "facts of the break"})
}

func TestPDFOfASignInCase(t *testing.T) {
	s, _, id := signInContainment(t)
	stubReviewTarget(t, reviewSession)
	s.w.runContainment(ctx)
	path := "/v1/incidents/" + id
	wantPDF(t, pdfText(t, s.caseJSON(path)), []string{"Action to approve", "End one session", reviewSession, "No operator has approved it yet."}, nil)
	if status, body := s.approveTarget(id, reviewSession); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, body)
	}
	s.clock.Advance(time.Second)
	s.w.runContainment(ctx)
	wantPDF(t, pdfText(t, s.caseJSON(path)), []string{"Possible account takeover after a sign-in surge",
		"2,844 of 2,847 sign-in attempts failed in the window", "The sign-ins went to POST /auth/login.",
		"What the investigator found", "Session " + signInSessionRef(signInExport), "What to do next", "The report in detail", "(E5)",
		"What it could not establish", report.SignInLimit,
		"Counts against the baseline", "20 Dec 2026, 01:20 window",
		"Action accepted", "sara approved ending the session", "The application accepted the instruction to end the session",
		"This does not undo what was already read.",
		"Case opened: Unusual sign-in failures.", "Approved the action: end session " + reviewSession + " on nw-demo.",
		"The application accepted the action."}, []string{"matched approved jobs", "Requests 2,847"})
}

// Every step that the store and the view write today has its plain words, or
// is left out on purpose. The steps come from real cases, so a change of a
// shared text fails here.
func TestPDFKnowsEveryStep(t *testing.T) {
	seen := map[string]bool{}
	// check takes the steps of a case as the store has them, and wants the
	// plain words among them.
	check := func(h *harness, id string, want ...string) {
		t.Helper()
		v := h.caseJSON("/v1/incidents/" + id)
		words := map[string]bool{}
		for _, e := range v.Timeline {
			text, known := stepText(v, e)
			if !known {
				t.Errorf("the PDF does not know the step %q", e.Text)
			}
			words[text] = true
		}
		for _, w := range want {
			if !words[w] {
				t.Errorf("no step says %q; steps: %v", w, slices.Sorted(maps.Keys(words)))
			}
		}
		deliveries := map[string]cases.Delivery{}
		rec := h.record(caseNumber(t, id))
		for _, d := range rec.Deliveries {
			deliveries[d.Key()] = d
		}
		for _, a := range rec.Audit {
			if _, ok := auditEntry(a, deliveries); ok {
				seen[a.Action] = true
			}
		}
	}
	unavailable := func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}

	h := reportedCase(t, false, func(c *config.Config) { c.Notifier.Export = config.ExportEmail })
	h.operatorCall(http.MethodPost, "/v1/incidents/NW-42/acknowledgements", "bearer "+operatorToken, `{"actor": "dana"}`)
	h.resolveForExport()
	h.w.deliverDue(ctx)
	check(h, "NW-42", "Case opened: Integration read surge.", "Alert 1 waits, because a late receipt can still explain the requests.",
		"Checked the requests against the scheduler's receipts.", "Reported. The detector verified the report.",
		"Case state: Human review. Assessment: Suspected misuse.", "The fixed rule decided about the first alert.", "Alert 1 no longer waits.",
		"Alert 1 sent through slack.", "Acknowledged the case.", "Resolved the case.")
	check(reportedCase(t, true), "NW-42", "Alert 1 was not sent.", "Case state: Reported. Assessment: Approved job explains it.")

	h = newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setRows(demoRows(false))
	h.investigator.setRespond(answer(modelAnswer("reported", hostileReports()["no_issue_observed on attack facts"])))
	h.dispatch()
	check(h, "NW-42", "Reported. The detector rejected the report.")
	h.evidence.setDown(true)
	check(h, "NW-42", "Reported. The detector rejected the report.")

	h = newHarness(t, alwaysAccept)
	h.openSpike()
	h.evidence.setListDown(true)
	h.investigator.setRespond(answer(modelAnswer("reported", attackReport())))
	h.dispatch()
	check(h, "NW-42", "Reported. The detector could not check the report.")

	// Every wake of the investigator and every send of the alert fails.
	h = newHarness(t, func(_ int, w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	h.openSpike()
	h.investigator.setRespond(unavailable)
	for range 8 {
		h.dispatch()
		h.w.deliverDue(ctx)
		h.clock.Advance(5 * time.Minute)
	}
	check(h, "NW-42", "An attempt of the investigation failed.", "The investigation could not finish.", "Alert 1 failed.")

	// A person resolves the case before its job runs.
	h = newHarness(t, alwaysAccept)
	h.evaluateSpike()
	h.operatorCall(http.MethodPost, "/v1/incidents/NW-42/resolution", "bearer "+operatorToken, `{"reason": "Known export"}`)
	h.w.dispatchDue(ctx)
	h.w.running.Wait()
	check(h, "NW-42", "Resolved the case.")

	w := newWatchHarness(t, whyExport)
	w.enable()
	w.matchNow(1)
	w.feed(runObservations("more", 2, exportOp, vendorKey, w.match.Add(time.Second)))
	w.w.evaluateWatches(ctx)
	clash := runObservations("match", 1, exportOp, vendorKey, w.match)
	clash[0].Status = 206
	w.feed(clash)
	check(w.harness, "NW-42", "Case opened: Watch matched.", "More activity joined the case, or its severity rose.")

	w = newWatchHarness(t, whyExport)
	w.enable()
	w.matchNow(1)
	clash = runObservations("match", 1, exportOp, vendorKey, w.match)
	clash[0].Status = 206
	w.feed(clash)
	w.toDue()
	w.dispatch()
	check(w.harness, "NW-42", "The investigation ended without a report.")

	w = newWatchHarness(t, whyExport)
	for i := range cases.MaxWatchInvestigations + 1 {
		w.feed(runObservations(fmt.Sprintf("run-%d", i), 1, exportOp, vendorKey, w.match.Add(time.Duration(i)*time.Second)))
		w.w.evaluateWatches(ctx)
		if i < cases.MaxWatchInvestigations {
			if _, err := w.store.Resolve(ctx, int64(42+i), "jon", "known", "", w.clock.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	check(w.harness, cases.CaseID(int64(42+cases.MaxWatchInvestigations)),
		"No investigation started: the watch reached its limit of 10 investigations in one UTC day.")

	// A session of a sign-in case: refused by the detector, then accepted.
	s, _, id := signInContainment(t)
	stubReviewTarget(t, reviewSession)
	s.w.runContainment(ctx)
	s.approveTarget(id, reviewSession)
	stubReviewTarget(t, "")
	s.w.executeContainment(ctx)
	check(s.harness, id, "Proposed an action: end session "+reviewSession+" on nw-demo.", "The action failed.")

	for status, want := range map[int]string{200: "Checked the effect of the action: it failed.", 401: "Checked the effect of the action: verified."} {
		s, _, id := signInContainment(t)
		stubReviewTarget(t, reviewSession)
		s.w.runContainment(ctx)
		s.approveTarget(id, reviewSession)
		s.w.runContainment(ctx)
		since := *s.caseJSON("/v1/incidents/" + id).Containment.Effect.Since
		s.load([]observe.Observation{s.completion(reviewOperation, reviewSession, status, since.Add(time.Second))})
		s.clock.Set(since.Add(10 * time.Second))
		check(s.harness, id, "Approved the action: end session "+reviewSession+" on nw-demo.", "The application accepted the action.", want)
	}

	h, _ = containmentHarness(t)
	h.reportCase(*modelReport(), cases.Verified, "")
	h.w.runContainment(ctx)
	h.operatorCall(http.MethodPost, "/v1/incidents/NW-42/containment/cancellation", "bearer "+operatorToken, `{"actor": "sara"}`)
	check(h, "NW-42", "Cancelled the action.")

	for _, action := range []string{cases.AuditIncidentOpened, cases.AuditIncidentUpdated, cases.AuditIncidentState,
		cases.AuditIncidentAcknowledged, cases.AuditIncidentResolved, cases.AuditJobQueued, cases.AuditJobClaimed, cases.AuditJobResult,
		cases.AuditJobCancelled, cases.AuditJobSkipped, cases.AuditReportRejected, cases.AuditPageTriage, cases.AuditSchedulerCheck,
		cases.AuditRuleRecheck, cases.AuditRuleDecision, cases.AuditDeliveryResult, cases.AuditContainmentProposed,
		cases.AuditContainmentApproved, cases.AuditContainmentCancelled, cases.AuditContainmentExecuted, cases.AuditContainmentFailed} {
		if !seen[action] {
			t.Errorf("no case of this test has the step %s", action)
		}
	}
}

// A step that the PDF does not know shows with its shared text.
func TestPDFShowsAnUnknownStep(t *testing.T) {
	v := CaseView{CaseID: "NW-1", Timeline: []TimelineEntry{
		{At: pdfAt, Source: "Detector", Text: "Queued the investigate job."},
		{At: pdfAt, Source: "Detector", Text: "Moved the case to another team: night shift."},
		{At: pdfAt, Source: "Notifier", Text: "Page 1: rerouted."},
		{At: pdfAt, Source: "Investigator", Text: "Job attempt 1 paused."}}}
	wantPDF(t, pdfText(t, v), []string{"Timeline", "Detector: Moved the case to another team: night shift.", "Notifier: Page 1: rerouted.",
		"Investigator: Job attempt 1 paused."}, []string{"Queued"})
}

func TestPDFDatesHaveOneForm(t *testing.T) {
	for in, want := range map[string]string{
		"until 2026-12-07T03:44:10.000Z.":  "until 7 Dec 2026, 03:44:10 UTC.",
		"at 2026-12-27 03:41:00 UTC, then": "at 27 Dec 2026, 03:41:00 UTC, then",
		"2026-12-20 01:20  window":         "20 Dec 2026, 01:20  window",
		"2026-99-20 01:20":                 "2026-99-20 01:20",
		"sync-2026-12-20":                  "sync-2026-12-20",
	} {
		if got := oneDateForm(in); got != want {
			t.Errorf("oneDateForm(%q) = %q, want %q", in, got, want)
		}
	}
}

// Only an alert that failed or waits gets a line, so an accepted one
// changes nothing there.
func TestPDFNamesLateAlertsOnly(t *testing.T) {
	v := CaseView{CaseID: "NW-1", Deliveries: []DeliveryView{{UpdateNo: 1, Kind: "page", Destination: "primary", Status: "accepted"},
		{UpdateNo: 2, Kind: "page", Destination: "primary", Status: "failed", LastError: "SECRET"},
		{UpdateNo: 3, Kind: "page", Destination: "primary", Status: "pending", Holds: []string{HoldApproval}},
		{UpdateNo: 4, Kind: "export", Destination: "email", Status: "failed"}}, DeliveryWarning: &DeliveryWarning{Text: "Send a new test page."}}
	wantPDF(t, pdfText(t, v), []string{"First alert Sent", "Alert 2 to primary failed.", "Alert 3 to primary is held."},
		[]string{"Alert 1", "SECRET", "email", "Send a new test page."})
}

func TestPDFSaysWhyNoInvestigationRuns(t *testing.T) {
	job := func(status cases.JobStatus, attempts int, lastError string) []JobView {
		return []JobView{{Status: string(status), Attempts: attempts, LastError: lastError}}
	}
	for name, tt := range map[string]struct {
		v    CaseView
		want string
	}{
		"watch without a question": {CaseView{Watch: &WatchCaseView{WatchID: "W-1"}}, "A watch starts one only when it has a question"},
		"watch at its limit":       {CaseView{Watch: &WatchCaseView{NoInvestigation: "None. The limit."}}, "The limit. No investigation runs for this case."},
		"baseline, no credential":  {CaseView{Baseline: &BaselineCaseView{NoCredential: true}}, "because the break names no credential"},
		"running":                  {CaseView{Jobs: job(cases.JobPending, 1, "")}, "An investigation is running."},
		"next attempt":             {CaseView{Jobs: job(cases.JobPending, 1, "status 503")}, "An earlier attempt gave no usable answer."},
		"failed":                   {CaseView{Jobs: job(cases.JobFailed, 3, "status 503")}, "could not finish"},
		"cancelled":                {CaseView{Jobs: job(cases.JobCancelled, 0, "")}, "stopped when the case was resolved"},
		"decided by the rule":      {CaseView{Jobs: job(cases.JobDone, 0, "")}, "decided this case by its fixed rule"},
	} {
		tt.v.CaseID = "NW-1"
		text := pdfText(t, tt.v)
		if !strings.Contains(text, tt.want) || strings.Contains(text, "503") {
			t.Errorf("%s: the PDF lacks %q:\n%s", name, tt.want, text)
		}
	}
}

// A view at every limit still gives a file far below the notifier's limit,
// and the file says that it cut texts and lists.
func TestPDFIsBounded(t *testing.T) {
	long := strings.Repeat("(\\é漢 ", 20000)
	const many = 3000
	v := CaseView{CaseID: "NW-42", Title: long, State: "needs_human", Severity: string(detect.Critical), Service: long, Environment: long,
		Notice: long, EvidenceError: long, NextStep: long, Rationale: long, Impact: long, Verification: "rejected", Problems: []string{long},
		Confidence: "high", ConfidenceReasons: []string{long}, DeliveryWarning: &DeliveryWarning{Text: long},
		Acknowledged: &OperatorAction{By: long}, Resolved: &OperatorAction{By: long, Reason: long},
		Report:      &report.Report{Summary: long, Assessment: report.Assessment(long), Source: report.SourceModel},
		SignIn:      &SignInView{Review: &SignInReview{SessionRef: long, AccountRef: long, Operation: long}, Limit: long},
		WatchReport: &WatchReportView{CheckText: long},
		Watch:       &WatchCaseView{WatchID: long, Name: long, Question: long, Operation: long},
		Baseline:    &BaselineCaseView{Text: strings.Repeat("A line. "+long[:500]+"\n\n", many), Period: "1h0m0s"},
		Containment: &ContainmentView{Title: long, ActionText: long, SessionRef: long, StatusText: long, State: ContainmentDone, Note: long}}
	for range many {
		v.Report.Observations = append(v.Report.Observations, report.Observation{Text: long, Evidence: []string{long}})
		v.Report.Hypotheses = append(v.Report.Hypotheses, report.Hypothesis{Text: long, WouldDistinguish: long, Status: report.HypothesisStatus(long)})
		v.WatchReport.Queries = append(v.WatchReport.Queries, WatchQuery{EvidenceID: "E1", Question: long, Finding: long,
			Rows: []WatchRow{{long, long}, {long, long}, {long, long}, {long, long}, {long, long}, {long, long}}})
		v.Unknowns = append(v.Unknowns, fmt.Sprint(len(v.Unknowns), long))
		v.Deliveries = append(v.Deliveries, DeliveryView{Kind: "page", Destination: long, Status: long})
		v.Baseline.Windows = append(v.Baseline.Windows, BaselineWindowView{Partial: true})
		v.Timeline = append(v.Timeline, TimelineEntry{At: pdfAt.Add(time.Duration(len(v.Timeline)) * time.Second), Source: long, Text: long})
	}
	file, err := RenderPDF(v, pdfAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(file) > notify.MaxExportBytes/2 {
		t.Errorf("the file has %d bytes", len(file))
	}
	text := pdfText(t, v)
	wantPDF(t, text, []string{"2,980 more observations not shown here.", "2,981 more unknowns not shown here.", "2,980 more questions not shown here.",
		"Some texts were too long for this file.", "A question mark can stand for a character"}, nil)
}

// The first page alone says what happened, what was found and what to do
// next, also with every warning and with the longest texts that a report
// may have.
func TestPDFFirstPageStandsAlone(t *testing.T) {
	words := func(n int) string { return strings.Repeat("words ", n/6) }
	full := CaseView{CaseID: "NW-42", Title: "Possible account takeover after a sign-in surge", Severity: string(detect.Critical),
		State: "needs_human", Service: "nw-demo", Environment: "production", Verification: string(cases.Rejected),
		Notice: linkChangedNotice, EvidenceError: evidenceUnavailable, DeliveryWarning: &DeliveryWarning{Text: words(500)},
		NextStep: words(report.MaxTextChars) + "NEXTEND", Rationale: words(report.MaxTextChars), Impact: words(report.MaxTextChars),
		Baseline: &BaselineCaseView{Text: words(report.MaxTextChars)},
		Report:   &report.Report{Summary: words(report.MaxSummaryChars) + "SUMMARYEND", Source: report.SourceDeterministic}}
	short := full
	short.Verification, short.Notice, short.EvidenceError, short.DeliveryWarning = string(cases.Verified), "", "", nil
	for name, tt := range map[string]struct {
		v    CaseView
		want []string
	}{
		"every warning": {full, []string{"What happened", "What the evidence shows", "Read this first", "What to do next"}},
		"no warning":    {short, []string{"What happened", "What the evidence shows", "What to do next"}},
	} {
		file, err := RenderPDF(tt.v, pdfAt)
		if err != nil {
			t.Fatal(err)
		}
		first, _, more := strings.Cut(string(file), "endstream")
		if !more {
			t.Fatal("the file has no page")
		}
		at := 0
		for _, w := range tt.want {
			i := strings.Index(first[at:], w)
			if i < 0 {
				t.Errorf("%s: the first page lacks %q", name, w)
				break
			}
			at += i
		}
		// A text that the first page cuts shows in full after it.
		wantPDF(t, pdfText(t, tt.v), []string{"SUMMARYEND", "NEXTEND"}, nil)
	}
}

func TestPDFNeedsACase(t *testing.T) {
	if _, err := RenderPDF(CaseView{}, pdfAt); err == nil {
		t.Error("a view without a case ID gave a file")
	}
}
