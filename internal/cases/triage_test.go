package cases

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
)

// heldOpts holds the first page of a critical case for two minutes.
var heldOpts = Options{CaseIDStart: 42, Destination: "primary", CaseLinkBase: "https://nightwatch.example/cases/",
	TriageDeadline: 2 * time.Minute}

// The case opens at openedAt, so its page waits until triageEnd.
var (
	openedAt  = minute.Add(70 * time.Second)
	triageEnd = openedAt.Add(2 * time.Minute)
)

const openText = "An integration exceeded its normal read volume. Investigation is running."

func firstPage(t *testing.T, s *Store) Delivery {
	t.Helper()
	pages := casePages(t, s)
	if len(pages) == 0 || pages[0].UpdateNo != 1 {
		t.Fatalf("pages = %+v, want the first page", pages)
	}
	return pages[0]
}

func requireNoClaim(t *testing.T, s *Store, at time.Time, why string) {
	t.Helper()
	if d, ok, err := s.ClaimDelivery(ctx, at, time.Minute); err != nil || ok {
		t.Errorf("%s: claim = %+v, %v, %v; want nothing", why, d, ok, err)
	}
}

func triageAudit(t *testing.T, s *Store) []string {
	t.Helper()
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range rec.Audit {
		if a.Action == AuditPageTriage {
			out = append(out, a.Result)
		}
	}
	return out
}

func accountedCheck(at time.Time) *SchedulerCheck {
	return &SchedulerCheck{Stage: StageDecision, CheckedAt: at, EvidenceID: "E8", Status: "ok", Coverage: "complete",
		Requests: 5, WithReceipt: 5, Signed: 5}
}

// The first page of a critical case waits, and its job runs at once.
func TestTriageHoldKeepsFirstPage(t *testing.T) {
	s := openedCase(t, heldOpts)
	p := firstPage(t, s)
	if p.TriageHold != TriageHeld || !p.TriageUntil.Equal(triageEnd) || p.Status != DeliveryPending || p.Symptom != openText {
		t.Errorf("first page = %+v, want it held until %v", p, triageEnd)
	}
	requireNoClaim(t, s, triageEnd.Add(-time.Millisecond), "before the deadline")
	c := claim(t, s, openedAt)
	if !c.PageHeld() || !c.HeldUntil.Equal(triageEnd) || c.CheckedAtDetection || c.CheckedAtDecision {
		t.Errorf("claim = %+v, want the page held and no scheduler check yet", c)
	}
	if got := triageAudit(t, s); len(got) != 1 || got[0] != "held for triage until "+formatTime(triageEnd) {
		t.Errorf("triage audit = %q", got)
	}
	h, err := s.Health(ctx)
	if err != nil || !h.OldestPendingDeliveryAt.Equal(openedAt) {
		t.Errorf("health = %+v, %v; want the held page pending", h, err)
	}
}

// Without a deadline in the options, the first page goes out at once.
func TestNoTriageDeadlineSendsAtOnce(t *testing.T) {
	s := openedCase(t, demo)
	if p := firstPage(t, s); p.TriageHold != "" || !p.TriageUntil.IsZero() {
		t.Errorf("first page = %+v, want no hold", p)
	}
	if d, ok, err := s.ClaimDelivery(ctx, openedAt, time.Minute); err != nil || !ok || d.UpdateNo != 1 {
		t.Errorf("claim = %+v, %v, %v; want the first page", d, ok, err)
	}
}

// The deadline releases the page with its first text. A result that comes
// later queues the update as before.
func TestTriageDeadlineReleasesPage(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	d, ok, err := s.ClaimDelivery(ctx, triageEnd, time.Minute)
	if err != nil || !ok || d.UpdateNo != 1 || d.Symptom != openText || d.TriageHold != TriageReleased ||
		d.TriageReason != TriageDeadline || !d.TriageDecidedAt.Equal(triageEnd) {
		t.Fatalf("claim at the deadline = %+v, %v, %v; want the first page, released", d, ok, err)
	}
	if got := triageAudit(t, s); len(got) != 2 || !strings.HasPrefix(got[1], "released at the deadline") {
		t.Errorf("triage audit = %q", got)
	}
	if err := s.RecordJobResult(ctx, c, outcome(), triageEnd.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	pages := casePages(t, s)
	if len(pages) != 2 || pages[1].UpdateNo != 2 || pages[1].Symptom != outcome().Symptom || pages[0].Symptom != openText {
		t.Errorf("pages = %+v, want the first text and update 2", pages)
	}
}

// An answer after the deadline still finds the page held when no delivery
// tick ran in between. The deadline wins: the page goes out with its first
// text, and the finding follows as update 2.
func TestInvestigationAfterDeadlineReleasesAtDeadline(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	if err := s.RecordInvestigation(ctx, c, outcome(), triageEnd.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	pages := casePages(t, s)
	if len(pages) != 2 || pages[0].TriageReason != TriageDeadline || pages[0].Symptom != openText || pages[1].UpdateNo != 2 {
		t.Errorf("pages = %+v, want the first page released at the deadline and update 2", pages)
	}
}

// A recorded investigation keeps the page held. The page carries the
// finding from then on, the job waits for the fixed rule, and a later
// claim runs only the rule. The rule's release at the deadline sends the
// one page with the finding, and the case keeps the assessment.
func TestInvestigationKeepsPageHeldWithFinding(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	at := openedAt.Add(20 * time.Second)
	o := outcome()
	if err := s.RecordInvestigation(ctx, c, o, at); err != nil {
		t.Fatal(err)
	}
	pages := casePages(t, s)
	want := "An integration exceeded its normal read volume. " + o.Symptom
	if len(pages) != 1 || pages[0].Symptom != want || pages[0].TriageHold != TriageHeld {
		t.Fatalf("pages = %+v, want one held page with %q", pages, want)
	}
	if n := len([]rune(want)); n > 300 {
		t.Errorf("merged text has %d runes, more than the notifier takes", n)
	}
	requireNoClaim(t, s, at, "while the rule decides")
	if inc, err := s.Incident(ctx, 42); err != nil || inc.State != StateReported || inc.Assessment != "suspected_misuse" {
		t.Errorf("incident = %+v, %v", inc, err)
	}
	if err := s.RecheckRuleJob(ctx, c, RuleWait{Check: accountedCheck(at), DueAt: at.Add(10 * time.Second)}, at); err != nil {
		t.Fatal(err)
	}
	again := claim(t, s, at.Add(10*time.Second))
	if !again.RuleClaim || !again.Answered || !again.PageHeld() {
		t.Fatalf("claim after the answer = %+v, want a rule claim of the answered job", again)
	}
	if err := s.FinishRuleJob(ctx, again, PageDecision{Reason: TriageDeadline}, accountedCheck(triageEnd), StateNeedsHuman,
		triageEnd); err != nil {
		t.Fatal(err)
	}
	d, ok, err := s.ClaimDelivery(ctx, triageEnd, time.Minute)
	if err != nil || !ok || d.UpdateNo != 1 || d.Symptom != want || d.TriageReason != TriageDeadline {
		t.Errorf("claim = %+v, %v, %v; want the first page with the finding, released at the deadline", d, ok, err)
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Incident.State != StateNeedsHuman || rec.Incident.Assessment != "suspected_misuse" || rec.Jobs[0].Status != JobDone ||
		rec.Jobs[0].Attempts != 1 || rec.Jobs[0].Result == nil {
		t.Errorf("record = incident %+v, job %+v; want the assessment kept and the job done after one attempt", rec.Incident, rec.Jobs[0])
	}
	found := false
	for _, a := range rec.Audit {
		found = found || a.Action == AuditRuleDecision &&
			a.Result == "the fixed rule could not account for every case request before the deadline, after the investigator's report"
	}
	if !found {
		t.Errorf("audit = %+v, want the rule's decision after the report", rec.Audit)
	}
}

// The fixed rule's drop after a recorded investigation ends the held page:
// no page and no update go out, and the case records the drop, its
// evidence and the scheduler check, and is resolved. The case keeps the
// investigator's assessment.
func TestRuleDropAfterInvestigation(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	at := openedAt.Add(20 * time.Second)
	o := outcome()
	o.Assessment, o.State = "attributed_to_approved_job", StateReported
	if err := s.RecordInvestigation(ctx, c, o, at); err != nil {
		t.Fatal(err)
	}
	d := PageDecision{Drop: true, Reason: TriageRecheckExplained, Evidence: []string{"E8"}, Version: 2}
	if err := s.FinishRuleJob(ctx, c, d, accountedCheck(at), StateReported, at); err != nil {
		t.Fatal(err)
	}
	pages := casePages(t, s)
	if len(pages) != 1 || pages[0].Status != DeliveryFailed || pages[0].TriageHold != TriageDropped ||
		pages[0].TriageReason != TriageRecheckExplained || pages[0].LastError != DroppedPageError ||
		!slices.Equal(pages[0].TriageEvidence, []string{"E8"}) {
		t.Fatalf("pages = %+v, want the first page dropped and nothing else", pages)
	}
	requireNoClaim(t, s, triageEnd.Add(time.Hour), "after the drop")
	if got := triageAudit(t, s); len(got) != 2 || got[1] != "dropped: "+TriageText(TriageRecheckExplained)+" Evidence: E8." {
		t.Errorf("triage audit = %q", got)
	}
	h, err := s.Health(ctx)
	if err != nil || h.FailedDeliveries != 0 || !h.OldestFailedDeliveryAt.IsZero() || !h.OldestPendingDeliveryAt.IsZero() {
		t.Errorf("health = %+v, %v; want no failed and no pending page", h, err)
	}
	if _, found, err := s.LastPage(ctx); err != nil || found {
		t.Errorf("last page found = %v, %v; want none for a dropped page", found, err)
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if k := rec.DecisionCheck; k == nil || *k != *accountedCheck(at) || !k.Accounted() || k.RuleWouldPage() {
		t.Errorf("scheduler check = %+v, want the accounted check", k)
	}
	if rec.Incident.State != StateResolved || rec.Incident.Assessment != "attributed_to_approved_job" {
		t.Errorf("incident = %s %q", rec.Incident.State, rec.Incident.Assessment)
	}
}

// A failed attempt releases the held page at once with its first text.
// The update follows when the job finishes.
func TestFailedAttemptReleasesHeldPage(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	at := openedAt.Add(5 * time.Second)
	if err := s.ScheduleJobRetry(ctx, c, "status 503", at.Add(time.Minute), at); err != nil {
		t.Fatal(err)
	}
	d, ok, err := s.ClaimDelivery(ctx, at, time.Minute)
	if err != nil || !ok || d.UpdateNo != 1 || d.Symptom != openText || d.TriageReason != TriageJobFailed {
		t.Fatalf("claim = %+v, %v, %v; want the first page released for the failed attempt", d, ok, err)
	}
	again := claim(t, s, at.Add(time.Minute))
	if again.PageHeld() {
		t.Error("the retry claim says the page is still held")
	}
	if err := s.RecordJobResult(ctx, again, outcome(), at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if pages := casePages(t, s); len(pages) != 2 || pages[1].UpdateNo != 2 {
		t.Errorf("pages = %+v, want update 2 after the released page", pages)
	}
}

// The last failed attempt releases a page that is still held with the
// failure text.
func TestFailJobReleasesHeldPage(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	failure := "The investigation could not finish. Human review needed."
	if err := s.FailJob(ctx, c, "status 502", failure, openedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	pages := casePages(t, s)
	if len(pages) != 1 || pages[0].Symptom != "An integration exceeded its normal read volume. "+failure ||
		pages[0].TriageReason != TriageJobFailed {
		t.Errorf("pages = %+v, want one page with the failure text", pages)
	}
}

// A restart keeps the hold. The detector releases a page whose deadline passed
// while it was down at startup, and keeps a page whose deadline is ahead.
func TestTriageHoldSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nightwatch.db")
	s, err := Open(ctx, path, heldOpts)
	if err != nil {
		t.Fatal(err)
	}
	ingestAll(t, s, reads("a", 5, minute, "region-1"), minute)
	if _, err := s.EvaluateWindow(ctx, windowID(t, s, minute), openedAt, fire(detect.ReadSurge)); err != nil {
		t.Fatal(err)
	}
	s.Close()

	reopen := func() *Store {
		t.Helper()
		s, err := Open(ctx, path, heldOpts)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s = reopen()
	if n, err := s.ReleaseDueHolds(ctx, triageEnd.Add(-time.Second)); err != nil || n != 0 {
		t.Errorf("release before the deadline = %d, %v; want 0", n, err)
	}
	requireNoClaim(t, s, triageEnd.Add(-time.Second), "after a restart before the deadline")
	s.Close()

	s = reopen()
	defer s.Close()
	restart := triageEnd.Add(5 * time.Minute)
	if n, err := s.ReleaseDueHolds(ctx, restart); err != nil || n != 1 {
		t.Fatalf("release after downtime = %d, %v; want 1", n, err)
	}
	d, ok, err := s.ClaimDelivery(ctx, restart, time.Minute)
	if err != nil || !ok || d.UpdateNo != 1 || d.TriageReason != TriageDeadline || !d.TriageDecidedAt.Equal(restart) {
		t.Errorf("claim after the restart = %+v, %v, %v; want the released first page", d, ok, err)
	}
}

// The first scheduler check of each stage stays.
func TestSchedulerCheckKeepsTheFirstOfEachStage(t *testing.T) {
	s := openedCase(t, heldOpts)
	first := SchedulerCheck{Stage: StageDetection, CheckedAt: openedAt, EvidenceID: "E2", Status: "ok", Coverage: "complete",
		Requests: 5, WithReceipt: 5, Signed: 2}
	again := first
	again.EvidenceID, again.Signed = "E3", 5
	if err := s.RecordSchedulerCheck(ctx, 42, first, openedAt); err != nil {
		t.Fatal(err)
	}
	if c := claim(t, s, openedAt); !c.CheckedAtDetection || c.CheckedAtDecision {
		t.Errorf("claim = %+v, want only the detection check seen", c)
	}
	if err := s.RecordSchedulerCheck(ctx, 42, again, openedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	decision := *accountedCheck(openedAt.Add(time.Minute))
	if err := s.RecordSchedulerCheck(ctx, 42, decision, openedAt.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if k := rec.DetectionCheck; k == nil || *k != first || k.Accounted() || !k.RuleWouldPage() {
		t.Errorf("detection check = %+v, want the first, which would page", k)
	}
	if k := rec.DecisionCheck; k == nil || *k != decision || !k.Accounted() {
		t.Errorf("decision check = %+v, want the accounted check", k)
	}
	var checks []string
	for _, a := range rec.Audit {
		if a.Action == AuditSchedulerCheck {
			checks = append(checks, a.Result)
		}
	}
	want := "at detection, E2: of 5 case requests, 5 have a response receipt and 2 a signed job receipt, coverage complete; " +
		"a fixed rule would page"
	if len(checks) != 2 || checks[0] != want || !strings.HasSuffix(checks[1], "a fixed rule would not page") {
		t.Errorf("check audit = %q, want %q and the decision", checks, want)
	}
}

// Equal totals never account for a case: every request must have a
// response receipt and a signed job receipt.
func TestSchedulerCheckAccounted(t *testing.T) {
	ok := *accountedCheck(minute)
	for name, tt := range map[string]struct {
		edit func(*SchedulerCheck)
		want bool
	}{
		"every request":       {func(*SchedulerCheck) {}, true},
		"one without receipt": {func(c *SchedulerCheck) { c.WithReceipt = 4 }, false},
		"one unsigned":        {func(c *SchedulerCheck) { c.Signed = 4 }, false},
		"no requests":         {func(c *SchedulerCheck) { c.Requests, c.WithReceipt, c.Signed = 0, 0, 0 }, false},
		"partial coverage":    {func(c *SchedulerCheck) { c.Coverage = "partial" }, false},
		"no answer":           {func(c *SchedulerCheck) { c.Status = CheckNoAnswer }, false},
	} {
		c := ok
		tt.edit(&c)
		if c.Accounted() != tt.want || c.RuleWouldPage() == tt.want {
			t.Errorf("%s: accounted = %v, rule pages = %v; want accounted %v", name, c.Accounted(), c.RuleWouldPage(), tt.want)
		}
	}
}
