package cases

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
)

// The case requests are the distinct refs of the successful reads in every
// window linked to the incident, from the detector's own events.
func TestCaseRequests(t *testing.T) {
	s := openedCase(t, heldOpts)
	ingestAll(t, s, []ingest.Event{
		read("failed", minute.Add(time.Second), "region-1", "failure"),
		read("next", minute.Add(time.Minute), "region-1", "success"),
	}, minute.Add(80*time.Second))
	m, err := s.CaseRequests(ctx, 42)
	want := []string{"req-a-0", "req-a-1", "req-a-2", "req-b-0", "req-b-1"}
	if err != nil || !slices.Equal(m.Refs, want) || m.Reads != 5 || m.Version != 1 || !m.WindowStart.Equal(minute) ||
		!m.WindowEnd.Equal(minute.Add(time.Minute)) {
		t.Errorf("CaseRequests() = %+v, %v; want %v from the first window", m, err, want)
	}
}

// A drop needs the incident version that the check saw. A crawl in the next
// minute joins the case during the hold, so a drop on the older check is
// refused, and the membership then holds the requests of both windows.
func TestDropRefusedWhenCaseChanged(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	next := minute.Add(time.Minute)
	ingestAll(t, s, reads("crawl", 3, next, "region-9"), next)
	if _, err := s.EvaluateWindow(ctx, windowID(t, s, next), next.Add(70*time.Second), fire(detect.ReadSurge)); err != nil {
		t.Fatal(err)
	}
	at := openedAt.Add(time.Second)
	d := PageDecision{Drop: true, Reason: TriageRecheckExplained, Evidence: []string{"E8"}, Version: 1}
	if err := s.FinishRuleJob(ctx, c, d, accountedCheck(at), StateReported, at); !errors.Is(err, ErrCaseChanged) {
		t.Fatalf("FinishRuleJob() with a stale check = %v, want ErrCaseChanged", err)
	}
	if _, _, err := s.SettleAtDetection(ctx, c, d, *accountedCheck(at), at); !errors.Is(err, ErrCaseChanged) {
		t.Fatalf("SettleAtDetection() with a stale check = %v, want ErrCaseChanged", err)
	}
	if p := firstPage(t, s); p.TriageHold != TriageHeld {
		t.Errorf("first page = %+v, want it still held after the refused drop", p)
	}
	m, err := s.CaseRequests(ctx, 42)
	if err != nil || len(m.Refs) != 8 || m.Reads != 8 || m.Version != 2 || !m.WindowEnd.Equal(next.Add(time.Minute)) {
		t.Errorf("membership after the join = %+v, %v; want 8 requests over two windows at version 2", m, err)
	}
}

// A drop resolves the case as explained, so a late event in the same window
// opens a new case that goes through triage again.
func TestDropResolvesCase(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	at := openedAt.Add(time.Second)
	d := PageDecision{Drop: true, Reason: TriageRecheckExplained, Evidence: []string{"E8"}, Version: 1}
	if err := s.FinishRuleJob(ctx, c, d, accountedCheck(at), StateReported, at); err != nil {
		t.Fatal(err)
	}
	inc, err := s.Incident(ctx, 42)
	if err != nil || inc.State != StateResolved || inc.ResolvedBy != "Detector" || inc.Resolution != "Explained by the fixed rule "+
		"before the deadline: every case request has a response receipt and a signed job receipt (evidence E8). No page went out." {
		t.Fatalf("incident = %+v, %v; want it resolved as explained", inc, err)
	}
	ingestAll(t, s, reads("late", 1, minute.Add(50*time.Second), "region-1"), at.Add(time.Second))
	ev, err := s.EvaluateWindow(ctx, windowID(t, s, minute), at.Add(2*time.Second), fire(detect.ReadSurge))
	if err != nil || !ev.Opened || ev.Incident.ID == 42 {
		t.Fatalf("late event = %+v, %v; want a new case, not a silent join", ev, err)
	}
	pages := casePages(t, s)
	if last := pages[len(pages)-1]; last.IncidentID != ev.Incident.ID || last.TriageHold != TriageHeld {
		t.Errorf("pages = %+v, want the new case's page under the triage hold", pages)
	}
}

// A case that an operator resolves during the hold never pages at the
// deadline.
func TestOperatorResolveDropsHeldPage(t *testing.T) {
	s := openedCase(t, heldOpts)
	if _, err := s.Resolve(ctx, 42, "dana", "Known migration", "", openedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	p := firstPage(t, s)
	if p.TriageHold != TriageDropped || p.TriageReason != TriageResolvedByOperator || p.LastError != ResolvedPageError {
		t.Errorf("first page = %+v, want it dropped for the operator's resolution", p)
	}
	requireNoClaim(t, s, triageEnd.Add(time.Hour), "after the operator resolved the case")
}

// A watch case pages at once: its page never enters the triage hold.
func TestWatchPageIsNeverTriageHeld(t *testing.T) {
	s := openStore(t, heldOpts)
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	if p := queueWatchPage(t, s); p.TriageHold != "" || !p.TriageUntil.IsZero() {
		t.Errorf("watch page = %+v, want no triage hold", p)
	}
}

// In rules-only mode, the fixed rule ends the job: an accounted check drops
// the held page and resolves the case, and a check at the deadline releases
// the page with its first text.
func TestFinishRuleJob(t *testing.T) {
	for _, accounted := range []bool{true, false} {
		s := openedCase(t, heldOpts)
		c := claim(t, s, openedAt)
		check := *accountedCheck(openedAt)
		d := PageDecision{Drop: true, Reason: TriageRuleExplained, Evidence: []string{"E2"}, Version: 1}
		state, hold, wantState := StateReported, TriageDropped, StateResolved
		if !accounted {
			check.Signed, d, state, hold, wantState = 3, PageDecision{Reason: TriageDeadline}, StateNeedsHuman, TriageReleased, StateNeedsHuman
		}
		if err := s.FinishRuleJob(ctx, c, d, &check, state, openedAt.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		rec, err := s.CaseRecord(ctx, 42)
		if err != nil {
			t.Fatal(err)
		}
		if len(rec.Deliveries) != 1 || rec.Deliveries[0].TriageHold != hold || rec.Deliveries[0].Symptom != openText ||
			rec.Incident.State != wantState || rec.Jobs[0].Status != JobDone || rec.Jobs[0].Result != nil || rec.DecisionCheck == nil {
			t.Errorf("accounted %v: record = %+v", accounted, rec)
		}
		if accounted && rec.Deliveries[0].TriageReason != TriageRuleExplained {
			t.Errorf("rule drop reason = %q, want %q", rec.Deliveries[0].TriageReason, TriageRuleExplained)
		}
	}
}

// A failed attempt leaves the held page to the fixed rule. The attempt
// counts, the rule's claims do not, and a recheck puts the detector's counts on
// the page. Once the rule releases the page, the job is due again at once
// for the next attempt, which runs without a held page.
func TestFailedAttemptHandsThePageToTheRule(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	at := openedAt.Add(5 * time.Second)
	if err := s.HandJobToRule(ctx, c, "status 503", true, at); err != nil {
		t.Fatal(err)
	}
	counts := "The investigation could not finish. Human review needed."
	if err := s.RecheckRuleJob(ctx, c, RuleWait{Check: accountedCheck(at), Symptom: counts, DueAt: at.Add(10 * time.Second)}, at); err != nil {
		t.Fatal(err)
	}
	if p := firstPage(t, s); p.TriageHold != TriageHeld || p.Symptom != "An integration exceeded its normal read volume. "+counts {
		t.Fatalf("first page = %+v, want it held with the new text", p)
	}
	requireNoClaim(t, s, at.Add(10*time.Second), "while the rule decides")
	rule := claim(t, s, at.Add(10*time.Second))
	if !rule.RuleClaim || rule.Answered {
		t.Fatalf("claim = %+v, want a rule claim without an answer", rule)
	}
	if err := s.FinishRuleJob(ctx, rule, PageDecision{Reason: TriageDeadline}, accountedCheck(triageEnd), StateNeedsHuman,
		triageEnd); err != nil {
		t.Fatal(err)
	}
	d, ok, err := s.ClaimDelivery(ctx, triageEnd, time.Minute)
	if err != nil || !ok || d.TriageReason != TriageDeadline || d.Symptom != "An integration exceeded its normal read volume. "+counts {
		t.Fatalf("claim = %+v, %v, %v; want the page with the detector's counts at the deadline", d, ok, err)
	}
	next := claim(t, s, triageEnd)
	if next.RuleClaim || next.PageHeld() || next.Attempt != 2 {
		t.Fatalf("claim after the rule = %+v, want the second attempt of the investigation without a held page", next)
	}
	if err := s.RecordJobResult(ctx, next, outcome(), triageEnd.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if pages := casePages(t, s); len(pages) != 2 || pages[1].UpdateNo != 2 || pages[1].Symptom != outcome().Symptom {
		t.Errorf("pages = %+v, want the finding as update 2", pages)
	}
}

// At detection in agent mode, the fixed rule drops the page of an accounted
// case and finishes the job. A case about one read releases its page at
// once and keeps the job for the investigation.
func TestSettleAtDetection(t *testing.T) {
	s := openedCase(t, heldOpts)
	c := claim(t, s, openedAt)
	d := PageDecision{Drop: true, Reason: TriageRuleExplained, Evidence: []string{"E8"}, Version: 1}
	left, dropped, err := s.SettleAtDetection(ctx, c, d, *accountedCheck(openedAt), openedAt)
	if err != nil || !left || !dropped {
		t.Fatalf("SettleAtDetection() = %v, %v, %v; want a drop", left, dropped, err)
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Incident.State != StateResolved || rec.Jobs[0].Status != JobDone || rec.DecisionCheck == nil ||
		rec.Deliveries[0].TriageReason != TriageRuleExplained {
		t.Errorf("record = %+v, want the case resolved by the rule", rec)
	}

	s = openedCase(t, heldOpts)
	c = claim(t, s, openedAt)
	left, dropped, err = s.SettleAtDetection(ctx, c, PageDecision{Reason: TriageAccessCase}, *accountedCheck(openedAt), openedAt)
	if err != nil || !left || dropped {
		t.Fatalf("SettleAtDetection() = %v, %v, %v; want a release", left, dropped, err)
	}
	if p := firstPage(t, s); p.TriageHold != TriageReleased || p.TriageReason != TriageAccessCase {
		t.Errorf("first page = %+v, want it released at once", p)
	}
	if err := s.RecordJobResult(ctx, c, outcome(), openedAt.Add(time.Second)); err != nil {
		t.Fatalf("the job must stay pending for the investigation: %v", err)
	}
}

// Fewer distinct refs than reads never account for a case.
func TestSchedulerCheckNeedsEveryRead(t *testing.T) {
	c := *accountedCheck(minute)
	c.Reads = c.Requests + 1
	if c.Accounted() {
		t.Error("a check with fewer distinct refs than reads accounts for the case")
	}
}
