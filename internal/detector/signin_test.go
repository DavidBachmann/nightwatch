package detector

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// These tests load the requests of an app with a sign-in route straight
// into the store, and let the baseline loop compare each one-minute window
// with the same minute in the seven 10-minute periods before it, as the
// live install does.

const (
	signInRoute     = "/auth/login"
	signInOp        = "POST " + signInRoute
	accountRoute    = "/v1/account"
	customersExport = "/v1/customers/export"
	revokedCred     = "cred_revoked"
)

// ordinaryFailures are the failed sign-ins of each ordinary minute, in
// turn. Seven values against a 10-minute period give the prior windows of
// a minute different counts, with a median of 1.
var ordinaryFailures = []int{1, 0, 1, 2, 1, 1, 0}

type signInHarness struct {
	*baselineHarness
	requests, sessions int
}

// newSignInHarness pairs the app with its sign-in, session and records
// routes, with one-minute windows 10 minutes apart and the live view on the
// steady key.
func newSignInHarness(t *testing.T) *signInHarness {
	t.Helper()
	return newSignInHarnessWith(t, nil)
}

// newSignInHarnessWith is newSignInHarness with a last change to the
// config.
func newSignInHarnessWith(t *testing.T, adjust func(*config.Config)) *signInHarness {
	t.Helper()
	b := newBaselineHarnessWith(t, []string{recordsRoute, signInRoute, accountRoute, customersExport}, func(c *config.Config) {
		c.Baseline = config.FeedBaseline{Window: config.Duration(time.Minute), Period: config.Duration(10 * time.Minute),
			Allowance: config.Duration(time.Minute), SurgeFactor: 10, SurgeFloor: 500}
		c.Feeds[0].SignIn = config.FeedSignIn{Operation: signInOp, SessionPrefix: "sess-"}
		withLive(c)
		if adjust != nil {
			adjust(c)
		}
	})
	return &signInHarness{baselineHarness: b}
}

// atMinute is the start of the window m minutes after baselineBase.
func atMinute(m int) time.Time { return baselineBase.Add(time.Duration(m) * time.Minute) }

// completion is one request of the app.
func (s *signInHarness) completion(op, cred string, status int, at time.Time) observe.Observation {
	s.requests++
	outcome, _ := observe.OutcomeOf(status)
	return observe.Observation{Source: demoApp, Service: demoApp, Environment: "production", Time: at,
		RequestID: fmt.Sprintf("si-%d", s.requests), Operation: op, Status: status, Outcome: outcome, CredentialRef: cred}
}

// sessionReads are n reads after a successful sign-in at at, with a new
// session ref.
func (s *signInHarness) sessionReads(at time.Time, n int) []observe.Observation {
	s.sessions++
	ref := fmt.Sprintf("sess-%016x", s.sessions)
	routes := []string{accountRoute, customersExport}
	var out []observe.Observation
	for j := range n {
		out = append(out, s.completion("GET "+routes[j%len(routes)], ref, 200, at.Add(time.Duration(j+1)*time.Second)))
	}
	return out
}

// keyReads are the steady key's 12 reads in the minute from at.
func (s *signInHarness) keyReads(at time.Time) []observe.Observation {
	var out []observe.Observation
	for i := range 12 {
		out = append(out, s.completion("GET "+recordsRoute, vendorCred, 200, at.Add(time.Duration(i)*5*time.Second)))
	}
	return out
}

// refused are n requests of the revoked key on the records route in the
// minute from at, each refused with 401.
func (s *signInHarness) refused(at time.Time, n int) []observe.Observation {
	var out []observe.Observation
	for i := range n {
		out = append(out, s.completion("GET "+recordsRoute, revokedCred, 401, at.Add(time.Duration(i)*time.Minute/time.Duration(n))))
	}
	return out
}

// ordinary loads the app's usual traffic for the minutes from atMinute(from)
// on: 14 sign-in attempts a minute, of which ordinaryFailures fail, one or
// two session reads after each successful sign-in, and the steady key's
// reads.
func (s *signInHarness) ordinary(from, minutes int) {
	s.t.Helper()
	var obs []observe.Observation
	for m := from; m < from+minutes; m++ {
		start := atMinute(m)
		failures := ordinaryFailures[m%len(ordinaryFailures)]
		for i := range 14 {
			at := start.Add(time.Duration(i) * 4 * time.Second)
			if i < failures {
				obs = append(obs, s.completion(signInOp, "", 401, at))
				continue
			}
			obs = append(obs, s.completion(signInOp, "", 200, at))
			obs = append(obs, s.sessionReads(at, 1+i%2)...)
		}
		obs = append(obs, s.keyReads(start)...)
	}
	s.load(obs)
}

// burst loads failed and succeeded sign-in attempts spread over span from
// at, with two session reads after each successful one.
func (s *signInHarness) burst(at time.Time, span time.Duration, failed, succeeded int) {
	s.t.Helper()
	var obs []observe.Observation
	for i := range failed {
		obs = append(obs, s.completion(signInOp, "", 401, at.Add(time.Duration(i)*span/time.Duration(failed))))
	}
	for i := range succeeded {
		t := at.Add(time.Duration(i+1) * span / time.Duration(succeeded+1))
		obs = append(obs, s.completion(signInOp, "", 200, t))
		obs = append(obs, s.sessionReads(t, 2)...)
	}
	s.load(obs)
}

func (s *signInHarness) load(obs []observe.Observation) {
	s.t.Helper()
	if _, err := s.store.RecordObservations(ctx, demoApp, obs, time.Now()); err != nil {
		s.t.Fatal(err)
	}
}

// evaluateThrough evaluates every window that is due at at. One tick
// evaluates at most maxBaselineWindowsPerTick windows.
func (s *signInHarness) evaluateThrough(at time.Time) {
	s.t.Helper()
	for range 4 {
		s.evaluateAt(at)
	}
	if got := s.coverageJSON().Feeds[0].Baseline; got.NextWindowStart == nil || got.NextWindowStart.Before(at.Add(-2*time.Minute)) {
		s.t.Fatalf("the baseline did not reach %s: %+v", at, got)
	}
}

// signInCaseOf decodes the case of the latest window of a sign-in case.
func (s *signInHarness) signInCaseOf(caseID string) (CaseView, signInCase) {
	s.t.Helper()
	v := s.caseJSON("/v1/incidents/" + caseID)
	if v.Baseline == nil {
		s.t.Fatalf("case %s has no baseline view: %+v", caseID, v)
	}
	var c signInCase
	if err := json.Unmarshal(v.Baseline.Case, &c); err != nil {
		s.t.Fatal(err)
	}
	return v, c
}

// Seventy minutes of ordinary traffic open no case, although every
// successful sign-in starts a session with a new ref: the baseline leaves
// the session requests out. Then one minute holds 2,844 failed and 3
// successful sign-ins. The detector opens exactly one critical case without a
// credential, with the counts, the median and the threshold. Its job
// freezes the window and the counts, and its page goes out at once
// without a hold. The case page and the live view name the failed
// sign-ins and show no hold.
func TestSignInFailuresOpenOneCase(t *testing.T) {
	s := newSignInHarness(t)
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 70)
	// The revoked key's refusals on another operation never count.
	for m := 50; m < 71; m++ {
		s.load(s.refused(atMinute(m), 12))
	}
	s.evaluateThrough(atMinute(71))
	if incs := s.baselineCases(); len(incs) != 0 {
		t.Fatalf("ordinary traffic opened cases: %+v", incs)
	}

	s.burst(atMinute(70), time.Minute, 2844, 3)
	s.load(s.keyReads(atMinute(70)))
	s.evaluateThrough(atMinute(72))
	incs := s.baselineCases()
	if len(incs) != 1 {
		t.Fatalf("cases = %+v, want one sign-in case", incs)
	}
	inc := incs[0]
	fp := inc.Fingerprint
	if fp.Signal != detect.BaselineSignInFailures || inc.Severity != detect.Critical || fp.Operation != signInOp ||
		fp.Key.CredentialRef != "" || !fp.NoCredential || inc.BaselineMembers != 2847 || inc.State != cases.StateInvestigating ||
		!inc.FirstSeen.Equal(atMinute(70)) {
		t.Fatalf("case = %+v", inc)
	}

	v, c := s.signInCaseOf(inc.CaseID())
	if c.Kind != signInKind || c.Operation != signInOp || c.PeriodSeconds != 600 || len(c.Windows) != 8 || c.Ordinary != 7 ||
		c.Median != 1 || c.Threshold != 500 || c.Factor != 10 || c.Floor != 500 {
		t.Fatalf("case JSON = %+v", c)
	}
	if w := c.Windows[0]; w.K != 0 || !w.From.Equal(atMinute(70)) || w.Attempts != 2847 || w.Failed != 2844 || w.Successful != 3 ||
		w.Ordinary {
		t.Errorf("case window = %+v", w)
	}
	for _, w := range c.Windows[1:] {
		m := 70 - 10*w.K
		failures := int64(ordinaryFailures[m%len(ordinaryFailures)])
		if !w.Observed || w.Partial || !w.Ordinary || w.InCase != 0 || w.Attempts != 14 || w.Failed != failures ||
			w.Successful != 14-failures || !w.From.Equal(atMinute(m)) {
			t.Errorf("prior window %d = %+v, want %d failed of 14", w.K, w, failures)
		}
	}
	for _, want := range []string{
		"The detector counted the sign-ins on POST /auth/login in SQL. No checked case stands behind these counts.",
		"2,844 of 2,847 sign-in attempts failed in the window, at or above the threshold of 500. 3 sign-ins succeeded.",
		"  window   2,847 attempts, 2,844 failed, 3 successful\n",
		"7 prior windows are ordinary, and their median is 1 failed sign-in. The threshold is 10 times the median and at " +
			"least 500, so it is 500.",
	} {
		if !strings.Contains(v.Baseline.Text, want) {
			t.Errorf("case text lacks %q:\n%s", want, v.Baseline.Text)
		}
	}
	if v.Title != "Unusual sign-in failures" || !v.Baseline.SignIn || v.Baseline.Members != 2847 {
		t.Errorf("case view = %q, %+v", v.Title, v.Baseline)
	}

	rec := s.harness.record(inc.ID)
	if len(rec.Jobs) != 1 || rec.Jobs[0].Step != cases.StepInvestigate || rec.Jobs[0].Signal == nil {
		t.Fatalf("jobs = %+v", rec.Jobs)
	}
	if sig := rec.Jobs[0].Signal; sig.Signal != detect.BaselineSignInFailures || sig.Reads != 2844 || sig.ExpectedRequests != 1 ||
		!sig.WindowStart.Equal(atMinute(70)) || sig.Window != time.Minute || sig.Operation != signInOp || sig.Key.CredentialRef != "" {
		t.Errorf("job signal = %+v", sig)
	}
	page := "Failed sign-ins on POST /auth/login rose to 2,844 in one minute. Usually 1. 3 sign-ins succeeded. An investigation runs."
	if len(rec.Deliveries) != 1 || rec.Deliveries[0].Kind != cases.KindPage || rec.Deliveries[0].TriageHold != "" ||
		!rec.Deliveries[0].TriageUntil.IsZero() || rec.Deliveries[0].Symptom != page {
		t.Errorf("deliveries = %+v, want one page at once", rec.Deliveries)
	}

	html := s.get("/cases/" + inc.CaseID())
	for _, want := range []string{"Unusual sign-in failures", "sign-in attempts", "failed sign-ins in one minute",
		"What did the successful sign-ins during the surge do next?", `id="count-failed"`, "failed sign-ins on POST /auth/login, feed nw-demo",
		"Sign-in counts of the latest window, taken in SQL",
		`<dt>failed sign-ins in one minute</dt><dd class="data">2,844</dd>`, `<dt>sign-in attempts</dt><dd class="data">2,847</dd>`,
		`<dt>Members</dt><dd class="data">2,847</dd>`} {
		if !strings.Contains(html, want) {
			t.Errorf("case page lacks %q", want)
		}
	}
	for _, unwanted := range []string{"no credential", "any credential", `data-hold="held"`, "successful requests in one minute"} {
		if strings.Contains(html, unwanted) {
			t.Errorf("case page holds %q", unwanted)
		}
	}
	if list := s.get("/cases"); !strings.Contains(list, "sign-in attempts") || strings.Contains(list, "no credential") {
		t.Errorf("the case list does not name the sign-in attempts:\n%s", list)
	}

	live, body := s.liveJSON()
	// JSON fields keep their numbers. Only the texts for a person carry commas.
	for _, want := range []string{`"observed":2844`, `"requests":2847`, `"failed":2844`, `The detector found 2,844 failed sign-ins`} {
		if !strings.Contains(body, want) {
			t.Errorf("live JSON lacks %s", want)
		}
	}
	lc := live.Case
	if lc == nil || lc.CaseID != inc.CaseID() || lc.Title != "Unusual sign-in failures" || lc.Observed != 2844 || lc.Usual == nil ||
		*lc.Usual != 1 || lc.CountText != "Usually 1 in this window." {
		t.Fatalf("live case = %+v", lc)
	}
	if w := lc.Window; w == nil || !w.SignIn || w.Requests != 2847 || w.Failed != 2844 || w.Successful != 3 ||
		w.Baseline.Threshold != 500 || w.Baseline.Usual == nil || *w.Baseline.Usual != 1 || len(w.Bars) != 8 ||
		w.Bars[7].Failed != 2844 || w.Bars[6].Failed != int64(ordinaryFailures[60%len(ordinaryFailures)]) ||
		w.Label != "failed sign-ins, case window 01:20 to 01:21 UTC" {
		t.Errorf("live case window = %+v", w)
	}
	if lc.Page.State == "held" || lc.Page.Deadline != nil {
		t.Errorf("live page = %+v, want no hold", lc.Page)
	}
	if st := lc.Steps; st[0].Label != "Sign-in failures" ||
		st[0].Text != "2,844 failed sign-ins in 01:20 to 01:21 UTC, usually 1. A case needs 500." || st[0].Short != "2,844, usual 1" || st[1].Until != nil ||
		st[1].Text != "Not held. The alert went to the notifier at once." {
		t.Errorf("live steps = %+v", st[:2])
	}
	if inv := lc.Investigation; inv == nil || inv.Head.Text != "failed sign-ins in one minute" || inv.Head.Observed != 2844 ||
		inv.Hold.State != "not_held" || inv.Hold.Until != nil || inv.Rule != nil ||
		inv.Detector != "The detector found 2,844 failed sign-ins in one minute." {
		t.Errorf("live investigation = %+v", inv)
	}
}

// A burst of failed sign-ins below the floor opens no case, and neither
// do 600 refused requests of a revoked key on another operation.
func TestSignInFailuresBelowTheFloorOpenNoCase(t *testing.T) {
	s := newSignInHarness(t)
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 71)
	s.burst(atMinute(70), time.Minute, 400, 0)
	s.load(s.refused(atMinute(70), 600))
	s.evaluateThrough(atMinute(72))
	if incs := s.baselineCases(); len(incs) != 0 {
		t.Fatalf("cases = %+v, want none", incs)
	}
}

// With fewer than three ordinary prior windows, the rule is learning: a
// surge of failed sign-ins in the feed's first 20 minutes opens no case,
// and the live window says that the baseline is learning.
func TestSignInFailuresWhileLearningOpenNoCase(t *testing.T) {
	s := newSignInHarness(t)
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 20)
	s.burst(atMinute(20), time.Minute, 2844, 3)
	s.evaluateThrough(atMinute(22))
	if incs := s.baselineCases(); len(incs) != 0 {
		t.Fatalf("cases = %+v, want none while the rule learns", incs)
	}
	p, err := s.w.readPairing(ctx, s.paired, false)
	if err != nil {
		t.Fatal(err)
	}
	lw, err := s.w.signInLiveWindow(ctx, p, signInOp, inquiry.Interval{From: atMinute(20), To: atMinute(21)}, atMinute(22))
	if err != nil {
		t.Fatal(err)
	}
	if lw.Baseline.State != LiveBaselineLearning || lw.Baseline.Ordinary != 2 || lw.Baseline.Usual != nil || lw.Failed != 2844 {
		t.Errorf("live window = %+v, baseline %+v", lw, lw.Baseline)
	}
}

// A surge over two windows joins one case, with both windows and every
// attempt as members, one job and one page. A later surge, past the join,
// opens a case of its own. The window that the first case holds is then a
// prior window that is not ordinary, and the median comes from the others.
func TestSignInSurgeAcrossTwoWindowsJoinsOneCase(t *testing.T) {
	s := newSignInHarness(t)
	s.evaluateAt(atMinute(0).Add(30 * time.Second))
	s.ordinary(0, 70)
	s.burst(atMinute(70), 2*time.Minute, 2844, 3)
	s.load(append(s.keyReads(atMinute(70)), s.keyReads(atMinute(71))...))
	s.evaluateThrough(atMinute(73))
	incs := s.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineSignInFailures || incs[0].BaselineMembers != 2847 {
		t.Fatalf("cases = %+v, want one sign-in case with every attempt", incs)
	}
	rec := s.harness.record(incs[0].ID)
	if len(rec.Findings) != 2 || !rec.Findings[0].WindowStart.Equal(atMinute(70)) || !rec.Findings[1].WindowStart.Equal(atMinute(71)) ||
		len(rec.Jobs) != 1 || len(rec.Deliveries) != 1 {
		t.Fatalf("record = findings %+v, jobs %+v, deliveries %+v", rec.Findings, rec.Jobs, rec.Deliveries)
	}

	s.ordinary(72, 8)
	s.burst(atMinute(80), time.Minute, 2000, 0)
	s.load(s.keyReads(atMinute(80)))
	s.evaluateThrough(atMinute(82))
	incs = s.baselineCases()
	if len(incs) != 2 || incs[1].Fingerprint.Signal != detect.BaselineSignInFailures || incs[1].BaselineMembers != 2000 {
		t.Fatalf("cases = %+v, want a second sign-in case", incs)
	}
	_, c := s.signInCaseOf(incs[1].CaseID())
	if w := c.Windows[1]; w.Ordinary || w.InCase != w.Attempts || w.InCase == 0 {
		t.Errorf("prior window that the first case holds = %+v", w)
	}
	if c.Ordinary != 6 || c.Median != 1 || c.Threshold != 500 {
		t.Errorf("case JSON = %+v", c)
	}
}
