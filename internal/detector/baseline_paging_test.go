package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// These tests run baseline cases through the whole paging path: the
// baseline loop opens the case, the dispatcher runs its job on a scripted
// investigator, the detector checks the answer and the scheduler itself, and
// the delivery loop sends what is left. The evidence service knows each
// read's receipts, so the detector's check by request ref and match_jobs by
// counts can disagree, as they can in production.

// receiptKind is the evidence that a read leaves.
type receiptKind int

const (
	// noReceipt: the evidence service holds no response receipt.
	noReceipt receiptKind = iota
	// unsigned: a response receipt, and no signed job receipt.
	unsigned
	// signed: a response receipt and a signed job receipt.
	signed
)

type heldReceipt struct {
	credential string
	at         time.Time
	signed     bool
}

type evidenceCase struct {
	signal json.RawMessage
	cred   string
	rows   []client.OperatorEvidence
}

// receiptEvidence is an evidence service that holds response receipts and
// signed job receipts request by request. It answers the detector's request
// check by request ref and match_jobs by counts over the window, as the
// evidence service does. Its scripted investigator calls the six activity
// tools and returns the rule-based report as the model's, so the report
// always fits the evidence.
type receiptEvidence struct {
	srv *httptest.Server

	mu       sync.Mutex
	receipts map[string]heldReceipt
	cases    map[string]*evidenceCase
	signals  []client.Signal
	checks   [][]string
	// short answers a request check for one request fewer than it asked.
	short bool
}

func newReceiptEvidence(t *testing.T) *receiptEvidence {
	e := &receiptEvidence{receipts: map[string]heldReceipt{}, cases: map[string]*evidenceCase{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/cases/{case_id}/signals", func(w http.ResponseWriter, r *http.Request) {
		var s client.Signal
		json.NewDecoder(r.Body).Decode(&s)
		body, _ := json.Marshal(s)
		id := r.PathValue("case_id")
		e.mu.Lock()
		defer e.mu.Unlock()
		e.signals = append(e.signals, s)
		if c, ok := e.cases[id]; ok {
			if string(c.signal) != string(body) {
				w.WriteHeader(http.StatusConflict)
				w.Write([]byte(`{"code": "signal_conflict"}`))
				return
			}
			w.Write([]byte(`{"evidence_id": "E1"}`))
			return
		}
		strict := map[string]any{"code": s.Code, "service": s.Service, "environment": s.Environment,
			"integration_ref": s.IntegrationRef, "credential_ref": s.CredentialRef, "window_start": s.WindowStart,
			"window_end": s.WindowEnd, "observed_requests": s.ObservedRequests, "expected_requests": s.ExpectedRequests,
			"regions_observed": s.RegionsObserved, "regions_expected": s.RegionsExpected}
		c := &evidenceCase{signal: body, cred: s.CredentialRef}
		c.rows = append(c.rows, evidenceRow(id, 1, "", "complete", json.RawMessage(`{}`), strict, map[string]any{"signal": strict}))
		e.cases[id] = c
		w.Write([]byte(`{"evidence_id": "E1"}`))
	})
	mux.HandleFunc("POST /v1/cases/{case_id}/request-check", func(w http.ResponseWriter, r *http.Request) {
		var rc client.RequestCheck
		json.NewDecoder(r.Body).Decode(&rc)
		e.mu.Lock()
		defer e.mu.Unlock()
		c, ok := e.cases[r.PathValue("case_id")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		e.checks = append(e.checks, rc.RequestRefs)
		counts := client.RequestCheckCounts{Coverage: "complete"}
		for _, ref := range slices.Compact(slices.Sorted(slices.Values(rc.RequestRefs))) {
			counts.Requests++
			h, held := e.receipts[ref]
			if !held || h.credential != c.cred || h.at.Before(rc.WindowStart) || !h.at.Before(rc.WindowEnd) {
				continue
			}
			counts.WithReceipt++
			if h.signed {
				counts.Signed++
			}
		}
		if e.short {
			counts.Requests--
		}
		added := evidenceRow(r.PathValue("case_id"), len(c.rows)+1, "match_requests", "complete", json.RawMessage(`{}`), counts,
			map[string]any{})
		added.Kind = evidenceKindCheck
		c.rows = append(c.rows, added)
		json.NewEncoder(w).Encode(client.RequestCheckResult{EvidenceID: added.EvidenceID, Status: "ok", Coverage: "complete",
			Data: counts})
	})
	mux.HandleFunc("GET /v1/cases/{case_id}/evidence", func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		defer e.mu.Unlock()
		rows := []client.OperatorEvidence{}
		if c, ok := e.cases[r.PathValue("case_id")]; ok {
			rows = append(rows, c.rows...)
		}
		json.NewEncoder(w).Encode(map[string]any{"case_id": r.PathValue("case_id"), "evidence": rows})
	})
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

func evidenceRow(caseID string, n int, tool, coverage string, request json.RawMessage, strict, operator any) client.OperatorEvidence {
	r := row(n, tool, "ok", coverage, request, strict, operator)
	r.CaseID = caseID
	return r
}

// hold records the evidence that each request of refs leaves.
func (e *receiptEvidence) hold(cred string, refs []string, times []time.Time, k receiptKind) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i, ref := range refs {
		if k == noReceipt {
			delete(e.receipts, ref)
			continue
		}
		e.receipts[ref] = heldReceipt{credential: cred, at: times[i], signed: k == signed}
	}
}

func (e *receiptEvidence) registered() []client.Signal {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.signals)
}

func (e *receiptEvidence) requestChecks() [][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.checks)
}

// investigate is the scripted investigator. An activity job calls the six
// tools over the signal window, and match_jobs counts the receipts of the
// case credential in that window, whichever requests they belong to. An
// access job calls no tool.
func (e *receiptEvidence) investigate(job investigator.Job) investigator.Result {
	e.mu.Lock()
	defer e.mu.Unlock()
	c := e.cases[job.CaseID]
	s := job.Signal
	sig := client.Signal{IntegrationRef: s.IntegrationRef, WindowStart: s.WindowStart, WindowEnd: s.WindowEnd,
		ObservedRequests: s.ObservedRequests, ExpectedRequests: s.ExpectedRequests}
	res := investigator.Result{JobID: job.JobID, Status: investigator.StatusReported, Trace: []investigator.TraceEntry{}}
	if job.Recipe == investigator.RecipeAccess {
		r := report.DeterministicAccess(report.BuildAccessFacts(factsSignal(sig, s.EvidenceID), evidenceItems(c.rows)))
		r.Source = report.SourceModel
		res.AccessReport = &r
		return res
	}
	observed, matched := 0, 0
	for _, h := range e.receipts {
		if h.credential == c.cred && !h.at.Before(s.WindowStart) && h.at.Before(s.WindowEnd) {
			observed++
			if h.signed {
				matched++
			}
		}
	}
	window := windowRequest(s.WindowStart, s.WindowEnd)
	whole := rawJSON(map[string]any{"args": map[string]any{}, "effective": map[string]any{}})
	jobRefs := []string{}
	if matched > 0 {
		jobRefs = []string{"J1"}
	}
	add := func(tool string, request json.RawMessage, strict any) {
		c.rows = append(c.rows, evidenceRow(job.CaseID, len(c.rows)+1, tool, "complete", request, strict, map[string]any{}))
	}
	add(report.ToolIdentityHistory, whole, map[string]any{"age_days": 183, "status": "active", "scope_changes_in_window": 0})
	add(report.ToolCompareActivity, window, map[string]any{"observed_requests": observed, "expected_requests": s.ExpectedRequests,
		"regions_observed": 0, "regions_expected": 0, "new_region_refs": []string{}})
	add(report.ToolGetDeployment, whole, map[string]any{"releases_in_window": 0, "last_release_age_minutes": 4320})
	add(report.ToolMatchJobs, window, map[string]any{"matched_requests": matched, "unmatched_requests": observed - matched,
		"coverage": "complete", "job_refs": jobRefs})
	add(report.ToolSummarizeExposure, window, map[string]any{"distinct_records": observed, "rows_returned": observed,
		"duplicate_rows": 0, "counting_method": "distinct_record_refs"})
	add(report.ToolCheckAdvisory, window, map[string]any{"applies": false, "overlap_minutes": 0, "issued_before_window": false})
	r := report.Deterministic(report.BuildFacts(factsSignal(sig, s.EvidenceID), evidenceItems(c.rows)))
	r.Source = report.SourceModel
	res.Report = &r
	return res
}

// pagingHarness is a baseline harness on the receipt-aware evidence
// service, with the scripted investigator.
type pagingHarness struct {
	*baselineHarness
	ev *receiptEvidence
}

func newPagingHarness(t *testing.T, routes []string, adjust func(*config.Config)) *pagingHarness {
	t.Helper()
	ev := newReceiptEvidence(t)
	b := newBaselineHarnessWith(t, routes, func(c *config.Config) {
		c.Evidence.URL = ev.srv.URL
		if adjust != nil {
			adjust(c)
		}
	})
	b.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(ev.investigate(job))
	})
	return &pagingHarness{baselineHarness: b, ev: ev}
}

// reads sends n completions of route by cred through the live feed, spread
// over span from at, and gives each the evidence k. It returns their
// request IDs.
func (p *pagingHarness) reads(route, cred string, n int, at time.Time, span time.Duration, k receiptKind) []string {
	p.t.Helper()
	refs, times := make([]string, n), make([]time.Time, n)
	for i := range n {
		refs[i] = fmt.Sprintf("srv-%d", p.sent+int64(i)+1)
		times[i] = at.Add(time.Duration(i) * span / time.Duration(n))
	}
	p.send(route, cred, n, at, span)
	p.ev.hold(cred, refs, times, k)
	return refs
}

// sync sends the sync's 60 reads in the window of hour h, with evidence k.
// The sync job signs its receipts.
func (p *pagingHarness) sync(h int, k receiptKind) []string {
	return p.reads(recordsRoute, vendorCred, 60, hourAt(h), 5*time.Minute, k)
}

// decideAt evaluates the windows due at at and runs the jobs. Then it runs
// the fixed rule at the triage deadline of a case that opened at at, and
// sends what the outbox holds.
func (p *pagingHarness) decideAt(at time.Time) {
	p.t.Helper()
	p.evaluateAt(at)
	p.dispatch()
	held := slices.ContainsFunc(p.deliveries(), func(d cases.Delivery) bool { return d.TriageHold == cases.TriageHeld })
	if deadline := at.Add(time.Duration(p.cfg.Notifier.TriageDeadline)); held && p.clock.Now().Before(deadline) {
		p.clock.Set(deadline)
		p.dispatch()
	}
	p.w.deliverDue(ctx)
}

// sentPages returns the pages that the notifier received, by case ID.
func (p *pagingHarness) sentPages() map[string][]notify.Message {
	_, msgs := p.notifier.calls()
	out := map[string][]notify.Message{}
	for _, m := range msgs {
		if m.Kind == "" {
			out[m.CaseID] = append(out[m.CaseID], m)
		}
	}
	return out
}

// caseAt returns the baseline case whose first window starts at at.
func (p *pagingHarness) caseAt(at time.Time) cases.CaseRecord {
	p.t.Helper()
	for _, inc := range p.baselineCases() {
		rec := p.harness.record(inc.ID)
		if len(rec.Findings) > 0 && rec.Findings[0].WindowStart.Equal(at) {
			return rec
		}
	}
	p.t.Fatalf("no baseline case starts at %s", at)
	return cases.CaseRecord{}
}

func firstPageOf(t *testing.T, rec cases.CaseRecord) cases.Delivery {
	t.Helper()
	for _, d := range rec.Deliveries {
		if d.Kind == cases.KindPage && d.UpdateNo == 1 {
			return d
		}
	}
	t.Fatalf("%s has no first page: %+v", rec.Incident.CaseID(), rec.Deliveries)
	return cases.Delivery{}
}

// requireExplained checks that the fixed rule dropped a case's page and
// resolved the case as explained.
func requireExplained(t *testing.T, rec cases.CaseRecord) {
	t.Helper()
	if p := firstPageOf(t, rec); !explainedDrop(p) {
		t.Errorf("%s first page = %+v, want it dropped as explained", rec.Incident.CaseID(), p)
	}
	if rec.Incident.State != cases.StateResolved || rec.Incident.ResolvedBy != "Detector" {
		t.Errorf("%s = %+v, want it resolved as explained", rec.Incident.CaseID(), rec.Incident)
	}
}

// requirePaged checks that a case's first page left the hold for reason
// and that the notifier accepted it.
func (p *pagingHarness) requirePaged(rec cases.CaseRecord, reason string) {
	p.t.Helper()
	d := firstPageOf(p.t, rec)
	if d.TriageHold != cases.TriageReleased || d.TriageReason != reason {
		p.t.Errorf("%s first page = %+v, want it released with %s", rec.Incident.CaseID(), d, reason)
	}
	if got := p.harness.record(rec.Incident.ID); firstPageOf(p.t, got).Status != cases.DeliveryAccepted {
		p.t.Errorf("%s first page is not accepted: %+v", rec.Incident.CaseID(), firstPageOf(p.t, got))
	}
	if len(p.sentPages()[rec.Incident.CaseID()]) == 0 {
		p.t.Errorf("the notifier got no page of %s", rec.Incident.CaseID())
	}
}

// The owner's scenario, in both orders. Nine hours of the sync's 60 reads
// per window, signed. Then a signed backfill of 859 reads in one minute,
// and an unsigned crawl of 859 reads at the same minute one hour later, or
// the crawl first. Each spike opens a surge case of 919 members, the 859
// reads and the sync's 60, and each reaches the investigation. Only the
// crawl pages. The backfill's case is resolved as explained, and its
// window stays an exception that never raises the threshold of the next
// case.
func TestBaselinePagesOnlyTheUnexplainedSpike(t *testing.T) {
	for _, crawlFirst := range []bool{false, true} {
		name := map[bool]string{false: "backfill first", true: "crawl first"}[crawlFirst]
		t.Run(name, func(t *testing.T) {
			p := newPagingHarness(t, []string{recordsRoute}, nil)
			for h := range 9 {
				p.sync(h, signed)
			}
			p.evaluateAt(hourAt(7).Add(30 * time.Second))
			first, second := signed, unsigned
			if crawlFirst {
				first, second = unsigned, signed
			}
			p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, first)
			p.decideAt(afterWindow(hourAt(7)))
			p.reads(recordsRoute, vendorCred, 859, hourAt(8), time.Minute, second)
			p.decideAt(afterWindow(hourAt(8)))

			backfill, crawl := p.caseAt(hourAt(7)), p.caseAt(hourAt(8))
			if crawlFirst {
				backfill, crawl = crawl, backfill
			}
			for _, rec := range []cases.CaseRecord{backfill, crawl} {
				if rec.Incident.Fingerprint.Signal != detect.BaselineVolumeSurge || rec.Incident.BaselineMembers != 919 {
					t.Errorf("case = %+v, want a surge of 919 members", rec.Incident)
				}
			}
			requireExplained(t, backfill)
			p.requirePaged(crawl, cases.TriageDeadline)
			if pages := p.sentPages(); len(pages) != 1 || !strings.Contains(pages[crawl.Incident.CaseID()][0].Symptom,
				"GET "+recordsRoute+" on nw-demo: 919 successful requests with one key in 5 minutes. Usually 60. Investigation finished: this key may be misused") {
				t.Errorf("pages = %+v, want only the crawl's page with the finding", pages)
			}

			// The detector's own check explains the backfill at detection, so
			// only the crawl wakes the investigator.
			calls := p.investigator.received()
			if len(calls) != 1 {
				t.Fatalf("investigator calls = %d, want one for the crawl", len(calls))
			}
			for _, c := range calls {
				s := c.job.Signal
				if c.job.Recipe != investigator.RecipeActivity || s.Code != string(detect.BaselineVolumeSurge) ||
					s.CredentialRef != vendorCred || s.IntegrationRef != p.paired.Name || s.ObservedRequests != 919 ||
					s.ExpectedRequests != 60 || s.WindowEnd.Sub(s.WindowStart) != 5*time.Minute {
					t.Errorf("job = %s %+v, want the activity recipe on the checked counts of the window", c.job.Recipe, s)
				}
			}
			for _, s := range p.ev.registered() {
				if s.Operation != "GET "+recordsRoute || s.RequestRef != "" || s.CredentialRef != vendorCred || s.ObservedRequests != 919 {
					t.Errorf("signal = %+v, want the operation, the credential and the counts of the break", s)
				}
			}
			// The detector checks the 919 members by request ref, at detection
			// and at the decision of each case.
			for _, refs := range p.ev.requestChecks() {
				if len(refs) != 919 {
					t.Errorf("a check sent %d refs, want the 919 members", len(refs))
				}
			}
			if k := crawl.DecisionCheck; k == nil || k.Requests != 919 || k.WithReceipt != 919 || k.Signed != 60 || k.Accounted() {
				t.Errorf("crawl decision check = %+v, want only the sync's 60 signed", k)
			}

			// The second spike's case shows the first spike's window as an
			// exception, with its raw count, and the threshold stays ten
			// times the median of the six ordinary windows.
			later := p.caseAt(hourAt(8))
			v, c := p.checked(later.Incident.CaseID())
			if got := c.fact(t, "prior_exceptions", hourAt(7)); got != 919 {
				t.Errorf("exceptions in the first spike's window = %d, want 919", got)
			}
			if got := c.fact(t, "successful", hourAt(7)); got != 919 {
				t.Errorf("raw count of the first spike's window = %d, want 919", got)
			}
			for m, want := range map[string]int64{"surge_threshold": 600, "prior_median_successful": 60, "prior_windows_ordinary": 6} {
				if got := c.fact(t, m, spanFrom(hourAt(8))); got != want {
					t.Errorf("%s = %d, want %d", m, got, want)
				}
			}
			if !strings.Contains(v.Baseline.Text, "1 prior window is an exception") {
				t.Errorf("case text does not say which window is an exception:\n%s", v.Baseline.Text)
			}

			// The crawl's case shows its report beside the baseline facts.
			cv := p.caseJSON("/v1/incidents/" + crawl.Incident.CaseID())
			var md strings.Builder
			RenderMarkdown(&md, cv)
			if cv.Report == nil || cv.Report.Assessment != report.AssessmentSuspectedMisuse || cv.Baseline == nil ||
				cv.EvidenceError != "" || !strings.Contains(md.String(), "Checked case of the latest window") {
				t.Errorf("crawl case view = report %+v, baseline %v, evidence error %q", cv.Report, cv.Baseline != nil, cv.EvidenceError)
			}
		})
	}
}

// nineHours sends the sync's signed reads in every hour but hour 7, and
// starts the baseline in hour 7.
func (p *pagingHarness) nineHours() {
	p.t.Helper()
	for h := range 9 {
		if h != 7 {
			p.sync(h, signed)
		}
	}
	p.evaluateAt(hourAt(7).Add(30 * time.Second))
}

// A signed backfill does not explain the window's other reads. With
// receipts that sign only the 859 backfill reads, the sync's 60 reads stay
// unexplained, so the page goes out, with the checked finding.
func TestBaselineOrdinaryReadsNeedTheirOwnReceipts(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, nil)
	p.nineHours()
	p.sync(7, unsigned)
	p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, signed)
	p.decideAt(afterWindow(hourAt(7)))

	rec := p.caseAt(hourAt(7))
	p.requirePaged(rec, cases.TriageDeadline)
	if k := rec.DecisionCheck; k == nil || k.Requests != 919 || k.Signed != 859 || k.Accounted() {
		t.Errorf("decision check = %+v, want 859 of 919 signed", k)
	}
	if rec.Incident.Assessment != string(report.AssessmentSuspectedMisuse) {
		t.Errorf("assessment = %q, want suspected misuse of the 60 unsigned reads", rec.Incident.Assessment)
	}
}

// Equal counts never silence a page. One backfill read has no receipt at
// all, and a signed receipt of a request that the feed never showed sits
// in the same window. match_jobs counts 919 signed requests, as many as
// the case has, and the report attributes them to approved work. The detector's
// own check by request ref finds one member without a receipt, so the page
// goes out. With the missing receipt back and the actual request signed,
// the same traffic an hour later sends no page.
func TestBaselineEqualCountsNeverSilenceAPage(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, nil)
	p.nineHours()
	p.sync(7, signed)
	backfill := p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, signed)
	missing := backfill[100]
	p.ev.hold(vendorCred, []string{missing}, nil, noReceipt)
	p.ev.hold(vendorCred, []string{"extra-1"}, []time.Time{hourAt(7).Add(2 * time.Minute)}, signed)
	p.decideAt(afterWindow(hourAt(7)))

	rec := p.caseAt(hourAt(7))
	p.requirePaged(rec, cases.TriageDeadline)
	if rec.Incident.Assessment != string(report.AssessmentAttributed) {
		t.Errorf("assessment = %q; the counts alone attribute every request", rec.Incident.Assessment)
	}
	if k := rec.DecisionCheck; k == nil || k.Requests != 919 || k.WithReceipt != 918 || k.Signed != 918 {
		t.Errorf("decision check = %+v, want one member without a receipt", k)
	}
	for _, refs := range p.ev.requestChecks() {
		if slices.Contains(refs, "extra-1") || !slices.Contains(refs, missing) {
			t.Errorf("a check sent the wrong refs: extra %v, missing member %v", slices.Contains(refs, "extra-1"),
				slices.Contains(refs, missing))
		}
	}

	p.ev.hold(vendorCred, []string{missing}, []time.Time{hourAt(7).Add(7 * time.Second)}, signed)
	p.sync(8, signed)
	p.reads(recordsRoute, vendorCred, 859, hourAt(8), time.Minute, signed)
	p.decideAt(afterWindow(hourAt(8)))
	requireExplained(t, p.caseAt(hourAt(8)))
}

// The detector pages when it cannot account for every member by its own ref: a
// member without a request ID, a request ID that two members share, or an
// evidence answer that counts fewer requests than the detector sent. A signed
// receipt of another request makes the counts of match_jobs agree with the
// case, so the report attributes every request, and only the check by
// request ref finds the gap.
func TestBaselinePagesWhenTheRefsCannotAccountForEveryMember(t *testing.T) {
	member := func(id, scope string) *observe.Observation {
		return &observe.Observation{Source: demoApp, Service: demoApp, Environment: "production",
			Time: hourAt(7).Add(3 * time.Minute), RequestID: id, IDScope: scope, Operation: "GET " + recordsRoute, Status: 200,
			Outcome: observe.OutcomeSuccess, CredentialRef: vendorCred}
	}
	for _, tc := range []struct {
		name  string
		extra *observe.Observation
		short bool
	}{
		{name: "a member without a request ID", extra: member("", "line-1")},
		{name: "a reused request ID", extra: member("srv-500", "line-2")},
		{name: "a short answer", short: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPagingHarness(t, []string{recordsRoute}, nil)
			p.nineHours()
			p.sync(7, signed)
			p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, signed)
			if tc.extra != nil {
				if _, err := p.store.RecordObservations(ctx, demoApp, []observe.Observation{*tc.extra}, time.Now()); err != nil {
					t.Fatal(err)
				}
				p.ev.hold(vendorCred, []string{"extra-1"}, []time.Time{hourAt(7).Add(4 * time.Minute)}, signed)
			}
			p.ev.short = tc.short
			p.decideAt(afterWindow(hourAt(7)))
			rec := p.caseAt(hourAt(7))
			p.requirePaged(rec, cases.TriageDeadline)
			if rec.Incident.Assessment != string(report.AssessmentAttributed) {
				t.Errorf("assessment = %q; the counts alone attribute every request", rec.Incident.Assessment)
			}
			if k := rec.DecisionCheck; k == nil || k.Accounted() {
				t.Errorf("decision check = %+v, want one that accounts for nothing", k)
			}
		})
	}
}

// auditRead is a read that the audit intake takes for the feed's app and
// the vendor's credential.
func auditRead(id string, at time.Time) map[string]any {
	e := readEvent(id, at, "region-1")
	e["service"], e["environment"], e["integration_ref"], e["credential_ref"] = demoApp, "production", demoApp, vendorCred
	return e
}

// A baseline case's requests are its members from the feed. Audit events
// that name other, signed requests of the same credential in the same
// window never join the check, so an unsigned crawl pages.
func TestBaselineCheckIgnoresAuditEvents(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, nil)
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, unsigned)
	var events []map[string]any
	for i := range 5 {
		at := hourAt(7).Add(time.Duration(i) * time.Second)
		events = append(events, auditRead(fmt.Sprintf("audit-%d", i), at))
		p.ev.hold(vendorCred, []string{fmt.Sprintf("req-audit-%d", i)}, []time.Time{at}, signed)
	}
	p.mustPost(events...)
	p.decideAt(afterWindow(hourAt(7)))

	p.requirePaged(p.caseAt(hourAt(7)), cases.TriageDeadline)
	for _, refs := range p.ev.requestChecks() {
		for _, ref := range refs {
			if strings.HasPrefix(ref, "req-audit-") {
				t.Fatalf("a check sent the audit ref %s", ref)
			}
		}
	}
}

// One unsigned guest read on a route that the credential never used sits
// beside the sync's signed reads, and only an ordinary read reaches the
// audit intake. The guest read opens a new-operation case. A new operation
// names no single credential, so no evidence check can explain it: the
// case needs a person and pages at once.
func TestBaselineGuestReadPages(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute, exportRoute}, nil)
	p.nineHours()
	ordinary := p.sync(7, signed)
	p.reads(exportRoute, vendorCred, 1, hourAt(7).Add(2*time.Minute), time.Second, noReceipt)
	e := auditRead("ordinary", hourAt(7))
	e["request_ref"] = ordinary[0]
	p.mustPost(e)
	p.decideAt(afterWindow(hourAt(7)))

	rec := p.caseAt(hourAt(7))
	if rec.Incident.Fingerprint.Signal != detect.BaselineNewOperation || rec.Incident.State != cases.StateNeedsHuman ||
		len(rec.Jobs) != 0 {
		t.Fatalf("case = %+v, jobs %+v; want a new-operation case that needs a person", rec.Incident, rec.Jobs)
	}
	if pages := p.sentPages()[rec.Incident.CaseID()]; len(pages) != 1 ||
		pages[0].Symptom != "The app served an operation that its history does not show. No single credential made these "+
			"requests, so no investigation runs. Open the case and decide what to do." {
		t.Errorf("pages = %+v, want one page at once", pages)
	}
}

// A case with one read gets the access recipe and always pages. Its first
// attempt freezes the request that the signal names: the investigator
// fails, a second read of the new caller joins the case, and the second
// attempt registers the same signal and runs the same recipe.
func TestBaselineOneReadCaseFreezesItsRequest(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, nil)
	p.investigator.setRespond(func(call int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		if call == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		json.NewEncoder(w).Encode(p.ev.investigate(job))
	})
	// The sync runs for ten minutes each hour here, so the operation is
	// familiar in both windows that the new caller reads in.
	for h := range 9 {
		p.reads(recordsRoute, vendorCred, 120, hourAt(h), 10*time.Minute, signed)
	}
	p.evaluateAt(hourAt(7).Add(30 * time.Second))
	first := p.reads(recordsRoute, "cred_other", 1, hourAt(7).Add(2*time.Minute), time.Second, signed)
	p.decideAt(afterWindow(hourAt(7)))
	rec := p.caseAt(hourAt(7))
	if rec.Incident.Fingerprint.Signal != detect.BaselineNewCaller || len(rec.Jobs) != 1 || rec.Jobs[0].Step != cases.StepTriage ||
		rec.Jobs[0].Attempts != 1 || len(p.sentPages()) != 0 {
		t.Fatalf("after the failed attempt: case %+v, jobs %+v, pages %+v", rec.Incident, rec.Jobs, p.sentPages())
	}

	p.reads(recordsRoute, "cred_other", 1, hourAt(7).Add(7*time.Minute), time.Second, signed)
	p.decideAt(afterWindow(hourAt(7).Add(5 * time.Minute)))
	rec = p.harness.record(rec.Incident.ID)
	if rec.Incident.BaselineMembers != 2 || rec.Jobs[0].Status != cases.JobDone {
		t.Fatalf("after the second attempt: case %+v, jobs %+v", rec.Incident, rec.Jobs)
	}
	calls := p.investigator.received()
	if len(calls) != 2 || calls[0].job.Recipe != investigator.RecipeAccess || calls[1].job.Recipe != investigator.RecipeAccess {
		t.Fatalf("investigator calls = %d, want two of the access recipe", len(calls))
	}
	signals := p.ev.registered()
	if len(signals) != 2 || signals[0] != signals[1] || signals[0].RequestRef != first[0] ||
		signals[0].Operation != "GET "+recordsRoute || signals[0].CredentialRef != "cred_other" {
		t.Errorf("signals = %+v, want the same signal, naming the first read, on both attempts", signals)
	}
	if pages := p.sentPages()[rec.Incident.CaseID()]; len(pages) != 1 || !strings.Contains(pages[0].Symptom, "Investigation finished") {
		t.Errorf("pages = %+v, want the access finding", pages)
	}
}

// The same signed surge below and above baseline.max_rows has the same
// members. Below the cap, the detector checks the case and the backfill sends
// no page. Above it, the detector counted the window in SQL, so no checked
// case stands behind the members: the page goes out, the case names the
// check that was missing, and one notice says that the window was counted.
func TestBaselineCountedCaseAlwaysPages(t *testing.T) {
	members := map[bool][]string{}
	for _, counted := range []bool{false, true} {
		t.Run(map[bool]string{false: "under the cap", true: "over the cap"}[counted], func(t *testing.T) {
			p := newPagingHarness(t, []string{recordsRoute}, func(c *config.Config) {
				if counted {
					c.Baseline.MaxRows = 400
				}
			})
			p.nineHours()
			p.sync(7, signed)
			p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, signed)
			p.decideAt(afterWindow(hourAt(7)))
			p.w.deliverDue(ctx)

			rec := p.caseAt(hourAt(7))
			m, err := p.store.CaseRequests(ctx, rec.Incident.ID)
			if err != nil || len(m.Refs) != 919 {
				t.Fatalf("members = %d, %v; want 919", len(m.Refs), err)
			}
			members[counted] = m.Refs
			_, msgs := p.notifier.calls()
			var notices []notify.Message
			for _, msg := range msgs {
				if msg.Kind == notify.KindNotice {
					notices = append(notices, msg)
				}
			}
			if !counted {
				requireExplained(t, rec)
				if len(notices) != 0 {
					t.Errorf("notices = %+v, want none for a checked window", notices)
				}
				return
			}
			p.requirePaged(rec, cases.TriageCounted)
			if !rec.Findings[0].Counted {
				t.Errorf("finding = %+v, want it counted", rec.Findings[0])
			}
			// The page went out at once, and the investigation still ran.
			if n := len(p.investigator.received()); n != 1 || rec.Jobs[0].Status != cases.JobDone || rec.Jobs[0].Result == nil {
				t.Errorf("investigator calls = %d, job %+v; want one investigation after the release", n, rec.Jobs[0])
			}
			v := p.caseJSON("/v1/incidents/" + rec.Incident.CaseID())
			if ph := v.PageHold; ph == nil || ph.Reason != cases.TriageCounted || !strings.Contains(ph.Text, "counted it in SQL") ||
				v.Baseline == nil || !v.Baseline.Counted {
				t.Errorf("page hold = %+v, baseline %+v; want the case to name the missing check", ph, v.Baseline)
			}
			if len(notices) != 1 {
				t.Fatalf("notices = %+v, want one", notices)
			}
			n := notices[0]
			if n.Baseline == nil || n.Baseline.Feed != p.paired.Name || n.Baseline.Reason != cases.BaselineTooManyRows ||
				!n.Baseline.WindowStart.Equal(hourAt(7)) || !n.Baseline.WindowEnd.Equal(hourAt(7).Add(5*time.Minute)) ||
				n.CaseID != "" || n.Symptom != "" || len(n.WatchIDs) != 0 {
				t.Errorf("notice = %+v, want the feed, the window and the reason only", n)
			}
		})
	}
	if len(members) == 2 && !slices.Equal(members[false], members[true]) {
		t.Error("the counted case has other members than the checked case")
	}
}

// A restart between two windows, with the investigator Sprite down after
// it. A signed backfill in hour 7 opens a case. Either the investigator
// explains it before the restart, and the unsigned crawl in the next window
// opens a new case, or the attempt dies with the detector, and the crawl joins
// the held case. Either way the detector checks the crawl's requests afresh,
// and the page is accepted by the triage deadline, whether the
// investigator answers with errors or never answers.
func TestBaselineRestartWithTheInvestigatorDown(t *testing.T) {
	for _, tc := range []struct {
		name       string
		join, hang bool
	}{
		{"new case, errors", false, false},
		{"new case, no answer", false, true},
		{"joined case, errors", true, false},
		{"joined case, no answer", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deadline := 2 * time.Minute
			if tc.join {
				// The next window closes before a longer deadline, so the
				// crawl can join the held case.
				deadline = 10 * time.Minute
			}
			p := newPagingHarness(t, []string{recordsRoute}, func(c *config.Config) {
				c.Notifier.TriageDeadline = config.Duration(deadline)
			})
			if _, err := p.store.QueueTestPage(ctx, p.clock.Now()); err != nil {
				t.Fatal(err)
			}
			p.w.deliverDue(ctx)
			if _, msgs := p.notifier.calls(); len(msgs) != 1 || msgs[0].Kind != notify.KindTest {
				t.Fatalf("messages = %+v, want the accepted test page", msgs)
			}

			p.nineHours()
			p.sync(7, signed)
			p.reads(recordsRoute, vendorCred, 859, hourAt(7), time.Minute, signed)
			p.evaluateAt(afterWindow(hourAt(7)))
			if tc.join {
				// The attempt dies with the detector before it sends the job.
				if _, ok, err := p.store.ClaimJob(ctx, p.clock.Now(), p.w.dispatch.lease); err != nil || !ok {
					t.Fatalf("claim = %v, %v", ok, err)
				}
			} else {
				p.dispatch()
				requireExplained(t, p.caseAt(hourAt(7)))
			}

			release := make(chan struct{})
			p.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
				if tc.hang {
					<-release
				}
				w.WriteHeader(http.StatusInternalServerError)
			})
			store, err := cases.Open(ctx, p.dbPath, cases.Options{CaseIDStart: int64(p.cfg.CaseIDStart), Destination: "primary",
				CaseLinkBase: p.cfg.Notifier.CaseLinkBase, TriageDeadline: deadline})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { store.Close() })
			restarted := New(p.cfg, Deps{Store: store, Notifier: p.w.notifier, Investigator: p.w.investigator,
				Evidence: p.w.evidence, Clock: p.clock, Log: p.w.log})
			restarted.releaseLeases(ctx)
			restarted.releaseHolds(ctx)

			crawl := p.reads(recordsRoute, vendorCred, 859, hourAt(7).Add(5*time.Minute), time.Minute, unsigned)
			p.clock.Set(afterWindow(hourAt(7).Add(5 * time.Minute)))
			restarted.evaluateBaselines(ctx)
			rec := p.caseAt(hourAt(7))
			wantMembers := 919 + 859
			if !tc.join {
				rec, wantMembers = p.caseAt(hourAt(7).Add(5*time.Minute)), 859
			}
			if rec.Incident.BaselineMembers != wantMembers || rec.Incident.State == cases.StateResolved {
				t.Fatalf("case = %+v, want an open case of %d members", rec.Incident, wantMembers)
			}

			openVersion := rec.Incident.Version
			calls := len(p.investigator.received())
			restarted.dispatchDue(ctx)
			if tc.hang {
				eventuallyTrue(t, "the investigator holds the job", func() bool { return len(p.investigator.received()) > calls })
				p.clock.Set(firstPageOf(t, rec).TriageUntil)
			} else {
				// The failed attempt leaves the page to the fixed rule, which
				// releases it at the deadline.
				restarted.running.Wait()
				p.clock.Set(firstPageOf(t, rec).TriageUntil)
				restarted.dispatchDue(ctx)
				restarted.running.Wait()
			}
			restarted.deliverDue(ctx)
			rec = p.harness.record(rec.Incident.ID)
			page := firstPageOf(t, rec)
			if page.Status != cases.DeliveryAccepted || p.clock.Now().After(page.TriageUntil) {
				t.Errorf("first page = %+v at %s, want it accepted by the deadline", page, p.clock.Now())
			}
			if k := rec.DetectionCheck; k == nil || k.Requests != wantMembers || k.Version != openVersion || !k.RuleWouldPage() {
				t.Errorf("detection check = %+v, want a fresh check of all %d members", k, wantMembers)
			}
			if checks := p.ev.requestChecks(); !slices.Contains(checks[len(checks)-1], crawl[0]) {
				t.Error("the last check does not hold the crawl's requests")
			}
			close(release)
			restarted.running.Wait()
		})
	}
}

// In rules-only mode the fixed rule decides a held page alone. It never
// drops the page of a case about one read, even when the detector's own check
// accounts for every request: the page goes out at once, and no model runs.
func TestRulesOnlyNeverDropsAnAccessCase(t *testing.T) {
	h := rulesOnlyHarness(t)
	h.evidence.setSigned(spikeReads)
	c, ok, err := h.store.ClaimJob(ctx, h.clock.Now(), h.w.dispatch.lease)
	if err != nil || !ok {
		t.Fatalf("claim = %v, %v", ok, err)
	}
	subject := cases.CaseSubject{RequestRef: "req-spike-0", Operation: "GET /v1/guests/{id}"}
	if err := h.store.FreezeJobRecipe(ctx, c, investigator.RecipeAccess, subject, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := h.store.ReleaseJob(ctx, c, "test", h.clock.Now(), h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	h.dispatch()

	rec := h.record(42)
	if p := rec.Deliveries[0]; p.TriageHold != cases.TriageReleased || p.TriageReason != cases.TriageAccessCase {
		t.Errorf("first page = %+v, want it released because the case is about one read", p)
	}
	if rec.Incident.State != cases.StateNeedsHuman || rec.DecisionCheck == nil || !rec.DecisionCheck.Accounted() {
		t.Errorf("incident %+v, decision check %+v; want a person to look although the check accounts", rec.Incident,
			rec.DecisionCheck)
	}
	if n := len(h.investigator.received()); n != 0 {
		t.Errorf("investigator calls = %d, want none in rules-only mode", n)
	}
	if sigs, _ := h.evidence.registered(); len(sigs) != 1 || sigs[0].RequestRef != subject.RequestRef {
		t.Errorf("signals = %+v, want the frozen request", sigs)
	}
}
