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
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// vendorRefsMapping is vendorMapping with the record refs that the demo
// API logs for each response.
const vendorRefsMapping = `{
  "version": 1,
  "source": "local-demo",
  "completed": {"field": "msg", "equals": "request.completed"},
  "fields": {"time": "time", "request_id": "request_id", "method": "method", "route_template": "route", "status": "status",
    "credential_ref": "credential", "record_refs": "records"},
  "time_unit": "rfc3339",
  "trusted_fields": ["credential"],
  "allowed_routes": [],
  "request_ids_unique": true
}`

// recordMarker prefixes every record ref, so a test can look for any ref
// in what the detector shows and logs.
const recordMarker = "recref-marker-7f3a-"

// newBreadthHarness pairs the demo app with record refs in its mapping.
func newBreadthHarness(t *testing.T, adjust func(*config.Config)) *baselineHarness {
	t.Helper()
	m, err := observe.ParseMapping([]byte(vendorRefsMapping))
	if err != nil {
		t.Fatal(err)
	}
	return newBaselineHarnessWith(t, []string{recordsRoute}, func(c *config.Config) {
		c.Feeds[0].Mapping = m
		if adjust != nil {
			adjust(c)
		}
	})
}

// recordRef is the ref of record i of distinct records.
func recordRef(i, distinct int) string { return fmt.Sprintf("%s%03d", recordMarker, i%distinct) }

// sendReads sends n reads of the records route by the vendor credential
// through the live feed, spread over span from at. Read i returns record i
// mod distinct.
func (b *baselineHarness) sendReads(n, distinct int, at time.Time, span time.Duration) {
	b.t.Helper()
	for i := range n {
		b.sent++
		b.feed.send(b.t, fmt.Appendf(nil,
			`{"time":%q,"level":"INFO","msg":"request.completed","method":"GET","route":%q,"status":200,"request_id":%q,"credential":%q,"records":[%q]}`,
			at.Add(time.Duration(i)*span/time.Duration(n)).Format(time.RFC3339Nano), recordsRoute, fmt.Sprintf("srv-%d", b.sent),
			vendorCred, recordRef(i, distinct)))
	}
	eventuallyTrue(b.t, fmt.Sprintf("the feed stored %d observations", b.sent-b.before), func() bool {
		return liveStatus(b.t, b.store, demoApp).Stored == b.sent-b.before
	})
}

// recordReads stores reads as sendReads does, without the stream.
func (b *baselineHarness) recordReads(n, distinct int, at time.Time, span time.Duration) {
	b.t.Helper()
	b.recordPairReads(vendorCred, n, distinct, 0, at, span)
}

// recordPairReads stores n reads of the records route by cred, without the
// stream, spread over span from at. Read i returns record i mod distinct,
// and the first noRefs reads carry no record refs.
func (b *baselineHarness) recordPairReads(cred string, n, distinct, noRefs int, at time.Time, span time.Duration) {
	b.t.Helper()
	batch := make([]observe.Observation, 0, n)
	for i := range n {
		b.recorded++
		o := observe.Observation{Source: demoApp, Service: demoApp, Environment: "production",
			Time: at.Add(time.Duration(i) * span / time.Duration(n)), RequestID: fmt.Sprintf("rec-%d", b.recorded),
			Operation: "GET " + recordsRoute, Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: cred}
		if i >= noRefs {
			o.RecordRefs = []string{recordRef(i, distinct)}
		}
		batch = append(batch, o)
	}
	if _, err := b.store.RecordObservations(ctx, demoApp, batch, time.Now()); err != nil {
		b.t.Fatal(err)
	}
}

// noRecordRefs checks that no answer of the operator API, no stored case
// and no detector log names a record ref. The observations themselves keep
// the opaque refs, so the database file is not checked.
func (b *baselineHarness) noRecordRefs(inc cases.Incident) {
	b.t.Helper()
	answers := map[string]string{}
	for _, call := range []struct{ path, auth string }{
		{"/v1/incidents", "bearer " + operatorToken},
		{"/v1/incidents/" + inc.CaseID(), "bearer " + operatorToken},
		{"/v1/coverage", "bearer " + operatorToken},
		{"/cases/" + inc.CaseID(), "basic " + operatorToken},
	} {
		status, _, body := b.operatorCall(http.MethodGet, call.path, call.auth, "")
		if status != http.StatusOK {
			b.t.Fatalf("GET %s = %d", call.path, status)
		}
		answers[call.path] = body
	}
	rec, err := b.store.CaseRecord(ctx, inc.ID)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, f := range rec.Findings {
		answers["the stored case"] += string(f.CaseJSON) + f.CaseText
	}
	answers["the detector log"] = b.logs.String()
	for where, text := range answers {
		if strings.Contains(text, recordMarker) {
			b.t.Errorf("%s names a record ref", where)
		}
	}
}

// A moderate breadth case wakes Jón when inference is down: the triage
// cannot finish, and its page goes out after the last attempt. No page goes
// out before the triage ends.
func TestBaselineBreadthPagesWhenTriageCannotFinish(t *testing.T) {
	b := newBreadthHarness(t, nil)
	for h := range 7 {
		b.sendReads(60, 3, hourAt(h), 5*time.Minute)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.sendReads(60, 60, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))
	incs := b.baselineCases()
	if len(incs) != 1 || incs[0].Severity != detect.Moderate {
		t.Fatalf("baseline cases = %+v, want one moderate case", incs)
	}
	b.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	for attempt := 1; attempt <= MaxJobAttempts; attempt++ {
		b.dispatch()
		b.w.deliverDue(ctx)
		if attempt < MaxJobAttempts && len(b.pages()) != 0 {
			t.Fatalf("pages after attempt %d = %v, want none before the triage ends", attempt, b.pages())
		}
		b.clock.Advance(2 * jobRetryBase)
	}
	b.w.deliverDue(ctx)
	rec := b.harness.record(incs[0].ID)
	want := "Triage could not finish. Open the case and decide what to do."
	if rec.Incident.State != cases.StateNeedsHuman || len(rec.Deliveries) != 1 || rec.Deliveries[0].Kind != cases.KindPage ||
		rec.Deliveries[0].Status != cases.DeliveryAccepted || rec.Deliveries[0].Symptom != want {
		t.Errorf("state %s, deliveries %+v; want one accepted page: %q", rec.Incident.State, rec.Deliveries, want)
	}
}

// Seven hours of the steady sync read three records each, 60 times. Then
// the same credential reads 60 distinct records with the same 60 requests.
// The detector opens one moderate breadth case with the checked counts. Its
// triage job expects the 60 requests of an ordinary window, never the 3
// records, and no page goes out yet. No answer, stored case or log names a
// record ref. No allowlist exists: a job that reads every record under
// approval opens the same case, and the paging rule decides what pages.
func TestBaselineBreadthOpensAModerateCase(t *testing.T) {
	b := newBreadthHarness(t, nil)
	for h := range 7 {
		b.sendReads(60, 3, hourAt(h), 5*time.Minute)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.sendReads(60, 60, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))

	incs := b.baselineCases()
	if len(incs) != 1 {
		t.Fatalf("baseline cases = %+v, want one", incs)
	}
	inc := incs[0]
	if inc.Severity != detect.Moderate || inc.State != cases.StateTriaging || inc.Fingerprint.Signal != detect.BaselineBreadth ||
		inc.BaselineMembers != 60 || inc.Fingerprint.Operation != "GET "+recordsRoute || inc.Fingerprint.Key.CredentialRef != vendorCred {
		t.Errorf("case = %+v", inc)
	}
	rec, err := b.store.CaseRecord(ctx, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Jobs) != 1 || rec.Jobs[0].Step != cases.StepTriage || rec.Jobs[0].Signal == nil ||
		rec.Jobs[0].Signal.Reads != 60 || rec.Jobs[0].Signal.ExpectedRequests != 60 || len(rec.Deliveries) != 0 {
		t.Errorf("jobs %+v, deliveries %+v; want one triage expecting 60 requests, and no page", rec.Jobs, rec.Deliveries)
	}
	b.outboxFollowsSeverity()

	v, c := b.checked(inc.CaseID())
	if c.Headline.Kind != "breadth_change" {
		t.Errorf("checked case = %+v", c.Headline)
	}
	if got := c.fact(t, "distinct_records_read", hourAt(7)); got != 60 {
		t.Errorf("the window holds %d distinct records, want 60", got)
	}
	for k := 1; k <= 7; k++ {
		if got := c.fact(t, "distinct_records_read", hourAt(7-k)); got != 3 {
			t.Errorf("prior window %d holds %d distinct records, want 3", k, got)
		}
		if got := c.fact(t, "successful", hourAt(7-k)); got != 60 {
			t.Errorf("prior window %d holds %d reads, want the flat 60", k, got)
		}
	}
	for m, want := range map[string]int64{"prior_median_distinct_records": 3, "breadth_threshold": 50, "prior_windows_ordinary": 7} {
		if got := c.fact(t, m, spanFrom(hourAt(7))); got != want {
			t.Errorf("%s = %d, want %d", m, got, want)
		}
	}
	if !strings.Contains(v.Baseline.Text, "60 successful requests for GET /v1/records from credential cred_vendor read 60 distinct records, "+
		"at or above the breadth threshold of 50 that the ordinary prior windows set.") {
		t.Errorf("case text:\n%s", v.Baseline.Text)
	}
	if v.Title != "Breadth change against the baseline" || v.Severity != "moderate" {
		t.Errorf("view = %q, %q", v.Title, v.Severity)
	}
	b.noRecordRefs(inc)
}

// A window over max_rows still opens the breadth case: the detector counts
// distinct refs in SQL and copies no row. The case holds the counts, and
// it names no record ref.
func TestBaselineBreadthOverTheRowCap(t *testing.T) {
	b := newBreadthHarness(t, func(c *config.Config) { c.Baseline.MaxRows = 400 })
	for h := range 7 {
		b.recordReads(60, 3, hourAt(h), 5*time.Minute)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.recordReads(60, 60, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))

	incs := b.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineBreadth || incs[0].Severity != detect.Moderate ||
		incs[0].BaselineMembers != 60 || incs[0].Fingerprint.Key.CredentialRef != vendorCred {
		t.Fatalf("cases = %+v, want one counted breadth case", incs)
	}
	v := b.caseJSON("/v1/incidents/" + incs[0].CaseID())
	for _, want := range []string{
		"The detector counted this window in SQL: it and its seven prior windows hold 480 rows, more than baseline.max_rows (400).",
		"60 successful requests for GET /v1/records from credential cred_vendor read 60 distinct records, at or above the breadth threshold of 50.",
		"The breadth rule compares the distinct records that credential cred_vendor on GET /v1/records read:",
		"2026-12-20 01:10  6 back   3 distinct records",
		"2026-12-20 07:10  window   60 distinct records",
		"7 prior windows are ordinary, and their median is 3 distinct records. The breadth threshold is 5 times the median and at least 50, so it is 50.",
	} {
		if v.Baseline == nil || !v.Baseline.Counted || !strings.Contains(v.Baseline.Text, want) {
			t.Errorf("case view lacks %q: %+v", want, v.Baseline)
		}
	}
	if got := b.coverageJSON().Feeds[0].Baseline; got.Reason != cases.BaselineTooManyRows {
		t.Errorf("baseline coverage = %+v", got)
	}
	// The counted case's triage job also expects the 60 requests of an
	// ordinary window, never its 3 records.
	if rec := b.harness.record(incs[0].ID); len(rec.Jobs) != 1 || rec.Jobs[0].Signal == nil ||
		rec.Jobs[0].Signal.Reads != 60 || rec.Jobs[0].Signal.ExpectedRequests != 60 {
		t.Errorf("jobs = %+v, want one expecting 60 requests", rec.Jobs)
	}
	b.outboxFollowsSeverity()
	b.noRecordRefs(incs[0])
}

// outboxPages counts the pages in the outbox, of any case.
func (b *baselineHarness) outboxPages() int {
	b.t.Helper()
	n := 0
	for _, d := range b.deliveries() {
		if d.Kind == cases.KindPage {
			n++
		}
	}
	return n
}

// The owner's fixture, live: in the same 660 reads, B reads 100 distinct
// records across its 300 reads. With one record list of A missing, the one
// surge case shows B's increase and A's unknown breadth, from the checked
// case and from the grouped SQL counts. With A's list restored, it shows
// both increases. Either way the window opens one case, with its one page,
// and no answer names a record ref.
func TestBaselineOwnersFixtureKeepsBothCallers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		maxRows int
		missing bool
		text    []string
	}{
		{"snapshot, A lacks one list", 0, true, []string{
			"Under the breadth rule, 7 prior windows are ordinary for credential cred_b on this operation, and their median is 1 distinct record.",
			"In the window, credential cred_b on this operation read 100 distinct records.",
			"For credential cred_a on GET /v1/records, 1 successful request in the case window and the 7 ordinary prior windows carries no record refs.",
		}},
		{"snapshot, A's list restored", 0, false, []string{
			"In the window, credential cred_b on this operation read 100 distinct records.",
			"In the window, credential cred_a on this operation read 60 distinct records.",
		}},
		{"grouped counts, A lacks one list", 400, true, []string{
			"The breadth rule compares the distinct records that credential cred_b on GET /v1/records read:",
			"2026-12-20 07:10  window   100 distinct records",
			"2026-12-20 05:10  2 back   unknown: 1 without record refs",
			"1 successful request in the window and the ordinary prior windows carries no record refs.",
		}},
		{"grouped counts, A's list restored", 400, false, []string{
			"The breadth rule compares the distinct records that credential cred_b on GET /v1/records read:",
			"The breadth rule compares the distinct records that credential cred_a on GET /v1/records read:",
			"2026-12-20 07:10  window   60 distinct records",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBreadthHarness(t, func(c *config.Config) {
				if tc.maxRows > 0 {
					c.Baseline.MaxRows = tc.maxRows
				}
			})
			for h := range 7 {
				noRefs := 0
				if tc.missing && h == 5 {
					noRefs = 1
				}
				b.recordPairReads("cred_a", 60, 3, noRefs, hourAt(h), 5*time.Minute)
				b.recordPairReads("cred_b", 1, 1, 0, hourAt(h), 5*time.Minute)
				b.recordPairReads("cred_c", 1, 1, 0, hourAt(h), 5*time.Minute)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.recordPairReads("cred_a", 60, 60, 0, hourAt(7), time.Minute)
			b.recordPairReads("cred_b", 300, 100, 0, hourAt(7), time.Minute)
			b.recordPairReads("cred_c", 300, 1, 0, hourAt(7), time.Minute)
			b.evaluateAt(afterWindow(hourAt(7)))

			incs := b.baselineCases()
			if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineVolumeSurge || incs[0].BaselineMembers != 660 {
				t.Fatalf("baseline cases = %+v, want the route surge alone", incs)
			}
			if n := b.outboxPages(); n != 1 {
				t.Errorf("the outbox holds %d pages, want the surge's one", n)
			}
			v := b.caseJSON("/v1/incidents/" + incs[0].CaseID())
			if v.Baseline == nil || v.Baseline.Counted != (tc.maxRows > 0) {
				t.Fatalf("baseline view = %+v", v.Baseline)
			}
			for _, want := range tc.text {
				if !strings.Contains(v.Baseline.Text, want) {
					t.Errorf("case text lacks %q:\n%s", want, v.Baseline.Text)
				}
			}
			if tc.maxRows == 0 {
				var c breadthCase
				if err := json.Unmarshal(v.Baseline.Case, &c); err != nil {
					t.Fatal(err)
				}
				bRecords, aThreshold := c.value(0, "distinct_records_read", hourAt(7)), c.value(1, "breadth_threshold", spanFrom(hourAt(7)))
				if len(c.Headline.Breadth) != 2 || bRecords == nil || *bRecords != 100 || (aThreshold == nil) != tc.missing {
					t.Errorf("checked case = %+v: B %v, A's threshold %v", c.Headline, bRecords, aThreshold)
				}
			}
			b.outboxFollowsSeverity()
			b.noRecordRefs(incs[0])
		})
	}
}

// breadthCase is the part of a checked case that the breadth tests read.
type breadthCase struct {
	Headline struct {
		Kind    string   `json:"kind"`
		Breadth []string `json:"breadth_subsets"`
	} `json:"headline"`
	Facts []caseFact `json:"facts"`
}

// value is the fact of metric m from from of the case's breadth subset i,
// or nil.
func (c breadthCase) value(i int, m string, from time.Time) *int64 {
	if i >= len(c.Headline.Breadth) {
		return nil
	}
	for _, f := range c.Facts {
		if f.Subset == c.Headline.Breadth[i] && f.Metric == m && f.Window != nil && f.Window.From.Equal(from) {
			return f.Value
		}
	}
	return nil
}

// The owner's review case, live: A, B and C read the records route 60, 1
// and 1 times in each prior hour, then 60, 300 and 300 times, and A reads
// 60 distinct records instead of 3. The route crosses its surge threshold
// of 620, while no caller crosses its own. The detector opens one critical
// surge case, and it holds A's breadth comparison: from the checked case,
// and from the grouped SQL counts over max_rows. No second case opens, and
// nobody gets a page. Without one record list of A, the surge case says
// that A's breadth is unknown. No answer names a record ref.
func TestBaselineSurgeKeepsBreadthVisible(t *testing.T) {
	for _, tc := range []struct {
		name    string
		maxRows int
		missing bool
		text    []string
	}{
		{"snapshot", 0, false, []string{
			"Under the breadth rule, 7 prior windows are ordinary for credential cred_a on this operation, and their median is 3 distinct records.",
			"The surge already covers these requests, so the breadth change opens no case of its own.",
		}},
		{"snapshot without one record list", 0, true, []string{
			"For credential cred_a on GET /v1/records, 1 successful request in the case window and the 7 ordinary prior windows carries no record refs.",
		}},
		{"grouped counts", 400, false, []string{
			"660 successful requests for GET /v1/records, at or above the surge threshold of 620.",
			"The breadth rule compares the distinct records that credential cred_a on GET /v1/records read:",
			"2026-12-20 07:10  window   60 distinct records",
			"7 prior windows are ordinary, and their median is 3 distinct records. The breadth threshold is 5 times the median and at least 50, so it is 50.",
			"The surge already covers these requests, so the breadth change opens no case of its own.",
		}},
		{"grouped counts without one record list", 400, true, []string{
			"2026-12-20 05:10  2 back   unknown: 1 without record refs",
			"1 successful request in the window and the ordinary prior windows carries no record refs.",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBreadthHarness(t, func(c *config.Config) {
				if tc.maxRows > 0 {
					c.Baseline.MaxRows = tc.maxRows
				}
			})
			for h := range 7 {
				noRefs := 0
				if tc.missing && h == 5 {
					noRefs = 1
				}
				b.recordPairReads("cred_a", 60, 3, noRefs, hourAt(h), 5*time.Minute)
				b.recordPairReads("cred_b", 1, 1, 0, hourAt(h), 5*time.Minute)
				b.recordPairReads("cred_c", 1, 1, 0, hourAt(h), 5*time.Minute)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.recordPairReads("cred_a", 60, 60, 0, hourAt(7), time.Minute)
			b.recordPairReads("cred_b", 300, 1, 0, hourAt(7), time.Minute)
			b.recordPairReads("cred_c", 300, 1, 0, hourAt(7), time.Minute)
			b.evaluateAt(afterWindow(hourAt(7)))

			incs := b.baselineCases()
			if len(incs) != 1 {
				t.Fatalf("baseline cases = %+v, want the route surge alone", incs)
			}
			inc := incs[0]
			if inc.Fingerprint.Signal != detect.BaselineVolumeSurge || inc.Severity != detect.Critical || inc.BaselineMembers != 660 ||
				inc.Fingerprint.Key.CredentialRef != "" {
				t.Errorf("case = %+v, want the surge of the whole route", inc)
			}
			v := b.caseJSON("/v1/incidents/" + inc.CaseID())
			if v.Baseline == nil || v.Baseline.Counted != (tc.maxRows > 0) {
				t.Fatalf("baseline view = %+v", v.Baseline)
			}
			for _, want := range tc.text {
				if !strings.Contains(v.Baseline.Text, want) {
					t.Errorf("case text lacks %q:\n%s", want, v.Baseline.Text)
				}
			}
			if tc.maxRows == 0 {
				var c breadthCase
				if err := json.Unmarshal(v.Baseline.Case, &c); err != nil {
					t.Fatal(err)
				}
				records, median := c.value(0, "distinct_records_read", hourAt(7)), c.value(0, "prior_median_distinct_records", spanFrom(hourAt(7)))
				if c.Headline.Kind != "volume_surge" || len(c.Headline.Breadth) != 1 || records == nil || *records != 60 ||
					(median == nil) != tc.missing || (median != nil && *median != 3) {
					t.Errorf("checked case = %+v, records %v, median %v", c.Headline, records, median)
				}
			}
			if got := b.coverageJSON().Feeds[0].Baseline.BreadthUnknown; got != nil {
				t.Errorf("coverage shows %+v; the surge case already shows A's breadth", got)
			}
			b.outboxFollowsSeverity()
			b.noRecordRefs(inc)
		})
	}
}

// A window without a break, in which one pair's breadth is unknown because
// some reads list no records, shows in coverage: the window, the pair and
// the count of reads without refs, and never a ref. A later quiet window
// keeps it. Logs without any record refs never show it, from the checked
// case and from the grouped SQL counts alike. A break that opens no case,
// such as a new caller in a counted window, does not hide it.
func TestBaselineCoverageShowsUnknownBreadth(t *testing.T) {
	for _, tc := range []struct {
		name      string
		maxRows   int
		noRefs    int
		newCaller bool
		want      bool
	}{
		{"snapshot", 0, 10, false, true},
		{"grouped counts", 400, 10, false, true},
		{"logs without record refs", 0, 60, false, false},
		{"a new caller in a counted window", 400, 10, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBreadthHarness(t, func(c *config.Config) {
				if tc.maxRows > 0 {
					c.Baseline.MaxRows = tc.maxRows
				}
			})
			for h := range 7 {
				noRefs := 0
				if h == 4 || tc.noRefs == 60 {
					noRefs = tc.noRefs
				}
				b.recordPairReads(vendorCred, 60, 3, noRefs, hourAt(h), 5*time.Minute)
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			windowRefs := 0
			if tc.noRefs == 60 {
				windowRefs = 60
			}
			b.recordPairReads(vendorCred, 60, 60, windowRefs, hourAt(7), time.Minute)
			if tc.newCaller {
				b.recordPairReads("cred_new", 5, 5, 0, hourAt(7), time.Minute)
			}
			b.evaluateAt(afterWindow(hourAt(7)))
			if incs := b.baselineCases(); len(incs) != 0 {
				t.Fatalf("baseline cases = %+v, want none", incs)
			}
			want := &cases.BaselineUnknownBreadth{WindowStart: hourAt(7), WindowEnd: hourAt(7).Add(5 * time.Minute),
				Operation: "GET " + recordsRoute, Credential: vendorCred, WithoutRefs: 10}
			if !tc.want {
				want = nil
			}
			for _, at := range []time.Time{afterWindow(hourAt(7)), afterWindow(hourAt(7).Add(5 * time.Minute))} {
				b.evaluateAt(at)
				got := b.coverageJSON().Feeds[0].Baseline.BreadthUnknown
				if (got == nil) != (want == nil) || (got != nil && (!got.WindowStart.Equal(want.WindowStart) ||
					!got.WindowEnd.Equal(want.WindowEnd) || got.Operation != want.Operation || got.Credential != want.Credential ||
					got.NoCredential || got.WithoutRefs != want.WithoutRefs)) {
					t.Errorf("at %s: breadth unknown = %+v, want %+v", at, got, want)
				}
			}
			_, _, body := b.operatorCall(http.MethodGet, "/v1/coverage", "bearer "+operatorToken, "")
			if strings.Contains(body, recordMarker) || strings.Contains(b.logs.String(), recordMarker) {
				t.Error("coverage or the detector log names a record ref")
			}
		})
	}
}

// The verifier's probe, live: A and D each read the records route 60 times
// over 3 records in every prior hour, and B, C, E and F once. Then A reads
// 60 distinct records, D 55, and B, C, E and F 285 times each. The route
// crosses its surge threshold of 1240, and no caller crosses its own. The
// one surge case holds both comparisons, from the checked case and from
// the grouped SQL counts. Without one of D's record lists, D's breadth is
// unknown, A's comparison stays, and so does the surge.
func TestBaselineSurgeKeepsEveryBroadCaller(t *testing.T) {
	for _, tc := range []struct {
		name    string
		maxRows int
		missing bool
		text    []string
	}{
		{"snapshot", 0, false, []string{
			"In the window, credential cred_a on this operation read 60 distinct records.",
			"In the window, credential cred_d on this operation read 55 distinct records.",
		}},
		{"snapshot without one record list of D", 0, true, []string{
			"In the window, credential cred_a on this operation read 60 distinct records.",
			"For credential cred_d on GET /v1/records, 1 successful request in the case window and the 7 ordinary prior windows carries no record refs.",
		}},
		{"grouped counts", 400, false, []string{
			"1,260 successful requests for GET /v1/records, at or above the surge threshold of 1,240.",
			"The breadth rule compares the distinct records that credential cred_a on GET /v1/records read:",
			"The breadth rule compares the distinct records that credential cred_d on GET /v1/records read:",
			"2026-12-20 07:10  window   55 distinct records",
		}},
		{"grouped counts without one record list of D", 400, true, []string{
			"The breadth rule compares the distinct records that credential cred_a on GET /v1/records read:",
			"2026-12-20 04:10  3 back   unknown: 1 without record refs",
			"1 successful request in the window and the ordinary prior windows carries no record refs.",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBreadthHarness(t, func(c *config.Config) {
				if tc.maxRows > 0 {
					c.Baseline.MaxRows = tc.maxRows
				}
			})
			for h := range 7 {
				noRefs := 0
				if tc.missing && h == 4 {
					noRefs = 1
				}
				b.recordPairReads("cred_a", 60, 3, 0, hourAt(h), 5*time.Minute)
				b.recordPairReads("cred_d", 60, 3, noRefs, hourAt(h), 5*time.Minute)
				for _, cred := range []string{"cred_b", "cred_c", "cred_e", "cred_f"} {
					b.recordPairReads(cred, 1, 1, 0, hourAt(h), 5*time.Minute)
				}
			}
			b.evaluateAt(hourAt(7).Add(30 * time.Second))
			b.recordPairReads("cred_a", 60, 60, 0, hourAt(7), time.Minute)
			b.recordPairReads("cred_d", 60, 55, 0, hourAt(7), time.Minute)
			for _, cred := range []string{"cred_b", "cred_c", "cred_e", "cred_f"} {
				b.recordPairReads(cred, 285, 1, 0, hourAt(7), time.Minute)
			}
			b.evaluateAt(afterWindow(hourAt(7)))

			incs := b.baselineCases()
			if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineVolumeSurge || incs[0].BaselineMembers != 1260 {
				t.Fatalf("baseline cases = %+v, want the route surge alone", incs)
			}
			v := b.caseJSON("/v1/incidents/" + incs[0].CaseID())
			if v.Baseline == nil || v.Baseline.Counted != (tc.maxRows > 0) {
				t.Fatalf("baseline view = %+v", v.Baseline)
			}
			for _, want := range tc.text {
				if !strings.Contains(v.Baseline.Text, want) {
					t.Errorf("case text lacks %q:\n%s", want, v.Baseline.Text)
				}
			}
			if tc.maxRows == 0 {
				var c breadthCase
				if err := json.Unmarshal(v.Baseline.Case, &c); err != nil {
					t.Fatal(err)
				}
				a, d := c.value(0, "distinct_records_read", hourAt(7)), c.value(1, "distinct_records_read", hourAt(7))
				dThreshold := c.value(1, "breadth_threshold", spanFrom(hourAt(7)))
				if len(c.Headline.Breadth) != 2 || a == nil || *a != 60 || d == nil || *d != 55 || (dThreshold == nil) != tc.missing {
					t.Errorf("checked case = %+v: A %v, D %v, D's threshold %v", c.Headline, a, d, dThreshold)
				}
			}
			b.outboxFollowsSeverity()
			b.noRecordRefs(incs[0])
		})
	}
}

// Nothing in the baseline knows an approved job, so an indexer that reads
// every record, with flat volume, opens the same moderate breadth case as
// anyone. The case asks for review and names an approved job as one
// explanation. It never calls the reads misuse. Whether the case pages is
// the paging rule's decision.
func TestBaselineBreadthOfAnIndexerIsNoMisuse(t *testing.T) {
	b := newBreadthHarness(t, nil)
	for h := range 7 {
		b.recordPairReads("cred_indexer", 60, 3, 0, hourAt(h), 5*time.Minute)
	}
	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.recordPairReads("cred_indexer", 60, 60, 0, hourAt(7), time.Minute)
	b.evaluateAt(afterWindow(hourAt(7)))

	incs := b.baselineCases()
	if len(incs) != 1 || incs[0].Fingerprint.Signal != detect.BaselineBreadth || incs[0].Severity != detect.Moderate {
		t.Fatalf("cases = %+v, want one moderate breadth case", incs)
	}
	v := b.caseJSON("/v1/incidents/" + incs[0].CaseID())
	if v.Title != "Breadth change against the baseline" ||
		!strings.Contains(v.Baseline.Text, "Broader access needs review. An approved job, such as an indexer, can explain it.") {
		t.Errorf("view = %q:\n%s", v.Title, v.Baseline.Text)
	}
	for _, path := range []struct{ path, auth string }{
		{"/v1/incidents/" + incs[0].CaseID(), "bearer " + operatorToken},
		{"/cases/" + incs[0].CaseID(), "basic " + operatorToken},
	} {
		_, _, body := b.operatorCall(http.MethodGet, path.path, path.auth, "")
		if strings.Contains(strings.ToLower(body), "misuse") {
			t.Errorf("%s calls the indexer's reads misuse", path.path)
		}
	}
	b.outboxFollowsSeverity()
}
