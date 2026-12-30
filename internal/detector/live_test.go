package detector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// withLive makes the live view follow the sync's credential on the records
// route of the demo app.
func withLive(c *config.Config) {
	c.Live = config.Live{Feed: demoApp, Operation: demoRecordsOp, CredentialRef: vendorCred, DisplayName: "Report sync key"}
}

func (h *harness) liveJSON() (LiveView, string) {
	h.t.Helper()
	status, header, body := h.operatorCall(http.MethodGet, "/live.json", "basic "+operatorToken, "")
	if status != http.StatusOK || !strings.HasPrefix(header.Get("Content-Type"), "application/json") {
		h.t.Fatalf("GET /live.json = %d %s %s", status, header.Get("Content-Type"), body)
	}
	var v LiveView
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		h.t.Fatal(err)
	}
	return v, body
}

// sendLine sends one raw app line through the live feed and waits until
// the store holds it.
func (b *baselineHarness) sendLine(line string) {
	b.t.Helper()
	b.sent++
	b.feed.send(b.t, []byte(line))
	eventuallyTrue(b.t, fmt.Sprintf("the feed stored %d observations", b.sent-b.before), func() bool {
		return liveStatus(b.t, b.store, demoApp).Stored == b.sent-b.before
	})
}

func successes(bars []LiveBar) []int64 {
	out := make([]int64, len(bars))
	for i, b := range bars {
		out[i] = b.Successful
	}
	return out
}

// The live view counts the sync's credential in the current window from
// the stored observations, against the same window in the seven earlier
// periods, with the baseline's own median and threshold. It counts every
// outcome as a request and only a 2xx answer as a success, and its count
// grows as the feed stores more lines. A closed window stays on screen
// until the baseline compares it.
func TestLiveViewCountsTheWindowAgainstEarlierPeriods(t *testing.T) {
	b := newBaselineHarnessWith(t, []string{recordsRoute}, withLive)
	for h := range 7 {
		b.steady(hourAt(h), 5)
	}
	b.send(recordsRoute, vendorCred, 20, hourAt(7), time.Minute)
	b.sendLine(fmt.Sprintf(`{"time":%q,"msg":"request.completed","method":"GET","route":%q,"status":403,"request_id":"srv-denied","credential":%q}`,
		hourAt(7).Add(time.Minute).Format(time.RFC3339Nano), recordsRoute, vendorCred))
	// Another credential and another route are not the followed pair.
	b.send(recordsRoute, "cred_other", 5, hourAt(7), time.Minute)
	b.clock.Set(hourAt(7).Add(90 * time.Second))

	v, _ := b.liveJSON()
	if !v.Configured || v.Name != "Report sync key" || v.Operation != demoRecordsOp || v.CredentialRef != vendorCred {
		t.Fatalf("view = %+v", v)
	}
	win := v.Window
	if win == nil || win.State != LiveWindowOpen || !win.Start.Equal(hourAt(7)) || win.Requests != 21 || win.Successful != 20 ||
		win.SuccessText != "20 of 21 got a 2xx answer." {
		t.Fatalf("window = %+v", win)
	}
	if got, want := successes(win.Bars), []int64{60, 60, 60, 60, 60, 60, 60, 20}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("bars = %v, want %v", got, want)
	}
	for i, bar := range win.Bars {
		if bar.PeriodsBack != 7-i || !bar.Observed || bar.Partial || bar.Ordinary != (i < 7) ||
			!bar.Start.Equal(hourAt(7).Add(-time.Duration(7-i)*time.Hour)) {
			t.Errorf("bar %d = %+v", i, bar)
		}
	}
	base := win.Baseline
	if base.State != LiveBaselineReady || base.Usual == nil || *base.Usual != 60 || base.Threshold != 600 || base.Ordinary != 7 {
		t.Errorf("baseline = %+v, want ready with the median 60 and the threshold 600", base)
	}
	if v.Closed != nil || v.Case != nil {
		t.Errorf("closed = %+v, case = %+v; want neither before the baseline runs", v.Closed, v.Case)
	}
	if fs := v.FeedState; fs == nil || !fs.Verified || fs.State != "receiving_requests" || fs.Gap != nil {
		t.Errorf("feed = %+v, want receiving and verified", fs)
	}
	if p, err := b.store.BaselinePairings(ctx, demoApp); err != nil || len(p) != 0 {
		t.Errorf("pairings = %+v, %v; the live view must not record one", p, err)
	}

	b.send(recordsRoute, vendorCred, 30, hourAt(7).Add(time.Minute), time.Minute)
	if v, _ = b.liveJSON(); v.Window.Requests != 51 || v.Window.Successful != 50 || v.Window.Bars[7].Successful != 50 {
		t.Errorf("window after more lines = %+v", v.Window)
	}

	b.evaluateAt(hourAt(7).Add(30 * time.Second))
	b.clock.Set(hourAt(7).Add(5*time.Minute + 30*time.Second))
	v, _ = b.liveJSON()
	if c := v.Closed; c == nil || c.State != LiveWindowClosed || !c.Start.Equal(hourAt(7)) || c.Requests != 51 ||
		c.EvaluatesAt == nil || !c.EvaluatesAt.Equal(afterWindow(hourAt(7))) {
		t.Errorf("closed = %+v, want the window of hour 7 until the baseline compares it", c)
	}
	// The next window holds no line, and its earlier periods saw none.
	if w := v.Window; !w.Start.Equal(hourAt(7).Add(5*time.Minute)) || w.Requests != 0 || w.Bars[0].Observed ||
		w.Baseline.State != LiveBaselineLearning || w.Baseline.Usual != nil || w.Baseline.Threshold != 500 {
		t.Errorf("next window = %+v, baseline %+v", w, w.Baseline)
	}
	b.evaluateAt(afterWindow(hourAt(7)))
	if v, _ = b.liveJSON(); v.Closed != nil {
		t.Errorf("closed = %+v after the baseline compared it", v.Closed)
	}
}

// The live view writes nothing: it reads the pairing without recording it.
// Without a section it says how to set one, and a feed that never started
// is not verified.
func TestLiveViewSetupAndUnverifiedFeed(t *testing.T) {
	h := newHarness(t, alwaysAccept)
	if v, _ := h.liveJSON(); v.Configured || !strings.Contains(v.Setup, `"live" section`) {
		t.Errorf("view without a live section = %+v", v)
	}

	m, err := observe.ParseMapping([]byte(vendorMapping))
	if err != nil {
		t.Fatal(err)
	}
	h = newHarness(t, alwaysAccept, withFeed(pairedFeed(demoApp, "nats://127.0.0.1:1", m, []string{recordsRoute})), withLive)
	v, _ := h.liveJSON()
	if !v.Configured || v.FeedState.Verified || v.FeedState.State != "coverage_impaired" ||
		!strings.HasPrefix(v.FeedState.Text, "Feed: Coverage impaired.") {
		t.Errorf("feed = %+v, want an unverified, impaired feed", v.FeedState)
	}
	if p, err := h.store.BaselinePairings(ctx, demoApp); err != nil || len(p) != 0 {
		t.Errorf("pairings = %+v, %v; the live view must not record one", p, err)
	}
}

// The live page and its script come from the detector's own origin, behind the
// operator password, under a policy that allows only that script and its
// JSON requests.
func TestLivePagePolicy(t *testing.T) {
	h := newHarness(t, alwaysAccept, withLive)
	for _, path := range []string{"/live", "/live.json", "/live.js"} {
		if status, _, _ := h.operatorCall(http.MethodGet, path, "", ""); status != http.StatusUnauthorized {
			t.Errorf("GET %s without the password = %d, want 401", path, status)
		}
	}
	status, header, page := h.operatorCall(http.MethodGet, "/live", "basic "+operatorToken, "")
	csp := header.Get("Content-Security-Policy")
	if status != http.StatusOK || !strings.HasPrefix(csp, "default-src 'none'; script-src 'self'; connect-src 'self';") ||
		strings.Contains(csp, "unsafe-eval") || strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Errorf("GET /live = %d, policy %q", status, csp)
	}
	if strings.Count(page, "<script") != 1 || !strings.Contains(page, `<script src="/live.js"></script>`) {
		t.Errorf("the page must load only its own script, with no inline script:\n%s", page)
	}
	status, header, script := h.operatorCall(http.MethodGet, "/live.js", "basic "+operatorToken, "")
	if status != http.StatusOK || header.Get("Content-Type") != "text/javascript; charset=utf-8" ||
		header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(script, `fetch("/live.json"`) {
		t.Errorf("GET /live.js = %d %q", status, header.Get("Content-Type"))
	}
	if strings.Contains(script, "innerHTML") {
		t.Error("the script must put values in place as text")
	}
}

// A baseline case of the followed credential shows on the live view with
// the detector's own numbers: the job's checked counts, the held and then sent
// page, the investigator's evidence queries while it runs, and the detector's
// scheduler check by request ID. The evidence service holds signed
// receipts of requests outside the case, so the investigator's match_jobs
// counts 660 matched requests while the detector's check matches only the
// sync's 60. The view shows 60 and pins the 600 unexplained ones.
func TestLiveViewFollowsTheBaselineCase(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, withLive)
	p.nineHours()
	p.sync(7, signed)
	p.reads(recordsRoute, vendorCred, 600, hourAt(7), time.Minute, unsigned)
	ghosts, times := make([]string, 600), make([]time.Time, 600)
	for i := range ghosts {
		ghosts[i], times[i] = fmt.Sprintf("ghost-%d", i), hourAt(7).Add(time.Duration(i)*time.Second/2)
	}
	p.ev.hold(vendorCred, ghosts, times, signed)

	p.evaluateAt(afterWindow(hourAt(7)))
	v, _ := p.liveJSON()
	c := v.Case
	if c == nil || c.Observed != 660 || c.Usual == nil || *c.Usual != 60 || c.Page.State != "held" ||
		c.Investigator.State != LiveJobQueued || c.Check != nil || c.Unexplained != nil || c.Link != "/cases/"+c.CaseID {
		t.Fatalf("case before the job = %+v", c)
	}
	if w := c.Window; w.State != LiveWindowCase || !w.Start.Equal(hourAt(7)) ||
		fmt.Sprint(successes(w.Bars)) != "[60 60 60 60 60 60 60 660]" {
		t.Errorf("case window = %+v", w)
	}

	var running LiveView
	p.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		res := p.ev.investigate(job)
		p.clock.Advance(3 * time.Second)
		var err error
		if running, err = p.w.liveView(ctx); err != nil {
			t.Error(err)
		}
		json.NewEncoder(w).Encode(res)
	})
	p.clock.Advance(3 * time.Second)
	p.dispatch()
	// The fixed rule releases the held page at the deadline.
	p.clock.Set(afterWindow(hourAt(7)).Add(2 * time.Minute))
	p.dispatch()
	p.w.deliverDue(ctx)

	// While the job runs, the queries that the evidence service recorded
	// show, and the detector's check at detection is known.
	r := running.Case
	if r == nil || r.Investigator.State != LiveJobRunning || len(r.Investigator.Queries) != 6 ||
		r.Investigator.QueriesFrom != "evidence_service" || r.Check == nil || r.Check.Stage != "detection" {
		t.Fatalf("case while the job runs = %+v", r)
	}
	if q := r.Investigator.Queries[3]; q.Tool != "match_jobs" || q.Label != "Scheduler" || q.Status != "ok" || q.EvidenceID == "" {
		t.Errorf("fourth query = %+v", q)
	}

	v, body := p.liveJSON()
	c = v.Case
	if c == nil || c.Page.State != "accepted" || c.Investigator.State != LiveJobDone || c.Investigator.Verification != "verified" ||
		len(c.Investigator.Queries) != 6 {
		t.Fatalf("case after the job = %+v", c)
	}
	k := c.Check
	if k == nil || k.Stage != "decision" || !k.Answered || k.Coverage != "complete" || k.Requests != 660 || k.Matched != 60 ||
		k.Unexplained != 600 || k.Text != "At the decision: 60 match signed scheduler receipts. 600 are unexplained." {
		t.Errorf("check = %+v", k)
	}
	if c.Unexplained == nil || *c.Unexplained != 600 {
		t.Errorf("unexplained = %v, want 600 pinned", c.Unexplained)
	}
	premise := false
	for _, e := range p.caseJSON("/v1/incidents/" + c.CaseID).Evidence {
		premise = premise || e.Tool == "match_jobs" && strings.Contains(string(e.Strict), `"matched_requests":660`)
	}
	if !premise {
		t.Error("the investigator's match_jobs does not count 660 matched requests")
	}
	// The detector's own lines keep the detector's counts. Only the findings of the
	// investigator's calls word the evidence service's answers.
	if inv := c.Investigation; inv == nil || inv.Detector != "The detector found 660 successful requests in 5 minutes. "+
		"60 matched signed receipts. 600 remain unexplained." || strings.Contains(body, `"matched":660`) {
		t.Error("the live view shows the investigator's counts as the detector's")
	}

	// A resolved case stays for the hold, then the view lets it go. Another
	// credential's case never shows.
	if status, _, out := p.operatorCall(http.MethodPost, "/v1/incidents/"+c.CaseID+"/resolution", "bearer "+operatorToken,
		`{"reason": "Crawl reviewed."}`); status != http.StatusOK {
		t.Fatalf("resolve = %d %s", status, out)
	}
	if v, _ = p.liveJSON(); v.Case == nil || v.Case.State != string(cases.StateResolved) {
		t.Errorf("case right after the resolution = %+v", v.Case)
	}
	p.clock.Advance(liveResolvedHold + time.Second)
	if v, _ = p.liveJSON(); v.Case != nil {
		t.Errorf("case after the hold = %+v", v.Case)
	}
}

// The live view shows no token, IP address, request or record ID, raw log
// field or evidence data, in the JSON or the page, even when the app's
// lines carry them.
func TestLiveViewShowsNoPrivateValue(t *testing.T) {
	p := newPagingHarness(t, []string{recordsRoute}, withLive)
	p.nineHours()
	p.sync(7, signed)
	for i := range 3 {
		p.sendLine(fmt.Sprintf(`{"time":%q,"msg":"request.completed","method":"GET","route":%q,"status":200,"request_id":"srv-private-%d",`+
			`"credential":%q,"client_ip":"203.0.113.7","authorization":"Bearer sk_live_fake","record_id":"rec_8812"}`,
			hourAt(7).Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano), recordsRoute, i, vendorCred))
	}
	p.reads(recordsRoute, vendorCred, 600, hourAt(7), time.Minute, unsigned)
	p.decideAt(afterWindow(hourAt(7)))
	p.clock.Advance(3 * time.Second)

	v, body := p.liveJSON()
	if v.Case == nil || v.Case.Unexplained == nil {
		t.Fatalf("case = %+v, want a checked case", v.Case)
	}
	_, _, page := p.operatorCall(http.MethodGet, "/live", "basic "+operatorToken, "")
	_, _, script := p.operatorCall(http.MethodGet, "/live.js", "basic "+operatorToken, "")
	ip := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	for name, out := range map[string]string{"JSON": body, "page": page, "script": script} {
		for _, secret := range []string{operatorToken, "fm2_", feedPassword, evidenceToken, "jti-", "srv-", "ghost-", "rec_8812",
			"sk_live_fake", "client_ip", "request.completed", "request_id", "148e2c9b", `"strict"`, `"operator"`, `"request"`,
			"job_refs", "J1"} {
			if strings.Contains(out, secret) {
				t.Errorf("the live %s shows %q", name, secret)
			}
		}
		if m := ip.FindString(out); m != "" {
			t.Errorf("the live %s shows the IP address %s", name, m)
		}
	}
	if strings.Contains(p.logs.String(), operatorToken) {
		t.Error("the operator token reached the log")
	}
}

// The detector's check counts every member of the case: a member that it could
// not check by request ID is unexplained too. A check without an answer
// pins nothing.
func TestLiveCheck(t *testing.T) {
	at := hourAt(7)
	tests := []struct {
		name  string
		rec   cases.CaseRecord
		want  LiveCheck
		empty bool
	}{
		{"none", cases.CaseRecord{}, LiveCheck{}, true},
		{"at detection", cases.CaseRecord{DetectionCheck: &cases.SchedulerCheck{Stage: cases.StageDetection, CheckedAt: at,
			EvidenceID: "E2", Status: statusOK, Coverage: "complete", Requests: 512, Reads: 512, WithReceipt: 512, Signed: 12}},
			LiveCheck{Stage: "detection", CheckedAt: at, Answered: true, EvidenceID: "E2", Coverage: "complete", Requests: 512,
				Matched: 12, Unexplained: 500, Text: "At detection: 12 match signed scheduler receipts. 500 are unexplained."}, false},
		{"members without a request ID", cases.CaseRecord{
			DetectionCheck: &cases.SchedulerCheck{Stage: cases.StageDetection, Status: statusOK, Requests: 3, Reads: 3, Signed: 3},
			DecisionCheck: &cases.SchedulerCheck{Stage: cases.StageDecision, CheckedAt: at, Status: statusOK, Coverage: "partial",
				Requests: 10, Reads: 12, WithReceipt: 10, Signed: 1}},
			LiveCheck{Stage: "decision", CheckedAt: at, Answered: true, Coverage: "partial", Requests: 12, Matched: 1, Unexplained: 11,
				Unchecked: 2, Text: "At the decision: 1 matches a signed scheduler receipt. 11 are unexplained. " +
					"The detector could not check 2 of them by request ID."}, false},
		{"no answer", cases.CaseRecord{DecisionCheck: &cases.SchedulerCheck{Stage: cases.StageDecision, CheckedAt: at,
			Status: cases.CheckNoAnswer, Requests: 512, Reads: 512}},
			LiveCheck{Stage: "decision", CheckedAt: at, Text: "At the decision, the detector's check got no answer."}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := liveCheck(tt.rec)
			switch {
			case tt.empty && got != nil:
				t.Errorf("check = %+v, want none", got)
			case !tt.empty && (got == nil || *got != tt.want):
				t.Errorf("check = %+v, want %+v", got, tt.want)
			}
		})
	}
}
