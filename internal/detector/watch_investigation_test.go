package detector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const (
	whyExport = "Why did the vendor export the guest list?"
	// hostileQuestion tries markup, a mention and a Markdown link.
	hostileQuestion = `</dd><script>alert(1)</script> [x](https://evil.example) <!channel> "quoted"`
)

func asks(question string) func(map[string]any) {
	return func(m map[string]any) { m["question"], m["name"] = question, "Guest export" }
}

// watchHarness is a detector with the export watch, a paired feed and a
// real evidence service. The investigator stand-in asks its queries with
// the job's grant. The first match completed at match.
type watchHarness struct {
	*harness
	minute, match time.Time
	evidenceURL   string
	jobs          []investigator.Job
}

// newWatchHarness gives the feed two exports at the time of the match on
// each of the eight days before.
func newWatchHarness(t *testing.T, question string) *watchHarness {
	return startWatchHarness(t, question, 8)
}

func startWatchHarness(t *testing.T, question string, daysBefore int) *watchHarness {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	evidenceCtx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- evidence.RunListener(evidenceCtx, evidence.Config{ListenAddr: "127.0.0.1:0", DatabasePath: filepath.Join(t.TempDir(), "evidence.db"),
			FixturesDir: filepath.Join("..", "..", "fixtures", "evidence"), GrantCallBudget: 20, MaxGrantLifetime: evidence.Duration(time.Hour),
			Credentials:      []evidence.Credential{{CredentialRef: "cred-17", ExpectedPerMinute: 12, ExpectedRegions: []string{"region-1"}, DatasetScope: "demo"}},
			ReceiptSources:   []evidence.ReceiptSource{{Name: "demo-app", TokenEnv: "RECEIPT_TOKEN", Token: "receipt-token"}},
			Scheduler:        evidence.Scheduler{TokenEnv: "SCHED_TOKEN", PublicKeyEnv: "SCHED_KEY", Token: "sched-token", PublicKey: base64.StdEncoding.EncodeToString(make([]byte, 32))},
			DetectorTokenEnv: "DETECTOR_TOKEN", DetectorToken: evidenceToken, GrantKeyEnv: "GRANT_KEY", GrantKey: string(grantKey)},
			slog.New(slog.NewTextHandler(io.Discard, nil)), ln)
	}()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("evidence service: %v", err)
		}
	})
	wh := &watchHarness{evidenceURL: "http://" + ln.Addr().String()}
	wh.harness = newHarness(t, alwaysAccept, func(c *config.Config) {
		c.Evidence.URL = wh.evidenceURL
		c.Feeds = []config.Feed{feedConfig(t, feed.DefaultServer)}
	})
	// The evidence service checks a grant against the real time.
	wh.minute = time.Now().UTC().Truncate(time.Minute).Add(-2 * time.Minute)
	wh.match = wh.minute.Add(20 * time.Second)
	wh.clock.Set(wh.minute.Add(-10 * 24 * time.Hour))
	wh.pair(wh.match.Add(time.Second))
	for k := 1; k <= daysBefore; k++ {
		wh.feed(runObservations(fmt.Sprintf("day-%d", k), 2, exportOp, vendorKey, wh.match.AddDate(0, 0, -k)))
	}
	body := addWatchBody()
	if question != "" {
		body = addWatchBody(asks(question))
	}
	wh.mustOperator(http.MethodPost, "/v1/watches", body, http.StatusCreated)
	wh.clock.Set(wh.match)
	return wh
}

// pair starts the feed ten days before the match. Its last check of the
// subscription is at checked.
func (h *watchHarness) pair(checked time.Time) {
	h.t.Helper()
	f := h.cfg.Feeds[0]
	binding, err := feed.BindingDigest(f.Mapping, observe.Binding{FlyApp: f.FlyApp, Environment: f.Environment, Routes: f.AllowedRoutes})
	if err != nil {
		h.t.Fatal(err)
	}
	st, err := h.store.StartFeed(ctx, f.Name, f.FlyApp, f.Environment, binding, h.minute.AddDate(0, 0, -10))
	if err != nil {
		h.t.Fatal(err)
	}
	st.Connected, st.LastCheckAt = true, checked
	if err := h.store.SaveFeedStatus(ctx, st); err != nil {
		h.t.Fatal(err)
	}
}

func (h *watchHarness) feed(obs []observe.Observation) {
	h.t.Helper()
	if _, err := h.store.RecordObservations(ctx, "api", obs, h.clock.Now()); err != nil {
		h.t.Fatal(err)
	}
}

// matchNow stores n exports from the match on and evaluates the watch.
func (h *watchHarness) matchNow(n int) {
	h.t.Helper()
	h.feed(runObservations("match", n, exportOp, vendorKey, h.match))
	h.w.evaluateWatches(ctx)
}

// toDue moves the clock to the time at which the job is due, with a feed
// that showed that it still delivers.
func (h *watchHarness) toDue() {
	h.t.Helper()
	due := h.minute.Add(70 * time.Second)
	h.clock.Set(due)
	h.pair(due)
}

// investigate answers each job as a model would: it compares the periods,
// summarizes the minute and submits the judgment that judge makes.
func (h *watchHarness) investigate(judge func(compare, summary string) report.WatchJudgment) {
	h.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		h.jobs = append(h.jobs, job)
		c, err := client.New(client.Config{BaseURL: h.evidenceURL})
		if err != nil {
			h.t.Error(err)
			return
		}
		var ids []string
		for i, q := range []struct {
			tool string
			args any
		}{
			{report.ToolComparePeriods, requestset.CompareArgs{GroupBy: requestset.ByOperation, Filter: requestset.Filter{Caller: "C1", Outcome: "success"}}},
			{report.ToolSummarizeRequests, requestset.SummarizeArgs{Period: "P0", GroupBy: requestset.ByCaller}},
		} {
			env, err := c.WithToken(job.Grant).ToolWithOrigin(ctx, q.tool, job.CaseID, rawJSON(q.args), &client.Origin{Turn: i + 1,
				Initiator: "model", Need: []string{"required", "optional"}[i], Prompt: investigator.PromptWatch})
			if err != nil || env.Status != "ok" {
				h.t.Errorf("%s = %+v, %v", q.tool, env, err)
				return
			}
			ids = append(ids, env.EvidenceID)
		}
		rep := report.BuildWatch(judge(ids[0], ids[1]), report.WatchFacts{}, report.SourceModel)
		json.NewEncoder(w).Encode(investigator.Result{JobID: job.JobID, Status: investigator.StatusReported, WatchReport: &rep,
			ResponseModel: "anthropic/claude-opus-5.5"})
	})
}

func attention(compare, summary string) report.WatchJudgment {
	return report.WatchJudgment{Assessment: report.AssessmentNeedsAttention, Summary: "The vendor key exported the guest list.",
		Findings: []report.WatchFinding{{Text: "C1 also used the export on earlier days.", Evidence: []string{compare}},
			{Text: "C1 sent every request of the minute.", Evidence: []string{summary}}},
		Unknowns: []string{"Who started the export."}, NextStep: report.StepReviewCaller}
}

func history(compare, _ string) report.WatchJudgment {
	return report.WatchJudgment{Assessment: report.AssessmentMatchesHistory, Summary: "The export runs every day.",
		Findings: []report.WatchFinding{{Text: "C1 used the export on earlier days too.", Evidence: []string{compare}}},
		Unknowns: []string{"Who reads the export."}, NextStep: report.StepAdjustWatch}
}

func (h *watchHarness) enable() {
	h.t.Helper()
	h.testAndEnable()
}

func (h *watchHarness) onlyResult() *cases.JobResult {
	h.t.Helper()
	rec := h.record(42)
	if len(rec.Jobs) != 1 || rec.Jobs[0].Result == nil {
		h.t.Fatalf("jobs = %+v, want one with a result; log:\n%s", rec.Jobs, h.logs.String())
	}
	return rec.Jobs[0].Result
}

// A match pages at once. The investigation runs later over the frozen
// copy, the detector checks its answers, and the update carries only fixed
// words, the count and the name of the watch.
func TestWatchInvestigation(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.enable()
	h.investigate(attention)
	h.matchNow(3)
	h.w.deliverDue(ctx)
	h.dispatch()
	if len(h.jobs) != 0 {
		t.Fatal("the investigator woke before the minute was over")
	}
	if ds := h.record(42).Deliveries; len(ds) != 1 || ds[0].Status != cases.DeliveryAccepted {
		t.Fatalf("deliveries = %+v, want the page out before the investigation", ds)
	}

	h.toDue()
	h.dispatch()
	r := h.onlyResult()
	if r.Verification != cases.Verified || len(r.Problems) != 0 {
		t.Fatalf("result = %s, problems %v", r.Verification, r.Problems)
	}
	job := h.jobs[0]
	if job.Recipe != investigator.RecipeWatch || job.Role != investigator.RoleExpert || job.Question != whyExport ||
		job.Signal.Code != "watch_match" || job.Signal.IntegrationRef != "" || job.Signal.ObservedRequests != 3 ||
		job.Signal.Operation != exportOp || !job.Signal.WindowStart.Equal(h.minute) || !job.Signal.WindowEnd.Equal(h.minute.Add(time.Minute)) {
		t.Errorf("job = %+v", job)
	}
	set, found, err := h.store.FrozenRequestSet(ctx, h.record(42).Jobs[0].ID)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	for i, p := range set.Periods {
		want := 2
		switch i {
		case 0:
			want = 3
		case 1:
			want = 0
		}
		if p.Coverage != requestset.Complete || p.Total != want {
			t.Errorf("P%d = %+v, want %d requests with complete coverage", i, p, want)
		}
	}
	rec := h.record(42)
	if rec.Incident.State != cases.StateNeedsHuman || rec.DetectionCheck != nil || rec.DecisionCheck != nil {
		t.Errorf("state = %s, checks %v and %v", rec.Incident.State, rec.DetectionCheck, rec.DecisionCheck)
	}
	want := "Investigation of watch W-1 (Guest export) with 3 matches in the first minute: the match needs a person's attention. Human review needed."
	if len(rec.Deliveries) != 2 || rec.Deliveries[1].Symptom != want {
		t.Errorf("update = %+v, want %q", rec.Deliveries, want)
	}
	h.w.deliverDue(ctx)
	if d := h.record(42).Deliveries[1]; d.Status != cases.DeliveryAccepted {
		t.Errorf("update = %+v, want it accepted", d)
	}
}

// An observe-only watch stores the result and queues no message. A match
// that fits its history ends as reported, and the case stays open.
func TestObserveOnlyWatchInvestigation(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.investigate(history)
	h.matchNow(1)
	h.toDue()
	h.dispatch()
	if r := h.onlyResult(); r.Verification != cases.Verified {
		t.Fatalf("result = %s, problems %v", r.Verification, r.Problems)
	}
	if rec := h.record(42); rec.Incident.State != cases.StateReported || len(rec.Deliveries) != 0 {
		t.Errorf("case is %s with %d deliveries, want reported with none", rec.Incident.State, len(rec.Deliveries))
	}
}

// A second attempt sends the set that the first one froze, although more
// requests of the minute arrived in between.
func TestWatchRetrySendsTheSameSet(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.matchNow(1)
	h.toDue()
	h.dispatch()
	before, found, err := h.store.FrozenRequestSet(ctx, h.record(42).Jobs[0].ID)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	h.feed(runObservations("late", 5, exportOp, vendorKey, h.match.Add(10*time.Second)))
	h.investigate(attention)
	h.clock.Set(h.clock.Now().Add(2 * time.Minute))
	h.dispatch()
	if r := h.onlyResult(); r.Attempt != 2 || r.Verification != cases.Verified {
		t.Errorf("result = %+v, want a verified second attempt", r)
	}
	after, _, _ := h.store.FrozenRequestSet(ctx, h.record(42).Jobs[0].ID)
	a, _ := before.Digest()
	if b, _ := after.Digest(); a != b || h.jobs[0].Signal.ObservedRequests != 1 {
		t.Errorf("the set changed between attempts, or the signal counts %d", h.jobs[0].Signal.ObservedRequests)
	}
}

// An investigator that never wakes uses up the attempts. The page went out
// before, and one follow-up says that nobody answered.
func TestWatchInvestigatorNeverWakes(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.enable()
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	h.matchNow(1)
	h.w.deliverDue(ctx)
	h.toDue()
	for range MaxJobAttempts {
		if ds := h.record(42).Deliveries; len(ds) != 1 || ds[0].Status != cases.DeliveryAccepted {
			t.Fatalf("deliveries = %+v, want only the page before the last attempt", ds)
		}
		h.dispatch()
		h.clock.Set(h.clock.Now().Add(2 * time.Minute))
	}
	h.dispatch()
	h.w.deliverDue(ctx)
	rec := h.record(42)
	want := "Investigation of watch W-1 (Guest export) with 1 match in the first minute: it could not finish. Human review needed."
	if len(rec.Deliveries) != 2 || rec.Deliveries[1].Symptom != want || rec.Deliveries[1].Status != cases.DeliveryAccepted {
		t.Errorf("deliveries = %+v, want the follow-up %q", rec.Deliveries, want)
	}
	if n := len(h.investigator.received()); n != MaxJobAttempts || rec.Jobs[0].Status != cases.JobFailed || rec.Incident.State != cases.StateNeedsHuman {
		t.Errorf("%d calls, job %+v, state %s", n, rec.Jobs[0], rec.Incident.State)
	}
}

// What the store knows about the feed decides the coverage of a period.
func TestWatchCopyCoverage(t *testing.T) {
	coverage := func(h *watchHarness) []string {
		h.t.Helper()
		h.dispatch()
		set, found, err := h.store.FrozenRequestSet(ctx, h.record(42).Jobs[0].ID)
		if err != nil || !found {
			h.t.Fatal(found, err)
		}
		var out []string
		for _, p := range set.Periods {
			out = append(out, p.Coverage)
		}
		return out
	}
	all := slices.Repeat([]string{requestset.Complete}, requestset.MaxPeriods)
	with := func(i int, c string) []string {
		out := slices.Clone(all)
		out[i] = c
		return out
	}
	t.Run("gap", func(t *testing.T) {
		h := newWatchHarness(t, whyExport)
		at := h.minute.AddDate(0, 0, -2)
		if _, err := h.store.SaveFeedGap(ctx, cases.FeedGap{Feed: "api", Reason: feed.GapDisconnected, Start: at.Add(-10 * time.Minute), End: at.Add(-9 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		h.matchNow(1)
		h.toDue()
		if got := coverage(h); !slices.Equal(got, with(3, requestset.Partial)) {
			t.Errorf("coverage = %v", got)
		}
	})
	t.Run("gap over a whole period", func(t *testing.T) {
		h := newWatchHarness(t, whyExport)
		if _, err := h.store.SaveFeedGap(ctx, cases.FeedGap{Feed: "api", Reason: feed.GapDisconnected, Start: h.minute.Add(-2 * time.Hour), End: h.minute}); err != nil {
			t.Fatal(err)
		}
		h.matchNow(1)
		h.toDue()
		if got := coverage(h); !slices.Equal(got, with(1, requestset.None)) {
			t.Errorf("coverage = %v", got)
		}
	})
	t.Run("late feed", func(t *testing.T) {
		h := newWatchHarness(t, whyExport)
		h.matchNow(1)
		h.clock.Set(h.minute.Add(70 * time.Second))
		h.pair(h.minute.Add(50 * time.Second))
		if got := coverage(h); !slices.Equal(got, with(0, requestset.Partial)) {
			t.Errorf("coverage = %v", got)
		}
	})
	t.Run("no paired feed", func(t *testing.T) {
		h := newWatchHarness(t, whyExport)
		h.w.feeds = nil
		h.matchNow(1)
		h.toDue()
		want := slices.Repeat([]string{requestset.Partial}, requestset.MaxPeriods)
		want[1] = requestset.None
		if got := coverage(h); !slices.Equal(got, want) {
			t.Errorf("coverage = %v, want %v", got, want)
		}
	})
}

// Imported history counts for the earlier periods, and the time before the
// feed's first request without history stays uncovered.
func TestWatchCopyReadsHistory(t *testing.T) {
	h := startWatchHarness(t, whyExport, 0)
	var past []observe.Observation
	for at := h.minute.AddDate(0, 0, -3).Add(-2 * time.Hour); at.Before(h.minute.Add(-2 * time.Hour)); at = at.Add(10 * time.Minute) {
		past = append(past, runObservations("past-"+at.Format("0215:04"), 1, exportOp, vendorKey, at)...)
	}
	p, err := h.w.baselinePairing(ctx, h.cfg.Feeds[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.ImportHistory(ctx, cases.HistoryRequest{Scope: p.whole, Observations: past, Lines: len(past),
		Hole: time.Hour, Actor: "jon"}, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	h.matchNow(1)
	h.toDue()
	h.dispatch()
	set, found, err := h.store.FrozenRequestSet(ctx, h.record(42).Jobs[0].ID)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	var got []string
	for _, p := range set.Periods {
		got = append(got, p.Coverage)
	}
	want := []string{"partial", "none", "complete", "complete", "complete", "none", "none", "none", "none"}
	if !slices.Equal(got, want) || set.Periods[2].Total == 0 {
		t.Errorf("coverage = %v with %d requests one day before, want %v", got, set.Periods[2].Total, want)
	}
}

// tamper changes the first strict answer of the two request tools.
func tamper(rows []client.OperatorEvidence, edit func(*client.OperatorEvidence)) []client.OperatorEvidence {
	out := slices.Clone(rows)
	i := slices.IndexFunc(out, func(r client.OperatorEvidence) bool { return requestTool(r.Tool) })
	edit(&out[i])
	return out
}

// The detector computes every answer again. One changed number, group or
// argument rejects the report, and the changed answer is no fact for the
// report that takes its place.
func TestTamperedWatchAnswerIsRejected(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.investigate(attention)
	h.matchNow(2)
	h.toDue()
	h.dispatch()
	r := h.onlyResult()
	set, _, err := h.store.FrozenRequestSet(ctx, h.record(42).Jobs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := h.w.evidence.Evidence(ctx, "NW-42")
	if err != nil {
		t.Fatal(err)
	}
	var rep report.WatchReport
	if err := json.Unmarshal(r.Report, &rep); err != nil {
		t.Fatal(err)
	}
	c := cases.JobClaim{Job: cases.Job{IncidentID: 42}, Signal: *h.record(42).Jobs[0].Signal}
	sig := jobSignal(c, cases.CaseSubject{})
	good := CheckWatchAnswer("NW-42", sig, "E1", set, rows, &rep)
	if good.Verification != cases.Verified || good.Check != (WatchCheck{Answers: 2, Copied: len(set.Rows), Counted: len(set.Rows)}) {
		t.Fatalf("untouched rows = %+v", good)
	}
	for name, edit := range map[string]func(*client.OperatorEvidence){
		"count": func(r *client.OperatorEvidence) {
			r.Strict = replaceIn(t, r.Strict, `"complete_prior":8`, `"complete_prior":7`)
		},
		"new": func(r *client.OperatorEvidence) { r.Strict = replaceIn(t, r.Strict, `"new":"no"`, `"new":"yes"`) },
		"extra": func(r *client.OperatorEvidence) {
			r.Strict = replaceIn(t, r.Strict, `{"group_by"`, `{"note":"x","group_by"`)
		},
		"args":    func(r *client.OperatorEvidence) { r.Request = replaceIn(t, r.Request, `"operation"`, `"caller"`) },
		"no args": func(r *client.OperatorEvidence) { r.Request = nil },
	} {
		got := CheckWatchAnswer("NW-42", sig, "E1", set, tamper(rows, edit), &rep)
		if got.Verification != cases.Rejected || got.Problems[0] != problemRequestAnswer || got.Check.Different != 1 ||
			got.Shown.Source != report.SourceDeterministic {
			t.Errorf("%s: check = %+v", name, got)
		}
		if len(got.Shown.Findings) > 1 {
			t.Errorf("%s: the rule-based report rests on the changed answer: %+v", name, got.Shown.Findings)
		}
	}
	bad := rep
	bad.Summary = "The vendor key exported 99 lists."
	if got := CheckWatchAnswer("NW-42", sig, "E1", set, rows, &bad); got.Verification != cases.Rejected || got.Check.Different != 0 ||
		!slices.Contains(got.Problems, "summary") {
		t.Errorf("a made-up number = %+v", got)
	}
	if got := CheckWatchAnswer("NW-42", sig, "E1", set, rows, nil); got.Verification != cases.Rejected {
		t.Errorf("no report = %+v", got)
	}
}

func replaceIn(t *testing.T, raw json.RawMessage, old, new string) json.RawMessage {
	t.Helper()
	if !strings.Contains(string(raw), old) {
		t.Fatalf("%s holds no %s", raw, old)
	}
	return json.RawMessage(strings.Replace(string(raw), old, new, 1))
}

// Every view shows the question and who wrote it, the report, the queries
// and what the detector checked. Hostile text in the question and in the
// name stays text.
func TestWatchInvestigationViews(t *testing.T) {
	h := newWatchHarness(t, hostileQuestion)
	h.enable()
	h.investigate(attention)
	h.matchNow(3)
	h.w.deliverDue(ctx)
	page := h.mustOperatorPage("/cases/NW-42")
	for _, want := range []string{"The investigation starts when the minute of the first match is over.", `data-status="dispatched"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page before the investigation lacks %q", want)
		}
	}
	h.toDue()
	h.dispatch()
	v := h.caseJSON("/v1/incidents/NW-42")
	if v.Watch == nil || v.Watch.Question != hostileQuestion || v.WatchReport == nil || len(v.WatchReport.Queries) != 2 ||
		v.Report == nil || len(v.Report.Observations) != 2 || v.EvidenceError != "" {
		t.Fatalf("case view = %+v, report %+v", v.Watch, v.WatchReport)
	}
	checked := "The detector computed 2 answers again from its own copy of 17 requests, and all of them agree."
	questions := []string{"What is new against the earlier periods, by operation? Only caller C1, outcome success.", "What happened in the minute of the first match, by caller?"}
	for i, q := range v.WatchReport.Queries {
		if strings.ReplaceAll(q.Question, " ("+vendorKey+")", "") != questions[i] || q.Finding == "" {
			t.Errorf("query %d = %+v, want %q", i+1, q, questions[i])
		}
	}
	// The sentence and the counts behind it stand side by side.
	compared := "3 requests in the minute, 0 in the hour before, 14 at the same time on 7 of 7 earlier days. Not new."
	counted := "3 requests, distinct records unknown, rows returned unknown"
	if q := v.WatchReport.Cited(v.Report.Observations[1].Evidence); len(q) != 1 || len(q[0].Rows) != 1 ||
		q[0].Rows[0] != (WatchRow{Key: "C1 (" + vendorKey + ")", Value: counted}) {
		t.Errorf("the second finding cites %+v", q)
	}
	page = h.mustOperatorPage("/cases/NW-42")
	var md, term strings.Builder
	RenderMarkdown(&md, v)
	RenderTerminal(&term, v)
	_, _, live := h.operatorCall(http.MethodGet, "/cases/NW-42/live.json", "basic "+operatorToken, "")
	_, thread := h.threadJSON("NW-42")
	shared := []string{"needs a person's attention", "Ask the owner of the caller whether this use is expected."}
	report := append([]string{compared, counted, "The vendor key exported the guest list.", "Who started the export.", "C1 sent every request of the minute.", checked}, shared...)
	plain := strings.NewReplacer(" ("+vendorKey+")", "", ` (int\_7f3a)`, "")
	for name, c := range map[string]struct {
		text  string
		wants []string
	}{
		"page":     {strings.ReplaceAll(page, "&#39;", "'"), append(append([]string{"&lt;script&gt;alert(1)&lt;/script&gt;", watchAsked, "Needs attention", `data-origin="chosen"`}, questions...), report...)},
		"markdown": {md.String(), append(append([]string{"&lt;script&gt;", watchAsked, `\[x\](https`}, questions...), report...)},
		"terminal": {strings.Join(strings.Fields(term.String()), " "), append(append([]string{watchAsked}, questions...), report...)},
		"live":     {strings.ReplaceAll(live, `\u0026`, "&"), append(append([]string{`\u003cscript\u003e`, watchAsked}, questions...), checked, "The vendor key exported the guest list.")},
		"thread":   {thread, append([]string{checked, watchAsked}, shared...)},
	} {
		for _, want := range c.wants {
			if !strings.Contains(plain.Replace(c.text), want) {
				t.Errorf("the %s lacks %q", name, want)
			}
		}
		if name != "terminal" && strings.Contains(c.text, "<script>alert") {
			t.Errorf("the %s holds the script as markup", name)
		}
	}
	for _, text := range []string{thread, h.record(42).Deliveries[1].Symptom} {
		if strings.Contains(text, "The vendor key exported") {
			t.Errorf("model text left the private views: %s", text)
		}
	}
	if s := h.record(42).Deliveries[1].Symptom; strings.Contains(s, "script") {
		t.Errorf("the update holds text of the question: %s", s)
	}
}

// Without the evidence service at the check, the case shows no report and
// says that the detector does not check it again.
func TestUncheckedWatchAnswer(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.investigate(attention)
	h.matchNow(1)
	h.toDue()
	h.w.evidence = noEvidenceList{h.w.evidence}
	h.dispatch()
	if r := h.onlyResult(); r.Verification != cases.Unverified {
		t.Fatalf("result = %+v", r)
	}
	v := h.caseJSON("/v1/incidents/NW-42")
	if v.Notice != watchUnchecked || v.Report != nil || v.WatchReport != nil || v.NextStep != watchUncheckedStep || v.State != "needs_human" {
		t.Errorf("view = %q, %q, %v", v.Notice, v.NextStep, v.Report)
	}
}

// noEvidenceList is the evidence service, except that it lists no rows.
type noEvidenceList struct{ evidenceService }

type evidenceService = Evidence

func (noEvidenceList) Evidence(context.Context, string) ([]client.OperatorEvidence, error) {
	return nil, fmt.Errorf("connection refused")
}

// The operator API sets, replaces and removes the question, and the
// preview counts the past matches.
func TestWatchQuestionRoutes(t *testing.T) {
	h := newWatchHarness(t, "")
	var v WatchView
	decode := func(body string, dst any) {
		t.Helper()
		if err := json.Unmarshal([]byte(body), dst); err != nil {
			t.Fatal(err)
		}
	}
	set := func(q string, want int) string {
		return h.mustOperator(http.MethodPost, "/v1/watches/W-1/question", string(rawJSON(map[string]any{"actor": "sara", "question": q})), want)
	}
	decode(set(whyExport, http.StatusOK), &v)
	if v.Question != whyExport || v.QuestionBy != "sara" {
		t.Errorf("watch = %+v", v)
	}
	set(strings.Repeat("a", requestset.MaxQuestion+1), http.StatusUnprocessableEntity)
	set("two\nlines", http.StatusUnprocessableEntity)
	v = WatchView{}
	decode(set("", http.StatusOK), &v)
	if v.Question != "" || v.QuestionBy != "" {
		t.Errorf("after the removal watch = %+v", v)
	}
	for name, edit := range map[string]func(map[string]any){
		"name":     func(m map[string]any) { m["name"] = strings.Repeat("n", cases.MaxWatchName+1) },
		"question": func(m map[string]any) { m["question"] = "a\tb" },
		"notify":   func(m map[string]any) { m["notify"] = "Not a route!" },
	} {
		h.mustOperator(http.MethodPost, "/v1/watches/preview", addWatchBody(edit), http.StatusUnprocessableEntity)
		if t.Failed() {
			t.Fatalf("a bad %s passed", name)
		}
	}
	var p WatchPreviewResponse
	decode(h.mustOperator(http.MethodPost, "/v1/watches/preview", addWatchBody(asks(whyExport)), http.StatusOK), &p)
	if p.Past.Matches != 16 || p.Past.Days != 8 || p.DailyLimit != cases.MaxWatchInvestigations || p.Existing != "W-1" {
		t.Errorf("preview = %+v", p)
	}
}

// A job that waited when the detector restarted in rules-only mode ends
// without a model and without a message.
func TestRulesOnlyEndsAQueuedWatchJob(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.enable()
	h.matchNow(1)
	h.w.rulesOnly = true
	h.toDue()
	h.dispatch()
	rec := h.record(42)
	if rec.Jobs[0].Status != cases.JobFailed || len(rec.Deliveries) != 1 || len(h.jobs) != 0 || rec.DetectionCheck != nil {
		t.Errorf("job = %+v with %d deliveries", rec.Jobs[0], len(rec.Deliveries))
	}
}

// A case that the daily limit left without an investigation says so in
// every view, and reads as a watch case without one otherwise.
func TestWatchLimitShows(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	id := 42
	for i := range cases.MaxWatchInvestigations + 1 {
		h.feed(runObservations(fmt.Sprintf("run-%d", i), 1, exportOp, vendorKey, h.match.Add(time.Duration(i)*time.Second)))
		h.w.evaluateWatches(ctx)
		id = 42 + i
		if i < cases.MaxWatchInvestigations {
			if _, err := h.store.Resolve(ctx, int64(id), "jon", "known", "", h.clock.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	path := fmt.Sprintf("/cases/NW-%d", id)
	v := h.caseJSON(fmt.Sprintf("/v1/incidents/NW-%d", id))
	page := h.mustOperatorPage(path)
	var md strings.Builder
	RenderMarkdown(&md, v)
	for name, text := range map[string]string{"page": page, "markdown": md.String()} {
		if !strings.Contains(text, "already started 10 investigations") || !strings.Contains(text, "Started no investigation") {
			t.Errorf("the %s does not name the limit", name)
		}
	}
	if len(v.Jobs) != 0 || v.State != "detected" || strings.Contains(page, `id="investigation-block"`) {
		t.Errorf("case = %s with %d jobs", v.State, len(v.Jobs))
	}
}

// A page that waits for a new approval never reads as sent.
func TestHeldWatchPageInTheInvestigation(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.enable()
	h.matchNow(1)
	w := h.record(42).Watch
	if _, err := h.store.RefuseApproval(ctx, w.ID, w.ApprovedRoute, w.ApprovedVersion, cases.WarningRecipientsChanged, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	page := h.mustOperatorPage("/cases/NW-42")
	if !strings.Contains(page, "The page waits for a new approval of its recipients") || strings.Contains(page, "sent at once") {
		t.Error("the investigation does not say that the page waits")
	}
}

// Only a request tool gets arguments, so the facts of every other recipe
// stay as they were.
func TestEvidenceItemsKeepOtherTools(t *testing.T) {
	args := json.RawMessage(`{"args": {"group_by": "caller"}}`)
	for tool, want := range map[string]bool{report.ToolComparePeriods: true, report.ToolSummarizeRequests: true,
		report.ToolMatchJobs: false, report.ToolSessionActivity: false} {
		items := evidenceItems([]client.OperatorEvidence{{EvidenceID: "E2", Kind: evidenceKindTool, Tool: tool, Status: "ok", Request: args}})
		if got := items[0].Args != nil; got != want {
			t.Errorf("%s has arguments: %t, want %t", tool, got, want)
		}
	}
}

func TestWatchPeriodsDoNotOverlap(t *testing.T) {
	ps := watchPeriods(minute)
	for i, p := range ps {
		for j, o := range ps[:i] {
			if p.Start.Before(o.End) && o.Start.Before(p.End) {
				t.Errorf("P%d overlaps P%d", i, j)
			}
		}
	}
}

func TestComparedCountsNameIncompletePeriods(t *testing.T) {
	g := requestset.ComparedGroup{Key: "C1", Requests: []int{4, 0, 2, 0}, New: requestset.Unknown}
	ps := []requestset.PeriodCount{{Coverage: "complete"}, {Coverage: "complete"}, {Coverage: "complete"}, {Coverage: "none"}}
	want := "4 requests in the minute, 0 in the hour before, 2 at the same time on 1 of 2 earlier days. Unknown if new. " +
		"The copy may not hold every request of 1 of these 3 earlier periods."
	if got := comparedCounts(g, ps); got != want {
		t.Errorf("comparedCounts = %q, want %q", got, want)
	}
}

// The column of what the model saw holds the signal of the first message.
// The raw caller stands only in the private column, in every view.
func TestWatchSignalRowNamesNoCallerForTheModel(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.investigate(attention)
	h.matchNow(3)
	h.toDue()
	h.dispatch()
	v := h.caseJSON("/v1/incidents/NW-42")
	want, err := investigator.WatchSignalSeen(h.jobs[0].Signal)
	if err != nil {
		t.Fatal(err)
	}
	if e := v.Evidence[0]; e.EvidenceID != "E1" || !sameJSON(e.Strict, want) || !strings.Contains(string(e.Strict), `"watched_caller":"C1"`) ||
		!strings.Contains(string(e.Operator), vendorKey) {
		t.Errorf("E1 = %s, want %s; private %s", e.Strict, want, e.Operator)
	}
	for _, e := range v.Evidence {
		if strings.Contains(string(e.Strict), vendorKey) {
			t.Errorf("%s says that the model saw the raw caller: %s", e.EvidenceID, e.Strict)
		}
	}
	var md strings.Builder
	RenderMarkdown(&md, v)
	page := h.mustOperatorPage("/cases/NW-42")
	_, row, _ := strings.Cut(page, `<tr id="E1">`)
	_, seen, _ := strings.Cut(row, `<td class="proj proj-strict">`)
	seen, _, _ = strings.Cut(seen, `<td class="proj proj-private">`)
	_, line, _ := strings.Cut(md.String(), "| E1 | Signal |")
	line = strings.Split(line, "|")[1]
	for name, text := range map[string]string{"page": seen, "case file": line} {
		if !strings.Contains(text, "C1") || strings.Contains(strings.ReplaceAll(text, `\_`, "_"), vendorKey) {
			t.Errorf("the %s shows the model's view of E1 as %s", name, text)
		}
	}
}

// swappedEvidence changes the stored answers after the check.
type swappedEvidence struct {
	evidenceService
	edit func(*client.OperatorEvidence)
}

func (s swappedEvidence) Evidence(c context.Context, caseID string) ([]client.OperatorEvidence, error) {
	rows, err := s.evidenceService.Evidence(c, caseID)
	for i := range rows {
		if rows[i].Tool == report.ToolSummarizeRequests {
			s.edit(&rows[i])
		}
	}
	return rows, err
}

// The names and the counts beside a finding come from the detector's own
// copy. A stored answer that changed after the check is not shown.
func TestEvidenceBesideFindingsIsTheDetectorsOwn(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.investigate(attention)
	h.matchNow(3)
	h.toDue()
	h.dispatch()
	real := h.w.evidence
	h.w.evidence = swappedEvidence{real, func(r *client.OperatorEvidence) {
		r.Operator = json.RawMessage(strings.ReplaceAll(string(r.Operator), vendorKey, "int_innocent"))
	}}
	page := h.mustOperatorPage("/cases/NW-42")
	if strings.Contains(page, "int_innocent") || !strings.Contains(page, "C1 ("+vendorKey+")") {
		t.Error("the page shows the swapped name")
	}
	h.w.evidence = swappedEvidence{real, func(r *client.OperatorEvidence) {
		r.Strict = replaceIn(t, r.Strict, `"requests":3`, `"requests":98765432`)
	}}
	v := h.caseJSON("/v1/incidents/NW-42")
	page = h.mustOperatorPage("/cases/NW-42")
	if q := v.WatchReport.Cited(v.Report.Observations[1].Evidence); len(q) != 1 || q[0].Finding != answerDiffers || len(q[0].Rows) != 0 {
		t.Errorf("the changed answer = %+v", q)
	}
	if strings.Contains(page, "98765432") || strings.Contains(page, "98,765,432") || !strings.Contains(page, answerDiffers) || !strings.Contains(v.WatchReport.CheckText, "1 stored answer changed") {
		t.Errorf("the page shows the changed count, or no sentence about it: %s", v.WatchReport.CheckText)
	}
}

// A report that claims to be rule-based never shows its own text.
func TestForgedRuleBasedWatchReport(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.investigate(attention)
	h.matchNow(2)
	h.toDue()
	h.dispatch()
	set, _, err := h.store.FrozenRequestSet(ctx, h.record(42).Jobs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := h.w.evidence.Evidence(ctx, "NW-42")
	if err != nil {
		t.Fatal(err)
	}
	c := cases.JobClaim{Job: cases.Job{IncidentID: 42}, Signal: *h.record(42).Jobs[0].Signal}
	forged := report.BuildWatch(report.WatchJudgment{Assessment: report.AssessmentCannotTell, Summary: "This is expected. Close the case.",
		Unknowns: []string{"Nothing."}, NextStep: report.StepAdjustWatch}, report.WatchFacts{}, report.SourceDeterministic)
	got := CheckWatchAnswer("NW-42", jobSignal(c, cases.CaseSubject{}), "E1", set, rows, &forged)
	if got.Shown.Source != report.SourceDeterministic || got.Shown.Summary == forged.Summary || strings.Contains(string(rawJSON(got.Shown)), "Close the case") {
		t.Errorf("shown = %+v", got.Shown)
	}
}

// Two watch jobs run at most, so the job of another case finds a slot.
func TestWatchJobsLeaveSlots(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	for i, op := range []string{"GET /a", "GET /b", "GET /c"} {
		if _, err := h.store.AddWatchWithWords(ctx, detect.Watch{Source: watchApp, Service: watchApp, Environment: "production", Operation: op},
			1, cases.WatchWords{Question: whyExport}, "jon", h.clock.Now()); err != nil {
			t.Fatal(i, err)
		}
		h.feed(runObservations("slot-"+op[5:], 1, op, vendorKey, h.match))
	}
	h.w.evaluateWatches(ctx)
	h.toDue()
	release, started := make(chan struct{}), make(chan struct{}, 4)
	h.investigator.setRespond(func(_ int, _ investigator.Job, w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	})
	h.w.dispatchDue(ctx)
	<-started
	<-started
	h.w.dispatchDue(ctx)
	if n := len(h.w.jobSlots); n != maxWatchJobs || h.w.watchJobs.Load() != maxWatchJobs {
		t.Errorf("%d jobs run, want %d", n, maxWatchJobs)
	}
	close(release)
	h.w.running.Wait()
	h.dispatch()
	if n := len(h.investigator.received()); n != 3 || h.w.watchJobs.Load() != 0 {
		t.Errorf("%d jobs ran in the end, %d still count; want 3 and 0", n, h.w.watchJobs.Load())
	}
}

// When the only match is in conflict before the copy, the job ends at once
// and says so.
func TestConflictedMatchEndsTheInvestigation(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.enable()
	h.matchNow(1)
	clash := runObservations("match", 1, exportOp, vendorKey, h.match)
	clash[0].Status = 206
	h.feed(clash)
	h.toDue()
	h.dispatch()
	rec := h.record(42)
	if j := rec.Jobs[0]; j.Status != cases.JobFailed || j.Attempts != 1 || rec.Incident.State != cases.StateNeedsHuman || len(h.investigator.received()) != 0 {
		t.Errorf("job = %+v in state %s", j, rec.Incident.State)
	}
	page := h.mustOperatorPage("/cases/NW-42")
	for _, wrong := range []string{"no attempts left", "Woke the investigator"} {
		if strings.Contains(page, wrong) {
			t.Errorf("the timeline says %q", wrong)
		}
	}
	if !strings.Contains(page, "Job ended: every match of the minute is now in conflict with another log line.") {
		t.Error("the timeline does not give the reason")
	}
	for name, text := range map[string]string{"update": rec.Deliveries[1].Symptom, "page": page} {
		if !strings.Contains(text, "in conflict with another log line") || strings.Contains(strings.ToLower(text), "could not finish") {
			t.Errorf("the %s does not name the conflict: %s", name, text[:min(len(text), 300)])
		}
	}
}

func TestRefusedTextIsToldApart(t *testing.T) {
	h := newWatchHarness(t, whyExport)
	h.enable()
	h.investigate(func(compare, summary string) report.WatchJudgment {
		j := attention(compare, summary)
		j.Summary = "The vendor key exported 99 lists."
		return j
	})
	h.matchNow(1)
	h.w.deliverDue(ctx)
	h.toDue()
	h.dispatch()
	_, thread := h.threadJSON("NW-42")
	if h.onlyResult().Verification != cases.Rejected || !strings.Contains(thread, "The numbers agree, but the text of the report broke a rule") {
		t.Errorf("thread = %s", thread)
	}
}

func TestNoInvestigationNoteNamesTheLimit(t *testing.T) {
	for result, want := range map[string]string{cases.WatchLimitReached: "None. The watch had already started 10 investigations",
		cases.DailyLimitReached: "None. All watches together had already started 20 investigations"} {
		rec := cases.CaseRecord{Audit: []cases.AuditEntry{{Action: cases.AuditJobSkipped, Result: result}}}
		if got := noInvestigationNote(rec); !strings.HasPrefix(got, want) {
			t.Errorf("note = %q, want %q", got, want)
		}
	}
}

// refusedAt returns one refused export of a caller per offset from the
// minute of the match.
func (h *watchHarness) refusedAt(caller string, offsets ...time.Duration) []observe.Observation {
	var out []observe.Observation
	for _, d := range offsets {
		o := runObservations("refused"+d.String(), 1, exportOp, caller, h.minute.Add(d))[0]
		o.Status, o.Outcome = http.StatusForbidden, observe.OutcomeDenied
		out = append(out, o)
	}
	return out
}

// Five refusals in ten minutes open one case, page once and wake the
// investigator about the minute of the fifth. Every text that a person or
// the investigator reads tells of refusals, and the new caller counts as
// new although the hour before the minute holds its first four requests.
func TestWatchOnACountOfRefusals(t *testing.T) {
	h := newWatchHarness(t, "")
	body := addWatchBody(asks(whyExport), func(m map[string]any) {
		m["outcome"], m["count"], m["within"], m["credential_ref"], m["route_only"] = "denied", 5, "10m", "", true
	})
	var added WatchView
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches", body, http.StatusCreated)), &added); err != nil {
		t.Fatal(err)
	}
	const rule = "any caller (route only) calls " + exportOp + " on fictionalco-api in production and is denied, 5 times within 10 minutes"
	if added.WatchID != "W-2" || added.RuleText() != rule {
		t.Fatalf("watch = %+v, reads %q", added, added.RuleText())
	}
	h.mustOperator(http.MethodPost, "/v1/watches/W-2/test-page", `{"actor":"jon"}`, http.StatusAccepted)
	h.w.deliverDue(ctx)
	var receipt WatchReceipt
	if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches/W-2/mode", `{"actor":"jon","mode":"enabled"}`, http.StatusOK)), &receipt); err != nil {
		t.Fatal(err)
	}
	if got := receipt.Alerting.Wakes[0]; got != "5 denied requests within 10 minutes page the approved recipients once per case." {
		t.Errorf("wakes = %q", got)
	}
	h.feed(h.refusedAt("cred-new", -6*time.Minute, -4*time.Minute, -2*time.Minute))
	h.feed(h.refusedAt("cred-early", -8*time.Minute))
	h.feed(runObservations("other", 1, "GET /api/v1/hotels/:hotelId/guests", "cred-early", h.minute.Add(-3*time.Minute)))
	h.w.evaluateWatches(ctx)
	if ids, err := h.store.Incidents(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("cases below the count = %+v, %v", ids, err)
	}
	h.feed(h.refusedAt("cred-new", 20*time.Second))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)

	h.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		h.jobs = append(h.jobs, job)
		c, err := client.New(client.Config{BaseURL: h.evidenceURL})
		if err != nil {
			t.Error(err)
			return
		}
		compare, summarize := report.WatchRuleQueries(report.Signal{Operation: exportOp, Rule: job.Signal.Rule})
		var ids []string
		for i, args := range []any{compare, summarize} {
			tool := []string{report.ToolComparePeriods, report.ToolSummarizeRequests}[i]
			env, err := c.WithToken(job.Grant).ToolWithOrigin(ctx, tool, job.CaseID, rawJSON(args), &client.Origin{Turn: 1,
				Initiator: "model", Need: "required", Prompt: investigator.PromptWatch})
			if err != nil || env.Status != "ok" {
				t.Errorf("%s = %+v, %v", tool, env, err)
				return
			}
			ids = append(ids, env.EvidenceID)
		}
		rep := report.BuildWatch(report.WatchJudgment{Assessment: report.AssessmentNeedsAttention, Summary: "New callers got 5 refusals within 10 minutes.",
			Findings: []report.WatchFinding{{Text: "C1 is new.", Evidence: ids[:1]}}, Unknowns: []string{"Who it is."}, NextStep: report.StepReviewCaller},
			report.WatchFacts{}, report.SourceModel)
		json.NewEncoder(w).Encode(investigator.Result{JobID: job.JobID, Status: investigator.StatusReported, WatchReport: &rep})
	})
	h.toDue()
	h.dispatch()
	if r := h.onlyResult(); r.Verification != cases.Verified {
		t.Fatalf("result = %s, problems %v", r.Verification, r.Problems)
	}
	sig := h.jobs[0].Signal
	if sig.Rule != (requestset.Trigger{Outcome: "denied", Count: 5, Within: 10}) || sig.ObservedRequests != 1 || !sig.WindowStart.Equal(h.minute) {
		t.Errorf("signal = %+v", sig)
	}
	rec := h.record(42)
	// The first caller made no request in the minute, and the copy still holds
	// what else it did.
	if set, _, err := h.store.FrozenRequestSet(ctx, rec.Jobs[0].ID); err != nil || set.Periods[1].Total != 5 || set.Periods[1].Watched != 4 {
		t.Errorf("frozen periods = %+v, %v", set.Periods, err)
	}
	window := h.minute.Add(-8 * time.Minute).Format("15:04:05")
	if len(rec.Deliveries) != 2 || !strings.HasPrefix(rec.Deliveries[0].Symptom, "Watch W-2: 5 denied requests for "+exportOp+" on fictionalco-api (production), from "+window) ||
		rec.Deliveries[1].Symptom != "Investigation of watch W-2 (Guest export) after the watch reached its count of 5 denied requests within 10 minutes: "+
			"the match needs a person's attention. Human review needed." {
		t.Errorf("deliveries = %+v", rec.Deliveries)
	}

	v := h.caseJSON("/v1/incidents/NW-42")
	var md, term strings.Builder
	RenderMarkdown(&md, v)
	RenderTerminal(&term, v)
	const next = "The next 5 denied requests within 10 minutes then open a new case."
	wants := []string{rule, "What happened in the minute that reached the count, by caller?", "3 in the hour before", "New.", next}
	for name, text := range map[string]string{
		"page":     h.mustOperatorPage("/cases/NW-42"),
		"markdown": md.String(),
		"terminal": strings.Join(strings.Fields(term.String()), " "),
	} {
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("the %s lacks %q", name, want)
			}
		}
		for _, wrong := range []string{"successful", "Not new.", "first match is", "minute of the first match", "The next match"} {
			if strings.Contains(text, wrong) {
				t.Errorf("the %s holds %q, which is not true for this rule", name, wrong)
			}
		}
	}
}

// A burst passes the count at once. The page gives its size, and every later
// text says that the count was reached, and never that it was all.
func TestWatchBurstOverTheCount(t *testing.T) {
	h := newWatchHarness(t, "")
	h.mustOperator(http.MethodPost, "/v1/watches", addWatchBody(asks(whyExport), func(m map[string]any) {
		m["outcome"], m["count"], m["within"], m["credential_ref"], m["route_only"] = "denied", 5, "10m", "", true
	}), http.StatusCreated)
	h.mustOperator(http.MethodPost, "/v1/watches/W-2/test-page", `{"actor":"jon"}`, http.StatusAccepted)
	h.w.deliverDue(ctx)
	h.mustOperator(http.MethodPost, "/v1/watches/W-2/mode", `{"actor":"jon","mode":"enabled"}`, http.StatusOK)
	var offsets []time.Duration
	for i := range 8 {
		offsets = append(offsets, time.Duration(20+i)*time.Second)
	}
	h.feed(h.refusedAt("cred-new", offsets...))
	h.w.evaluateWatches(ctx)
	h.w.deliverDue(ctx)
	h.investigator.setRespond(func(_ int, job investigator.Job, w http.ResponseWriter, _ *http.Request) {
		h.jobs = append(h.jobs, job)
		rep := report.DeterministicWatch(report.WatchFacts{})
		json.NewEncoder(w).Encode(investigator.Result{JobID: job.JobID, Status: investigator.StatusNeedsHuman, WatchReport: &rep})
	})
	h.toDue()
	h.dispatch()
	h.onlyResult()
	if n := h.jobs[0].Signal.ObservedRequests; n != 8 {
		t.Errorf("the signal counts %d requests, want 8", n)
	}
	const reached = "reached its count of 5 denied requests within 10 minutes"
	ds := h.record(42).Deliveries
	if len(ds) != 2 || !strings.HasPrefix(ds[0].Symptom, "Watch W-2: 8 denied requests for ") ||
		!strings.HasPrefix(ds[1].Symptom, "Investigation of watch W-2 (Guest export) after the watch "+reached+": ") {
		t.Errorf("deliveries = %+v", ds)
	}
	page := h.mustOperatorPage("/cases/NW-42")
	var md strings.Builder
	RenderMarkdown(&md, h.caseJSON("/v1/incidents/NW-42"))
	if want := "The detector found 8 matches in the minute that reached the count of 5 denied requests within 10 minutes."; !strings.Contains(page, want) {
		t.Errorf("the page lacks %q", want)
	}
	for name, text := range map[string]string{"page": page, "markdown": md.String()} {
		for _, want := range []string{"The watch " + reached + ".", "The minute that reached the count holds 8 matching requests."} {
			if !strings.Contains(text, want) {
				t.Errorf("the %s lacks %q", name, want)
			}
		}
		if strings.Contains(text, "found 5") {
			t.Errorf("the %s says that the detector found 5", name)
		}
	}
}

// The preview warns that a watch for one credential misses refusals that
// name no caller, and counts how often the rule was reached.
func TestWatchPreviewOfRefusals(t *testing.T) {
	h := newWatchHarness(t, "")
	h.feed(h.refusedAt("", 0, time.Minute, 2*time.Minute, 3*time.Minute))
	h.feed(h.refusedAt(vendorKey, 4*time.Minute, 5*time.Minute, 6*time.Minute))
	preview := func(edits ...func(map[string]any)) (p WatchPreviewResponse) {
		t.Helper()
		if err := json.Unmarshal([]byte(h.mustOperator(http.MethodPost, "/v1/watches/preview", addWatchBody(edits...), http.StatusOK)), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	denied := func(m map[string]any) { m["outcome"], m["count"], m["within"] = "denied", 3, "5m" }
	p := preview(denied)
	if p.Past.Matches != 3 || p.Past.Reached != 1 || !strings.HasPrefix(p.CallerWarning,
		"So far, 4 of 7 requests that this rule counts and that did not succeed name no caller, ") {
		t.Errorf("preview = %+v", p)
	}
	p = preview(denied, func(m map[string]any) { m["credential_ref"], m["route_only"] = "", true })
	if p.Past.Matches != 7 || p.Past.Reached != 2 || p.CallerWarning != "" {
		t.Errorf("route-only preview = %+v", p)
	}
	// The successes name their caller, and the refusals decide.
	h.feed(runObservations("ok", 10, exportOp, vendorKey, h.match))
	p = preview(func(m map[string]any) { m["outcome"] = "any" })
	if !strings.HasPrefix(p.CallerWarning, "So far, 4 of 7 requests that this rule counts and that did not succeed name no caller, ") {
		t.Errorf("preview for any outcome = %+v", p)
	}
	if p = preview(); p.Past.Reached != 0 || p.CallerWarning != "" {
		t.Errorf("default preview = %+v", p)
	}
}
