package cases

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const whyExport = "Why did the vendor export the guest list?"

// lateDemo is demo with the detector's default lateness.
var lateDemo = Options{CaseIDStart: 42, Destination: "primary", CaseLinkBase: demo.CaseLinkBase, Lateness: 10 * time.Second}

func addAskedWatch(t *testing.T, s *Store, words WatchWords) Watch {
	t.Helper()
	w, err := s.AddWatchWithWords(ctx, exportRule, 3, words, "jon", watchNow)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// matchOnce stores one export at at and evaluates the watches.
func matchOnce(t *testing.T, s *Store, prefix string, at time.Time) {
	t.Helper()
	record(t, s, completions(prefix, 1, export, vendorKey, 200, at), at.Add(time.Second))
	evaluateAll(t, s, at.Add(time.Second), 100)
}

func onlyJob(t *testing.T, s *Store, incident int64) JobRecord {
	t.Helper()
	rec, err := s.CaseRecord(ctx, incident)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Jobs) != 1 {
		t.Fatalf("%s has %d jobs, want 1", CaseID(incident), len(rec.Jobs))
	}
	return rec.Jobs[0]
}

func TestWatchQuestion(t *testing.T) {
	s := openStore(t, lateDemo)
	w := addAskedWatch(t, s, WatchWords{Name: "Guest export", Route: "oncall"})
	if w.Words.Name != "Guest export" || w.Words.Route != "oncall" || w.Words.Question != "" || w.Words.UpdatedBy != "jon" {
		t.Errorf("words = %+v", w.Words)
	}
	for _, step := range []struct{ question, audit string }{
		{whyExport, "question set"}, {"Who runs it?", "question replaced"}, {"Who runs it?", "question replaced"}, {"", "question removed"},
	} {
		got, err := s.SetWatchQuestion(ctx, w.ID, step.question, "sara", watchNow)
		if err != nil {
			t.Fatal(err)
		}
		if got.Words.Question != step.question || got.Words.Name != "Guest export" || got.Words.Route != "oncall" {
			t.Errorf("after %q the words are %+v", step.question, got.Words)
		}
		var last string
		if err := s.db.QueryRow(`SELECT result FROM audit WHERE action = ? ORDER BY sequence DESC LIMIT 1`, AuditWatchQuestion).Scan(&last); err != nil {
			t.Fatal(err)
		}
		if last != step.audit {
			t.Errorf("after %q the audit says %q, want %q", step.question, last, step.audit)
		}
	}
	for name, question := range map[string]string{"long": strings.Repeat("a", requestset.MaxQuestion+1), "two lines": "a\nb", "blank": "  "} {
		if _, err := s.SetWatchQuestion(ctx, w.ID, question, "sara", watchNow); err == nil {
			t.Errorf("a %s question was stored", name)
		}
	}
	if _, err := s.AddWatchWithWords(ctx, exportRule, 3, WatchWords{Question: whyExport}, "jon", watchNow); err == nil ||
		!strings.Contains(err.Error(), "nightwatch watch question W-1") {
		t.Errorf("a second watch = %v, want a refusal that names the command", err)
	}
	if _, err := s.DisconnectWatch(ctx, w.ID, "jon", watchNow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetWatchQuestion(ctx, w.ID, whyExport, "sara", watchNow); !errors.Is(err, ErrWatchDisconnected) {
		t.Errorf("a disconnected watch = %v", err)
	}
	if _, err := s.SetWatchQuestion(ctx, 9, whyExport, "sara", watchNow); !errors.Is(err, ErrWatchNotFound) {
		t.Errorf("an unknown watch = %v", err)
	}
}

// The words name the route of a test page that names none.
func TestTestPageUsesTheRouteOfTheWatch(t *testing.T) {
	s := openStore(t, demo)
	w := addAskedWatch(t, s, WatchWords{Route: "oncall"})
	for _, c := range []struct{ asked, want string }{{"", "oncall"}, {"slack", "slack"}} {
		_, d, err := s.QueueWatchTestPage(ctx, w.ID, c.asked, "jon", watchNow)
		if err != nil || d.ApprovedRoute != c.want {
			t.Errorf("test page for route %q = %q, %v; want %q", c.asked, d.ApprovedRoute, err, c.want)
		}
	}
}

// A new case of a watch with a question gets one investigation in either
// mode. It is due when the minute of the first match and the lateness are
// over. Later matches queue nothing, and a changed question stays out.
func TestWatchInvestigationIsQueuedOnce(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%t", enabled), func(t *testing.T) {
			s := openStore(t, lateDemo)
			w := addAskedWatch(t, s, WatchWords{Question: whyExport})
			pages := 0
			if enabled {
				enableWatch(t, s, w)
				pages = 1
			}
			matchOnce(t, s, "first", exportStart)
			if _, err := s.SetWatchQuestion(ctx, w.ID, "Something else?", "jon", exportStart); err != nil {
				t.Fatal(err)
			}
			matchOnce(t, s, "second", exportStart.Add(5*time.Minute))

			if got := casePages(t, s); len(got) != pages {
				t.Errorf("pages = %d, want %d: the page never waits for the investigation", len(got), pages)
			}
			j := onlyJob(t, s, 42)
			if j.Question != whyExport || j.Step != StepInvestigate || !j.Signal.WindowStart.Equal(runStart) ||
				!j.Signal.WindowEnd().Equal(runStart.Add(time.Minute)) || j.Signal.Operation != export || j.Signal.Key.IntegrationRef != "" ||
				j.Signal.Key.CredentialRef != vendorKey || j.Signal.Signal != detect.WatchMatch {
				t.Errorf("job = %+v, signal %+v", j, j.Signal)
			}
			due := runStart.Add(time.Minute + 10*time.Second)
			if c, ok, err := s.ClaimJob(ctx, due.Add(-time.Millisecond), time.Minute); err != nil || ok {
				t.Errorf("before the due time ClaimJob = %+v, %v, %v", c, ok, err)
			}
			c, ok, err := s.ClaimJob(ctx, due, time.Minute)
			if err != nil || !ok || c.WatchID != w.ID || c.Question != whyExport || c.PageHeld() {
				t.Errorf("at the due time ClaimJob = %+v, %v, %v", c, ok, err)
			}
			if inc, err := s.Incident(ctx, 42); err != nil || inc.State != StateInvestigating || inc.WatchMatches != 2 {
				t.Errorf("case = %+v, %v", inc, err)
			}
		})
	}
}

func TestWatchWithoutQuestionQueuesNoJob(t *testing.T) {
	rules := lateDemo
	rules.RulesOnly = true
	for name, c := range map[string]struct {
		opts  Options
		words WatchWords
	}{
		"no question": {lateDemo, WatchWords{Name: "Guest export"}},
		"rules only":  {rules, WatchWords{Question: whyExport}},
	} {
		s := openStore(t, c.opts)
		addAskedWatch(t, s, c.words)
		matchOnce(t, s, "first", exportStart)
		inc, err := s.Incident(ctx, 42)
		if err != nil || inc.State != StateDetected || count(t, s, "jobs") != 0 {
			t.Errorf("%s: case = %+v, %v, with %d jobs; want a detected case without a job", name, inc, err, count(t, s, "jobs"))
		}
		if got := auditActions(t, s); strings.Contains(got, "job.") {
			t.Errorf("%s: audit = %s", name, got)
		}
	}
}

// The eleventh case of one UTC day pages and gets no investigation, and its
// audit says why. The next day starts a new count.
func TestDailyLimitOfInvestigations(t *testing.T) {
	s := openStore(t, lateDemo)
	w := addAskedWatch(t, s, WatchWords{Question: whyExport})
	enableWatch(t, s, w)
	at := exportStart
	for i := range MaxWatchInvestigations + 2 {
		if i == MaxWatchInvestigations+1 {
			at = exportStart.Add(24 * time.Hour)
		}
		matchOnce(t, s, fmt.Sprintf("run-%d", i), at)
		id := int64(42 + i)
		if _, err := s.Resolve(ctx, id, "jon", "known", "", at.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		rec, err := s.CaseRecord(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		jobs, skipped := 1, false
		if i == MaxWatchInvestigations {
			jobs, skipped = 0, true
		}
		said := slices.ContainsFunc(rec.Audit, func(a AuditEntry) bool {
			return a.Action == AuditJobSkipped && strings.Contains(a.Result, "limit of 10 investigations")
		})
		if len(rec.Jobs) != jobs || said != skipped || len(rec.Deliveries) != 1 {
			t.Errorf("case %d has %d jobs and %d pages, and says the limit: %t; want %d, 1 and %t", i+1, len(rec.Jobs), len(rec.Deliveries), said, jobs, skipped)
		}
		at = at.Add(time.Minute)
	}
}

func finishWatchJob(t *testing.T, s *Store, state State) {
	t.Helper()
	at := runStart.Add(2 * time.Minute)
	o := JobOutcome{Status: "reported", DisplayedReport: json.RawMessage(`{}`), Verification: Verified, State: state,
		Assessment: "needs_attention", Symptom: "Investigation of watch W-1: the match needs a person's attention."}
	if err := s.RecordJobResult(ctx, claim(t, s, at), o, at); err != nil {
		t.Fatal(err)
	}
}

// The update carries the approval of the case's latest page, so the outbox
// treats both alike.
func TestWatchUpdateFollowsTheApproval(t *testing.T) {
	setup := func(t *testing.T) (*Store, Watch) {
		s := openStore(t, lateDemo)
		w := addAskedWatch(t, s, WatchWords{Question: whyExport})
		enableWatch(t, s, w)
		matchOnce(t, s, "first", exportStart)
		return s, w
	}
	after := runStart.Add(3 * time.Minute)
	update := func(t *testing.T, s *Store) Delivery {
		t.Helper()
		pages := casePages(t, s)
		if len(pages) != 2 || !strings.HasPrefix(pages[1].Symptom, "Investigation of watch W-1") {
			t.Fatalf("pages = %+v, want the page and its update", pages)
		}
		return pages[1]
	}

	t.Run("current", func(t *testing.T) {
		s, w := setup(t)
		finishWatchJob(t, s, StateNeedsHuman)
		d := update(t, s)
		if d.ApprovedVersion != testedVersion || d.ApprovedRoute != "resend" || watchFromList(t, s, w.ID).Holds(d) {
			t.Errorf("update = %+v, want it free to go", d)
		}
		for range 2 {
			p, ok, err := s.ClaimDelivery(ctx, after, time.Minute)
			if err != nil || !ok {
				t.Fatalf("ClaimDelivery = %v, %v; want both pages to go out", ok, err)
			}
			if err := s.MarkAccepted(ctx, p, Receipt{Provider: "resend", ProviderRef: "re_1"}, after); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("the page is held and the update has a newer approval", func(t *testing.T) {
		s, _ := setup(t)
		finishWatchJob(t, s, StateNeedsHuman)
		if _, err := s.db.Exec(`UPDATE deliveries SET approved_version = ? WHERE update_no = 1 AND kind = 'page'`, changedVersion); err != nil {
			t.Fatal(err)
		}
		if d, ok, err := s.ClaimDelivery(ctx, after, time.Minute); err != nil || !ok || d.UpdateNo != 2 {
			t.Errorf("claim = %+v, %v, %v; want the update, because the page is held", d, ok, err)
		}
	})
	t.Run("recipients change during the investigation", func(t *testing.T) {
		s, w := setup(t)
		if ok, err := s.RefuseApproval(ctx, w.ID, "resend", testedVersion, WarningRecipientsChanged, exportStart.Add(2*time.Second)); err != nil || !ok {
			t.Fatal(ok, err)
		}
		finishWatchJob(t, s, StateNeedsHuman)
		if !watchFromList(t, s, w.ID).Holds(update(t, s)) {
			t.Error("the update is not held")
		}
	})
	t.Run("missing approval", func(t *testing.T) {
		s, w := setup(t)
		for _, q := range []string{`UPDATE watches SET approved_version = '', approved_route = ''`, `UPDATE deliveries SET approved_version = '' WHERE kind = 'page'`} {
			if _, err := s.db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		finishWatchJob(t, s, StateNeedsHuman)
		if !watchFromList(t, s, w.ID).Holds(update(t, s)) {
			t.Error("the update is not held")
		}
	})
	t.Run("observe only at the end", func(t *testing.T) {
		s, w := setup(t)
		if _, err := s.SetWatchMode(ctx, w.ID, WatchObserveOnly, "jon", exportStart.Add(2*time.Second)); err != nil {
			t.Fatal(err)
		}
		finishWatchJob(t, s, StateNeedsHuman)
		if n := len(casePages(t, s)); n != 1 {
			t.Errorf("pages = %d, want only the first page", n)
		}
	})
	t.Run("enabled after the match", func(t *testing.T) {
		s := openStore(t, lateDemo)
		w := addAskedWatch(t, s, WatchWords{Question: whyExport})
		matchOnce(t, s, "first", exportStart)
		enableWatch(t, s, w)
		finishWatchJob(t, s, StateReported)
		if n := len(casePages(t, s)); n != 0 {
			t.Errorf("pages = %d, want none: the approval never covered this match", n)
		}
		if inc, err := s.Incident(ctx, 42); err != nil || inc.State != StateReported || inc.Assessment != "needs_attention" {
			t.Errorf("case = %+v, %v; want the stored result", inc, err)
		}
	})
}

func exportPeriods() []requestset.Period {
	return []requestset.Period{
		{Start: runStart, End: runStart.Add(time.Minute), Coverage: requestset.Complete},
		{Start: runStart.Add(-time.Hour), End: runStart, Coverage: requestset.Complete},
		{Start: runStart.Add(-25 * time.Hour), End: runStart.Add(time.Minute - 24*time.Hour), Coverage: requestset.Partial},
	}
}

// The copy holds the watched operation by any caller and every request of
// the matched callers. It leaves out conflicts and blanks an unapproved
// route.
func TestRequestCopyScope(t *testing.T) {
	s := openStore(t, demo)
	hour := runStart.Add(-30 * time.Minute)
	var obs []observe.Observation
	add := func(o []observe.Observation) { obs = append(obs, o...) }
	add(completions("match", 2, export, vendorKey, 200, exportStart))
	add(completions("denied", 1, export, vendorKey, 403, exportStart.Add(time.Second)))
	add(completions("read", 3, guests, vendorKey, 200, runStart))
	add(completions("other", 1, export, "int_other", 200, hour))
	add(completions("anon", 1, export, "", 200, hour))
	add(completions("noise", 4, guests, "int_other", 200, hour))
	add(completions("noise-anon", 4, guests, "", 200, hour))
	add(completions("old", 1, guests, vendorKey, 200, hour))
	hidden := completions("hidden", 1, "GET /internal/debug", vendorKey, 200, hour.Add(time.Second))
	hidden[0].UnapprovedRoute = true
	add(hidden)
	staging := completions("staging", 1, export, vendorKey, 200, exportStart)
	staging[0].Environment = "staging"
	add(staging)
	long := completions("many", 1, export, vendorKey, 200, hour.Add(2*time.Second))
	for i := range requestset.MaxRowRecords + 1 {
		long[0].RecordRefs = append(long[0].RecordRefs, fmt.Sprintf("r%d", i))
	}
	add(long)
	few := completions("few", 1, export, vendorKey, 200, hour.Add(3*time.Second))
	few[0].RecordRefs = []string{}
	add(few)
	record(t, s, obs, runStart)
	clash := completions("clash", 1, export, vendorKey, 200, exportStart)
	record(t, s, clash, runStart)
	clash[0].Status = 206
	if r, err := s.RecordObservations(ctx, "fictionalco-feed", clash, runStart); err != nil || r.Conflicts != 1 {
		t.Fatal(r, err)
	}

	set, matches, err := s.RequestCopy(ctx, RequestScope{Rule: exportRule, Feed: "fictionalco-feed"}, exportPeriods())
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	if matches != 2 || set.Caller != vendorKey || set.Operation != export {
		t.Errorf("matches = %d, set of %s by %s", matches, set.Operation, set.Caller)
	}
	if got := []int{set.Periods[0].Total, set.Periods[1].Total, set.Periods[2].Total}; !slices.Equal(got, []int{6, 6, 0}) || len(set.Rows) != 12 {
		t.Errorf("totals = %v with %d rows, want [6 6 0] with 12", got, len(set.Rows))
	}
	var seen []string
	for _, r := range set.Rows {
		if r.Period == 1 {
			seen = append(seen, fmt.Sprintf("%s by %s, %d records, nil %t", r.Operation, r.Caller, len(r.Records), r.Records == nil))
		}
	}
	slices.Sort(seen)
	want := []string{
		" by int_7f3a, 0 records, nil true", export + " by , 0 records, nil true", export + " by int_7f3a, 0 records, nil false",
		export + " by int_7f3a, 0 records, nil true", export + " by int_other, 0 records, nil true", guests + " by int_7f3a, 0 records, nil true",
	}
	slices.Sort(want)
	if !slices.Equal(seen, want) {
		t.Errorf("the hour holds\n%s\nwant\n%s", strings.Join(seen, "\n"), strings.Join(want, "\n"))
	}

	// A watch of any caller never follows requests without a caller.
	anyCaller := exportRule
	anyCaller.CredentialRef = ""
	set, _, err = s.RequestCopy(ctx, RequestScope{Rule: anyCaller, Feed: "fictionalco-feed"}, exportPeriods())
	if err != nil || set.Periods[1].Total != 6 {
		t.Errorf("the hour of a watch of any caller holds %d requests, %v; want 6", set.Periods[1].Total, err)
	}
}

// Over the row limit, the first period stays whole and the others share
// the rest. Each keeps its newest rows, and the totals count every one.
func TestRequestCopyLimits(t *testing.T) {
	s := openStore(t, demo)
	record(t, s, completions("match", 600, export, vendorKey, 200, runStart), runStart)
	record(t, s, completions("hour", 1500, export, vendorKey, 200, runStart.Add(-time.Hour)), runStart)
	record(t, s, completions("day", 300, export, vendorKey, 200, runStart.Add(-24*time.Hour)), runStart)
	set, matches, err := s.RequestCopy(ctx, RequestScope{Rule: exportRule, Feed: "fictionalco-feed"}, exportPeriods())
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	rows := make([]int, 3)
	oldest := map[int]time.Time{}
	for _, r := range set.Rows {
		if rows[r.Period]++; rows[r.Period] == 1 {
			oldest[r.Period] = r.At
		}
	}
	if matches != 600 || !slices.Equal(rows, []int{600, 1100, 300}) || set.Periods[1].Total != 1500 {
		t.Errorf("rows = %v of %d matches and %d in the hour; want [600 1100 300], 600 and 1500", rows, matches, set.Periods[1].Total)
	}
	if want := runStart.Add(-time.Hour).Add(400 * 10 * time.Millisecond); !oldest[1].Equal(want) {
		t.Errorf("the hour starts at %s, want its newest rows from %s", oldest[1], want)
	}
}

func TestRequestCopyFitsItsBytes(t *testing.T) {
	s := openStore(t, demo)
	fat := func(prefix string, n int, at time.Time) []observe.Observation {
		obs := completions(prefix, n, export, vendorKey, 200, at)
		for i := range obs {
			for j := range 100 {
				obs[i].RecordRefs = append(obs[i].RecordRefs, fmt.Sprintf("record-%s-%06d-%06d", prefix, i, j))
			}
		}
		return obs
	}
	record(t, s, fat("a", 100, runStart), runStart)
	record(t, s, fat("b", 400, runStart.Add(-time.Hour)), runStart)
	record(t, s, fat("c", 400, runStart.Add(-24*time.Hour)), runStart)
	set, _, err := s.RequestCopy(ctx, RequestScope{Rule: exportRule, Feed: "fictionalco-feed"}, exportPeriods())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]int, 3)
	for _, r := range set.Rows {
		rows[r.Period]++
	}
	if len(body) > requestset.MaxBytes || len(body) < requestset.MaxBytes*9/10 {
		t.Errorf("the set takes %d bytes, want just under %d", len(body), requestset.MaxBytes)
	}
	if rows[0] != 100 || rows[1] == 0 || rows[1]-rows[2] > 1 || rows[2] > rows[1] {
		t.Errorf("rows = %v, want the whole minute and equal shares", rows)
	}
}

func TestRowShares(t *testing.T) {
	for _, c := range []struct{ totals, want []int }{
		{[]int{5, 5}, []int{5, 5}},
		{[]int{30, 5}, []int{15, 5}},
		{[]int{2, 100, 3, 100}, []int{2, 7, 3, 8}},
		{[]int{0, 0, 0}, []int{0, 0, 0}},
	} {
		if got := rowShares(c.totals, 20); !slices.Equal(got, c.want) {
			t.Errorf("rowShares(%v) = %v, want %v", c.totals, got, c.want)
		}
	}
}

// Only the first copy counts, and only the current claim may store it.
func TestFreezeRequestSet(t *testing.T) {
	s := openStore(t, lateDemo)
	addAskedWatch(t, s, WatchWords{Question: whyExport})
	matchOnce(t, s, "first", exportStart)
	at := runStart.Add(2 * time.Minute)
	c := claim(t, s, at)
	if _, found, err := s.FrozenRequestSet(ctx, c.ID); err != nil || found {
		t.Fatalf("before the freeze: %t, %v", found, err)
	}
	if feed, err := s.MatchFeed(ctx, c.IncidentID, c.Signal.WindowStart); err != nil || feed != "fictionalco-feed" {
		t.Errorf("MatchFeed = %q, %v", feed, err)
	}
	set, matches, err := s.RequestCopy(ctx, RequestScope{Rule: exportRule, Feed: "fictionalco-feed"}, exportPeriods())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FreezeRequestSet(ctx, c, set, matches, at); err != nil {
		t.Fatal(err)
	}
	stale := c
	stale.Fence--
	for name, again := range map[string]JobClaim{"second": c, "stale": stale} {
		if err := s.FreezeRequestSet(ctx, again, set, matches, at); !errors.Is(err, ErrStaleFence) {
			t.Errorf("a %s freeze = %v", name, err)
		}
	}
	got, found, err := s.FrozenRequestSet(ctx, c.ID)
	if err != nil || !found {
		t.Fatal(found, err)
	}
	a, _ := set.Digest()
	if b, _ := got.Digest(); a != b {
		t.Errorf("the frozen set has digest %s, want %s", b, a)
	}
	if err := s.ReleaseJob(ctx, c, "restart", at, at); err != nil {
		t.Fatal(err)
	}
	if next := claim(t, s, at); next.Signal.Reads != 1 {
		t.Errorf("the next attempt counts %d matches, want 1", next.Signal.Reads)
	}
}

// A caller that makes thousands of other requests never crowds the watched
// operation out of the earlier periods, so the copy still tells whether its
// use is new.
func TestBusyCallerKeepsTheWatchedOperation(t *testing.T) {
	s := openStore(t, demo)
	record(t, s, completions("match", 2, export, vendorKey, 200, exportStart), runStart)
	record(t, s, completions("busy-now", 500, guests, vendorKey, 200, runStart), runStart)
	// The minute alone holds more other requests than the whole copy.
	minuteOnly := openStore(t, demo)
	record(t, minuteOnly, completions("match", 2, export, vendorKey, 200, exportStart), runStart)
	record(t, minuteOnly, completions("busy-now", 3000, guests, vendorKey, 200, runStart), runStart)
	record(t, minuteOnly, completions("old", 5, export, vendorKey, 200, runStart.Add(-30*time.Minute)), runStart)
	set, _, err := minuteOnly.RequestCopy(ctx, RequestScope{Rule: exportRule, Feed: "fictionalco-feed"}, exportPeriods())
	if err != nil {
		t.Fatal(err)
	}
	c, err := set.Compare(requestset.CompareArgs{GroupBy: requestset.ByCaller, Filter: requestset.Filter{Operation: export}})
	if err != nil || len(set.Rows) != requestset.MaxRows || c.Periods[0].Coverage != requestset.Complete || c.Periods[0].Requests != 2 ||
		c.Periods[1].Coverage != requestset.Complete || c.Periods[1].Requests != 5 {
		t.Errorf("a busy minute leaves %+v of %d rows, %v; want the watched operation complete", c.Periods, len(set.Rows), err)
	}

	for i, p := range exportPeriods()[1:] {
		record(t, s, completions(fmt.Sprintf("busy-%d", i), 3000, guests, vendorKey, 200, p.Start.Add(time.Minute)), runStart)
		record(t, s, completions(fmt.Sprintf("old-%d", i), 5, export, "int_other", 403, p.Start), runStart)
	}
	set, _, err = s.RequestCopy(ctx, RequestScope{Rule: exportRule, Feed: "fictionalco-feed"}, exportPeriods())
	if err != nil {
		t.Fatal(err)
	}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	copied, all := make([]int, 3), make([]int, 3)
	for i, r := range set.Rows {
		all[r.Period]++
		if r.Operation == export {
			copied[r.Period]++
		}
		if i > 0 && set.Rows[i-1].Period == r.Period && r.At.Before(set.Rows[i-1].At) {
			t.Fatalf("row %d is out of order", i)
		}
	}
	if !slices.Equal(copied, []int{2, 5, 5}) || !slices.Equal(all, []int{502, 749, 749}) {
		t.Errorf("the copy holds %v watched rows of %v, want [2 5 5] of [502 749 749]", copied, all)
	}
	for i, p := range set.Periods {
		if p.Watched != copied[i] || p.Total < all[i] {
			t.Errorf("P%d counts %d watched of %d", i, p.Watched, p.Total)
		}
	}
	c, err = set.Compare(requestset.CompareArgs{GroupBy: requestset.ByCaller, Filter: requestset.Filter{Operation: export}})
	if err != nil || c.Periods[1].Coverage != requestset.Complete {
		t.Errorf("the comparison of the watched operation = %+v, %v; want the hour complete", c.Periods, err)
	}
	if c, err = set.Compare(requestset.CompareArgs{GroupBy: requestset.ByOperation}); err != nil || c.Periods[1].Coverage != requestset.Partial {
		t.Errorf("the comparison of everything = %+v, %v; want the hour partial", c.Periods, err)
	}
}

func TestClaimOtherJobLeavesWatchJobs(t *testing.T) {
	s := openedCase(t, lateDemo)
	addAskedWatch(t, s, WatchWords{Question: whyExport})
	matchOnce(t, s, "first", exportStart)
	at := exportStart.Add(time.Hour)
	if c, ok, err := s.ClaimOtherJob(ctx, at, time.Minute); err != nil || !ok || c.WatchID != 0 {
		t.Fatalf("ClaimOtherJob = %+v, %v, %v; want the surge job", c, ok, err)
	}
	if c, ok, err := s.ClaimOtherJob(ctx, at, time.Minute); err != nil || ok {
		t.Errorf("ClaimOtherJob = %+v, %v, %v; want no job", c, ok, err)
	}
	if c := claim(t, s, at); c.WatchID == 0 {
		t.Errorf("ClaimJob = %+v, want the watch job", c)
	}
}

// Three watches share the limit of the installation: none reaches its own,
// and the case after the twentieth investigation names the shared one.
func TestDailyLimitOfAllWatches(t *testing.T) {
	s := openStore(t, lateDemo)
	ops := []string{"GET /a", "GET /b", "GET /c"}
	for _, op := range ops {
		rule := exportRule
		rule.Operation = op
		if _, err := s.AddWatchWithWords(ctx, rule, 3, WatchWords{Question: whyExport}, "jon", watchNow); err != nil {
			t.Fatal(err)
		}
	}
	at := exportStart
	for i := range MaxDailyInvestigations + 2 {
		if i == MaxDailyInvestigations+1 {
			at = exportStart.Add(24 * time.Hour)
		}
		record(t, s, completions(fmt.Sprintf("run-%d", i), 1, ops[i%len(ops)], vendorKey, 200, at), at)
		evaluateAll(t, s, at, 100)
		id := int64(42 + i)
		if _, err := s.Resolve(ctx, id, "jon", "known", "", at); err != nil {
			t.Fatal(err)
		}
		rec, err := s.CaseRecord(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		said := slices.ContainsFunc(rec.Audit, func(a AuditEntry) bool { return a.Action == AuditJobSkipped && a.Result == DailyLimitReached })
		if stopped := i == MaxDailyInvestigations; said != stopped || (len(rec.Jobs) == 0) != stopped {
			t.Errorf("case %d has %d jobs, and names the shared limit: %t", i+1, len(rec.Jobs), said)
		}
		at = at.Add(time.Minute)
	}
}
