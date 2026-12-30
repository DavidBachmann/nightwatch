package cases

import (
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// deniedExports is a rule for exports by any caller that open a case at
// count refusals within 5 minutes.
func deniedExports(count int) detect.Watch {
	r := exportRule
	r.CredentialRef = ""
	r.Trigger = requestset.Trigger{Outcome: "denied", Count: count}
	if count > 1 {
		r.Within = 5
	}
	return r
}

// refusedAt returns one refused export per offset from runStart, in the
// order given. Each has its offset as its request ID.
func refusedAt(offsets ...time.Duration) []observe.Observation {
	var out []observe.Observation
	for i, d := range offsets {
		o := completions("", 1, export, fmt.Sprintf("caller-%d", i%2), 403, runStart.Add(d))[0]
		o.RequestID = d.String()
		out = append(out, o)
	}
	return out
}

// caseMatches returns, per case of the watch in ID order, the request IDs of
// its matches by completion time.
func caseMatches(t *testing.T, s *Store, watchID int64) [][]string {
	t.Helper()
	rows, err := s.db.Query(`SELECT i.id, o.request_id FROM incidents i JOIN incident_observations l ON l.incident_id = i.id
		JOIN observations o ON o.id = l.observation_id WHERE i.watch_id = ? ORDER BY i.id, o.completed_at`, watchID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var (
		out  [][]string
		last int64
	)
	for rows.Next() {
		var (
			id  int64
			ref string
		)
		if err := rows.Scan(&id, &ref); err != nil {
			t.Fatal(err)
		}
		if id != last {
			out, last = append(out, nil), id
		}
		out[len(out)-1] = append(out[len(out)-1], ref)
	}
	return out
}

func wantMatches(t *testing.T, s *Store, w Watch, want ...string) {
	t.Helper()
	var got []string
	for _, c := range caseMatches(t, s, w.ID) {
		got = append(got, strings.Join(c, " "))
	}
	if !slices.Equal(got, want) {
		t.Errorf("cases hold %q, want %q", got, want)
	}
}

const m = time.Minute

func TestWatchOutcomeSelectsTheMatches(t *testing.T) {
	var obs []observe.Observation
	for i, o := range []observe.Outcome{observe.OutcomeSuccess, observe.OutcomeDenied, observe.OutcomeClientError, observe.OutcomeServerError} {
		c := completions("", 1, export, vendorKey, []int{200, 403, 404, 500}[i], exportStart.Add(time.Duration(i)*time.Second))[0]
		c.Outcome, c.RequestID = o, string(o)
		obs = append(obs, c)
	}
	for outcome, want := range map[string]string{"success": "success", "denied": "denied", "client_error": "client_error",
		"server_error": "server_error", "any": "success denied client_error server_error"} {
		t.Run(outcome, func(t *testing.T) {
			s := openStore(t, demo)
			rule := exportRule
			var err error
			if rule.Trigger, err = requestset.NewTrigger(outcome, nil, 0); err != nil {
				t.Fatal(err)
			}
			w := addWatch(t, s, rule)
			if w.Rule != rule {
				t.Errorf("stored rule = %+v, want %+v", w.Rule, rule)
			}
			record(t, s, obs, exportStart)
			evaluateAll(t, s, exportStart, 100)
			wantMatches(t, s, w, want)
		})
	}
}

// The case and its matches are the same in every order of arrival, for every
// batch size, and with a restart before every evaluation.
func TestWatchCountInAnyOrder(t *testing.T) {
	// 0s and 20m are strays. The count is reached from 30m to 32m.
	offsets := []time.Duration{0, 20 * m, 30 * m, 31 * m, 32 * m, 33 * m, 50 * m}
	const want = "30m0s 31m0s 32m0s 33m0s 50m0s"
	for seed := range uint64(12) {
		order := slices.Clone(offsets)
		if seed > 0 {
			rand.New(rand.NewPCG(seed, 0)).Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		}
		for _, limit := range []int{1, 3, 100} {
			path := filepath.Join(t.TempDir(), "nightwatch.db")
			reopen := func() *Store {
				s, err := Open(ctx, path, demo)
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := reopen()
			w := addWatch(t, s, deniedExports(3))
			record(t, s, refusedAt(order...), runStart)
			for read := limit; read == limit; {
				s.Close()
				s = reopen()
				ev, err := s.EvaluateWatches(ctx, runStart.Add(time.Hour), limit)
				if err != nil {
					t.Fatal(err)
				}
				read = ev.Read
			}
			if got := caseMatches(t, s, w.ID); len(got) != 1 || strings.Join(got[0], " ") != want {
				t.Errorf("order %v, batches of %d: cases hold %v, want %s", order, limit, got, want)
			}
			s.Close()
		}
	}
}

// A brute-force search over random histories gives the same case, whatever
// the order, the batches and the moments of evaluation.
func TestWatchCountAgainstAnOracle(t *testing.T) {
	seeds := []uint64{92, 125, 210}
	for seed := range uint64(20) {
		seeds = append(seeds, seed)
	}
	for _, seed := range seeds {
		r := rand.New(rand.NewPCG(seed, 3))
		count, n := 2+r.IntN(4), 3+r.IntN(12)
		at := make([]int, n)
		obs := make([]observe.Observation, n)
		for i := range at {
			at[i] = r.IntN(40)
			obs[i] = refusedAt(time.Duration(at[i]) * m)[0]
			obs[i].RequestID = fmt.Sprintf("%02d/%02d", at[i], i)
		}
		sorted := slices.Sorted(slices.Values(at))
		start := -1
		for i := count - 1; i < n && start < 0; i++ {
			if sorted[i]-sorted[i-count+1] <= 5 {
				start = sorted[i-count+1]
			}
		}
		var want []string
		for i, o := range obs {
			if start >= 0 && at[i] >= start {
				want = append(want, o.RequestID)
			}
		}
		slices.Sort(want)
		for _, limit := range []int{1, 2, 5, 100} {
			s := openStore(t, demo)
			w := addWatch(t, s, deniedExports(count))
			for i := 0; i < n; {
				k := min(n-i, 1+r.IntN(4))
				record(t, s, obs[i:i+k], runStart)
				if i += k; r.IntN(2) == 0 || i == n {
					evaluateAll(t, s, runStart, limit)
				}
			}
			var got []string
			for _, c := range caseMatches(t, s, w.ID) {
				got = append(got, c...)
			}
			slices.Sort(got)
			incidents, err := s.Incidents(ctx)
			if err != nil || !slices.Equal(got, want) || len(incidents) != min(len(want), 1) {
				t.Errorf("seed %d, count %d, batches of %d: %d cases hold %v, want %v, %v", seed, count, limit, len(incidents), got, want, err)
				continue
			}
			if len(want) > 0 && (incidents[0].WatchMatches != len(want) || !incidents[0].FirstSeen.Equal(runStart.Add(time.Duration(start)*m))) {
				t.Errorf("seed %d, batches of %d: case = %+v", seed, limit, incidents[0])
			}
		}
	}
}

// A late line can make an earlier span, also when a case is open already.
// Then the case holds that span too.
func TestWatchCountWithALateLine(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, deniedExports(3))
	record(t, s, refusedAt(26*m, 30*m, 34*m, 35*m), runStart)
	evaluateAll(t, s, runStart, 100)
	wantMatches(t, s, w, "30m0s 34m0s 35m0s")
	record(t, s, refusedAt(10*m), runStart)
	evaluateAll(t, s, runStart, 100)
	wantMatches(t, s, w, "30m0s 34m0s 35m0s")
	record(t, s, refusedAt(28*m), runStart)
	evaluateAll(t, s, runStart, 100)
	wantMatches(t, s, w, "26m0s 28m0s 30m0s 34m0s 35m0s")
}

// One match below the count, one just outside the time, an import, a
// conflict and an earlier request never open a case.
func TestWatchBelowTheCount(t *testing.T) {
	s := openStore(t, demo)
	record(t, s, refusedAt(time.Second), runStart)
	w := addWatch(t, s, deniedExports(3))
	record(t, s, refusedAt(2*time.Second, 3*time.Second, 5*m+3*time.Second), runStart)
	changed := refusedAt(3 * time.Second)
	changed[0].TenantRef = "hotel_other"
	if r, err := s.RecordObservations(ctx, "fictionalco-feed", changed, runStart); err != nil || r.Conflicts != 1 {
		t.Fatalf("conflict = %+v, %v", r, err)
	}
	record(t, s, refusedAt(5*m+2*time.Second), runStart)
	evaluateAll(t, s, runStart, 100)
	wantMatches(t, s, w)
	record(t, s, refusedAt(5*m+1*time.Second), runStart)
	evaluateAll(t, s, runStart, 100)
	wantMatches(t, s, w, "2s 5m1s 5m2s 5m3s")
}

// The matches of a resolved case do not help to open the next one.
func TestWatchCountStartsAgainAfterAResolve(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, deniedExports(3))
	record(t, s, refusedAt(0, 1*m, 2*m), runStart)
	evaluateAll(t, s, runStart, 100)
	incidents, err := s.Incidents(ctx)
	if err != nil || len(incidents) != 1 {
		t.Fatalf("cases = %+v, %v", incidents, err)
	}
	if _, err := s.Resolve(ctx, incidents[0].ID, "jon", "known", "", runStart.Add(3*m)); err != nil {
		t.Fatal(err)
	}
	record(t, s, refusedAt(150*time.Second, 3*m), runStart)
	evaluateAll(t, s, runStart, 100)
	wantMatches(t, s, w, "0s 1m0s 2m0s")
	record(t, s, refusedAt(4*m), runStart)
	evaluateAll(t, s, runStart, 100)
	wantMatches(t, s, w, "0s 1m0s 2m0s", "2m30s 3m0s 4m0s")
}

func pagesOf(t *testing.T, s *Store) []string {
	t.Helper()
	ds, err := s.Deliveries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, d := range ds {
		if d.Kind == KindPage {
			out = append(out, d.Symptom)
		}
	}
	return out
}

// A page needs the count in the matches since the operator enabled the
// watch, and it tells only of them. That holds for a case that is open
// already and for one that is not.
func TestWatchCountPagesOnlyWithConsent(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, deniedExports(3))
	record(t, s, refusedAt(0, 1*m, 2*m), runStart)
	evaluateAll(t, s, runStart, 100)
	enableWatch(t, s, w)
	record(t, s, refusedAt(150*time.Second, 3*m), runStart)
	evaluateAll(t, s, runStart, 100)
	if got := pagesOf(t, s); len(got) != 0 {
		t.Fatalf("pages before the count since the enabling: %q", got)
	}
	record(t, s, refusedAt(4*m), runStart)
	evaluateAll(t, s, runStart, 100)
	record(t, s, refusedAt(5*m), runStart)
	evaluateAll(t, s, runStart, 100)
	want := []string{"Watch W-1: 3 denied requests for " + export + " on " + app + " (production), from 03:43:30 to 03:45:00 UTC on 2026-12-28."}
	if got := pagesOf(t, s); !slices.Equal(got, want) {
		t.Errorf("pages = %q, want %q", got, want)
	}
	wantMatches(t, s, w, "0s 1m0s 2m0s 2m30s 3m0s 4m0s 5m0s")

	s = openStore(t, demo)
	w = addWatch(t, s, deniedExports(3))
	record(t, s, refusedAt(0, 1*m), runStart)
	enableWatch(t, s, w)
	record(t, s, refusedAt(2*m), runStart)
	evaluateAll(t, s, runStart, 100)
	if got := caseMatches(t, s, w.ID); len(got) != 0 {
		t.Errorf("matches from before the enabling opened a case: %v", got)
	}
}

// A mode change first applies the rule to the lines that the evaluation has
// not read.
func TestWatchCountCatchesUpBeforeAPause(t *testing.T) {
	s := openStore(t, demo)
	w := addWatch(t, s, deniedExports(3))
	record(t, s, refusedAt(0, 1*m), runStart)
	evaluateAll(t, s, runStart, 100)
	record(t, s, refusedAt(2*m), runStart)
	c, err := s.SetWatchMode(ctx, w.ID, WatchPaused, "jon", runStart)
	if err != nil || c.LateMatches != 3 {
		t.Errorf("change = %+v, %v; want 3 late matches", c, err)
	}
	wantMatches(t, s, w, "0s 1m0s 2m0s")
}

func TestWatchOverlap(t *testing.T) {
	five := deniedExports(5)
	with := func(outcome string) detect.Watch {
		r := five
		r.Trigger, _ = requestset.NewTrigger(outcome, nil, 0)
		return r
	}
	s := openStore(t, demo)
	w := addWatch(t, s, five)
	addWatch(t, s, with("success"))
	for name, tc := range map[string]struct {
		rule detect.Watch
		want WatchExistsError
	}{
		"the same rule": {five, WatchExistsError{ID: w.ID}},
		"another count": {with("denied"), WatchExistsError{ID: w.ID, Counts: "denied requests"}},
		"any outcome":   {with("any"), WatchExistsError{ID: w.ID, Counts: "denied requests"}},
	} {
		var exists *WatchExistsError
		if _, err := s.AddWatch(ctx, tc.rule, 3, "jon", watchNow); !errors.As(err, &exists) || *exists != tc.want {
			t.Errorf("%s: %v, want %+v", name, err, tc.want)
		}
		if p, err := s.PreviewWatch(ctx, tc.rule); err != nil || p.Existing == nil || *p.Existing != tc.want {
			t.Errorf("%s: preview %+v, %v", name, p.Existing, err)
		}
	}
	other := with("any")
	other.Operation = guests
	addWatch(t, s, other)
	other.Trigger = requestset.Trigger{}
	var exists *WatchExistsError
	if _, err := s.AddWatch(ctx, other, 3, "jon", watchNow); !errors.As(err, &exists) || exists.Counts != "requests" {
		t.Errorf("a rule under any: %v", err)
	}
}

// The investigation is about the minute that reached the count, and its copy
// holds the callers that were refused.
func TestWatchCountInvestigation(t *testing.T) {
	s := openStore(t, lateDemo)
	rule := deniedExports(3)
	w, err := s.AddWatchWithWords(ctx, rule, 3, WatchWords{Question: whyExport}, "jon", watchNow)
	if err != nil {
		t.Fatal(err)
	}
	record(t, s, append(refusedAt(0, 1*m, 3*m+10*time.Second), completions("ok", 1, export, "int_other", 200, runStart.Add(3*m))...), runStart)
	evaluateAll(t, s, runStart.Add(3*m+11*time.Second), 100)
	minute := runStart.Add(3 * m)
	if _, ok, err := s.ClaimJob(ctx, minute.Add(m), m); err != nil || ok {
		t.Fatalf("the job did not wait for late lines: %t, %v", ok, err)
	}
	c := claim(t, s, minute.Add(m+lateDemo.Lateness))
	if c.WatchID != w.ID || !c.Signal.WindowStart.Equal(minute) {
		t.Errorf("the job is about %v, want %v", c.Signal.WindowStart, minute)
	}
	set, matches, err := s.RequestCopy(ctx, RequestScope{Rule: rule, Feed: "fictionalco-feed"}, []requestset.Period{
		{Start: minute, End: minute.Add(m), Coverage: requestset.Complete},
		{Start: minute.Add(-time.Hour), End: minute, Coverage: requestset.Complete}})
	if err != nil || matches != 1 || set.Periods[0].Total != 2 || set.Periods[1].Total != 2 {
		t.Errorf("copy = %+v, %d matches, %v", set.Periods, matches, err)
	}
}

// The copy holds what every caller of the count did, also one that only the
// minutes before the last match name. A caller whose refusal joined no case
// stays out.
func TestWatchCountCopiesEveryCaller(t *testing.T) {
	s := openStore(t, demo)
	at := func(d time.Duration, op, caller string, status int) {
		record(t, s, completions(caller+d.String()+op, 1, op, caller, status, runStart.Add(d)), runStart)
	}
	at(-time.Second, export, "earlier", 403)
	rule := deniedExports(5)
	addWatch(t, s, rule)
	for i := range 4 {
		at(time.Duration(i)*m, export, "attacker", 403)
	}
	at(4*m, export, "last", 403)
	for _, caller := range []string{"earlier", "attacker", "last"} {
		at(210*time.Second, guests, caller, 200)
	}
	evaluateAll(t, s, runStart, 100)
	incidents, err := s.Incidents(ctx)
	if err != nil || len(incidents) != 1 {
		t.Fatalf("cases = %+v, %v", incidents, err)
	}
	minute := runStart.Add(4 * m)
	set, matches, err := s.RequestCopy(ctx, RequestScope{Rule: rule, Feed: "fictionalco-feed", IncidentID: incidents[0].ID}, []requestset.Period{
		{Start: minute, End: minute.Add(m), Coverage: requestset.Complete},
		{Start: minute.Add(-time.Hour), End: minute, Coverage: requestset.Complete}})
	if err != nil || matches != 1 {
		t.Fatalf("%d matches, %v", matches, err)
	}
	var others []string
	for _, r := range set.Rows {
		if r.Operation == guests {
			others = append(others, r.Caller)
		}
	}
	slices.Sort(others)
	if !slices.Equal(others, []string{"attacker", "last"}) || set.Periods[1].Total != 7 || set.Periods[1].Watched != 5 {
		t.Errorf("the copy holds other requests of %v, periods %+v", others, set.Periods)
	}
}

func TestWatchPreviewCountsPastSpans(t *testing.T) {
	s := openStore(t, demo)
	record(t, s, refusedAt(0, 1*m, 2*m, 3*m, 4*m, 5*m, 6*m, 40*m, 60*m, 61*m, 62*m), runStart)
	unnamed := completions("anon", 2, export, "", 403, runStart.Add(90*m))
	record(t, s, unnamed, runStart)
	p, err := s.PreviewWatch(ctx, deniedExports(3))
	if err != nil || p.Past.Matches != 13 || p.Past.Reached != 3 || p.Failed != 0 {
		t.Errorf("preview = %+v, %v", p, err)
	}
	named := deniedExports(3)
	named.CredentialRef = "caller-0"
	if p, err = s.PreviewWatch(ctx, named); err != nil || p.Past.Matches != 6 || p.Failed != 13 || p.Unnamed != 2 {
		t.Errorf("preview for one caller = %+v, %v", p, err)
	}
}

// The evidence monitor follows the outcome of the rule.
func TestWatchHealthFollowsTheOutcome(t *testing.T) {
	s := openStore(t, demo)
	rule := deniedExports(3)
	rule.CredentialRef = vendorKey
	addWatch(t, s, rule)
	record(t, s, completions("ok", 5, export, "", 200, runStart), runStart)
	record(t, s, completions("no", 3, export, "", 403, runStart), runStart)
	set := HealthSettings{Window: 4, DegradedMissing: 3, RecoveredMissing: 1}
	r, err := s.MonitorWatches(ctx, runStart, set)
	if err != nil || len(r.Changes) != 1 || r.Changes[0].State != EvidenceDegraded || r.Changes[0].Window != 3 {
		t.Errorf("review = %+v, %v", r, err)
	}
	var audit string
	if err := s.db.QueryRow(`SELECT result FROM audit WHERE action = ?`, AuditWatchEvidence).Scan(&audit); err != nil ||
		audit != "caller_identity degraded: 3 of the last 3 denied completions lack caller identity" {
		t.Errorf("audit = %q, %v", audit, err)
	}
}

// The count reads one range of the index by completion time, and the
// evidence monitor keeps its walk in ID order.
func TestWatchQueryPlans(t *testing.T) {
	s := openStore(t, demo)
	for _, outcome := range []string{"success", "denied", "any"} {
		rule := exportRule
		rule.Trigger, _ = requestset.NewTrigger(outcome, nil, 0)
		plan := func(query string, args ...any) string {
			rows, err := s.db.Query(`EXPLAIN QUERY PLAN `+query, args...)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var id, parent, unused int
				var detail string
				if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
					t.Fatal(err)
				}
				out = append(out, detail)
			}
			return strings.Join(out, "\n")
		}
		cond, args := matchSQL(rule)
		got := plan(watchMatchesSQL(cond), append(append([]any{1}, args...), formatTime(runStart), 5)...)
		if !strings.Contains(got, "INDEX observations_matchable (source=? AND service=? AND environment=? AND operation=? AND outcome=? AND completed_at>?)") {
			t.Errorf("%s: the count reads with\n%s", outcome, got)
		}
		cond, args = matchAnyCallerSQL(rule)
		got = plan(`SELECT id FROM observations WHERE `+cond+` AND id > ? ORDER BY id LIMIT 5`, append(args, 1)...)
		if !strings.Contains(got, "INDEX observations_scope") || strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("%s: the monitor reads with\n%s", outcome, got)
		}
	}
}

// copyInto writes the rows of every table of an older schema from a database
// of this version, so the older database holds real content.
func copyInto(t *testing.T, legacy *sql.DB, from string) {
	t.Helper()
	legacy.SetMaxOpenConns(1)
	exec := func(query string, args ...any) {
		if _, err := legacy.Exec(query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	list := func(query string, args ...any) (out []string) {
		rows, err := legacy.Query(query, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		return out
	}
	exec(`PRAGMA foreign_keys = 0`)
	exec(`ATTACH ? AS made`, from)
	for _, table := range list(`SELECT name FROM main.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`) {
		columns := strings.Join(list(`SELECT name FROM pragma_table_info(?, 'main')`, table), ", ")
		exec(`DELETE FROM main.` + table)
		exec(`INSERT INTO main.` + table + ` (` + columns + `) SELECT ` + columns + ` FROM made.` + table)
	}
	exec(`DETACH made`)
}

// The upgrade to rules with an outcome and a count keeps an enabled watch,
// its open case and its waiting page, and the watch goes on as before.
func TestWatchTriggerUpgrade(t *testing.T) {
	made := filepath.Join(t.TempDir(), "made.db")
	s, err := Open(ctx, made, demo)
	if err != nil {
		t.Fatal(err)
	}
	w := addWatch(t, s, exportRule)
	enableWatch(t, s, w)
	// A second watch holds its page, because its recipients changed, and a
	// third one is disconnected.
	heldRule := exportRule
	heldRule.CredentialRef = ""
	held := addWatch(t, s, heldRule)
	enableWatch(t, s, held)
	goneRule := exportRule
	goneRule.Operation = guests
	if _, err := s.DisconnectWatch(ctx, addWatch(t, s, goneRule).ID, "jon", watchNow); err != nil {
		t.Fatal(err)
	}
	record(t, s, completions("run", 2, export, vendorKey, 200, exportStart), exportStart)
	evaluateAll(t, s, exportStart, 100)
	if ok, err := s.RefuseApproval(ctx, held.ID, "resend", testedVersion, WarningRecipientsChanged, watchNow); err != nil || !ok {
		t.Fatalf("refusal = %t, %v", ok, err)
	}
	state := func(s *Store) string {
		watches, err := s.Watches(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(watches) != 3 || watches[1].HeldPages != 1 || watches[0].PendingPages != 1 || watches[2].Connected() {
			t.Fatalf("watches = %+v, want one waiting page, one held page and one disconnected watch", watches)
		}
		var open []WatchCase
		for i := range watches[:2] {
			open = append(open, *watches[i].OpenCase)
			watches[i].OpenCase = nil
		}
		incidents, err := s.Incidents(ctx)
		if err != nil {
			t.Fatal(err)
		}
		deliveries, err := s.Deliveries(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%+v\n%+v\n%+v\n%+v\n%v", watches, open, incidents, deliveries, caseMatches(t, s, w.ID))
	}
	before := state(s)
	s.Close()

	path, legacy := legacyDatabase(t, 26)
	copyInto(t, legacy, made)
	legacy.Close()
	if s, err = Open(ctx, path, demo); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if after := state(s); after != before {
		t.Errorf("after the upgrade:\n%s\nwant:\n%s", after, before)
	}
	var problems int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&problems); err != nil || problems != 0 {
		t.Errorf("foreign keys: %d problems, %v", problems, err)
	}
	if got := pagesOf(t, s); len(got) != 2 || !strings.HasPrefix(got[0], "Watch W-1: 2 matches for "+export+" on ") {
		t.Errorf("pages = %q", got)
	}
	record(t, s, completions("more", 1, export, vendorKey, 200, exportStart.Add(m)), exportStart)
	evaluateAll(t, s, exportStart.Add(m), 100)
	if got := caseMatches(t, s, w.ID); len(got) != 1 || len(got[0]) != 3 || len(pagesOf(t, s)) != 2 {
		t.Errorf("a later match gave cases %v and pages %q", got, pagesOf(t, s))
	}
	if _, err := s.AddWatch(ctx, exportRule, 3, "jon", watchNow); err == nil {
		t.Error("the upgrade lost the rule")
	}
	five := exportRule
	five.Trigger = requestset.Trigger{Outcome: "denied", Count: 5, Within: 10}
	addWatch(t, s, five)
}
