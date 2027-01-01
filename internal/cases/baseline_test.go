package cases

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

func apiScope(binding string, pairedAt time.Time) BaselineScope {
	return BaselineScope{Feed: "api-feed", Source: "api", Environment: "production", PairedAt: pairedAt, Bindings: []string{binding}}
}

// History fills the time before the pairing's first live observation. Its
// rows never verify the feed or reach a feed's last valid observation, an
// export with a hole records two spans, and an import that overlaps an
// earlier one of the same pairing is refused.
func TestImportHistory(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", paired); err != nil {
		t.Fatal(err)
	}
	live := liveRead("live-1", "GET /v1/items", observedAt)
	if _, err := s.RecordObservations(ctx, "api-feed", []observe.Observation{live}, observedAt); err != nil {
		t.Fatal(err)
	}
	old := liveRead("old-1", "GET /v1/items", observedAt.Add(-2*time.Hour))
	unapproved := liveRead("old-2", "GET /v1/admin", observedAt.Add(-time.Hour))
	unapproved.UnapprovedRoute = true
	late := liveRead("late-1", "GET /v1/items", observedAt.Add(time.Minute))
	req := HistoryRequest{Scope: apiScope("b", paired), Observations: []observe.Observation{old, unapproved, late, live},
		Lines: 4, Hole: 10 * time.Minute, Actor: "jon"}
	h, err := s.ImportHistory(ctx, req, observedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if h.ID == 0 || h.Stored != 2 || h.Skipped != 2 || h.Spans != 2 || !h.Cutoff.Equal(observedAt) || !h.First.Equal(old.Time) ||
		!h.Last.Equal(unapproved.Time) {
		t.Fatalf("history import = %+v", h)
	}
	got, err := s.ObservationsSince(ctx, 0, 10)
	if err != nil || len(got) != 3 {
		t.Fatalf("observations = %+v, %v", got, err)
	}
	if got[0].History || !got[1].History || !got[2].History || !got[2].UnapprovedRoute || got[1].UnapprovedRoute {
		t.Errorf("marks = %+v", got)
	}
	ok, err := s.CheckObservation(ctx, "api-feed", time.Time{}, old)
	if err != nil || ok {
		t.Errorf("a history row verifies the feed: %v, %v", ok, err)
	}
	if st, err := s.FeedStatuses(ctx); err != nil || len(st) != 1 || !st[0].LatestCompletedAt.Equal(observedAt) {
		t.Errorf("feed = %+v, %v; history is no live observation", st, err)
	}

	req.Observations = []observe.Observation{old}
	_, err = s.ImportHistory(ctx, req, observedAt.Add(time.Hour))
	var overlap *HistoryOverlapError
	if !errors.As(err, &overlap) || !overlap.First.Equal(old.Time) || !overlap.Last.Equal(unapproved.Time) {
		t.Errorf("an overlapping import: err = %v, want a HistoryOverlapError", err)
	}

	from, to := observedAt.Add(-3*time.Hour), observedAt.Add(time.Hour)
	for _, tc := range []struct {
		scope    BaselineScope
		liveOnly bool
		want     int
	}{
		{apiScope("b", paired), false, 3},
		{apiScope("b", paired), true, 1},
		// Another pairing reads neither the history nor the live rows of
		// this one.
		{apiScope("c", observedAt.Add(time.Minute)), false, 0},
		{apiScope("b", time.Time{}), false, 2},
	} {
		if n, err := s.BaselineCount(ctx, tc.scope, from, to, tc.liveOnly); err != nil || n != tc.want {
			t.Errorf("count of %+v, live only %v = %d, %v; want %d", tc.scope, tc.liveOnly, n, err, tc.want)
		}
	}
}

// A re-paired feed reads only the history of its own pairing. The same
// export again under the new pairing stores only what is new, and the time
// of each completion that an earlier pairing holds stays a hole, so the
// baseline never counts it as zero.
func TestHistoryOfAnotherPairingIsAHole(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	start := observedAt.Add(-24 * time.Hour)
	var familiar, both []observe.Observation
	for i := range 31 {
		at := start.Add(time.Duration(i) * time.Minute)
		familiar = append(familiar, liveRead(fmt.Sprintf("f-%d", i), "GET /v1/items", at))
		both = append(both, familiar[i], liveRead(fmt.Sprintf("n-%d", i), "GET /v1/export", at.Add(30*time.Second)))
	}
	first, err := s.ImportHistory(ctx, HistoryRequest{Scope: apiScope("b", time.Time{}), Observations: familiar, Lines: 31,
		Hole: 10 * time.Minute}, observedAt)
	if err != nil || first.Stored != 31 || first.Spans != 1 {
		t.Fatalf("first import = %+v, %v", first, err)
	}
	again, err := s.ImportHistory(ctx, HistoryRequest{Scope: apiScope("c", time.Time{}), Observations: both, Lines: 62,
		Hole: 10 * time.Minute}, observedAt.Add(time.Minute))
	if err != nil || again.Stored != 31 || again.Duplicates != 31 {
		t.Fatalf("import under the new pairing = %+v, %v", again, err)
	}
	cov, err := s.BaselineCoverage(ctx, apiScope("c", time.Time{}), start, observedAt)
	if err != nil || len(cov.History) != 31 {
		t.Fatalf("coverage = %+v, %v", cov, err)
	}
	for _, sp := range cov.History {
		if !sp.From.Equal(sp.To) {
			t.Errorf("span %v to %v covers time that holds a completion of another pairing", sp.From, sp.To)
		}
		if sp.Opens || sp.Closes {
			t.Errorf("span %v can join another import, although its own import has duplicates", sp)
		}
	}
	if n, err := s.BaselineCount(ctx, apiScope("c", time.Time{}), start, observedAt, false); err != nil || n != 31 {
		t.Errorf("new pairing count = %d, %v; want only its own 31", n, err)
	}
}

// A window moves the cursor once. Each break of a window opens or updates
// its own case. A surge joins the open surge case only across at most
// surgeJoin quiet windows. A new case with a credential gets the job of its
// severity and a held first page, and a case without one pages at once. A
// window that may hold a break that no checked case covers counts on the
// cursor and queues one notice.
func TestRecordBaselineWindow(t *testing.T) {
	opts := demo
	opts.TriageDeadline = 2 * time.Minute
	s := openStore(t, opts)
	ctx := context.Background()
	const window = 5 * time.Minute
	start := observedAt.Truncate(window)
	if _, err := s.StartBaseline(ctx, "api-feed", start, observedAt); err != nil {
		t.Fatal(err)
	}
	var obs []observe.Observation
	for i := range 12 {
		obs = append(obs, liveRead(fmt.Sprintf("r-%d", i), "GET /v1/items", start.Add(time.Duration(i)*window)))
	}
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	at := func(i int) BaselineWindow {
		from := start.Add(time.Duration(i) * window)
		return BaselineWindow{Feed: "api-feed", Start: from, End: from.Add(window), Period: time.Hour,
			JoinAfter: from.Add(-3 * window), Kind: "observed_counts", PriorFull: 7, PriorOrdinary: 7}
	}
	brk := func(i int, signal detect.Signal, kind, op, cred string, event bool, members ...int64) BaselineBreak {
		from := start.Add(time.Duration(i) * window)
		return BaselineBreak{Signal: signal, Severity: signal.Severity(), Kind: kind, Service: "api", Environment: "production",
			Operation: op, CredentialRef: cred, Event: event, Members: members, First: from, Last: from,
			CaseJSON: []byte(`{}`), CaseText: "text"}
	}
	surge := func(i int, id int64) BaselineWindow {
		w := at(i)
		w.Kind = "volume_surge"
		w.Breaks = []BaselineBreak{brk(i, detect.BaselineVolumeSurge, "volume_surge", "GET /v1/items", "key_1", true, id)}
		return w
	}
	record := func(w BaselineWindow) []BaselineResult {
		t.Helper()
		res, err := s.RecordBaselineWindow(ctx, w, observedAt)
		if err != nil || len(res) != len(w.Breaks) {
			t.Fatalf("window from %s = %+v, %v", w.Start, res, err)
		}
		return res
	}

	first := record(surge(0, 1))
	if !first[0].Opened || first[0].Incident.ID != 42 || first[0].Incident.State != StateInvestigating || !first[0].PageQueued {
		t.Fatalf("first window = %+v", first)
	}
	if _, err := s.RecordBaselineWindow(ctx, surge(0, 1), observedAt); !errors.Is(err, ErrBaselineMoved) {
		t.Errorf("the same window again: err = %v, want ErrBaselineMoved", err)
	}
	next := record(surge(1, 2))
	if next[0].Opened || next[0].Incident.ID != 42 || next[0].Added != 1 || next[0].Incident.BaselineMembers != 2 {
		t.Fatalf("continuing window = %+v", next)
	}
	for i := 2; i <= 4; i++ {
		record(at(i))
	}
	if joined := record(surge(5, 6)); joined[0].Opened || joined[0].Incident.ID != 42 {
		t.Fatalf("a surge after three quiet windows = %+v; it joins the open case", joined)
	}
	for i := 6; i <= 9; i++ {
		record(at(i))
	}
	if later := record(surge(10, 11)); !later[0].Opened || later[0].Incident.ID != 43 {
		t.Fatalf("a surge after four quiet windows = %+v; it opens its own case", later)
	}

	two := at(11)
	two.Breaks = []BaselineBreak{
		brk(11, detect.BaselineVolumeSurge, "volume_surge", "GET /v1/items", "", true, 12),
		brk(11, detect.BaselineNewOperation, "new_operation", "GET /v1/export", "", false, 7),
	}
	res := record(two)
	if !res[0].Opened || !res[1].Opened || res[0].Incident.ID == res[1].Incident.ID ||
		res[0].Incident.BaselineMembers != 1 || res[1].Incident.BaselineMembers != 1 {
		t.Fatalf("two breaks in one window = %+v; each opens its own case", res)
	}
	for _, r := range res {
		if r.Incident.State != StateNeedsHuman || !r.PageQueued {
			t.Errorf("case without a credential = %+v; it needs a person and pages at once", r)
		}
	}
	rec, err := s.CaseRecord(ctx, 42)
	if err != nil || len(rec.Findings) != 3 || !rec.Incident.Baseline() {
		t.Fatalf("case record = %+v, %v", rec, err)
	}
	if len(rec.Jobs) != 1 || rec.Jobs[0].Step != StepInvestigate || rec.Jobs[0].Signal == nil {
		t.Fatalf("jobs = %+v, want one investigation", rec.Jobs)
	}
	sig := *rec.Jobs[0].Signal
	if sig.Key != (detect.CredentialKey{Service: "api", Environment: "production", IntegrationRef: "api-feed", CredentialRef: "key_1"}) ||
		!sig.WindowStart.Equal(start) || sig.Window != window || !sig.WindowEnd().Equal(start.Add(window)) ||
		sig.Operation != "GET /v1/items" || sig.Signal != detect.BaselineVolumeSurge {
		t.Errorf("job signal = %+v, want the first window, its operation and the feed as the integration", sig)
	}
	if len(rec.Deliveries) != 1 || rec.Deliveries[0].TriageHold != TriageHeld ||
		rec.Deliveries[0].Symptom != "A paired feed exceeded the volume of its own history. An investigation runs." {
		t.Errorf("deliveries of NW-42 = %+v, want one held page", rec.Deliveries)
	}
	for _, r := range res {
		rec, err := s.CaseRecord(ctx, r.Incident.ID)
		if err != nil || len(rec.Jobs) != 0 || len(rec.Deliveries) != 1 || rec.Deliveries[0].TriageHold != "" ||
			!strings.HasSuffix(rec.Deliveries[0].Symptom, noCredentialSymptom) {
			t.Errorf("record of %s = jobs %+v, deliveries %+v, %v; want a page at once and no job", r.Incident.CaseID(),
				rec.Jobs, rec.Deliveries, err)
		}
	}
	sums, err := s.BaselineSummaries(ctx)
	if err != nil || sums[42].Windows != 3 || sums[43].Windows != 1 || !sums[42].Latest.WindowStart.Equal(start.Add(5*window)) {
		t.Errorf("summaries = %+v, %v", sums, err)
	}

	failed := at(12)
	failed.Reason, failed.PriorOrdinary = BaselineVerifyFailed, 2
	failed.Learning = []BaselineLearning{{Operation: "GET /v1/items", Credential: "key_1", Ordinary: 2, Successful: 30}}
	record(failed)
	skipped := at(13)
	skipped.Reason, skipped.Counted = BaselineTooManyRows, true
	record(skipped)
	truncated := at(14)
	truncated.Reason, truncated.Dropped = BaselineTooManyBreaks, 2
	record(truncated)
	cursors, err := s.BaselineCursors(ctx)
	if err != nil || len(cursors) != 1 {
		t.Fatalf("cursors = %+v, %v", cursors, err)
	}
	c := cursors[0]
	if !c.Next.Equal(start.Add(15*window)) || c.LastReason != BaselineTooManyBreaks || c.FailedWindows != 1 ||
		!c.LastFailedAt.Equal(observedAt) || c.SkippedWindows != 1 || !c.LastSkippedAt.Equal(observedAt) ||
		c.TruncatedWindows != 1 || c.LastDropped != 2 || len(c.LastLearning) != 0 {
		t.Errorf("cursor = %+v", c)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT payload FROM deliveries WHERE kind = 'notice' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var notices []BaselineNotice
	for rows.Next() {
		d := Delivery{Kind: KindNotice}
		if err := rows.Scan(&d.Payload); err != nil {
			t.Fatal(err)
		}
		n, ok := d.BaselineNotice()
		if !ok {
			t.Fatalf("payload %s is no baseline notice", d.Payload)
		}
		notices = append(notices, n)
	}
	rows.Close()
	if _, ok := (Delivery{Kind: KindNotice, Payload: []byte(`["W-1"]`)}).BaselineNotice(); ok {
		t.Error("the notice of a watch reads as a baseline notice")
	}
	want := []BaselineNotice{
		{Feed: "api-feed", WindowStart: start.Add(12 * window), WindowEnd: start.Add(13 * window), Reason: BaselineVerifyFailed},
		{Feed: "api-feed", WindowStart: start.Add(13 * window), WindowEnd: start.Add(14 * window), Reason: BaselineTooManyRows},
		{Feed: "api-feed", WindowStart: start.Add(14 * window), WindowEnd: start.Add(15 * window), Reason: BaselineTooManyBreaks},
	}
	if len(notices) != len(want) {
		t.Fatalf("notices = %+v, want one for each window with a reason", notices)
	}
	for i := range want {
		if n := notices[i]; n.Feed != want[i].Feed || !n.WindowStart.Equal(want[i].WindowStart) ||
			!n.WindowEnd.Equal(want[i].WindowEnd) || n.Reason != want[i].Reason {
			t.Errorf("notice %d = %+v, want %+v", i, n, want[i])
		}
	}
}

// A baseline notice goes out once per feed, window and reason, however
// often the store queues it.
func TestBaselineNoticeIsUnique(t *testing.T) {
	s := openStore(t, demo)
	start := observedAt.Truncate(5 * time.Minute)
	w := BaselineWindow{Feed: "api-feed", Start: start, End: start.Add(5 * time.Minute), Reason: BaselineTooManyRows}
	other := w
	other.Reason = BaselineVerifyFailed
	for _, bw := range []BaselineWindow{w, w, other, other} {
		if err := s.inTx(ctx, func(tx *sql.Tx) error { return s.queueBaselineNotice(ctx, tx, bw, observedAt) }); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, s, "deliveries WHERE kind = 'notice'"); n != 2 {
		t.Errorf("notices = %d, want one per window and reason", n)
	}
	if n := count(t, s, "audit WHERE action = 'notice.queued'"); n != 2 {
		t.Errorf("notice audit rows = %d, want 2", n)
	}
}

// A break of completions without a credential is its own case beside a
// surge of the whole operation, and a break with a member selection gets
// its members from the store, live rows of the scope only.
func TestBaselineBreakKeysAndSelectedMembers(t *testing.T) {
	s := openStore(t, demo)
	ctx := context.Background()
	const window = 5 * time.Minute
	start := observedAt.Truncate(window)
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartBaseline(ctx, "api-feed", start, observedAt); err != nil {
		t.Fatal(err)
	}
	var obs []observe.Observation
	for i := range 4 {
		o := liveRead(fmt.Sprintf("n-%d", i), "GET /v1/items", start.Add(time.Duration(i)*time.Second))
		o.CredentialRef = ""
		obs = append(obs, o)
	}
	obs = append(obs, liveRead("k-1", "GET /v1/items", start.Add(10*time.Second)), liveRead("x-1", "GET /v1/export", start))
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	sc := apiScope("b", paired)
	sc.Routes = []string{"/v1/items"}
	surge := func(noCred bool) BaselineBreak {
		return BaselineBreak{Signal: detect.BaselineVolumeSurge, Severity: detect.Critical, Kind: "volume_surge", Service: "api",
			Environment: "production", Operation: "GET /v1/items", NoCredential: noCred, Event: true, Counted: true,
			Select:   &BaselineSelect{Scope: sc, From: start, To: start.Add(window), Operation: "GET /v1/items", NoCredential: noCred},
			CaseJSON: []byte(`{}`), CaseText: "counts"}
	}
	w := BaselineWindow{Feed: "api-feed", Start: start, End: start.Add(window), Period: time.Hour, JoinAfter: start.Add(-15 * time.Minute),
		Kind: "volume_surge", Counted: true, Reason: BaselineTooManyRows, Breaks: []BaselineBreak{surge(false), surge(true)}}
	res, err := s.RecordBaselineWindow(ctx, w, observedAt)
	if err != nil || len(res) != 2 {
		t.Fatalf("results = %+v, %v", res, err)
	}
	whole, none := res[0].Incident, res[1].Incident
	if !res[0].Opened || !res[1].Opened || whole.ID == none.ID || whole.BaselineMembers != 5 || none.BaselineMembers != 4 ||
		whole.Fingerprint.NoCredential || !none.Fingerprint.NoCredential || !none.FirstSeen.Equal(start) {
		t.Fatalf("cases = %+v, %+v", whole, none)
	}
	rec, err := s.CaseRecord(ctx, none.ID)
	if err != nil || len(rec.Findings) != 1 || !rec.Findings[0].Counted || rec.Findings[0].Members != 4 {
		t.Errorf("record = %+v, %v", rec.Findings, err)
	}
}

// The grouped counts of a window too large to copy count each pair's
// distinct record refs and its successful completions without refs in
// SQL. A ref listed twice counts once, an empty list is a response without
// records, and a denied completion counts for neither.
func TestBaselineGroupCountsRecords(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", paired); err != nil {
		t.Fatal(err)
	}
	read := func(id, cred string, refs []string) observe.Observation {
		o := liveRead(id, "GET /v1/items", observedAt)
		o.CredentialRef, o.RecordRefs = cred, refs
		return o
	}
	denied := read("d-1", "key_1", []string{"r9"})
	denied.Status, denied.Outcome = 403, observe.OutcomeDenied
	obs := []observe.Observation{
		read("a-1", "key_1", []string{"r1", "r2"}), read("a-2", "key_1", []string{"r2", "r2"}), read("a-3", "key_1", []string{"r3"}),
		read("a-4", "key_1", nil), read("a-5", "key_1", []string{}), denied,
		read("n-1", "", []string{"r1"}), read("n-2", "", nil),
	}
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	counts, n, err := s.BaselineGroupCounts(ctx, apiScope("b", paired), observedAt, observedAt.Add(time.Minute), true)
	if err != nil {
		t.Fatal(err)
	}
	want := []BaselineGroupCount{
		{Operation: "GET /v1/items", Credential: "", Successful: 2, WithoutRefs: 1, Records: 1},
		{Operation: "GET /v1/items", Credential: "key_1", Successful: 5, WithoutRefs: 1, Records: 3},
	}
	if n != 8 || len(counts) != 2 || counts[0] != want[0] || counts[1] != want[1] {
		t.Errorf("counts = %+v (%d observations), want %+v", counts, n, want)
	}
}

// The count of one pair takes only its operation and credential, counts
// every outcome as a request and only a 2xx status as a success, and counts
// as exceptions the successful completions that a baseline case holds. Its
// observation count spans the whole scope, as the grouped counts do.
func TestBaselinePairCount(t *testing.T) {
	s := openStore(t, demo)
	ctx := context.Background()
	const window = 5 * time.Minute
	start := observedAt.Truncate(window)
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", paired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartBaseline(ctx, "api-feed", start, observedAt); err != nil {
		t.Fatal(err)
	}
	read := func(id, op, cred string) observe.Observation {
		o := liveRead(id, op, start.Add(time.Second))
		o.CredentialRef = cred
		return o
	}
	denied := read("d-1", "GET /v1/items", "key_1")
	denied.Status, denied.Outcome = 403, observe.OutcomeDenied
	obs := []observe.Observation{read("a-1", "GET /v1/items", "key_1"), read("a-2", "GET /v1/items", "key_1"),
		read("a-3", "GET /v1/items", "key_1"), denied, read("o-1", "GET /v1/items", "key_2"), read("o-2", "GET /v1/export", "key_1"),
		read("o-3", "GET /v1/items", "")}
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	// A baseline case holds a-1 and the denied completion.
	w := BaselineWindow{Feed: "api-feed", Start: start, End: start.Add(window), Period: time.Hour, JoinAfter: start.Add(-3 * window),
		Kind: "volume_surge", Breaks: []BaselineBreak{{Signal: detect.BaselineVolumeSurge, Severity: detect.Critical,
			Kind: "volume_surge", Service: "api", Environment: "production", Operation: "GET /v1/items", CredentialRef: "key_1",
			Event: true, Members: []int64{1, 4}, First: start, Last: start, CaseJSON: []byte(`{}`), CaseText: "text"}}}
	if _, err := s.RecordBaselineWindow(ctx, w, observedAt); err != nil {
		t.Fatal(err)
	}
	got, err := s.BaselinePairCount(ctx, apiScope("b", paired), "GET /v1/items", "key_1", start, start.Add(window), true)
	if want := (BaselinePairCount{Observations: 7, Requests: 4, Successful: 3, Exceptions: 1}); err != nil || got != want {
		t.Errorf("pair count = %+v, %v; want %+v", got, err, want)
	}
	got, err = s.BaselinePairCount(ctx, apiScope("b", paired), "GET /v1/items", "key_1", start.Add(window), start.Add(2*window), true)
	if err != nil || got != (BaselinePairCount{}) {
		t.Errorf("pair count of an empty window = %+v, %v; want zero", got, err)
	}
	// Only the pair's requests without a 2xx answer count, by status.
	statuses, err := s.BaselinePairStatuses(ctx, apiScope("b", paired), "GET /v1/items", "key_1", start, start.Add(window), true)
	if want := []StatusCount{{Status: 403, Requests: 1}}; err != nil || !slices.Equal(statuses, want) {
		t.Errorf("pair statuses = %+v, %v; want %+v", statuses, err, want)
	}
	if statuses, err = s.BaselinePairStatuses(ctx, apiScope("b", paired), "GET /v1/items", "key_2", start, start.Add(window),
		true); err != nil || len(statuses) != 0 {
		t.Errorf("statuses of a pair whose requests all got a 2xx answer = %+v, %v; want none", statuses, err)
	}
}

// Only a JSON array lists record refs. A stored scalar, object or JSON
// null means missing refs, in the grouped SQL counts and in the rows that
// a snapshot copies alike.
func TestRecordRefsOtherThanAnArrayAreMissing(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", paired); err != nil {
		t.Fatal(err)
	}
	stored := map[string]string{"a-1": `["r1","r2"]`, "x-1": `5`, "x-2": `{"a":"r7"}`, "x-3": `null`, "x-4": `[]`}
	var obs []observe.Observation
	for id := range stored {
		o := liveRead(id, "GET /v1/items", observedAt)
		o.RecordRefs = []string{"placeholder"}
		obs = append(obs, o)
	}
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	for id, refs := range stored {
		if _, err := s.db.ExecContext(ctx, `UPDATE observations SET record_refs = ? WHERE request_id = ?`, refs, id); err != nil {
			t.Fatal(err)
		}
	}
	sc := apiScope("b", paired)
	counts, _, err := s.BaselineGroupCounts(ctx, sc, observedAt, observedAt.Add(time.Minute), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(counts) != 1 || counts[0].Successful != 5 || counts[0].WithoutRefs != 3 || counts[0].Records != 2 {
		t.Errorf("counts = %+v, want 5 reads, 3 without refs and 2 distinct records", counts)
	}
	rows, err := s.BaselineObservations(ctx, sc, observedAt, observedAt.Add(time.Minute), true, 10)
	if err != nil {
		t.Fatal(err)
	}
	missing := 0
	for _, o := range rows {
		if o.RecordRefs == nil {
			missing++
		}
		if o.RequestID == "x-4" && (o.RecordRefs == nil || len(o.RecordRefs) != 0) {
			t.Errorf("an empty array reads as %v, want a response without records", o.RecordRefs)
		}
	}
	if len(rows) != 5 || missing != 3 {
		t.Errorf("rows = %d, %d without refs; want 5 and 3", len(rows), missing)
	}
}

// A pairing is recorded once, and the pairings come back oldest first.
func TestBaselinePairings(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	first := BaselinePairing{Binding: "b1", Lineage: "l", Routes: []string{"/v1/items"}, PairedAt: observedAt.Add(-time.Hour)}
	second := BaselinePairing{Binding: "b2", Lineage: "l", Routes: []string{"/v1/export", "/v1/items"}, PairedAt: observedAt}
	for _, p := range []BaselinePairing{second, first, second} {
		if err := s.RecordBaselinePairing(ctx, "api-feed", p); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.BaselinePairings(ctx, "api-feed")
	if err != nil || len(got) != 2 || got[0].Binding != "b1" || got[1].Binding != "b2" || len(got[1].Routes) != 2 ||
		!got[0].PairedAt.Equal(first.PairedAt) {
		t.Errorf("pairings = %+v, %v", got, err)
	}
}

// A stale subscription check is a closed gap that a later call for the
// same check extends.
func TestRecordStaleCheck(t *testing.T) {
	s := openStore(t, Options{})
	ctx := context.Background()
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", observedAt.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, now := range []time.Time{observedAt.Add(3 * time.Minute), observedAt.Add(5 * time.Minute), observedAt.Add(4 * time.Minute)} {
		if err := s.RecordStaleCheck(ctx, "api-feed", observedAt, now); err != nil {
			t.Fatal(err)
		}
	}
	gaps, err := s.FeedGaps(ctx, "api-feed", 10)
	if err != nil || len(gaps) != 1 || gaps[0].Reason != GapStaleCheck || gaps[0].Open() || !gaps[0].Start.Equal(observedAt) ||
		!gaps[0].End.Equal(observedAt.Add(5*time.Minute)) {
		t.Errorf("gaps = %+v, %v", gaps, err)
	}
}

// A surge gives its counts, and never the names of its caller. The text
// leaves out what the case does not know, and fits the notifier's limit.
func TestCaseText(t *testing.T) {
	key := detect.CredentialKey{Service: "nw-demo", Environment: "production", IntegrationRef: "zq-feed", CredentialRef: "zq-key"}
	surge := func(edit func(*JobSignal)) JobSignal {
		sig := JobSignal{Signal: detect.BaselineVolumeSurge, Key: key, Window: time.Minute, Operation: "GET /v1/records",
			Reads: 1512, ExpectedRequests: 12}
		edit(&sig)
		return sig
	}
	long := strings.Repeat("a", 280)
	for _, tc := range []struct {
		name string
		sig  JobSignal
		next string
		want string
	}{
		{"surge", surge(func(*JobSignal) {}), investigationRuns,
			"GET /v1/records on nw-demo: 1,512 successful requests with one key in one minute. Usually 12. An investigation runs."},
		{"no investigation", surge(func(*JobSignal) {}), "",
			"GET /v1/records on nw-demo: 1,512 successful requests with one key in one minute. Usually 12."},
		{"usual count unknown", surge(func(s *JobSignal) { s.ExpectedRequests = 0 }), investigationRuns,
			"GET /v1/records on nw-demo: 1,512 successful requests with one key in one minute. An investigation runs."},
		{"no credential", surge(func(s *JobSignal) { s.Key.CredentialRef = "" }), noCredentialSymptom,
			"GET /v1/records on nw-demo: 1,512 successful requests in one minute. Usually 12. " + noCredentialSymptom},
		{"long operation", surge(func(s *JobSignal) { s.Operation = "GET /" + long }), investigationRuns,
			"nw-demo: 1,512 successful requests with one key in one minute. Usually 12. An investigation runs."},
		{"long app", surge(func(s *JobSignal) { s.Key.Service = long }), investigationRuns,
			"1,512 successful requests with one key in one minute. Usually 12. An investigation runs."},
		{"long update", surge(func(*JobSignal) {}), long, long},
		{"integration", surge(func(s *JobSignal) { s.Signal, s.Operation, s.Window = detect.ReadSurge, "", 0 }), investigationRuns,
			"nw-demo: 1,512 successful reads with one key in one minute. Usually 12. An investigation runs."},
		{"no counts", JobSignal{Signal: detect.ReadSurge, Key: key}, investigationRuns,
			"An integration exceeded its normal read volume. An investigation runs."},
	} {
		if got := caseText(tc.sig, tc.next); got != tc.want {
			t.Errorf("%s: caseText = %q, want %q", tc.name, got, tc.want)
		}
	}
}
