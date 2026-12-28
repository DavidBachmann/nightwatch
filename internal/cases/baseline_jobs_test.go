package cases

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// baselineWindowLen is the window of the baseline cases in these tests.
const baselineWindowLen = 5 * time.Minute

// baselineStart is the first window of the baseline cases in these tests.
var baselineStart = observedAt.Truncate(baselineWindowLen)

// openBaselineCase stores obs as live observations of api-feed and opens a
// surge case of key_1 on GET /v1/items in the window at baselineStart, with
// every stored observation as a member. It returns the store and the IDs
// of the members.
func openBaselineCase(t *testing.T, obs []observe.Observation) (*Store, []int64) {
	t.Helper()
	s := openStore(t, heldOpts)
	if _, err := s.StartBaseline(ctx, "api-feed", baselineStart, observedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	stored, err := s.ObservationsSince(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, o := range stored {
		ids = append(ids, o.ID)
	}
	recordSurge(t, s, 0, ids, false)
	return s, ids
}

// recordSurge records the window i windows after baselineStart with a
// surge break of key_1 whose members are ids.
func recordSurge(t *testing.T, s *Store, i int, ids []int64, counted bool) BaselineResult {
	t.Helper()
	from := baselineStart.Add(time.Duration(i) * baselineWindowLen)
	w := BaselineWindow{Feed: "api-feed", Start: from, End: from.Add(baselineWindowLen), Period: time.Hour,
		JoinAfter: from.Add(-3 * baselineWindowLen), Kind: "volume_surge", Counted: counted,
		Breaks: []BaselineBreak{{Signal: detect.BaselineVolumeSurge, Severity: detect.Critical, Kind: "volume_surge",
			Service: "api", Environment: "production", Operation: "GET /v1/items", CredentialRef: "key_1", Event: true,
			Members: ids, First: from, Last: from, CaseJSON: []byte(`{}`), CaseText: "text", Counted: counted,
			Observed: len(ids), Expected: 60}}}
	if counted {
		w.Reason = BaselineTooManyRows
	}
	res, err := s.RecordBaselineWindow(ctx, w, observedAt.Add(time.Duration(i)*baselineWindowLen))
	if err != nil || len(res) != 1 {
		t.Fatalf("record window %d = %+v, %v", i, res, err)
	}
	return res[0]
}

func reads3(prefix string) []observe.Observation {
	var obs []observe.Observation
	for i := range 3 {
		obs = append(obs, liveRead(fmt.Sprintf("%s-%d", prefix, i), "GET /v1/items", baselineStart.Add(time.Duration(i)*time.Second)))
	}
	return obs
}

// The requests of a baseline case are the request IDs of its members, never
// Watchman's audit events, and they span the case's windows. A member
// without a request ID, or two members with one ID, leave fewer refs than
// reads, so the check accounts for nothing.
func TestBaselineCaseRequestsComeFromItsMembers(t *testing.T) {
	s, _ := openBaselineCase(t, reads3("srv"))
	// Audit events of the same credential in the same window name other
	// requests. They never join the membership.
	events := []ingest.Event{read("audit-1", baselineStart.Add(time.Second), "region-1", "success")}
	events[0].CredentialRef = "key_1"
	ingestAll(t, s, events, observedAt)
	m, err := s.CaseRequests(ctx, 42)
	if err != nil || !slices.Equal(m.Refs, []string{"srv-0", "srv-1", "srv-2"}) || m.Reads != 3 || m.Version != 1 ||
		!m.WindowStart.Equal(baselineStart) || !m.WindowEnd.Equal(baselineStart.Add(baselineWindowLen)) {
		t.Errorf("CaseRequests() = %+v, %v; want the three members", m, err)
	}

	missing := reads3("srv")
	missing[1].RequestID = ""
	reused := reads3("srv")
	reused[2].RequestID, reused[2].IDScope = "srv-1", "line-3"
	for name, obs := range map[string][]observe.Observation{"a missing request ID": missing, "a reused request ID": reused} {
		s, _ := openBaselineCase(t, obs)
		m, err := s.CaseRequests(ctx, 42)
		if err != nil || m.Reads != 3 || len(m.Refs) != 2 {
			t.Fatalf("%s: CaseRequests() = %+v, %v; want 2 refs for 3 reads", name, m, err)
		}
		check := SchedulerCheck{Status: "ok", Coverage: "complete", Requests: len(m.Refs), Reads: m.Reads, WithReceipt: 2, Signed: 2}
		if check.Accounted() {
			t.Errorf("%s: a check with every ref signed accounts for the case", name)
		}
	}
}

// A baseline case names its request only when it has exactly one member
// with a request ID and an operation.
func TestBaselineCaseSubject(t *testing.T) {
	one := reads3("srv")[:1]
	s, _ := openBaselineCase(t, one)
	got, ok, err := s.CaseSubject(ctx, 42)
	if err != nil || !ok || got != (CaseSubject{RequestRef: "srv-0", Operation: "GET /v1/items"}) {
		t.Errorf("CaseSubject() = %+v, %v, %v; want the one member", got, ok, err)
	}
	noID := reads3("srv")[:1]
	noID[0].RequestID = ""
	for name, obs := range map[string][]observe.Observation{"three members": reads3("srv"), "no request ID": noID} {
		s, _ := openBaselineCase(t, obs)
		if got, ok, err := s.CaseSubject(ctx, 42); err != nil || ok {
			t.Errorf("%s: CaseSubject() = %+v, %v, %v; want none", name, got, ok, err)
		}
	}
}

// A baseline job has no window row. Its claim takes the key from the case,
// with the feed as the integration, and the window from the job. The first
// attempt freezes the recipe and the subject, and a later claim returns
// them, even after another member joined the case.
func TestClaimBaselineJobFreezesItsRecipe(t *testing.T) {
	s, ids := openBaselineCase(t, reads3("srv")[:1])
	c := claim(t, s, observedAt)
	want := JobSignal{Signal: detect.BaselineVolumeSurge,
		Key:         detect.CredentialKey{Service: "api", Environment: "production", IntegrationRef: "api-feed", CredentialRef: "key_1"},
		WindowStart: baselineStart, Window: baselineWindowLen, Operation: "GET /v1/items", Reads: 1, ExpectedRequests: 60}
	if c.Signal != want || c.Step != StepInvestigate || c.Recipe != "" || !c.PageHeld() {
		t.Fatalf("claim = %+v, want signal %+v and no recipe yet", c, want)
	}
	subject := CaseSubject{RequestRef: "srv-0", Operation: "GET /v1/items"}
	if err := s.FreezeJobRecipe(ctx, c, "access.v1", subject, observedAt); err != nil {
		t.Fatal(err)
	}
	if err := s.FreezeJobRecipe(ctx, c, "integration-activity.v1", CaseSubject{}, observedAt); !errors.Is(err, ErrStaleFence) {
		t.Errorf("a second freeze = %v, want ErrStaleFence", err)
	}
	if err := s.ScheduleJobRetry(ctx, c, "investigator down", observedAt.Add(time.Minute), observedAt); err != nil {
		t.Fatal(err)
	}
	more := liveRead("srv-9", "GET /v1/items", baselineStart.Add(baselineWindowLen+time.Second))
	if _, err := s.RecordObservations(ctx, "api-feed", []observe.Observation{more}, observedAt); err != nil {
		t.Fatal(err)
	}
	recordSurge(t, s, 1, []int64{ids[0] + 1}, false)
	if _, ok, err := s.CaseSubject(ctx, 42); err != nil || ok {
		t.Fatalf("CaseSubject() after the join = %v, %v; want none", ok, err)
	}
	again := claim(t, s, observedAt.Add(time.Minute))
	if again.Recipe != "access.v1" || again.Subject != subject || again.Attempt != 2 {
		t.Errorf("second claim = %+v, want the frozen recipe and subject", again)
	}
}

// A drop needs the membership that the check saw: a later window that
// joins the case changes the version, and the store refuses the drop. A
// case with a window that Watchman counted in SQL is never dropped: its
// page goes out with the reason.
func TestBaselineDropNeedsTheCheckedMembership(t *testing.T) {
	drop := func(c JobClaim, version int) JobOutcome {
		o := outcome()
		o.Assessment, o.State = "attributed_to_approved_job", StateReported
		o.Page = PageDecision{Drop: true, Evidence: []string{"E6", "E9"}, Version: version}
		return o
	}

	s, ids := openBaselineCase(t, reads3("srv"))
	c := claim(t, s, observedAt)
	more := liveRead("crawl-1", "GET /v1/items", baselineStart.Add(baselineWindowLen+time.Second))
	if _, err := s.RecordObservations(ctx, "api-feed", []observe.Observation{more}, observedAt); err != nil {
		t.Fatal(err)
	}
	if res := recordSurge(t, s, 1, []int64{ids[2] + 1}, false); res.Opened || res.Incident.Version != 2 {
		t.Fatalf("joining window = %+v", res)
	}
	if err := s.RecordJobResult(ctx, c, drop(c, 1), observedAt.Add(time.Second)); !errors.Is(err, ErrCaseChanged) {
		t.Fatalf("a drop on the check before the join = %v, want ErrCaseChanged", err)
	}
	if m, err := s.CaseRequests(ctx, 42); err != nil || m.Reads != 4 || m.Version != 2 {
		t.Errorf("membership after the join = %+v, %v", m, err)
	}

	s, _ = openBaselineCase(t, reads3("srv"))
	c = claim(t, s, observedAt)
	if res := recordSurge(t, s, 1, nil, true); res.Opened {
		t.Fatalf("counted window = %+v, want it to join", res)
	}
	if err := s.RecordJobResult(ctx, c, drop(c, 2), observedAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	inc, err := s.Incident(ctx, 42)
	if err != nil || inc.State == StateResolved {
		t.Errorf("incident = %+v, %v; a counted case is never resolved as explained", inc, err)
	}
	if p := firstPage(t, s); p.TriageHold != TriageReleased || p.TriageReason != TriageCounted {
		t.Errorf("first page = %+v, want it released because a window was counted", p)
	}
}
