package cases

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const signInOp = "POST /auth/login"

// signInAttempt is one completion of the sign-in operation, which names no
// credential, with the given status.
func signInAttempt(id string, status int, at time.Time) observe.Observation {
	o := liveRead(id, signInOp, at)
	o.CredentialRef, o.Status = "", status
	o.Outcome, _ = observe.OutcomeOf(status)
	return o
}

// A scope with a session prefix leaves out every completion whose
// credential ref starts with it, in each count and read of the baseline.
// The prefix compares exactly: a ref with the prefix in upper case, or
// later in the ref, still counts.
func TestBaselineScopeLeavesOutSessions(t *testing.T) {
	s := openStore(t, demo)
	const window = 5 * time.Minute
	start := observedAt.Truncate(window)
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", paired); err != nil {
		t.Fatal(err)
	}
	read := func(id, op, cred string) observe.Observation {
		o := liveRead(id, op, start.Add(time.Second))
		o.CredentialRef = cred
		return o
	}
	refused := read("s-2", "GET /v1/account", "sess-00000000000000aa")
	refused.Status, refused.Outcome = 401, observe.OutcomeDenied
	obs := []observe.Observation{read("k-1", "GET /v1/items", "key_1"), read("s-1", "GET /v1/account", "sess-0123456789abcdef"),
		refused, read("u-1", "GET /v1/account", "SESS-0123456789ABCDEF"), read("x-1", "GET /v1/account", "xsess-1")}
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	sc := apiScope("b", paired)
	sc.SessionPrefix = "sess-"
	from, to := start, start.Add(window)
	if n, err := s.BaselineCount(ctx, apiScope("b", paired), from, to, true); err != nil || n != 5 {
		t.Fatalf("count without a prefix = %d, %v; want 5", n, err)
	}
	if n, err := s.BaselineCount(ctx, sc, from, to, true); err != nil || n != 3 {
		t.Errorf("count = %d, %v; want 3", n, err)
	}
	rows, err := s.BaselineObservations(ctx, sc, from, to, true, 100)
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows = %+v, %v; want 3", rows, err)
	}
	for _, r := range rows {
		if strings.HasPrefix(r.CredentialRef, "sess-") {
			t.Errorf("the baseline read the session request %s", r.RequestID)
		}
	}
	counts, n, err := s.BaselineGroupCounts(ctx, sc, from, to, true)
	if err != nil || n != 3 || len(counts) != 3 {
		t.Errorf("group counts = %+v (%d observations), %v; want 3 pairs", counts, n, err)
	}
	got, err := s.BaselinePairCount(ctx, sc, "GET /v1/account", "sess-0123456789abcdef", from, to, true)
	if want := (BaselinePairCount{Observations: 3}); err != nil || got != want {
		t.Errorf("pair count of a session = %+v, %v; want %+v", got, err, want)
	}
	if statuses, err := s.BaselinePairStatuses(ctx, sc, "GET /v1/account", refused.CredentialRef, from, to, true); err != nil ||
		len(statuses) != 0 {
		t.Errorf("statuses of a session = %+v, %v; want none", statuses, err)
	}
	// The store keeps the session requests.
	stored, err := s.ObservationsSince(ctx, 0, 100)
	if err != nil || len(stored) != 5 {
		t.Errorf("stored = %d, %v; want 5", len(stored), err)
	}
}

// The sign-in counts take every completion of the sign-in operation as an
// attempt, a denied one as a failure and a 2xx one as a success. They count
// the rest of the scope as observations, without the session requests.
// InCase counts the attempts that a sign-in failure case holds; a case of
// another kind does not count. The case gets an investigation and a page
// at once, outside the triage hold, with the counts on the page.
func TestSignInCountsAndCase(t *testing.T) {
	opts := demo
	opts.TriageDeadline = 2 * time.Minute
	s := openStore(t, opts)
	const window = time.Minute
	start := observedAt.Truncate(window)
	paired := observedAt.Add(-time.Hour)
	if _, err := s.StartFeed(ctx, "api-feed", "api", "production", "b", paired); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartBaseline(ctx, "api-feed", start, observedAt); err != nil {
		t.Fatal(err)
	}
	var obs []observe.Observation
	for i, status := range []int{200, 200, 200, 401, 401, 401, 403, 400} {
		obs = append(obs, signInAttempt(fmt.Sprintf("a-%d", i), status, start.Add(time.Duration(i)*time.Second)))
	}
	session := liveRead("s-1", "GET /v1/account", start.Add(10*time.Second))
	session.CredentialRef = "sess-0123456789abcdef"
	obs = append(obs, liveRead("k-1", "GET /v1/items", start.Add(20*time.Second)), session)
	if _, err := s.RecordObservations(ctx, "api-feed", obs, observedAt); err != nil {
		t.Fatal(err)
	}
	sc := apiScope("b", paired)
	sc.SessionPrefix = "sess-"
	got, err := s.SignInCounts(ctx, sc, signInOp, start, start.Add(window), true)
	if want := (SignInCount{Observations: 9, Attempts: 8, Failed: 4, Successful: 3}); err != nil || got != want {
		t.Fatalf("sign-in counts = %+v, %v; want %+v", got, err, want)
	}

	// One window opens a volume surge case that holds the read, and a
	// sign-in failure case whose members the store selects.
	surge := BaselineBreak{Signal: detect.BaselineVolumeSurge, Severity: detect.Critical, Kind: "volume_surge", Service: "api",
		Environment: "production", Operation: "GET /v1/items", CredentialRef: "key_1", Event: true, Members: []int64{9},
		First: start, Last: start, CaseJSON: []byte(`{}`), CaseText: "text"}
	signIn := BaselineBreak{Signal: detect.BaselineSignInFailures, Severity: detect.BaselineSignInFailures.Severity(),
		Kind: "sign_in_failures", Service: "api", Environment: "production", Operation: signInOp, NoCredential: true, Event: true,
		Select:   &BaselineSelect{Scope: sc, From: start, To: start.Add(window), Operation: signInOp},
		CaseJSON: []byte(`{}`), CaseText: "counts", Observed: 2844, Expected: 1,
		SignIns: &SignInCount{Attempts: 2847, Failed: 2844, Successful: 3}}
	w := BaselineWindow{Feed: "api-feed", Start: start, End: start.Add(window), Period: 10 * time.Minute,
		JoinAfter: start.Add(-3 * window), Kind: "volume_surge", Breaks: []BaselineBreak{surge, signIn}}
	res, err := s.RecordBaselineWindow(ctx, w, observedAt)
	if err != nil || len(res) != 2 {
		t.Fatalf("results = %+v, %v", res, err)
	}
	inc := res[1].Incident
	if !res[1].Opened || !res[1].PageQueued || inc.State != StateInvestigating || inc.Severity != detect.Critical ||
		inc.Fingerprint.Key.CredentialRef != "" || !inc.Fingerprint.NoCredential || inc.BaselineMembers != 8 ||
		!inc.FirstSeen.Equal(start) {
		t.Fatalf("sign-in case = %+v", res[1])
	}
	got, err = s.SignInCounts(ctx, sc, signInOp, start, start.Add(window), true)
	if want := (SignInCount{Observations: 9, Attempts: 8, Failed: 4, Successful: 3, InCase: 8}); err != nil || got != want {
		t.Errorf("sign-in counts after the case = %+v, %v; want %+v", got, err, want)
	}

	rec, err := s.CaseRecord(ctx, inc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Jobs) != 1 || rec.Jobs[0].Step != StepInvestigate || rec.Jobs[0].Signal == nil {
		t.Fatalf("jobs = %+v", rec.Jobs)
	}
	if sig := rec.Jobs[0].Signal; sig.Signal != detect.BaselineSignInFailures || sig.Reads != 2844 || sig.ExpectedRequests != 1 ||
		!sig.WindowStart.Equal(start) || sig.Window != window || sig.Operation != signInOp || sig.Key.CredentialRef != "" {
		t.Errorf("job signal = %+v", sig)
	}
	want := "Failed sign-ins on POST /auth/login rose to 2,844 in one minute. Usually 1. 3 sign-ins succeeded. An investigation runs."
	if len(rec.Deliveries) != 1 || rec.Deliveries[0].Kind != KindPage || rec.Deliveries[0].TriageHold != "" ||
		!rec.Deliveries[0].TriageUntil.IsZero() || rec.Deliveries[0].Symptom != want {
		t.Errorf("deliveries = %+v, want one page at once: %q", rec.Deliveries, want)
	}
	// The surge case of the same window still holds its page.
	other, err := s.CaseRecord(ctx, res[0].Incident.ID)
	if err != nil || len(other.Deliveries) != 1 || other.Deliveries[0].TriageHold != TriageHeld {
		t.Errorf("surge deliveries = %+v, %v", other.Deliveries, err)
	}
}

// The first page of a sign-in failure case counts with commas, names the
// window length and says how many sign-ins succeeded. It drops the
// operation when the text would pass the notifier's limit.
func TestSignInSymptom(t *testing.T) {
	brk := func(op string, failed, usual int, succeeded int64) BaselineBreak {
		return BaselineBreak{Operation: op, Observed: failed, Expected: usual, SignIns: &SignInCount{Successful: succeeded}}
	}
	long := "POST /" + strings.Repeat("a", 280)
	for _, tc := range []struct {
		b      BaselineBreak
		window time.Duration
		want   string
	}{
		{brk(signInOp, 2844, 1, 3), time.Minute,
			"Failed sign-ins on POST /auth/login rose to 2,844 in one minute. Usually 1. 3 sign-ins succeeded. An investigation runs."},
		{brk(signInOp, 1234567, 1000, 1), 10 * time.Minute,
			"Failed sign-ins on POST /auth/login rose to 1,234,567 in 10 minutes. Usually 1,000. 1 sign-in succeeded. " +
				"An investigation runs."},
		{brk(signInOp, 500, 0, 0), time.Minute,
			"Failed sign-ins on POST /auth/login rose to 500 in one minute. Usually 0. No sign-in succeeded. An investigation runs."},
		{brk(long, 600, 2, 4200), time.Hour,
			"Failed sign-ins rose to 600 in one hour. Usually 2. 4,200 sign-ins succeeded. An investigation runs."},
	} {
		if got := signInSymptom(tc.b, tc.window, true); got != tc.want {
			t.Errorf("signInSymptom = %q, want %q", got, tc.want)
		}
	}
	if got := signInSymptom(brk(signInOp, 500, 0, 0), time.Minute, false); !strings.HasSuffix(got, "No sign-in succeeded.") {
		t.Errorf("signInSymptom without an investigation = %q", got)
	}
}
