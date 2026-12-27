package inquiry

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	exportOp  = "GET /api/v1/hotels/:hotelId/guests/export.csv"
	usualKey  = "int_7f3a"
	secondKey = "int_9c21"
)

var secondCallerWindow = Interval{
	From: time.Date(2026, time.December, 28, 3, 30, 0, 0, time.UTC),
	To:   time.Date(2026, time.December, 28, 4, 0, 0, 0, time.UTC),
}

// secondCaller builds eight nights of one export job, December 21 to 28:
// 859 successful reads at 03:41 UTC, 65 ms apart, all from one credential.
// On the last night a second credential makes the last late reads.
func secondCaller(late int) []observe.Observation { return secondCallerFrom(21, late) }

// secondCallerFrom builds the same job from December first to 28.
func secondCallerFrom(first, late int) []observe.Observation {
	var out []observe.Observation
	for day := first; day <= 28; day++ {
		at := time.Date(2026, time.December, day, 3, 41, 0, 0, time.UTC)
		for i := range 859 {
			cred := usualKey
			if day == 28 && i >= 859-late {
				cred = secondKey
			}
			out = append(out, observe.Observation{Source: "fictionalco-api", Environment: "production",
				Time: at.Add(time.Duration(i) * 65 * time.Millisecond), RequestID: fmt.Sprintf("sl-%d-%d", day, i),
				Operation: exportOp, Status: 200, Outcome: observe.OutcomeSuccess, CredentialRef: cred})
		}
	}
	return out
}

// A second credential on a route that one credential served every night
// leads the case. The route keeps its total, the case shows the current
// split, and the request list and the watch cover the second credential
// only.
func TestSecondCredentialOnAFamiliarRoute(t *testing.T) {
	split := "Of the 859 successful requests for " + exportOp + " in the window, 47 come from credential " + secondKey +
		" and 812 from credentials that the 7 observed prior windows show on this operation."
	for _, tc := range []struct {
		name    string
		missing bool
		kind    HeadlineKind
		want    []string
		absent  []string
	}{
		{"every earlier read names a credential", false, HeadlineNewCaller,
			[]string{
				"47 successful requests for " + exportOp + " come from credential " + secondKey + ", which is new to this operation.\n",
				"the logs show 859 successful requests from 2 credentials.",
				split,
				"Credential " + secondKey + " is new to this operation. The 7 observed prior windows show none from it " +
					"and 6013 from other credentials. Every earlier success names a credential.",
				"2026-12-28 (case)  859 partly     859 partly     47 partly      859 partly",
			},
			[]string{"with no credential"}},
		{"one earlier read without a credential", true, HeadlineCallerChange,
			[]string{
				"47 successful requests for " + exportOp + " come from credential " + secondKey +
					", which the observed prior windows do not show for this operation.\n",
				split,
				"The 7 observed prior windows show 0 from credential " + secondKey + ", 6012 from other credentials " +
					"and 1 with no credential. So this case does not claim that credential " + secondKey + " is new to this operation.",
			},
			[]string{", which is new to this operation", "Credential " + secondKey + " is new"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			obs := secondCaller(47)
			if tc.missing {
				obs[3*859+100].CredentialRef = "" // one read on December 24
			}
			s := newStore(t)
			c := investigate(t, s, obs, Question{Window: secondCallerWindow})
			head, _ := c.subset(c.Headline.Subset)
			op, _ := c.subset(c.Headline.Operation)
			want := Selector{Window: c.Window, Operation: exportOp, Credential: secondKey}
			if c.Headline.Kind != tc.kind || c.Headline.Novel || !head.Selector.equal(want) || op.Ref == head.Ref ||
				!op.Selector.equal(Selector{Window: c.Window, Operation: exportOp}) {
				t.Fatalf("headline = %+v, subsets %+v and %+v", c.Headline, head.Selector, op.Selector)
			}
			for _, tf := range []struct {
				subset string
				m      Metric
				w      Interval
				value  int64
			}{
				{op.Ref, MetricSuccessful, c.Window, 859},
				{head.Ref, MetricSuccessful, c.Window, 47},
				{head.Ref, MetricFromEarlierCredentials, spanWindow(MetricFromEarlierCredentials, c.Window), 812},
			} {
				f := factOf(t, c, tf.subset, tf.m, tf.w)
				if f.int() != tf.value || f.Unit != UnitRequests {
					t.Errorf("%s %s = %d %s, want %d requests", tf.subset, tf.m, f.int(), f.Unit, tf.value)
				}
			}
			text, err := c.Text()
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("text lacks %q:\n%s", w, text)
				}
			}
			for _, w := range tc.absent {
				if strings.Contains(text, w) {
					t.Errorf("text says %q:\n%s", w, text)
				}
			}

			rec, err := s.Reconcile(ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			var ids, wantIDs []string
			for _, r := range rec.Requests {
				ids = append(ids, r.RequestID)
			}
			for i := 812; i < 859; i++ {
				wantIDs = append(wantIDs, fmt.Sprintf("sl-28-%d", i))
			}
			if !rec.ByID || !slices.Equal(ids, wantIDs) {
				t.Errorf("request list = by ID %t, %d IDs: %v", rec.ByID, len(ids), ids)
			}

			wantRule := Rule{Source: "fictionalco-api", Environment: "production", Operation: exportOp,
				Credential: secondKey, Outcome: observe.OutcomeSuccess}
			if c.Watch == nil || c.Watch.Rule != wantRule || c.Watch.Subset != head.Ref {
				t.Fatalf("watch = %+v", c.Watch)
			}
			// The rule matches the second credential's reads and none of the
			// usual credential's, on any night.
			var matched int
			for _, o := range obs {
				stored := storedObservation{time: o.Time, operation: o.Operation, outcome: o.Outcome, credential: o.CredentialRef}
				if c.Watch.Rule.selector(Interval{From: o.Time, To: o.Time.Add(time.Millisecond)}).matches(stored) {
					matched++
					if o.CredentialRef != secondKey {
						t.Errorf("the rule matches %s from %q", o.RequestID, o.CredentialRef)
					}
				}
			}
			if matched != 47 {
				t.Errorf("the rule matches %d reads, want 47", matched)
			}

			// The split is a fact: a changed value or a lost finding fails.
			changed := clone(c)
			for i, f := range changed.Facts {
				if f.Metric == MetricFromEarlierCredentials {
					changed.Facts[i].Value = i64(813)
				}
			}
			if err := s.Verify(ctx, changed); err == nil || !strings.Contains(err.Error(), "says 813 (partly_observed), the store gives 812 (partly_observed)") {
				t.Errorf("err = %v, want the changed split rejected", err)
			}
			dropped := clone(c)
			dropped.Findings = slices.DeleteFunc(dropped.Findings, func(f Finding) bool { return f.Template == TemplateCallerSplit })
			if err := s.Verify(ctx, dropped); err == nil || !strings.Contains(err.Error(), "do not follow from the facts") {
				t.Errorf("err = %v, want the dropped split rejected", err)
			}
			usual := clone(c)
			usual.Subsets[1].Selector.Credential = usualKey
			if err := s.Verify(ctx, usual); err == nil {
				t.Error("a headline subset with the usual credential passed")
			}
		})
	}
}

// The results with one credential on the route stay as they were: the
// second credential alone leads, and the usual credential alone is no
// change. Without the credential field, the case keeps the route view.
func TestOneCredentialOnTheRoute(t *testing.T) {
	for _, tc := range []struct {
		name  string
		obs   []observe.Observation
		kind  HeadlineKind
		watch string
	}{
		{"the second credential makes every read", secondCaller(859), HeadlineNewCaller, secondKey},
		{"the usual credential makes every read", secondCaller(0), HeadlineObservedCounts, ""},
		{"no credential field", sparse(secondCaller(47)), HeadlineObservedCounts, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := investigate(t, newStore(t), tc.obs, Question{Window: secondCallerWindow})
			if c.Headline.Kind != tc.kind {
				t.Fatalf("headline = %+v", c.Headline)
			}
			switch {
			case tc.watch == "" && c.Watch != nil:
				t.Errorf("watch = %+v, want none", c.Watch)
			case tc.watch != "" && (c.Watch == nil || c.Watch.Rule.Credential != tc.watch):
				t.Errorf("watch = %+v, want one for %s", c.Watch, tc.watch)
			}
			if slices.ContainsFunc(c.Findings, func(f Finding) bool { return f.Template == TemplateCallerSplit }) {
				t.Error("the case splits the callers of a route with one caller or none")
			}
			text, err := c.Text()
			if err != nil {
				t.Fatal(err)
			}
			if tc.kind == HeadlineObservedCounts && !strings.Contains(text, exportOp+", credential "+usualKey+": 859 successful") &&
				!strings.Contains(text, exportOp+": 859 successful") {
				t.Errorf("text lacks the route total:\n%s", text)
			}
			if tc.name == "no credential field" && strings.Contains(text, "credential int_") {
				t.Errorf("text names a credential without the field:\n%s", text)
			}
		})
	}
}

// Among operations and credentials that the prior windows do not show
// together, the most successful completions lead. The operation, then the
// credential, breaks a tie, and a familiar pair never leads.
func TestCallerRanking(t *testing.T) {
	t.Parallel()
	var history []night
	for day := 13; day <= 19; day++ {
		history = append(history, night{day, map[string]int{"GET /a": 20, "GET /b": 20}})
	}
	for _, tc := range []struct {
		name  string
		today map[string]map[string]int // credential, then operation
		op    string
		cred  string
	}{
		{"most completions", map[string]map[string]int{"k1": {"GET /a": 20, "GET /b": 20}, "k2": {"GET /a": 3}, "k3": {"GET /a": 5}}, "GET /a", "k3"},
		{"credential breaks a tie", map[string]map[string]int{"k1": {"GET /a": 20}, "kz": {"GET /a": 4}, "km": {"GET /a": 4}}, "GET /a", "km"},
		{"operation breaks a tie", map[string]map[string]int{"k1": {"GET /a": 20}, "k9": {"GET /b": 4}, "k8": {"GET /a": 4}}, "GET /a", "k8"},
		{"a familiar pair never leads", map[string]map[string]int{"k1": {"GET /a": 90}, "k7": {"GET /b": 1}}, "GET /b", "k7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := smallObservations(history, "k1")
			for _, cred := range slices.Sorted(maps.Keys(tc.today)) {
				obs = append(obs, smallObservations([]night{{20, tc.today[cred]}}, cred)...)
			}
			for i := range obs {
				obs[i].RequestID = fmt.Sprint("r", i)
			}
			c := investigate(t, newStore(t), obs, Question{Window: smallWindow})
			head, _ := c.subset(c.Headline.Subset)
			if c.Headline.Kind != HeadlineNewCaller || head.Selector.Operation != tc.op || head.Selector.Credential != tc.cred {
				t.Errorf("headline = %+v, subset %+v, want %s from %s", c.Headline, head.Selector, tc.op, tc.cred)
			}
		})
	}
}

// Among 3,000 credentials that each read once on every night, the case
// finds the one new credential and counts the others as earlier callers.
func TestManyCredentials(t *testing.T) {
	t.Parallel()
	const n = 3000
	var obs []observe.Observation
	for day := 13; day <= 20; day++ {
		at := time.Date(2026, 5, day, 12, 0, 0, 0, time.UTC)
		for i := range n {
			cred := fmt.Sprintf("k%04d", i)
			if day == 20 && i == n-1 {
				cred = "knew"
			}
			obs = append(obs, observe.Observation{Source: "app", Environment: "prod", Time: at.Add(time.Duration(i) * time.Second),
				RequestID: fmt.Sprintf("r-%d-%d", day, i), Operation: "GET /a", Status: 200, Outcome: observe.OutcomeSuccess,
				CredentialRef: cred})
		}
	}
	edges := smallObservations([]night{{13, nil}, {20, nil}}, "")
	c := investigate(t, newStore(t), append(obs, edges...), Question{Window: smallWindow})
	head, _ := c.subset(c.Headline.Subset)
	if c.Headline.Kind != HeadlineNewCaller || head.Selector.Credential != "knew" {
		t.Fatalf("headline = %+v, subset %+v", c.Headline, head.Selector)
	}
	if f := factOf(t, c, head.Ref, MetricFromEarlierCredentials, spanWindow(MetricFromEarlierCredentials, c.Window)); f.int() != n-1 {
		t.Errorf("from earlier credentials = %d, want %d", f.int(), n-1)
	}
}

// The team summary compares a count only with an earlier count of the same
// scope. A credential's count never stands next to the route's earlier
// total, and the summary never names the credential.
func TestBriefingComparesOneScope(t *testing.T) {
	withoutOne := secondCaller(47)
	withoutOne[3*859+100].CredentialRef = ""
	rule := func(cred string) []Rule {
		return []Rule{{Source: "fictionalco-api", Environment: "production", Operation: exportOp, Credential: cred,
			Outcome: observe.OutcomeSuccess}}
	}
	for _, tc := range []struct {
		name string
		obs  []observe.Observation
		q    Question
		want string
	}{
		{"new caller", secondCaller(47), Question{},
			"From 03:41 to 03:42 UTC, our logs show 47 successful requests for " + exportOp + " from a newly seen credential."},
		{"caller change", withoutOne, Question{},
			"From 03:41 to 03:42 UTC, our logs show 47 successful requests for " + exportOp +
				" from a credential that does not appear on this operation on 7 earlier days, but the logs cannot rule out earlier use."},
		{"three earlier days", secondCallerFrom(25, 47), Question{},
			"From 03:41 to 03:42 UTC, our logs show 47 successful requests for " + exportOp +
				" from a credential that does not appear on this operation on 3 earlier days, but the logs cannot rule out earlier use."},
		{"watch for the usual credential", secondCaller(47), Question{Rules: rule(usualKey)},
			"From 03:41 to 03:42 UTC, our logs show 812 of the 859 successful requests for " + exportOp +
				" from one credential, and 6013 from it at this time on 7 earlier days."},
		{"watch for the second credential", secondCaller(47), Question{Rules: rule(secondKey)},
			"From 03:41 to 03:42 UTC, our logs show 47 successful requests for " + exportOp + " from a newly seen credential."},
		{"focus on the route", secondCaller(47), Question{Focus: exportOp},
			"From 03:41 to 03:42 UTC, our logs show 859 successful requests for " + exportOp +
				", 47 of them from a newly seen credential, and 6013 at this time on 7 earlier days."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q := tc.q
			q.Window = secondCallerWindow
			c := investigate(t, newStore(t), tc.obs, q)
			brief, err := c.Briefing()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(brief, tc.want+" ") {
				t.Errorf("briefing =\n%s\nwant it to start with\n%s", brief, tc.want)
			}
			if strings.Contains(brief, usualKey) || strings.Contains(brief, secondKey) {
				t.Errorf("briefing names a credential: %s", brief)
			}
		})
	}
}

// A case led by the whole route still compares the route's callers. It
// shows the split and the second credential as checked facts, keeps its
// request list and watch on the route, and offers the narrower lead. That
// lead gives exactly the second credential's requests and a watch for it.
func TestFocusOnTheRouteFindsTheSecondCredential(t *testing.T) {
	for _, tc := range []struct {
		name    string
		missing bool
		finding string
	}{
		{"every earlier read names a credential", false,
			"Credential " + secondKey + " is new to this operation. The 7 observed prior windows show none from it and 6013 from other credentials."},
		{"one earlier read without a credential", true,
			"The 7 observed prior windows show 0 from credential " + secondKey + ", 6012 from other credentials and 1 with no credential."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			obs := secondCaller(47)
			if tc.missing {
				obs[3*859+100].CredentialRef = ""
			}
			s := newStore(t)
			snap, err := s.Import(ctx, obs, info(obs, true))
			if err != nil {
				t.Fatal(err)
			}
			route, err := s.Investigate(ctx, snap, Question{Window: secondCallerWindow, Focus: exportOp})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(ctx, route); err != nil {
				t.Fatal(err)
			}
			head, _ := route.subset(route.Headline.Subset)
			caller, _ := route.subset(route.Headline.Caller)
			if route.Headline.Kind != HeadlineFocus || head.Selector.Credential != "" || caller.Ref == head.Ref ||
				!caller.Selector.equal(Selector{Window: route.Window, Operation: exportOp, Credential: secondKey}) {
				t.Fatalf("headline = %+v, subsets %+v and %+v", route.Headline, head.Selector, caller.Selector)
			}
			text, err := route.Text()
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"The window holds 859 successful requests for " + exportOp + ".\n",
				"Of the 859 successful requests for " + exportOp + " in the window, 47 come from credential " + secondKey +
					" and 812 from credentials that the 7 observed prior windows show on this operation.",
				tc.finding,
				"2026-12-28 (case)  859 partly     859 partly     859 partly     47 partly",
				"  S3: " + exportOp + ", credential " + secondKey,
			} {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
			if route.Watch == nil || !route.Watch.Rule.RouteOnly() {
				t.Errorf("watch = %+v, want the route", route.Watch)
			}
			rec, err := s.Reconcile(ctx, route)
			if err != nil || len(rec.Requests) != 859 {
				t.Errorf("request list = %d, %v; want the 859 on the route", len(rec.Requests), err)
			}
			sel, lead, ok := route.CallerLead()
			if want := "47 successful requests for " + exportOp + " come from credential " + secondKey +
				", which the 7 observed prior windows do not show on this operation."; !ok || lead != want || sel.Credential != secondKey {
				t.Errorf("caller lead = %+v, %q, %t", sel, lead, ok)
			}
			hidden := clone(route)
			hidden.Headline.Caller = ""
			if err := s.Verify(ctx, hidden); err == nil || !strings.Contains(err.Error(), "caller subset") {
				t.Errorf("err = %v, want the hidden caller rejected", err)
			}

			narrow, err := s.Investigate(ctx, snap, Question{Window: secondCallerWindow, Focus: sel.Operation, FocusCredential: sel.Credential})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(ctx, narrow); err != nil {
				t.Fatal(err)
			}
			rec, err = s.Reconcile(ctx, narrow)
			if err != nil {
				t.Fatal(err)
			}
			var ids, wantIDs []string
			for _, r := range rec.Requests {
				ids = append(ids, r.RequestID)
			}
			for i := 812; i < 859; i++ {
				wantIDs = append(wantIDs, fmt.Sprintf("sl-28-%d", i))
			}
			if !slices.Equal(ids, wantIDs) {
				t.Errorf("narrow request list = %v", ids)
			}
			if narrow.Watch == nil || narrow.Watch.Rule.Credential != secondKey || narrow.Watch.Rule.Operation != exportOp {
				t.Errorf("narrow watch = %+v", narrow.Watch)
			}
			if _, _, ok := narrow.CallerLead(); ok {
				t.Error("the narrow case offers a narrower lead again")
			}
			ntext, err := narrow.Text()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(ntext, "47 successful requests for "+exportOp+" come from credential "+secondKey+", which") ||
				!strings.Contains(ntext, "Focus          "+exportOp+", credential "+secondKey) {
				t.Errorf("narrow text:\n%s", ntext)
			}
		})
	}
	if _, err := newStore(t).Investigate(context.Background(), 1, Question{Window: secondCallerWindow, FocusCredential: secondKey}); err == nil {
		t.Error("a focus credential without a focus operation was accepted")
	}
}
