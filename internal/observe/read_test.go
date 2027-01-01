package observe

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func readKit(t *testing.T, name string, m Mapping) Import {
	t.Helper()
	imp, err := ReadFile(context.Background(), kitFile(t, name), m, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return imp
}

func readString(t *testing.T, input string, m Mapping) Import {
	t.Helper()
	imp, err := Read(context.Background(), strings.NewReader(input), m, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	checkEach(t, input, m, imp)
	return imp
}

// checkEach reads input again with ReadOptions.Each. It gives the
// observations and the counts of want, except for conflicts.
func checkEach(t *testing.T, input string, m Mapping, want Import) {
	t.Helper()
	sorted := func(obs []Observation) []string {
		var out []string
		for _, o := range obs {
			o.IDScope = ""
			data, err := json.Marshal(o)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(data))
		}
		slices.Sort(out)
		return out
	}
	var each []Observation
	got, err := Read(context.Background(), strings.NewReader(input), m, ReadOptions{Each: func(o Observation) { each = append(each, o) }})
	if err != nil {
		t.Fatal(err)
	}
	checkBalance(t, got.Stats)
	if len(got.Observations) != 0 {
		t.Error("the import holds observations that Each received")
	}
	if want.Stats.Conflicts > 0 {
		return
	}
	if !reflect.DeepEqual(got.Stats, want.Stats) || !reflect.DeepEqual(got.Proposals, want.Proposals) || got.ImportID != want.ImportID {
		t.Errorf("with Each, stats are\n%+v, want\n%+v", got.Stats, want.Stats)
	}
	if got.Stats.RejectedBy[ReasonRawRoutes] == 0 && !slices.Equal(sorted(each), sorted(want.Observations)) {
		t.Errorf("Each received %v, want %v", sorted(each), sorted(want.Observations))
	}
}

// Each receives the first of the lines that conflict.
func TestReadEachConflict(t *testing.T) {
	var got []int
	imp, err := Read(context.Background(), strings.NewReader(lines(done(), done("status", "500"), done(), done("id", `"r2"`))),
		uniqueIDs(testMapping()), ReadOptions{Each: func(o Observation) { got = append(got, o.Status) }})
	if err != nil {
		t.Fatal(err)
	}
	if s := imp.Stats; !slices.Equal(got, []int{200, 200}) || s.Accepted != 2 || s.Conflicts != 1 || s.Duplicates != 1 || len(imp.Problems) != 1 {
		t.Errorf("Each received the statuses %v, stats %+v, problems %v", got, s, imp.Problems)
	}
}

func coverageOf(imp Import) map[string]Presence {
	out := map[string]Presence{}
	for _, c := range imp.Coverage {
		out[c.Field] = c.Presence
	}
	return out
}

func checkBalance(t *testing.T, s Stats) {
	t.Helper()
	sum := s.Ignored + s.Rejected + s.Accepted + s.Duplicates + s.Conflicts + s.UnsupportedMethod +
		s.UnsupportedStatus + s.OutsideRoutes + s.AmbiguousRoutes + s.OtherApps
	if sum != s.Lines {
		t.Errorf("stats do not balance: %d lines, buckets sum to %d", s.Lines, sum)
	}
	if s.Success+s.Denied+s.ClientError+s.ServerError != s.Accepted {
		t.Errorf("outcomes do not sum to %d accepted", s.Accepted)
	}
}

func TestReadKitVariants(t *testing.T) {
	full := Stats{Lines: 6877, Completions: 6876, Accepted: 6875, Ignored: 1, Duplicates: 1, Success: 6873, Denied: 2}
	refs := map[string]Presence{"credential_ref": PresentSome, "integration_ref": PresentSome, "tenant_ref": PresentSome}
	none := map[string]Presence{"credential_ref": PresentNone, "integration_ref": PresentNone, "tenant_ref": PresentNone}
	fly := map[string]Presence{"region": PresentAll, "instance": PresentAll, "arrived": PresentAll}
	noFly := map[string]Presence{"region": PresentNone, "instance": PresentNone, "arrived": PresentNone}
	first := time.Date(2026, 12, 21, 3, 41, 0, 0, time.UTC)
	last := time.Date(2026, 12, 28, 4, 0, 0, 0, time.UTC)

	tests := []struct {
		name        string
		stats       Stats
		coverage    []map[string]Presence
		first, last time.Time
		service     string
	}{
		{"app", full, []map[string]Presence{refs, noFly}, first, last, kitApp},
		{"fly", full, []map[string]Presence{refs, fly}, first, last, kitApp},
		{"loki", full, []map[string]Presence{refs, fly}, first, last, kitApp},
		{"sparse", full, []map[string]Presence{none, noFly}, first, last, kitApp},
		{"single", Stats{Lines: 864, Completions: 863, Accepted: 862, Ignored: 1, Duplicates: 1, Success: 860, Denied: 2},
			[]map[string]Presence{refs, noFly}, time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC), last, kitApp},
		{"ordinary", full, []map[string]Presence{refs, noFly}, first, last, kitApp},
		{"mixed", Stats{Lines: 13754, Completions: 13752, Accepted: 6875, Ignored: 2, Duplicates: 6877, Success: 6873, Denied: 2},
			[]map[string]Presence{refs, fly}, first, last, kitApp},
		{"express", Stats{Lines: 6875, Completions: 6873, Accepted: 6873, Ignored: 2, Success: 6872, Denied: 1},
			[]map[string]Presence{none, noFly, {"request_id": PresentNone}}, first, time.Date(2026, 12, 28, 3, 41, 55, 770e6, time.UTC), kitApp},
		{"retained", Stats{Lines: 6018, Completions: 6017, Accepted: 6016, Ignored: 1, Duplicates: 1, Success: 6014, Denied: 2},
			[]map[string]Presence{refs, noFly}, time.Date(2026, 12, 22, 3, 41, 0, 0, time.UTC), last, kitApp},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := readKit(t, tt.name, kitMapping(t, tt.name))
			tt.stats.RejectedBy = map[string]int{}
			if !reflect.DeepEqual(imp.Stats, tt.stats) {
				t.Errorf("stats\n got %+v\nwant %+v", imp.Stats, tt.stats)
			}
			checkBalance(t, imp.Stats)
			if len(imp.Observations) != imp.Stats.Accepted {
				t.Errorf("%d observations, want %d", len(imp.Observations), imp.Stats.Accepted)
			}
			got := coverageOf(imp)
			for _, want := range tt.coverage {
				for field, p := range want {
					if got[field] != p {
						t.Errorf("coverage of %s = %s, want %s", field, got[field], p)
					}
				}
			}
			if !imp.First.Equal(tt.first) || !imp.Last.Equal(tt.last) {
				t.Errorf("span %s to %s, want %s to %s", imp.First, imp.Last, tt.first, tt.last)
			}
			if want := tt.name != "express"; imp.RequestIDsUnique != want {
				t.Errorf("request IDs unique = %v, want %v", imp.RequestIDsUnique, want)
			}
			if want := kitDates(tt.first, tt.last); !reflect.DeepEqual(imp.Dates, want) {
				t.Errorf("dates %v, want %v", imp.Dates, want)
			}
			if s := summarize(imp.Observations); s != kitExpected[tt.name] {
				t.Errorf("kit facts\n got %+v\nwant %+v", s, kitExpected[tt.name])
			}
			for _, o := range imp.Observations {
				if o.Service != tt.service || o.Source != kitApp || o.Environment != "production" {
					t.Fatalf("observation names %q/%q/%q", o.Source, o.Service, o.Environment)
				}
				if o.Operation != "GET "+kitUsualRoute && o.Operation != "GET "+kitExportRoute {
					t.Fatalf("operation %q", o.Operation)
				}
			}
			if !slices.IsSortedFunc(imp.Observations, func(a, b Observation) int { return a.Time.Compare(b.Time) }) {
				t.Error("observations are not in time order")
			}
		})
	}
}

// kitDates lists each UTC date from first to last, as the kit has a run on
// every night.
func kitDates(first, last time.Time) []time.Time {
	var out []time.Time
	for d := first.Truncate(24 * time.Hour); !d.After(last); d = d.AddDate(0, 0, 1) {
		out = append(out, d)
	}
	return out
}

// Without a unique confirmation the request ID joins nothing: every line is
// an observation, the exact duplicate stays, and the count warns about it.
func TestReadKitUnsure(t *testing.T) {
	tests := []struct {
		name       string
		lines      int
		overlaps   int
		window     int
		focus      int
		accepted   int
		ignored    int
		successful int
	}{
		{"app", 6877, 1, 860, 48, 6876, 1, 6874},
		{"loki", 6877, 1, 860, 48, 6876, 1, 6874},
		{"single", 864, 1, 860, 48, 863, 1, 861},
		{"mixed", 13754, 6877, 1720, 96, 13752, 2, 13748},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := kitMapping(t, tt.name)
			m.RequestIDsUnique = false
			imp := readKit(t, tt.name, m)
			want := Stats{Lines: tt.lines, Completions: tt.accepted, Accepted: tt.accepted, Ignored: tt.ignored,
				PossibleOverlaps: tt.overlaps, Success: tt.successful, Denied: tt.accepted - tt.successful,
				RejectedBy: map[string]int{}}
			if !reflect.DeepEqual(imp.Stats, want) {
				t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
			}
			checkBalance(t, imp.Stats)
			s := summarize(imp.Observations)
			if s.SuccessfulReads != tt.window || s.FocusReads != tt.focus {
				t.Errorf("window %d with %d in focus, want %d with %d", s.SuccessfulReads, s.FocusReads, tt.window, tt.focus)
			}
			if imp.RequestIDsUnique || len(imp.Conflicts) != 0 {
				t.Errorf("unique %v, conflicts %v", imp.RequestIDsUnique, imp.Conflicts)
			}
			keys := map[string]bool{}
			for _, o := range imp.Observations {
				if o.RequestID == "" || !strings.HasPrefix(o.IDScope, imp.ImportID+":") {
					t.Fatalf("observation %+v keeps no ID or no line identity", o)
				}
				keys[o.Key()] = true
			}
			if len(keys) != len(imp.Observations) {
				t.Errorf("%d keys for %d observations", len(keys), len(imp.Observations))
			}
			if !strings.Contains(NewPreview(imp, m).Text(), "so some may be duplicates") {
				t.Error("the preview does not warn about possible duplicates")
			}
		})
	}
}

// The Fly envelope and the merged Loki line are two deliveries of one
// completion. With the kit's request IDs they must give equal observations.
func TestReadKitTransportsAgree(t *testing.T) {
	m := kitMapping(t, "fly")
	fly := readKit(t, "fly", m).Observations
	loki := readKit(t, "loki", m).Observations
	mixed := readKit(t, "mixed", m).Observations
	if !reflect.DeepEqual(fly, loki) || !reflect.DeepEqual(fly, mixed) {
		t.Fatal("fly, loki and mixed give different observations")
	}
	o := fly[0]
	if o.Region != "fra" || o.Instance != "demo01" || o.IDScope != "" ||
		!o.Arrived.Equal(o.Time.Add(time.Second)) || o.RequestID != "sl-21-0" {
		t.Errorf("first fly observation = %+v", o)
	}
	app := readKit(t, "app", m).Observations
	if app[0].IDScope != "" || app[0].Region != "" || !app[0].Arrived.IsZero() {
		t.Errorf("app line took transport fields: %+v", app[0])
	}
}

// The last three express lines: "request completed" with 403, "request
// aborted" with 200 and "request errored" with 500. Only the first is a
// completion.
func TestReadExpressEndings(t *testing.T) {
	all := strings.Split(strings.TrimSpace(string(kitOnce()["express"])), "\n")
	imp := readString(t, lines(all[len(all)-3:]...), kitMapping(t, "express"))
	want := Stats{Lines: 3, Completions: 1, Accepted: 1, Ignored: 2, Denied: 1, RejectedBy: map[string]int{}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
	if o := imp.Observations[0]; o.Status != 403 || o.Outcome != OutcomeDenied || o.Operation != "GET "+kitExportRoute {
		t.Errorf("observation %+v", o)
	}
}

func TestReadKitExpress(t *testing.T) {
	imp := readKit(t, "express", kitMapping(t, "express"))
	var denied int
	scopes := map[string]bool{}
	for _, o := range imp.Observations {
		if o.RequestID != "" || o.CredentialRef != "" || o.TenantRef != "" || o.IntegrationRef != "" {
			t.Fatalf("express observation holds an ID or ref: %+v", o)
		}
		if !strings.HasPrefix(o.IDScope, imp.ImportID+":") {
			t.Fatalf("IDScope %q is not the import identity and a line", o.IDScope)
		}
		scopes[o.Key()] = true
		if o.Outcome == OutcomeDenied {
			denied++
			if o.Status != 403 || o.Operation != "GET "+kitExportRoute {
				t.Errorf("denied observation = %+v", o)
			}
		}
	}
	if denied != 1 {
		t.Errorf("%d denied, want the one 403 completion", denied)
	}
	if len(scopes) != len(imp.Observations) {
		t.Errorf("%d keys for %d observations", len(scopes), len(imp.Observations))
	}
}
