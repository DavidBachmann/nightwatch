package requestset

import (
	"testing"
	"time"
)

// questionSet has 3 usual requests of 20 rows and 100 new ones of 1 row in
// its first minute, 3 complete earlier hours and the 10 minutes after it.
func questionSet() Set {
	m := time.Date(2026, 12, 28, 3, 41, 0, 0, time.UTC)
	s := Set{Service: "app", Environment: "production", Operation: "GET /x", Caller: "sync", Question: true,
		Periods: []Period{{Start: m, End: m.Add(time.Minute)}, {Start: m.Add(-time.Hour), End: m}}}
	for d := 1; d <= 2; d++ {
		end := m.Add(time.Minute).AddDate(0, 0, -d)
		s.Periods = append(s.Periods, Period{Start: end.Add(-time.Hour), End: end})
	}
	s.Periods = append(s.Periods, Period{Start: m.Add(time.Minute), End: m.Add(11 * time.Minute)})
	add := func(p, n, rows int, region string, at time.Time) {
		s.Rows = append(s.Rows, Row{Period: p, At: at, Last: at.Add(30 * time.Second), Count: n, Operation: "GET /x", Caller: "sync",
			Outcome: "success", Status: 200, Region: region, Returned: &rows})
		s.Periods[p].Total += n
		s.Periods[p].Watched += n
	}
	for p := range s.Periods {
		s.Periods[p].Coverage = Complete
	}
	add(0, 3, 20, "fra", m)
	add(0, 100, 1, "sin", m.Add(5*time.Second))
	for p := 1; p <= 3; p++ {
		add(p, 180, 20, "fra", s.Periods[p].Start)
	}
	add(4, 7, 5, "ams", m.Add(2*time.Minute))
	return s
}

func compared(t *testing.T, s Set, a CompareArgs) map[string]ComparedGroup {
	t.Helper()
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	c, err := s.Compare(a)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]ComparedGroup{}
	for _, g := range c.Groups {
		out[g.Key] = g
	}
	return out
}

func TestQuestionSetCounts(t *testing.T) {
	s := questionSet()
	g := compared(t, s, CompareArgs{GroupBy: ByRows})
	if u := g["20"]; u.New != No || *u.PerMinute != 3 || *u.UsualPerMinute != 3 || u.Requests[1] != 180 {
		t.Errorf("the usual requests = %+v", u)
	}
	if n := g["1"]; n.New != Yes || *n.PerMinute != 100 || *n.UsualPerMinute != 0 {
		t.Errorf("the new requests = %+v", n)
	}
	// What came only after the alert is not part of it, and the time after
	// it is no history.
	if l := g["5"]; l.New != No || l.Requests[4] != 7 {
		t.Errorf("the later requests = %+v", l)
	}
	s.Rows[0].Region = "ams"
	if a := compared(t, s, CompareArgs{GroupBy: ByRegion})["ams"]; a.New != Yes {
		t.Errorf("a region of the alert that only the time after it has = %+v, want new", a)
	}

	sum, err := questionSet().Summarize(SummarizeArgs{Period: "P0", GroupBy: ByOutcome, Filter: Filter{Region: "sin", Rows: "1"}})
	if err != nil || sum.Requests != 100 || *sum.Groups[0].RowsReturned != 100 || sum.Groups[0].BusiestMinute != 100 ||
		!sum.Groups[0].LastAt.Equal(s.Periods[0].Start.Add(35*time.Second)) {
		t.Errorf("summary = %+v, %v", sum, err)
	}
}

// A period that the row limit cut can hold what looks new.
func TestQuestionSetCutHistory(t *testing.T) {
	s := questionSet()
	s.Periods = append(s.Periods[:4:4], Period{Start: s.Periods[3].Start.AddDate(0, 0, -1), End: s.Periods[3].End.AddDate(0, 0, -1),
		Total: 5000, Watched: 5000, Coverage: Complete}, s.Periods[4])
	s.Rows[len(s.Rows)-1].Period = 5
	if g := compared(t, s, CompareArgs{GroupBy: ByRows}); g["1"].New != Unknown || g["20"].New != No {
		t.Errorf("groups = %+v, want unknown for the new kind", g)
	}
}

func TestQuestionSetValidate(t *testing.T) {
	for name, edit := range map[string]func(*Set){
		"counts outside a question":         func(s *Set) { s.Question = false },
		"a row over two minutes":            func(s *Set) { s.Rows[0].Last = s.Rows[0].At.Add(time.Minute) },
		"a negative count":                  func(s *Set) { s.Rows[0].Count = -1 },
		"a later period that is not last":   func(s *Set) { s.Periods[1], s.Periods[4] = s.Periods[4], s.Periods[1] },
		"a later period inside the surge":   func(s *Set) { s.Periods[4].Start = s.Periods[0].Start.Add(time.Second) },
		"a total below the counted request": func(s *Set) { s.Periods[0].Total = 102 },
	} {
		s := questionSet()
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
		edit(&s)
		if s.Validate() == nil {
			t.Errorf("%s passes", name)
		}
	}
	// The copy of a watch knows no row counts.
	s := testSet()
	if _, err := s.Compare(CompareArgs{GroupBy: ByRows}); err != ErrGroupBy {
		t.Errorf("group_by rows = %v", err)
	}
	if _, err := s.Compare(CompareArgs{GroupBy: ByCaller, Filter: Filter{Region: "fra"}}); err != ErrFilter {
		t.Errorf("filter.region = %v", err)
	}
}
