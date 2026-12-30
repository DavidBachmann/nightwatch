package replay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// paceTimeline publishes and renders a run with a live frame and a case
// frame at 0, 20 and 40 seconds. Frame i shows others other sessions and
// keys that succeeded and refused[i] refused requests. The live frames
// also show a new time of the last evidence read each time.
func paceTimeline(t *testing.T, refused [3]int64) Timeline {
	t.Helper()
	live, caseLive, view := fixtureViews(t, newFixture(t, "zq", 1))
	steps := func(at time.Time) []detector.ContainmentStep {
		return []detector.ContainmentStep{{Name: "approved", State: "done", At: &at}, {Name: "accepted", State: "done", At: &at},
			{Name: "check", State: "done", At: &at}, {Name: "others", State: "done"}}
	}
	c := newTestCapture(t, capture.Format)
	c.save("views", "/v1/incidents/NW-42", 200, view, "case")
	for i, others := range []int64{1, 5, 9} {
		at := fixtureTime.Add(time.Duration(i) * 20 * time.Second)
		var l detector.LiveView
		var cl detector.CaseLive
		if err := json.Unmarshal(live, &l); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(caseLive, &cl); err != nil {
			t.Fatal(err)
		}
		l.UpdatedAt, cl.UpdatedAt, l.Case.Investigator.EvidenceAt = at, at, &at
		for _, k := range []*detector.ContainmentView{l.Case.Containment, cl.Containment} {
			k.Effect.OthersOK, k.Effect.Refused, k.Steps = others, refused[i], steps(fixtureTime)
		}
		lb, _ := json.Marshal(l)
		cb, _ := json.Marshal(cl)
		c.save("frames", "/live.json", 200, lb, "")
		c.save("frames", "/cases/NW-42/live.json", 200, cb, "")
	}
	c.save("views", "/v1/incidents/NW-42", 200, view, "end")
	pub := filepath.Join(t.TempDir(), "public")
	if _, _, err := Publish(c.write(), pub, publishNames, fixtureRoutes, PublishOptions{CaseID: "NW-42"}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "site")
	if _, err := RenderSite(pub, out, SiteOptions{About: []byte(testAbout), Routes: fixtureRoutes}); err != nil {
		t.Fatal(err)
	}
	var tl Timeline
	b, err := os.ReadFile(filepath.Join(out, "replay", "timeline.json"))
	if err != nil || json.Unmarshal(b, &tl) != nil {
		t.Fatalf("timeline = %s, %v", b, err)
	}
	if len(tl.Live) != 3 || len(tl.Case) != 3 {
		t.Fatalf("the site holds %d live and %d case frames, want 3 of each: every frame shows a new count", len(tl.Live), len(tl.Case))
	}
	return tl
}

// A count of other sessions and keys that succeeded grows with ordinary
// traffic, so a change of it alone is not a story event: a run of such
// changes plays as one quiet wait. A change of the refused count is a
// story event.
func TestOnlyStoryChangesCutTheTimeline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refused [3]int64
		want    []Segment
	}{
		{"the other sessions and keys", [3]int64{1, 1, 1}, []Segment{
			{From: "2026-12-30T09:00:00.000Z", To: "2026-12-30T09:00:40.000Z", PlayMS: 3000}}},
		{"the refused count", [3]int64{1, 2, 2}, []Segment{
			{From: "2026-12-30T09:00:00.000Z", To: "2026-12-30T09:00:20.000Z", PlayMS: 3000},
			{From: "2026-12-30T09:00:20.000Z", To: "2026-12-30T09:00:40.000Z", PlayMS: 3000}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := paceTimeline(t, tc.refused).Segments; !slices.Equal(got, tc.want) {
				t.Errorf("segments = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A quiet wait that ends in an operator's action plays in decisionPlay, so
// the visitor sees that the case waits for a person. An action outside
// the run cuts nothing, and a short wait before an action plays in its own
// time.
func TestADecisionWaitPlaysLonger(t *testing.T) {
	start := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	segs, total, short := segments([]time.Time{at(10), at(100)}, []time.Time{at(-5), at(91), at(91), at(95), at(130)}, start, at(120), interval{})
	var plays []int64
	for _, s := range segs {
		plays = append(plays, s.PlayMS)
	}
	if !slices.Equal(plays, []int64{3000, 8000, 4000, 5000, 3000}) || total != 23000 || !short {
		t.Errorf("segments = %+v, total %d, shortened %v", segs, total, short)
	}
	if segs[1].To != "2026-12-20T07:01:31.000Z" {
		t.Errorf("the wait for the operator ends at %s, want the action at 07:01:31", segs[1].To)
	}
}
