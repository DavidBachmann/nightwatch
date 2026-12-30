package watchman_test

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/replay"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// cueAt returns the path of the last cue at or before at, or of the first
// cue, as the player picks it.
func cueAt(t *testing.T, cues []replay.Cue, at time.Time) string {
	t.Helper()
	if len(cues) == 0 {
		t.Fatal("the timeline lists no cue")
	}
	path := cues[0].Path
	for _, c := range cues[1:] {
		if cueTime(t, c.At).After(at) {
			break
		}
		path = c.Path
	}
	return path
}

func cueTime(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

var (
	caseRow      = regexp.MustCompile(`(?s)<tr data-state="([a-z_]+)" data-case-id="NW-42">.*?<td class="data muted">([^<]*)</td>\s*</tr>`)
	caseRoot     = regexp.MustCompile(`<article id="case" class="case" data-state="([a-z_]+)"`)
	activityItem = regexp.MustCompile(`(?s)<li class="activity-item".*?datetime="([^"]+)".*?<p class="activity-text">(.*?)</p>`)
)

// pageState is what one page says about the case at one moment: no case,
// or its state and whether an operator acknowledged it.
type pageState struct {
	shown, acked bool
	state        string
}

// rowOf reads the case's row from a page with a case table.
func rowOf(page string) pageState {
	m := caseRow.FindStringSubmatch(page)
	if m == nil {
		return pageState{}
	}
	return pageState{shown: true, state: m[1], acked: m[2] != "no"}
}

// At each moment of a replay, every page tells the same story: before the
// case opens, during the investigation and after the finding. The test
// picks each page's file from the timeline as the player does, for a
// sign-in case that an operator resolves and for one that ends awaiting
// human review. At the end, the pages at their own paths agree too.
func TestReplayPagesAgreeAtEachMoment(t *testing.T) {
	routes := []string{watchman.SignInAccountOp, watchman.SignInExportOp}
	names := replay.Names{App: "Booking API", Vendor: "Northwind Data"}
	for _, run := range []struct {
		name    string
		capture func(*testing.T) (string, []string, []string)
		end     string
	}{
		{"resolved", watchman.CaptureSignInRunForReplay, "resolved"},
		{"awaiting review", watchman.CaptureSignInReviewForReplay, "needs_human"},
	} {
		t.Run(run.name, func(t *testing.T) {
			dir, _, _ := run.capture(t)
			rs := renderRun(t, dir, names, routes)
			tl := rs.tl
			opened := cueTime(t, tl.OpenedAt)
			frame := func(path string) map[string]any {
				var v map[string]any
				if err := json.Unmarshal(rs.files[path], &v); err != nil {
					t.Fatalf("%s: %v", path, err)
				}
				return v
			}
			// The moments: before the case opens, the first frame of the
			// running investigation, and the first frame after the finding.
			moments := map[string]time.Time{"before the case opens": cueTime(t, tl.StartedAt).Add(6 * time.Second)}
			for _, c := range tl.Case {
				f := frame(c.Path)
				inv, _ := f["investigation"].(map[string]any)
				if _, ok := moments["during the investigation"]; !ok && inv != nil && inv["state"] == "running" {
					moments["during the investigation"] = cueTime(t, c.At)
				}
				if _, ok := moments["after the finding"]; !ok && f["state"] == "needs_human" {
					moments["after the finding"] = cueTime(t, c.At)
				}
			}
			if len(moments) != 3 || !moments["before the case opens"].Before(opened) {
				t.Fatalf("moments = %v, opened %v", moments, opened)
			}
			for name, at := range moments {
				live, _ := frame(cueAt(t, tl.Live, at))["case"].(map[string]any)
				overview, list := string(rs.files[cueAt(t, tl.Overview, at)]), string(rs.files[cueAt(t, tl.CaseList, at)])
				var told []string
				for _, m := range activityItem.FindAllStringSubmatch(string(rs.files["/live"]), -1) {
					if !cueTime(t, m[1]).After(at) {
						told = append(told, m[2])
					}
				}
				activity := strings.Join(told, "\n")
				if at.Before(opened) {
					if live != nil || rowOf(overview).shown || !strings.Contains(overview, `id="no-open-cases"`) || rowOf(list).shown ||
						!strings.Contains(list, `id="no-cases"`) || strings.Contains(activity, "NW-42") {
						t.Errorf("%s: a page shows the case before it opens: live %v, overview row %v, list row %v, activity %q", name, live,
							rowOf(overview), rowOf(list), activity)
					}
					continue
				}
				cf := frame(cueAt(t, tl.Case, at))
				want := pageState{shown: true, state: cf["state"].(string), acked: cf["acknowledged"] != nil}
				view := caseRoot.FindStringSubmatch(string(rs.files[cueAt(t, tl.Views, at)]))
				if live == nil || live["state"] != want.state || view == nil || view[1] != want.state {
					t.Errorf("%s: live view %v and case page %v, want the case frame's %s", name, live, view, want.state)
				}
				if got := rowOf(list); got != want {
					t.Errorf("%s: case list row %+v, want %+v", name, got, want)
				}
				if got := rowOf(overview); got != want {
					t.Errorf("%s: overview row %+v, want %+v", name, got, want)
				}
				if !strings.Contains(activity, `Watchman, the part of Nightwatch that always runs, opened <span class="case-id">NW-42</span>`) ||
					strings.Contains(activity, "for human review") != (want.state == "needs_human") {
					t.Errorf("%s: Activity at %s does not match the case state %s:\n%s", name, at.Format("15:04:05"), want.state, activity)
				}
			}

			// The end of the run, which every page shows before a replay.
			end := pageState{shown: true, state: run.end, acked: true}
			if got := rowOf(string(rs.files["/cases"])); got != end {
				t.Errorf("the case list ends with %+v, want %+v", got, end)
			}
			if got, open := rowOf(string(rs.files["/"])), run.end != "resolved"; got.shown != open || open && got != end {
				t.Errorf("the overview ends with %+v, want an open case: %v", got, open)
			}
			if got := frame("/cases/NW-42/live.json")["state"]; got != run.end {
				t.Errorf("the case frame of the end shows %v, want %s", got, run.end)
			}
			// The case page of the end names the time of the last frame,
			// in the page and in the frame that its script reads.
			updated := "Updated " + cueTime(t, tl.EndedAt).Format("15:04:05") + " UTC"
			if got := frame("/cases/NW-42/live.json")["updated_text"]; got != updated ||
				!strings.Contains(string(rs.files["/cases/NW-42"]), `<span id="case-updated" class="updated">`+updated+`</span>`) {
				t.Errorf("the case page of the end does not say %q; its frame says %v", updated, got)
			}
		})
	}
}
