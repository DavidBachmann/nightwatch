package replay

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// The overview and the case list follow the replay's clock, as the live
// view and the case page do. The site holds a snapshot of each page for
// every moment at which what the page shows changes, and the player swaps
// the page's regions for the snapshot of the playback moment. A snapshot
// comes from the public frames and the case view of its moment alone.

// standing is what the run shows at one moment: the latest live frame,
// case frame and case view at or before at, in the order of the index.
// seq is the last frame or case view at that moment. frame is nil before
// the first case frame. shown is false before the case opens.
type standing struct {
	seq   int
	at    time.Time
	live  *Live
	frame *CaseLive
	view  *Case
	shown bool
}

// standings lists the moments of the run, one for each time at which a
// frame or a case view stands, in the order of the index. Before the
// first live frame or case view, a moment uses the first one, as the
// player does. The case shows from opened on.
func (p public) standings(opened time.Time) []standing {
	var items []standing
	for _, f := range p.idx.Frames {
		s := standing{seq: f.Seq, at: f.At}
		if f.Surface == SurfaceLive {
			l := p.live[f.File]
			s.live = &l
		} else {
			c := p.cases[f.File]
			s.frame = &c
		}
		items = append(items, s)
	}
	for _, v := range p.idx.Views {
		c := p.views[v.File]
		items = append(items, standing{seq: v.Seq, at: v.At, view: &c})
	}
	slices.SortFunc(items, func(a, b standing) int { return a.seq - b.seq })
	var firstLive *Live
	var firstView *Case
	for _, it := range items {
		if firstLive == nil && it.live != nil {
			firstLive = it.live
		}
		if firstView == nil && it.view != nil {
			firstView = it.view
		}
	}
	var out []standing
	now := standing{live: firstLive, view: firstView}
	for i, it := range items {
		switch {
		case it.live != nil:
			now.live = it.live
		case it.frame != nil:
			now.frame = it.frame
		default:
			now.view = it.view
		}
		// Frames of one time stand together; the player shows the last.
		if i+1 < len(items) && items[i+1].at.Equal(it.at) {
			continue
		}
		now.seq, now.at, now.shown = it.seq, it.at, !it.at.Before(opened)
		out = append(out, now)
	}
	return out
}

// caseNow is the case at one moment: its row in the case list, the state
// of its first page and the detector's check of the investigator's answer.
type caseNow struct {
	row          detector.IncidentSummary
	page         string
	verification string
}

// caseAt is the case of the case view v at the moment of the case frame f,
// which may be nil. The case page draws the state, the acknowledgement,
// the resolution, the page and the check from the frame, which can be newer
// than the view, so the row reads them from the frame too.
func caseAt(v Case, f *CaseLive, names Names) caseNow {
	c := caseNow{row: summaryOf(v, names), page: "none", verification: v.Verification}
	if f == nil {
		return c
	}
	c.row.State, c.row.StatusLabel = f.State, f.StateLabel
	c.row.AcknowledgedAt, c.row.ResolvedAt = stepAt(f.Acknowledged), stepAt(f.Resolved)
	c.page, c.verification = f.Page.State, f.Check.Verification
	return c
}

// stepAt returns the time of an operator step, or nil without one.
func stepAt(s *OperatorStep) *time.Time {
	if s == nil {
		return nil
	}
	at := s.At
	return &at
}

// pages are the overview and the case list at one moment.
func (s standing) pages(caseID string, names Names) (detector.DemoOverview, []detector.IncidentSummary) {
	rows := []detector.IncidentSummary{}
	var now *caseNow
	if s.shown {
		c := caseAt(*s.view, s.frame, names)
		now, rows = &c, append(rows, c.row)
	}
	return overviewOf(*s.live, now, caseID, names), rows
}

// pageKey tells two values of a page apart, so a moment that changes
// nothing on the page adds no snapshot.
func pageKey(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
