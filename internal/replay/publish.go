package replay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/offline"
)

// PublicFormat names the layout of public-manifest.json and the files
// that it lists.
const PublicFormat = "nightwatch-public-3"

const publicNotice = "Public replay of a Nightwatch run, converted from a private capture. Review every file before you publish it."

const (
	// maxFrame bounds a file of the capture or of a public replay. The
	// capture saves no answer over 8 MiB.
	maxFrame = 8 << 20
	// maxCaptureBytes bounds what Publish reads of a capture in all.
	maxCaptureBytes = 512 << 20
	// maxPublicFiles bounds the files of a public replay.
	maxPublicFiles = 20_000
	// lookBack and lookAhead set the span of the public times around
	// the detector's times in the frames. The bars of a window reach seven
	// periods back, and a deadline or an expiry lies a little ahead.
	lookBack  = 62 * 24 * time.Hour
	lookAhead = 2 * 24 * time.Hour
)

// The surfaces of a public frame.
const (
	SurfaceLive = "live"
	SurfaceCase = "case"
)

// Index lists the public files of one run in the order of the capture.
// Times are the detector's, except CapturedFrom and CapturedTo, which are the
// capture's own first and last time, or zero. Kind is the signal of the
// case, from its case view. Changes are the changes of the case state and
// the page state in the case frames. Incomplete marks a run whose capture
// ended before the case reached a final state.
type Index struct {
	CaseID       string       `json:"case_id"`
	Kind         string       `json:"kind"`
	App          string       `json:"app"`
	Vendor       string       `json:"vendor"`
	Incomplete   bool         `json:"incomplete"`
	StartedAt    time.Time    `json:"started_at"`
	EndedAt      time.Time    `json:"ended_at"`
	CapturedFrom time.Time    `json:"captured_from"`
	CapturedTo   time.Time    `json:"captured_to"`
	Changes      []Change     `json:"changes"`
	Frames       []IndexFrame `json:"frames"`
	Views        []IndexView  `json:"views"`
}

// Change is a new case state or page state, at the detector's time of the
// case frame that first showed it.
type Change struct {
	At    time.Time `json:"at"`
	State string    `json:"state"`
	Page  string    `json:"page"`
}

// IndexFrame is one public frame. Seq counts frames and case views
// together, from 1.
type IndexFrame struct {
	Seq     int       `json:"seq"`
	Surface string    `json:"surface"`
	At      time.Time `json:"at"`
	File    string    `json:"file"`
}

// IndexView is one public case view. Reason says why the capture saved it:
// start, case, state or end. At is the detector's time of the frame before it.
type IndexView struct {
	Seq    int       `json:"seq"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	File   string    `json:"file"`
}

// PublicManifest lists every file of a public replay with its hash.
// Skipped counts the saved answers that were not 200, which the replay
// leaves out. Review holds notes for the person who reviews the replay.
type PublicManifest struct {
	Format  string       `json:"format"`
	Notice  string       `json:"notice"`
	CaseID  string       `json:"case_id"`
	Skipped int          `json:"skipped"`
	Review  Review       `json:"review"`
	Files   []PublicFile `json:"files"`
}

// Review counts what Publish did to the live frames of the capture, for
// the person who reviews the replay before it goes out. No page of a site
// shows these counts.
type Review struct {
	// OtherCaseStripped counts the live frames that showed another case,
	// which Publish removed from them.
	OtherCaseStripped int `json:"other_case_stripped"`
	// CaseShown counts the live frames that show the replay's case. Zero
	// means that the live view never shows it.
	CaseShown int `json:"case_shown"`
	// EarlierDropped counts the live frames that Publish left out, because
	// their window lies before the case's window. EarlierTrimmed counts
	// the live frames that lost a closed window or a refusal count of such
	// an earlier period.
	EarlierDropped int `json:"earlier_dropped"`
	EarlierTrimmed int `json:"earlier_trimmed"`
}

// PublicFile is one file of a public replay.
type PublicFile struct {
	File   string `json:"file"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// PublishOptions change what Publish accepts.
type PublishOptions struct {
	// CaseID is the case that the operator approved for the replay. It
	// must be the case of the capture.
	CaseID string
	// AllowNoLiveCase publishes a capture whose live view never showed the
	// case. The live view of the replay then shows no case at all.
	AllowNoLiveCase bool
	// AllowIncomplete publishes a capture that did not end with the case
	// in a final state. The replay then says that it is incomplete, and
	// never that the investigation finished.
	AllowIncomplete bool
}

// ErrIncomplete marks a capture that did not end with the case in a
// final state.
var ErrIncomplete = errors.New("the capture is incomplete")

// ErrNoLiveCase marks a capture whose live view never showed its case.
var ErrNoLiveCase = errors.New("no live frame shows the case")

var viewReasons = []string{capture.PageStart, capture.PageCase, capture.PageState, capture.PageEnd}

// Publish converts the capture in captureDir and writes the public replay
// to outDir, which must be new or empty. It converts every frame and case
// view first, and writes nothing when one of them fails: the error names
// the file and the field. outDir then holds only the files that the
// converters produced, the index and public-manifest.json. routes lists
// the operations that the frames may name.
//
// The capture's case must be o.CaseID, the case that the operator
// approved. Every frame must show that case, or no case. A frame of the
// live view that shows an earlier case, before the capture's case
// appeared, keeps its window and its feed and loses that case. A live
// view that shows another case after the capture's case appeared refuses
// the whole run. A live frame whose window lies before the case's window
// is left out, and a closed window or a refusal count of such a period
// leaves its frame. Unless o allows it, a live frame must show the case,
// and the capture must have stopped at a final state of the case: the
// last live frame, the last case frame and the case view of the end must
// agree on it. Before it writes, Publish runs the renderer's check on the
// replay.
func Publish(captureDir, outDir string, names Names, routes Routes, o PublishOptions) (PublicManifest, Index, error) {
	if err := names.Check(); err != nil {
		return PublicManifest{}, Index{}, err
	}
	switch {
	case o.CaseID == "":
		return PublicManifest{}, Index{}, errors.New("name the case to publish, such as NW-42")
	case !caseIDPattern.MatchString(o.CaseID):
		return PublicManifest{}, Index{}, fmt.Errorf("the case %q does not look like NW-42", o.CaseID)
	}
	m, err := capture.ReadManifest(captureDir)
	if err != nil {
		return PublicManifest{}, Index{}, err
	}
	switch {
	case m.CaseID == "":
		return PublicManifest{}, Index{}, errors.New("the capture follows no case, so there is nothing to replay")
	case m.CaseID != o.CaseID:
		return PublicManifest{}, Index{}, fmt.Errorf("the capture follows %s, not %s", m.CaseID, o.CaseID)
	}
	if err := checkOut(outDir); err != nil {
		return PublicManifest{}, Index{}, err
	}
	dir, err := offline.Open(captureDir, maxCaptureBytes)
	if err != nil {
		return PublicManifest{}, Index{}, fmt.Errorf("read the capture: %w", err)
	}
	defer dir.Close()
	p := publisher{dir: dir, m: m, names: names, routes: routes, opts: o, refs: newRefs(), files: map[string][]byte{},
		status: map[string]int{}, left: limits.publicBytes}
	if err := p.convert(); err != nil {
		return PublicManifest{}, Index{}, err
	}
	pm, err := p.finish()
	if err != nil {
		return PublicManifest{}, Index{}, err
	}
	if _, err := loadPublic(p.readOwn, routes); err != nil {
		return PublicManifest{}, Index{}, fmt.Errorf("the public replay fails the renderer's check: %w", err)
	}
	if err := p.write(outDir); err != nil {
		return PublicManifest{}, Index{}, err
	}
	return pm, p.index, nil
}

// checkOut refuses an output directory that holds anything.
func checkOut(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("read the output directory: %w", err)
	case len(entries) > 0:
		return fmt.Errorf("%s is not empty: choose a new directory", dir)
	}
	return nil
}

type publisher struct {
	dir     *offline.Dir
	m       capture.Manifest
	names   Names
	routes  Routes
	opts    PublishOptions
	refs    *Refs
	scope   Scope
	index   Index
	order   []string
	files   map[string][]byte
	skipped int
	review  Review
	// status holds the status of the last saved answer of each path, and
	// lastReason the reason of the last saved case view.
	status     map[string]int
	lastReason string
	// size is the bytes of files in all, and left what readOwn may still
	// read.
	size, left int64
	// capturedFrom and capturedTo are the capture's own first and last
	// time.
	capturedFrom, capturedTo time.Time
}

// entry is one saved answer of the capture, as a frame or a case view.
type entry struct {
	saved  capture.Saved
	reason string
	view   bool
}

// item is one saved answer with a 200 status, read into its detector view.
type item struct {
	name   string
	reason string
	live   *detector.LiveView
	frame  *detector.CaseLive
	view   *detector.CaseView
}

// publicEntry is one public frame or case view, in the order of the
// capture. Exactly one of live, frame and view is set.
type publicEntry struct {
	seq    int
	reason string
	live   *Live
	frame  *CaseLive
	view   *Case
}

func (p *publisher) convert() error {
	items, err := p.decode()
	if err != nil {
		return err
	}
	if len(items) >= maxPublicFiles {
		return fmt.Errorf("the capture holds more than %d frames and case views", maxPublicFiles-1)
	}
	p.number(items)
	if err := p.setScope(); err != nil {
		return err
	}
	listed := listedSessions(items)
	for _, it := range items {
		if it.live != nil && it.live.Case != nil {
			fillListed(it.live.Case.Investigation, listed)
		}
		if it.frame != nil {
			fillListed(it.frame.Investigation, listed)
		}
	}
	var entries []publicEntry
	views := 0
	// rules are the fixed rule's checks of the latest case view, which the
	// case frames after it show as the detector's frames do.
	var rules *RuleComparison
	for _, it := range items {
		e := publicEntry{reason: it.reason}
		switch {
		case it.view != nil:
			pub, err := PublicCase(*it.view, p.scope)
			if err != nil {
				return fmt.Errorf("%s: %w", it.name, err)
			}
			if pub.CaseID != p.m.CaseID {
				return fmt.Errorf("%s: case_id: not the case of the capture", it.name)
			}
			if !slices.Contains(viewReasons, it.reason) {
				return fmt.Errorf("%s: reason: not a known reason", it.name)
			}
			rules, e.view = pub.RuleComparison, &pub
			views++
		case it.live != nil:
			pub, err := PublicLive(*it.live, p.scope)
			if err != nil {
				return fmt.Errorf("%s: %w", it.name, err)
			}
			e.live = &pub
		default:
			pub, err := PublicCaseLive(*it.frame, p.scope)
			if err != nil {
				return fmt.Errorf("%s: %w", it.name, err)
			}
			if pub.CaseID != p.m.CaseID {
				return fmt.Errorf("%s: case_id: not the case of the capture", it.name)
			}
			withRules(&pub, rules)
			e.frame = &pub
		}
		entries = append(entries, e)
	}
	entries = p.dropEarlier(entries)
	for i := range entries {
		entries[i].seq = i + 1
		if l := entries[i].live; l != nil && l.Case != nil {
			p.review.CaseShown++
		}
	}
	p.index = buildIndex(p.m.CaseID, p.names, entries)
	p.index.CapturedFrom, p.index.CapturedTo = p.capturedFrom, p.capturedTo
	switch {
	case len(p.index.Frames) == 0:
		return errors.New("the capture holds no frame with a 200 answer")
	case views == 0:
		return fmt.Errorf("the capture holds no case view of %s with a 200 answer, so the replay has no case to show", p.m.CaseID)
	case p.review.CaseShown == 0 && !p.opts.AllowNoLiveCase:
		return fmt.Errorf("%w: the live view never shows %s, so the replay would show it only on the case page", ErrNoLiveCase,
			p.m.CaseID)
	}
	if err := p.complete(entries); err != nil {
		return err
	}
	for _, e := range entries {
		var err error
		switch {
		case e.view != nil:
			err = p.add(viewFile(e.seq), e.view)
		case e.live != nil:
			err = p.add(liveFile(e.seq), e.live)
		default:
			err = p.add(caseFile(e.seq), e.frame)
		}
		if err != nil {
			return err
		}
	}
	return p.add("index.json", p.index)
}

// dropEarlier keeps the traffic of another period out of the replay. A
// live frame whose window lies before the case's window shows only that
// period, so it is left out. A closed window or a refusal count of such a
// period leaves the frame that shows it. Without a known case window, the
// frames stay as they are.
func (p *publisher) dropEarlier(entries []publicEntry) []publicEntry {
	start, ok := caseWindowStart(entries)
	if !ok {
		return entries
	}
	var out []publicEntry
	for _, e := range entries {
		if l := e.live; l != nil {
			if l.Window != nil && earlier(l.Window.Start, l.Window.End, start) {
				p.review.EarlierDropped++
				continue
			}
			trimmed := false
			if l.Closed != nil && earlier(l.Closed.Start, l.Closed.End, start) {
				l.Closed, trimmed = nil, true
			}
			if l.Refused != nil && earlier(l.Refused.Start, l.Refused.End, start) {
				l.Refused, trimmed = nil, true
			}
			if trimmed {
				p.review.EarlierTrimmed++
			}
		}
		out = append(out, e)
	}
	return out
}

// caseWindowStart returns the start of the case's window: the earliest
// window of the case on a live frame or in a case view.
func caseWindowStart(entries []publicEntry) (time.Time, bool) {
	var start time.Time
	widen := func(t time.Time) {
		if start.IsZero() || t.Before(start) {
			start = t
		}
	}
	for _, e := range entries {
		switch {
		case e.view != nil && e.view.Baseline != nil:
			for _, w := range e.view.Baseline.Windows {
				widen(w.Start)
			}
		case e.live != nil && e.live.Case != nil && e.live.Case.Window != nil:
			widen(e.live.Case.Window.Start)
		}
	}
	return start, !start.IsZero()
}

// earlier reports a window from from to to that lies before the case's
// window, which starts at start. An empty window at start is not before
// it.
func earlier(from, to, start time.Time) bool { return from.Before(start) && !to.After(start) }

// decode reads each saved answer with a 200 status into its detector
// view, in the order of the capture, and binds the live view to the
// capture's case.
func (p *publisher) decode() ([]item, error) {
	var entries []entry
	for _, f := range p.m.Frames {
		entries = append(entries, entry{saved: f})
	}
	for _, v := range p.m.Views {
		entries = append(entries, entry{saved: v.Saved, reason: v.Reason, view: true})
	}
	slices.SortFunc(entries, func(a, b entry) int { return a.saved.Seq - b.saved.Seq })
	livePath, casePath, viewPath := "/live.json", "/cases/"+p.m.CaseID+"/live.json", "/v1/incidents/"+p.m.CaseID
	var items []item
	shown := false
	views := 0
	for _, e := range entries {
		s := e.saved
		it := item{name: fmt.Sprintf("file %d (%s)", s.Seq, s.File), reason: e.reason}
		p.status[s.Path] = s.Status
		if e.view {
			p.lastReason = e.reason
		}
		if s.Status != http.StatusOK {
			p.skipped++
			continue
		}
		if e.view {
			if views++; views > limits.caseViews {
				return nil, fmt.Errorf("the capture holds more than %d case views with a 200 answer", limits.caseViews)
			}
		}
		body, err := p.read(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", it.name, err)
		}
		body = capture.CurrentKeys(p.m.Format, body)
		switch {
		case e.view && s.Path == viewPath:
			it.view = &detector.CaseView{}
			if err := offline.Decode(body, it.view); err != nil {
				return nil, fmt.Errorf("%s: not a case view: %w", it.name, err)
			}
		case !e.view && s.Path == livePath:
			it.live = &detector.LiveView{}
			if err := offline.Decode(body, it.live); err != nil {
				return nil, fmt.Errorf("%s: not a live view: %w", it.name, err)
			}
			switch lc := it.live.Case; {
			case lc == nil:
			case lc.CaseID == p.m.CaseID:
				shown = true
			case shown:
				return nil, fmt.Errorf("%s: case: the live view shows another case after it showed %s, so the capture mixes two cases",
					it.name, p.m.CaseID)
			default:
				// A capture of the next case saves the live view before
				// the case opens, while the view may show an earlier case.
				// Nothing of that case may reach the replay, and it is
				// dropped before any converter reads it.
				it.live.Case = nil
				p.review.OtherCaseStripped++
			}
		case !e.view && s.Path == casePath:
			it.frame = &detector.CaseLive{}
			if err := offline.Decode(body, it.frame); err != nil {
				return nil, fmt.Errorf("%s: not a case frame: %w", it.name, err)
			}
		default:
			return nil, fmt.Errorf("%s: a path that the replay does not know", it.name)
		}
		items = append(items, it)
	}
	return items, nil
}

// number gives the sessions and accounts of the session lists their
// replay-local names first, in the order of the capture and the list, so
// that a session's name follows its start order. The converters name the
// other references when they first meet them.
func (p *publisher) number(items []item) {
	for _, it := range items {
		var inv *detector.Investigation
		switch {
		case it.view != nil:
			p.nameListed(it.view)
		case it.live != nil && it.live.Case != nil:
			inv = it.live.Case.Investigation
		case it.frame != nil:
			inv = it.frame.Investigation
		}
		if inv == nil || inv.Sessions == nil {
			continue
		}
		for _, m := range inv.Sessions.Marks {
			if sessionRefPattern.MatchString(m.SessionRef) {
				localName(p.refs.sessions, "Session", m.SessionRef)
			}
			if accountRefPattern.MatchString(m.AccountRef) {
				localName(p.refs.accounts, "Account", m.AccountRef)
			}
		}
	}
}

// complete checks that the capture ended with the case in a final state:
// the stop reason, the reads at the end, and the state that the end of the
// public entries shows. A failed read at the end counts, because an older
// answer would stand in for it. Without AllowIncomplete, an incomplete
// capture refuses the run. With it, the index marks the run incomplete.
func (p *publisher) complete(entries []publicEntry) error {
	var why string
	switch {
	case p.m.StopReason != capture.StopFinal:
		why = fmt.Sprintf("the capture stopped before the case reached a final state (stop reason %q)", p.m.StopReason)
	case p.m.EndError != "":
		why = "the capture could not save the case view of its end"
	case p.lastReason != capture.PageEnd || p.status["/v1/incidents/"+p.m.CaseID] != http.StatusOK:
		why = "the last case view of the capture is not a 200 answer from its end"
	case p.status["/live.json"] != http.StatusOK || p.status["/cases/"+p.m.CaseID+"/live.json"] != http.StatusOK:
		why = "the last answer of the live view or of the case frame is not a 200 answer"
	default:
		if _, why = endState(entries); why == "" {
			return nil
		}
	}
	if !p.opts.AllowIncomplete {
		return fmt.Errorf("%w: %s", ErrIncomplete, why)
	}
	p.index.Incomplete = true
	return nil
}

// endState returns the final state that the end of a run shows, or why
// the end shows none. The last case view, the last case frame and the case
// of the last live frame must agree on one final state, and the two frames
// on the state of the first page. The live view stops showing a resolved
// case after a while, so a last live frame without a case agrees only with
// a resolved case, or with a run whose live view never showed the case.
func endState(entries []publicEntry) (state, why string) {
	var lastLive *Live
	var lastFrame *CaseLive
	var lastView *Case
	shown := false
	for _, e := range entries {
		switch {
		case e.view != nil:
			lastView = e.view
		case e.live != nil:
			lastLive = e.live
			shown = shown || e.live.Case != nil
		default:
			lastFrame = e.frame
		}
	}
	switch {
	case lastView == nil || !slices.Contains([]string{"reported", "needs_human", "resolved"}, lastView.State):
		return "", "the last case view does not show the case in a final state"
	case lastFrame == nil || !capture.Final(lastFrame.State, lastFrame.Page.State):
		return "", "the last case frame does not show the case in a final state"
	case lastFrame.State != lastView.State:
		return "", "the last case frame and the last case view show other states"
	case lastLive == nil:
		return lastView.State, ""
	}
	lc := lastLive.Case
	switch {
	case lc != nil && (lc.State != lastView.State || lc.Page.State != lastFrame.Page.State):
		return "", "the last live frame shows the case in another state than the last case frame and the last case view"
	case lc == nil && shown && lastView.State != "resolved":
		return "", "the last live frame shows no case, and the case is not resolved"
	}
	return lastView.State, ""
}

// outcome names how a finished run ended: its final state, failed when the
// investigation failed, or how far an approved containment got, when no
// operator resolved the case.
func outcome(state string, last *CaseLive) string {
	if state == "resolved" || last == nil {
		return state
	}
	if last.Investigation != nil && last.Investigation.State == "failed" {
		return "failed"
	}
	if end := containEnd(last.Containment); end != "" {
		return end
	}
	return state
}

// withRules sets the fixed rule's checks of the latest case view on a case
// frame, as the detector's case page shows them.
func withRules(c *CaseLive, rules *RuleComparison) {
	c.Check.Rules, c.Check.RuleNote = rules.texts(), ""
	if len(c.Check.Rules) > 0 {
		c.Check.RuleNote = ruleNoteText
	}
}

func liveFile(seq int) string { return fmt.Sprintf("live/%06d.json", seq) }
func caseFile(seq int) string { return fmt.Sprintf("case/%06d.json", seq) }
func viewFile(seq int) string { return fmt.Sprintf("views/%06d.json", seq) }

// buildIndex lists the public frames and case views of a run. The
// publisher writes it, and the renderer builds it again from the frames
// to check the index that it reads.
func buildIndex(caseID string, names Names, entries []publicEntry) Index {
	idx := Index{CaseID: caseID, App: names.App, Vendor: names.Vendor, Changes: []Change{}, Frames: []IndexFrame{}, Views: []IndexView{}}
	var last time.Time
	var state, page string
	for _, e := range entries {
		switch {
		case e.view != nil:
			idx.Kind = e.view.Signal
			idx.Views = append(idx.Views, IndexView{Seq: e.seq, Reason: e.reason, At: last, File: viewFile(e.seq)})
		case e.live != nil:
			last = e.live.UpdatedAt
			idx.Frames = append(idx.Frames, IndexFrame{Seq: e.seq, Surface: SurfaceLive, At: last, File: liveFile(e.seq)})
		case e.frame != nil:
			last = e.frame.UpdatedAt
			idx.Frames = append(idx.Frames, IndexFrame{Seq: e.seq, Surface: SurfaceCase, At: last, File: caseFile(e.seq)})
			if e.frame.State != state || e.frame.Page.State != page {
				state, page = e.frame.State, e.frame.Page.State
				idx.Changes = append(idx.Changes, Change{At: last, State: state, Page: page})
			}
		}
	}
	if len(idx.Frames) == 0 {
		return idx
	}
	idx.StartedAt, idx.EndedAt = idx.Frames[0].At, idx.Frames[0].At
	for _, f := range idx.Frames {
		idx.StartedAt, idx.EndedAt = minTime(idx.StartedAt, f.At), maxTime(idx.EndedAt, f.At)
	}
	// A view before the first frame gets the time of the first frame.
	for i := range idx.Views {
		if idx.Views[i].At.IsZero() {
			idx.Views[i].At = idx.StartedAt
		}
	}
	return idx
}

// setScope sets the span of the public times from the detector's times of the
// frames and the capture's own times, which the index keeps, so the
// renderer checks the times against the same span.
func (p *publisher) setScope() error {
	var from, to, capturedFrom, capturedTo time.Time
	widen := func(lo, hi *time.Time, t time.Time) {
		if t.IsZero() {
			return
		}
		if lo.IsZero() || t.Before(*lo) {
			*lo = t
		}
		if hi.IsZero() || t.After(*hi) {
			*hi = t
		}
	}
	for _, f := range p.m.Frames {
		if f.UpdatedAt != nil && f.Status == http.StatusOK {
			widen(&from, &to, *f.UpdatedAt)
		}
		widen(&capturedFrom, &capturedTo, f.CapturedAt)
	}
	for _, v := range p.m.Views {
		widen(&capturedFrom, &capturedTo, v.CapturedAt)
	}
	if from.IsZero() {
		return errors.New("no frame of the capture holds the detector's time")
	}
	p.capturedFrom, p.capturedTo = capturedFrom.UTC(), capturedTo.UTC()
	p.scope = Scope{Names: p.names, Routes: p.routes, refs: p.refs}
	p.scope.From, p.scope.To = span(from, to, p.capturedFrom, p.capturedTo)
	return nil
}

// span returns the span of the public times: the detector's times of the
// frames and the capture's own times, with lookBack before and lookAhead
// after. The evidence service stamps the evidence calls with its own
// clock, which may differ from the detector's, and the capture's clock stands
// for it.
func span(start, end, capturedFrom, capturedTo time.Time) (from, to time.Time) {
	from, to = start, end
	if !capturedFrom.IsZero() {
		from, to = minTime(from, capturedFrom), maxTime(to, capturedTo)
	}
	return from.Add(-lookBack), to.Add(lookAhead)
}

// read reads one saved file of at most maxFrame bytes and checks it
// against its hash in the manifest.
func (p *publisher) read(s capture.Saved) ([]byte, error) {
	b, err := p.dir.Read(s.File, maxFrame)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != s.SHA256 {
		return nil, errors.New("the file does not match its hash in the manifest")
	}
	return b, nil
}

// readOwn reads a file that the publisher produced, as the renderer reads
// the files of a public replay: within the limit of the read and within
// the bytes left of the budget of the whole replay.
func (p *publisher) readOwn(name string, limit int64) ([]byte, error) {
	b, ok := p.files[name]
	limit = min(limit, p.left)
	switch {
	case !ok:
		return nil, fmt.Errorf("file %s does not exist", name)
	case int64(len(b)) > limit:
		return nil, fmt.Errorf("file %s holds %d bytes, more than the %d that this read allows", name, len(b), limit)
	}
	p.left -= int64(len(b))
	return b, nil
}

// add marshals v as the public file name. It refuses a file that the
// renderer would not read, and a replay over its budget, before it keeps
// the file.
func (p *publisher) add(name string, v any) error {
	b := mustJSON(v)
	if len(b) > maxFrame {
		return fmt.Errorf("%s would hold %d bytes, more than %d", name, len(b), maxFrame)
	}
	if p.size += int64(len(b)); p.size > limits.publicBytes {
		return fmt.Errorf("the public replay would hold more than %d bytes", limits.publicBytes)
	}
	p.order = append(p.order, name)
	p.files[name] = b
	return nil
}

// finish adds public-manifest.json, which lists every other file with
// its hash.
func (p *publisher) finish() (PublicManifest, error) {
	pm := PublicManifest{Format: PublicFormat, Notice: publicNotice, CaseID: p.m.CaseID, Skipped: p.skipped, Review: p.review,
		Files: []PublicFile{}}
	for _, name := range p.order {
		sum := sha256.Sum256(p.files[name])
		pm.Files = append(pm.Files, PublicFile{File: name, Bytes: len(p.files[name]), SHA256: hex.EncodeToString(sum[:])})
	}
	return pm, p.add(publicManifestName, pm)
}

// write writes the files into a new directory beside outDir and renames it
// to outDir, so outDir never holds a part of a replay.
func (p *publisher) write(outDir string) error {
	parent := filepath.Dir(filepath.Clean(outDir))
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create the output directory: %w", err)
	}
	tmp, err := os.MkdirTemp(parent, ".publish-*")
	if err != nil {
		return fmt.Errorf("create the output directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	for _, name := range p.order {
		path := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
		if err := os.WriteFile(path, p.files[name], 0o600); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	// checkOut found outDir missing or empty. An empty one gives way to
	// the new directory.
	if err := os.Remove(outDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("replace the empty output directory: %w", err)
	}
	if err := os.Rename(tmp, outDir); err != nil {
		return fmt.Errorf("move the replay into place: %w", err)
	}
	return nil
}

func mustJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		// The public types hold only plain values, so this cannot fail.
		panic(err)
	}
	return append(b, '\n')
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
