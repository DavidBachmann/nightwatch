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
	"github.com/DavidBachmann/nightwatch/internal/offline"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// PublicFormat names the layout of public-manifest.json and the files
// that it lists.
const PublicFormat = "nightwatch-public-2"

const publicNotice = "Public replay of a Nightwatch run, converted from a private capture. Review every file before you publish it."

const (
	// maxFrame bounds a file of the capture or of a public replay. The
	// capture saves no answer over 8 MiB.
	maxFrame = 8 << 20
	// maxCaptureBytes bounds what Publish reads of a capture in all, and
	// maxPublicBytes what RenderSite reads of a public replay. A site
	// holds at most 256 MiB.
	maxCaptureBytes = 512 << 20
	maxPublicBytes  = 256 << 20
	// maxPublicFiles bounds the files of a public replay.
	maxPublicFiles = 20_000
	// lookBack and lookAhead set the span of the public times around
	// Watchman's times in the frames. The bars of a window reach seven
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
// Times are Watchman's, except CapturedFrom and CapturedTo, which are the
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

// Change is a new case state or page state, at Watchman's time of the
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
// start, case, state or end. At is Watchman's time of the frame before it.
type IndexView struct {
	Seq    int       `json:"seq"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	File   string    `json:"file"`
}

// PublicManifest lists every file of a public replay with its hash.
// Skipped counts the saved answers that were not 200, which the replay
// leaves out.
type PublicManifest struct {
	Format  string       `json:"format"`
	Notice  string       `json:"notice"`
	CaseID  string       `json:"case_id"`
	Skipped int          `json:"skipped"`
	Files   []PublicFile `json:"files"`
}

// PublicFile is one file of a public replay.
type PublicFile struct {
	File   string `json:"file"`
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

// PublishOptions change what Publish accepts.
type PublishOptions struct {
	// AllowIncomplete publishes a capture that did not end with the case
	// in a final state. The replay then says that it is incomplete, and
	// never that the investigation finished.
	AllowIncomplete bool
}

// ErrIncomplete marks a capture that did not end with the case in a
// final state.
var ErrIncomplete = errors.New("the capture is incomplete")

var viewReasons = []string{capture.PageStart, capture.PageCase, capture.PageState, capture.PageEnd}

// Publish converts the capture in captureDir and writes the public replay
// to outDir, which must be new or empty. It converts every frame and case
// view first, and writes nothing when one of them fails: the error names
// the file and the field. outDir then holds only the files that the
// converters produced, the index and public-manifest.json. routes lists
// the operations that the frames may name.
//
// Every frame must show the capture's case, or no case. A frame of the
// live view that shows an earlier case, before the capture's case
// appeared, keeps its window and its feed and loses that case. A live
// view that shows another case after the capture's case appeared refuses
// the whole run. Unless o allows it, the capture must have stopped at a
// final state of the case, which its last case frame and its last case
// view show. Before it writes, Publish runs the renderer's check on the
// replay.
func Publish(captureDir, outDir string, names Names, routes Routes, o PublishOptions) (PublicManifest, Index, error) {
	if err := names.Check(); err != nil {
		return PublicManifest{}, Index{}, err
	}
	m, err := capture.ReadManifest(captureDir)
	if err != nil {
		return PublicManifest{}, Index{}, err
	}
	if m.CaseID == "" {
		return PublicManifest{}, Index{}, errors.New("the capture follows no case, so there is nothing to replay")
	}
	if err := checkOut(outDir); err != nil {
		return PublicManifest{}, Index{}, err
	}
	dir, err := offline.Open(captureDir, maxCaptureBytes)
	if err != nil {
		return PublicManifest{}, Index{}, fmt.Errorf("read the capture: %w", err)
	}
	defer dir.Close()
	p := publisher{dir: dir, m: m, names: names, routes: routes, opts: o, refs: newRefs(), files: map[string][]byte{}}
	if err := p.convert(); err != nil {
		return PublicManifest{}, Index{}, err
	}
	pm := p.finish()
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

// item is one saved answer with a 200 status, read into its Watchman view.
type item struct {
	name   string
	reason string
	live   *watchman.LiveView
	frame  *watchman.CaseLive
	view   *watchman.CaseView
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
	var entries []publicEntry
	var lastFrame *CaseLive
	var lastView *Case
	// rules are the fixed rule's checks of the latest case view, which the
	// case frames after it show as Watchman's frames do.
	var rules *RuleComparison
	for i, it := range items {
		e := publicEntry{seq: i + 1, reason: it.reason}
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
			rules, lastView, e.view = pub.RuleComparison, &pub, &pub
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
			lastFrame, e.frame = &pub, &pub
		}
		entries = append(entries, e)
	}
	p.index = buildIndex(p.m.CaseID, p.names, entries)
	p.index.CapturedFrom, p.index.CapturedTo = p.capturedFrom, p.capturedTo
	if len(p.index.Frames) == 0 {
		return errors.New("the capture holds no frame with a 200 answer")
	}
	if lastView == nil {
		return fmt.Errorf("the capture holds no case view of %s with a 200 answer, so the replay has no case to show", p.m.CaseID)
	}
	if err := p.complete(lastFrame, lastView); err != nil {
		return err
	}
	for _, e := range entries {
		switch {
		case e.view != nil:
			p.add(viewFile(e.seq), e.view)
		case e.live != nil:
			p.add(liveFile(e.seq), e.live)
		default:
			p.add(caseFile(e.seq), e.frame)
		}
	}
	p.add("index.json", p.index)
	return nil
}

// decode reads each saved answer with a 200 status into its Watchman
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
	for _, e := range entries {
		s := e.saved
		it := item{name: fmt.Sprintf("file %d (%s)", s.Seq, s.File), reason: e.reason}
		if s.Status != http.StatusOK {
			p.skipped++
			continue
		}
		body, err := p.read(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", it.name, err)
		}
		switch {
		case e.view && s.Path == viewPath:
			it.view = &watchman.CaseView{}
			if err := offline.Decode(body, it.view); err != nil {
				return nil, fmt.Errorf("%s: not a case view: %w", it.name, err)
			}
		case !e.view && s.Path == livePath:
			it.live = &watchman.LiveView{}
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
			}
		case !e.view && s.Path == casePath:
			it.frame = &watchman.CaseLive{}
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
		var inv *watchman.Investigation
		switch {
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
// the stop reason, the last case frame and the last case view. Without
// AllowIncomplete, an incomplete capture refuses the run. With it, the
// index marks the run incomplete.
func (p *publisher) complete(last *CaseLive, view *Case) error {
	var why string
	switch {
	case p.m.StopReason != capture.StopFinal:
		why = fmt.Sprintf("the capture stopped before the case reached a final state (stop reason %q)", p.m.StopReason)
	case last == nil || !capture.Final(last.State, last.Page.State):
		why = "the last case frame does not show the case in a final state"
	case !finalView(*view):
		why = "the last case view does not show the case in a final state"
	default:
		return nil
	}
	if !p.opts.AllowIncomplete {
		return fmt.Errorf("%w: %s", ErrIncomplete, why)
	}
	p.index.Incomplete = true
	return nil
}

// finalView reports a case view whose case has a final state.
func finalView(v Case) bool {
	return v.State == "reported" || v.State == "needs_human" || v.State == "resolved"
}

// withRules sets the fixed rule's checks of the latest case view on a case
// frame, as Watchman's case page shows them.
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

// setScope sets the span of the public times from Watchman's times of the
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
		return errors.New("no frame of the capture holds Watchman's time")
	}
	p.capturedFrom, p.capturedTo = capturedFrom.UTC(), capturedTo.UTC()
	p.scope = Scope{Names: p.names, Routes: p.routes, refs: p.refs}
	p.scope.From, p.scope.To = span(from, to, p.capturedFrom, p.capturedTo)
	return nil
}

// span returns the span of the public times: Watchman's times of the
// frames and the capture's own times, with lookBack before and lookAhead
// after. The evidence service stamps the evidence calls with its own
// clock, which may differ from Watchman's, and the capture's clock stands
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
// the files of a public replay.
func (p *publisher) readOwn(name string, limit int64) ([]byte, error) {
	b, ok := p.files[name]
	switch {
	case !ok:
		return nil, fmt.Errorf("file %s does not exist", name)
	case int64(len(b)) > limit:
		return nil, fmt.Errorf("file %s holds %d bytes, more than %d", name, len(b), limit)
	}
	return b, nil
}

// add marshals v as the public file name.
func (p *publisher) add(name string, v any) {
	p.order = append(p.order, name)
	p.files[name] = mustJSON(v)
}

// finish adds public-manifest.json, which lists every other file with
// its hash.
func (p *publisher) finish() PublicManifest {
	pm := PublicManifest{Format: PublicFormat, Notice: publicNotice, CaseID: p.m.CaseID, Skipped: p.skipped, Files: []PublicFile{}}
	for _, name := range p.order {
		sum := sha256.Sum256(p.files[name])
		pm.Files = append(pm.Files, PublicFile{File: name, Bytes: len(p.files[name]), SHA256: hex.EncodeToString(sum[:])})
	}
	p.add(publicManifestName, pm)
	return pm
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
