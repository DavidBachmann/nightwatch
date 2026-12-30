package replay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/offline"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/site"
)

// TimelineFormat names the layout of the player's timeline.json.
const TimelineFormat = "nightwatch-replay-1"

// A quiet wait is a span of the run in which no public frame changes the
// story. The player plays a wait longer than quietAfter in quietPlay. A
// wait that ends in an operator's action plays in decisionPlay, so the
// visitor sees that the case waits for a person. The approval that the
// visitor decides on is the exception: the player waits for the visitor,
// and then plays the span up to the approval in approvalPlay at most.
const (
	quietAfter   = 8 * time.Second
	quietPlay    = 3 * time.Second
	decisionPlay = 8 * time.Second
	approvalPlay = time.Second
)

// sitePages are the sidebar pages that a site publishes, besides About.
var sitePages = []string{"overview", "live", "cases"}

// SiteOptions are what a site shows besides the public replay: the About
// content as JSON of typed blocks, the links of the banner, and the
// operations that a page may name.
type SiteOptions struct {
	About  []byte
	Links  []detector.DemoLink
	Routes Routes
}

// Timeline is the player's map of a run, /replay/timeline.json. Times are
// the detector's. Segments cover the run from StartedAt to EndedAt in order,
// each with the milliseconds that the player spends on it. OpenedAt is the
// time of the first frame that shows the case; before it, the case page
// says that the case has not opened yet. Live, Case and Views list the
// public frames and the case page snapshots by the time from which each
// one stands. Overview and CaseList list the snapshots of the overview and
// of the case list in the same way. Incomplete marks a run whose capture
// ended before it showed one agreed final state of the case. Decision is
// set when a frame showed the case's containment proposed and an operator
// then approved it.
type Timeline struct {
	Format     string    `json:"format"`
	CaseID     string    `json:"case_id"`
	CasePath   string    `json:"case_path"`
	StartedAt  string    `json:"started_at"`
	EndedAt    string    `json:"ended_at"`
	OpenedAt   string    `json:"opened_at"`
	PlayMS     int64     `json:"play_ms"`
	Shortened  bool      `json:"shortened"`
	Incomplete bool      `json:"incomplete"`
	Decision   *Decision `json:"decision,omitempty"`
	Segments   []Segment `json:"segments"`
	Live       []Cue     `json:"live"`
	Case       []Cue     `json:"case"`
	Views      []Cue     `json:"views"`
	Overview   []Cue     `json:"overview"`
	CaseList   []Cue     `json:"case_list"`
}

// Decision is the operator's approval of the containment, which the
// player hands to the visitor. The player stops at At, the last story
// moment before ApprovedAt, PlayMS milliseconds into the play, and goes on
// when the visitor clicks Label or the wait runs out. Nothing is sent.
// Target names what the action changes, such as "Session 11" or
// "Account 7", and Href is the containment card on the case page.
type Decision struct {
	At         string `json:"at"`
	ApprovedAt string `json:"approved_at"`
	PlayMS     int64  `json:"play_ms"`
	Label      string `json:"label"`
	Target     string `json:"target"`
	Href       string `json:"href"`
}

// Segment is a span of the run and the milliseconds that the player spends on it.
type Segment struct {
	From   string `json:"from"`
	To     string `json:"to"`
	PlayMS int64  `json:"play_ms"`
}

// Cue is one file of the site that stands from At on.
type Cue struct {
	At   string `json:"at"`
	Path string `json:"path"`
}

// publicManifestName is the manifest of a public replay.
const publicManifestName = "public-manifest.json"

// public is a public replay, read back and checked. run lists its frames
// and case views in order, once verify has checked them.
type public struct {
	pm    PublicManifest
	idx   Index
	names Names
	live  map[string]Live
	cases map[string]CaseLive
	views map[string]Case
	run   []publicEntry
}

// RenderSite reads the public replay in publicDir and writes a static site
// of it to siteDir, which must be new or empty, with its site.json. It
// reads only the files that public-manifest.json lists, as regular files
// inside publicDir within fixed bounds, checks each against its hash, and
// decodes each strictly into its public type. Each file must be in the
// canonical form that Publish writes. Then it checks every frame and case
// view as the converters do, the index against the frames, and that every
// frame shows the replay's case. The pages come from the detector's templates,
// filled with values from the public types alone. Every page and frame of
// the site, and the visible text of the About content, names only
// allowlisted operations. A site over its budget stops before it is
// written.
func RenderSite(publicDir, siteDir string, o SiteOptions) (site.Manifest, error) {
	if err := checkOut(siteDir); err != nil {
		return site.Manifest{}, err
	}
	dir, err := offline.Open(publicDir, limits.publicBytes)
	if err != nil {
		return site.Manifest{}, fmt.Errorf("read the public replay: %w", err)
	}
	defer dir.Close()
	p, err := loadPublic(dir.Read, o.Routes)
	if err != nil {
		return site.Manifest{}, err
	}
	// The About page sets its inline markup in tags, which can split a
	// method from its path in the page's bytes, so its visible text gets
	// its own scan.
	about, err := detector.AboutText(o.About)
	if err != nil {
		return site.Manifest{}, err
	}
	if err := scanOperations("the About content", []byte(about), o.Routes); err != nil {
		return site.Manifest{}, err
	}
	files, entries, err := buildSite(p, o)
	if err != nil {
		return site.Manifest{}, err
	}
	if err := scanRoutes(files, o.Routes); err != nil {
		return site.Manifest{}, err
	}
	return writeSite(siteDir, files, entries)
}

// loadPublic reads the files that public-manifest.json lists through read,
// checks each against its hash, reads it strictly into its public type,
// and verifies the whole replay against routes.
func loadPublic(read func(name string, limit int64) ([]byte, error), routes Routes) (public, error) {
	var pm PublicManifest
	raw, err := read(publicManifestName, maxFrame)
	if err != nil {
		return public{}, err
	}
	if err := offline.Decode(raw, &pm); err != nil || pm.Format != PublicFormat {
		return public{}, errors.New("public-manifest.json is not the manifest of a public replay of this version")
	}
	switch {
	case !bytes.Equal(raw, mustJSON(pm)):
		return public{}, errors.New("public-manifest.json is not in the canonical form that publish writes")
	case pm.Notice != publicNotice:
		return public{}, errors.New("public-manifest.json does not hold the notice of a public replay")
	case len(pm.Files) > maxPublicFiles:
		return public{}, fmt.Errorf("public-manifest.json lists more than %d files", maxPublicFiles)
	case pm.Skipped < 0 || pm.Skipped > maxCount:
		return public{}, errors.New("public-manifest.json holds a count of skipped answers that is not a count")
	}
	p := public{pm: pm, live: map[string]Live{}, cases: map[string]CaseLive{}, views: map[string]Case{}}
	listed := map[string]bool{}
	for _, f := range pm.Files {
		if !publicName.MatchString(f.File) {
			return public{}, errors.New("public-manifest.json lists a file that is not a file of a public replay")
		}
		if listed[f.File] {
			return public{}, fmt.Errorf("public-manifest.json lists %s twice", f.File)
		}
		listed[f.File] = true
		b, err := read(f.File, maxFrame)
		if err != nil {
			return public{}, err
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != f.SHA256 || len(b) != f.Bytes {
			return public{}, fmt.Errorf("%s does not match its hash in public-manifest.json", f.File)
		}
		if err := scanOperations(f.File, b, routes); err != nil {
			return public{}, err
		}
		var into any
		switch {
		case f.File == "index.json":
			into = &p.idx
		case strings.HasPrefix(f.File, "live/"):
			into = new(Live)
		case strings.HasPrefix(f.File, "case/"):
			into = new(CaseLive)
		default:
			into = new(Case)
		}
		if err := offline.Decode(b, into); err != nil {
			return public{}, fmt.Errorf("%s does not read into its public type: %w", f.File, err)
		}
		// The checks below compare the canonical JSON of the public types.
		// A file must be in that form too, so the checked bytes are the
		// bytes of the file.
		if !bytes.Equal(b, mustJSON(into)) {
			return public{}, fmt.Errorf("%s is not in the canonical form that publish writes", f.File)
		}
		switch v := into.(type) {
		case *Live:
			p.live[f.File] = *v
		case *CaseLive:
			p.cases[f.File] = *v
		case *Case:
			p.views[f.File] = *v
		}
	}
	if !listed["index.json"] {
		return public{}, errors.New("public-manifest.json lists no index.json")
	}
	if err := p.verify(routes); err != nil {
		return public{}, err
	}
	return p, nil
}

var publicName = regexp.MustCompile(`^(index\.json|(live|case|views)/[0-9]{6}\.json)$`)

// stamp writes a time for the player, in milliseconds, which every browser
// parses.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// siteFile is one file of a site before it is written.
type siteFile struct {
	path, file, kind string
	immutable        bool
	data             []byte
}

// frameKey is a frame without its update time, so two frames that show
// the same thing have the same key.
func frameKey(v any) string {
	switch f := v.(type) {
	case Live:
		f.UpdatedAt, f.UpdatedText = time.Time{}, ""
		v = f
	case CaseLive:
		f.UpdatedAt = time.Time{}
		v = f
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// storyKey is the part of a live frame that tells the case's story. The
// window's counts and the containment's count of other sessions and keys
// change with ordinary traffic and do not count. Neither does the time
// when the detector last read the evidence, which no page shows.
func storyKey(l Live) string {
	var c *LiveCase
	if l.Case != nil {
		lc := *l.Case
		lc.Investigator.EvidenceAt = nil
		lc.Containment = storyContainment(lc.Containment)
		c = &lc
	}
	b, _ := json.Marshal(struct {
		Case *LiveCase
		Feed *Feed
	}{c, l.FeedState})
	return string(b)
}

// caseStoryKey is the part of a case frame that tells the case's story:
// all of it but its update time and the containment's count of other
// sessions and keys.
func caseStoryKey(c CaseLive) string {
	c.UpdatedAt = time.Time{}
	c.Containment = storyContainment(c.Containment)
	b, _ := json.Marshal(c)
	return string(b)
}

// storyContainment is a copy of c without the count of other sessions and
// keys that succeeded, which grows with ordinary traffic. It also leaves
// out the words of the effect, the status and the steps. Publish writes
// them from the fields that stay and from that count.
func storyContainment(c *Containment) *Containment {
	if c == nil {
		return nil
	}
	s := *c
	s.Effect.OthersOK, s.Effect.Text, s.StatusText = 0, "", ""
	s.Steps = slices.Clone(c.Steps)
	for i := range s.Steps {
		s.Steps[i].Label, s.Steps[i].Text = "", ""
	}
	return &s
}

// operatorActs are the times of the operator's actions that a frame or a
// case view shows: an acknowledgement, a resolution and an approved
// containment.
func operatorActs(ack, res *OperatorStep, c *Containment) []time.Time {
	var out []time.Time
	for _, s := range []*OperatorStep{ack, res} {
		if s != nil {
			out = append(out, s.At)
		}
	}
	if c != nil && c.ApprovedAt != nil {
		out = append(out, *c.ApprovedAt)
	}
	return out
}

// siteFiles collects the files of a site within its budget.
type siteFiles struct {
	files map[string]*siteFile
	left  int64
}

// add keeps f, or refuses it when the site would grow past its budget or
// the file past the size that a site may serve.
func (s *siteFiles) add(f *siteFile) error {
	if int64(len(f.data)) > site.MaxFileBytes {
		return fmt.Errorf("%s would hold %d bytes, more than the %d that a site file may hold", f.path, len(f.data), site.MaxFileBytes)
	}
	if s.left -= int64(len(f.data)); s.left < 0 {
		return fmt.Errorf("the site would hold more than %d bytes, so render writes nothing", limits.siteBytes)
	}
	s.files[f.path] = f
	return nil
}

func buildSite(p public, o SiteOptions) (map[string]*siteFile, []site.Entry, error) {
	idx := p.idx
	if len(idx.Views) == 0 {
		return nil, nil, errors.New("the public replay holds no case view")
	}
	sf := siteFiles{files: map[string]*siteFile{}, left: limits.siteBytes}
	add := sf.add

	var moments []moment
	var liveCues, caseCues, viewCues []Cue
	var events, acts []time.Time
	var lastLive *Live
	var lastCase *CaseLive
	// opened is the time of the first frame that shows the case. Before
	// it, the player shows the case page as not opened yet. proposed is
	// the time of the first frame that shows a proposed containment.
	var opened, proposed time.Time
	propose := func(c *Containment, at time.Time) {
		if proposed.IsZero() && c != nil && c.State == "proposed" {
			proposed = at
		}
	}
	liveKey, caseKey, story, caseStory := "", "", "", ""
	for _, f := range idx.Frames {
		switch f.Surface {
		case SurfaceLive:
			l, ok := p.live[f.File]
			if !ok {
				return nil, nil, fmt.Errorf("index.json names %s, which public-manifest.json does not list", f.File)
			}
			lastLive = &l
			if l.Case != nil && opened.IsZero() {
				opened = f.At
			}
			if k := frameKey(l); k != liveKey {
				liveKey = k
				name := fmt.Sprintf("replay/frames/live-%06d.json", f.Seq)
				if err := add(&siteFile{path: "/" + name, file: name, kind: "json", data: mustJSON(siteLiveOf(l, idx.CaseID))}); err != nil {
					return nil, nil, err
				}
				liveCues = append(liveCues, Cue{At: stamp(f.At), Path: "/" + name})
				moments = append(moments, moment{At: f.At, Live: &l})
			}
			if k := storyKey(l); k != story {
				story = k
				events = append(events, f.At)
			}
			if l.Case != nil {
				acts = append(acts, operatorActs(nil, nil, l.Case.Containment)...)
				propose(l.Case.Containment, f.At)
			}
		case SurfaceCase:
			c, ok := p.cases[f.File]
			if !ok {
				return nil, nil, fmt.Errorf("index.json names %s, which public-manifest.json does not list", f.File)
			}
			lastCase = &c
			if opened.IsZero() {
				opened = f.At
			}
			if k := frameKey(c); k != caseKey {
				caseKey = k
				name := fmt.Sprintf("replay/frames/case-%06d.json", f.Seq)
				if err := add(&siteFile{path: "/" + name, file: name, kind: "json", data: mustJSON(siteCaseOf(c))}); err != nil {
					return nil, nil, err
				}
				caseCues = append(caseCues, Cue{At: stamp(f.At), Path: "/" + name})
				moments = append(moments, moment{At: f.At, Case: &c})
			}
			if k := caseStoryKey(c); k != caseStory {
				caseStory = k
				events = append(events, f.At)
			}
			acts = append(acts, operatorActs(c.Acknowledged, c.Resolved, c.Containment)...)
			propose(c.Containment, f.At)
		default:
			return nil, nil, errors.New("index.json names a surface that the replay does not know")
		}
	}
	if lastLive == nil {
		return nil, nil, errors.New("the public replay holds no frame of the live view")
	}
	if opened.IsZero() {
		opened = idx.StartedAt
	}

	caseID := idx.CaseID
	final, ok := p.views[idx.Views[len(idx.Views)-1].File]
	if !ok {
		return nil, nil, errors.New("index.json names a case view that public-manifest.json does not list")
	}
	// The run counts as finished only when its end shows one agreed final
	// state, and verify has checked that the index agrees.
	state, why := endState(p.run)
	finished := !idx.Incomplete && why == ""
	ending := ""
	if finished {
		ending = outcome(state, lastCase)
	}
	activity, err := activityOf(moments, p.names, caseID, final.Title, idx.StartedAt, idx.EndedAt, ending, final.Deliveries)
	if err != nil {
		return nil, nil, err
	}
	// saved is the span from detection to the checked findings, which a
	// case page shows from the moment of the check on.
	span, checked, measured := detectionToCheck(moments)
	saved := func(at time.Time) string {
		if !measured || checked.After(at) {
			return ""
		}
		return elapsed(span)
	}
	for _, e := range activity {
		events = append(events, e.At)
	}

	assets := map[string]string{}
	for name, data := range detector.DemoAssets() {
		ext := path.Ext(name)
		sum := sha256.Sum256(data)
		file := "assets/" + strings.TrimSuffix(name, ext) + "." + hex.EncodeToString(sum[:])[:12] + ext
		assets[name] = "/" + file
		if err := add(&siteFile{path: "/" + file, file: file, kind: strings.TrimPrefix(ext, "."), immutable: true, data: data}); err != nil {
			return nil, nil, err
		}
	}
	banner, err := detector.AboutBanner(o.About)
	if err != nil {
		return nil, nil, err
	}
	ds := detector.DemoSite{App: p.names.App, CaseID: caseID, Captured: idx.StartedAt, Now: idx.EndedAt, Banner: banner, Links: o.Links,
		Activity: activity, Pages: sitePages, Assets: assets, Incomplete: !finished}

	render := func(name string, fn func(*bytes.Buffer) error) error {
		var b bytes.Buffer
		if err := fn(&b); err != nil {
			return fmt.Errorf("render %s: %w", name, err)
		}
		pagePath := "/" + strings.TrimSuffix(name, ".html")
		if name == "index.html" {
			pagePath = "/"
		}
		return add(&siteFile{path: pagePath, file: name, kind: "html", data: b.Bytes()})
	}
	// frameAt returns the latest case frame at t, or the first one.
	frameAt := func(t time.Time) *CaseLive {
		var out *CaseLive
		for _, f := range idx.Frames {
			if f.Surface != SurfaceCase {
				continue
			}
			c := p.cases[f.File]
			if out == nil || !f.At.After(t) {
				out = &c
			}
			if f.At.After(t) {
				break
			}
		}
		return out
	}
	for _, v := range idx.Views {
		view, ok := p.views[v.File]
		if !ok {
			return nil, nil, fmt.Errorf("index.json names %s, which public-manifest.json does not list", v.File)
		}
		dc, err := demoCase(view, frameAt(v.At), p.names, v.At)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", v.File, err)
		}
		dc.Updated, dc.Saved = v.At, saved(v.At)
		name := fmt.Sprintf("replay/case/%06d.html", v.Seq)
		if err := render(name, func(b *bytes.Buffer) error { return detector.RenderDemoCase(b, ds, dc) }); err != nil {
			return nil, nil, err
		}
		viewCues = append(viewCues, Cue{At: stamp(v.At), Path: "/" + strings.TrimSuffix(name, ".html")})
		events = append(events, v.At)
		acts = append(acts, operatorActs(view.Acknowledged, view.Resolved, view.Containment)...)
	}
	// The overview and the case list at each moment when what they show
	// changes. The last moment is the end of the run, which the pages at
	// their own paths show.
	var overviewCues, listCues []Cue
	var endOverview detector.DemoOverview
	var endRows []detector.IncidentSummary
	overviewKey, listKey := "", ""
	for _, s := range p.standings(opened) {
		ov, rows := s.pages(caseID, p.names)
		endOverview, endRows = ov, rows
		if k := pageKey(ov); k != overviewKey {
			overviewKey = k
			name := fmt.Sprintf("replay/overview/%06d.html", s.seq)
			if err := render(name, func(b *bytes.Buffer) error { return detector.RenderDemoOverview(b, ds, ov) }); err != nil {
				return nil, nil, err
			}
			overviewCues = append(overviewCues, Cue{At: stamp(s.at), Path: "/" + strings.TrimSuffix(name, ".html")})
		}
		if k := pageKey(rows); k != listKey {
			listKey = k
			name := fmt.Sprintf("replay/cases/%06d.html", s.seq)
			if err := render(name, func(b *bytes.Buffer) error { return detector.RenderDemoCases(b, ds, rows) }); err != nil {
				return nil, nil, err
			}
			listCues = append(listCues, Cue{At: stamp(s.at), Path: "/" + strings.TrimSuffix(name, ".html")})
		}
	}
	fc, err := demoCase(final, lastCase, p.names, idx.EndedAt)
	if err != nil {
		return nil, nil, err
	}
	fc.Updated, fc.Saved = idx.EndedAt, saved(idx.EndedAt)
	steps := []struct {
		name string
		fn   func(*bytes.Buffer) error
	}{
		{"index.html", func(b *bytes.Buffer) error { return detector.RenderDemoOverview(b, ds, endOverview) }},
		{"live.html", func(b *bytes.Buffer) error { return detector.RenderDemoLive(b, ds) }},
		{"cases.html", func(b *bytes.Buffer) error { return detector.RenderDemoCases(b, ds, endRows) }},
		{"about.html", func(b *bytes.Buffer) error { return detector.RenderDemoAbout(b, ds, o.About) }},
		{"cases/" + caseID + ".html", func(b *bytes.Buffer) error { return detector.RenderDemoCase(b, ds, fc) }},
	}
	for _, s := range steps {
		if err := render(s.name, s.fn); err != nil {
			return nil, nil, err
		}
	}
	// The last frames also stand at the paths that the page scripts ask
	// for, so the pages show the end of the run without the player.
	if err := add(&siteFile{path: "/live.json", file: "live.json", kind: "json", data: mustJSON(siteLiveOf(*lastLive, caseID))}); err != nil {
		return nil, nil, err
	}
	if lastCase != nil {
		name := "cases/" + caseID + "/live.json"
		if err := add(&siteFile{path: "/" + name, file: name, kind: "json", data: mustJSON(siteCaseOf(*lastCase))}); err != nil {
			return nil, nil, err
		}
	}

	tl := Timeline{Format: TimelineFormat, CaseID: caseID, CasePath: "/cases/" + caseID, StartedAt: stamp(idx.StartedAt),
		EndedAt: stamp(idx.EndedAt), OpenedAt: stamp(opened), Incomplete: !finished, Live: liveCues, Case: caseCues, Views: viewCues,
		Overview: overviewCues, CaseList: listCues}
	if tl.Case == nil {
		tl.Case = []Cue{}
	}
	// The case page shows the containment of the last case frame, or of
	// the final case view without one.
	contained := final.Containment
	if lastCase != nil && lastCase.Containment != nil {
		contained = lastCase.Containment
	}
	at, approvedAt, decided := decisionOf(contained, proposed, events)
	var approval interval
	if decided {
		approval = interval{at, approvedAt}
	}
	tl.Segments, tl.PlayMS, tl.Shortened = segments(events, acts, idx.StartedAt, idx.EndedAt, approval)
	if decided {
		tl.Decision = &Decision{At: stamp(at), ApprovedAt: stamp(approvedAt), PlayMS: playAt(tl.Segments, at),
			Label: approveText(contained.Action), Target: decisionTarget(contained, p.names.Vendor),
			Href: "/cases/" + caseID + "#containment"}
	}
	if err := add(&siteFile{path: "/replay/timeline.json", file: "replay/timeline.json", kind: "json", data: mustJSON(tl)}); err != nil {
		return nil, nil, err
	}

	var entries []site.Entry
	for _, f := range sf.files {
		entries = append(entries, site.Entry{Path: f.path, File: f.file, Type: f.kind, Immutable: f.immutable})
	}
	slices.SortFunc(entries, func(a, b site.Entry) int { return strings.Compare(a.Path, b.Path) })
	return sf.files, entries, nil
}

// decisionOf finds the moment at which the replay hands the operator's
// approval of the containment c to the visitor: the last story moment
// before the approval, at or after proposed, the first frame that showed
// the containment proposed. So the proposal and the report are on screen.
// It reports false when no operator approved c, or when no frame showed
// the proposal before the approval.
func decisionOf(c *Containment, proposed time.Time, events []time.Time) (at, approvedAt time.Time, ok bool) {
	if !approved(c) || c.ApprovedAt == nil || proposed.IsZero() || !proposed.Before(*c.ApprovedAt) {
		return time.Time{}, time.Time{}, false
	}
	at = proposed
	for _, t := range events {
		if t.After(at) && t.Before(*c.ApprovedAt) {
			at = t
		}
	}
	return at, *c.ApprovedAt, true
}

// decisionTarget names what the action c changes, in the words of the
// Activity: the session or the account by its replay-local name, or the
// vendor's key.
func decisionTarget(c *Containment, vendor string) string {
	a := activity{vendor: vendor}
	return a.containTarget(c)
}

// interval is a part of the run. The zero interval holds nothing.
type interval struct{ from, to time.Time }

// playAt returns the milliseconds of play before the segment that starts
// at t.
func playAt(segs []Segment, t time.Time) int64 {
	var out int64
	for _, s := range segs {
		// Stamps share one layout in UTC, so their text order is their
		// time order.
		if s.From >= stamp(t) {
			break
		}
		out += s.PlayMS
	}
	return out
}

// segments splits the run at the times when the story changes and at the
// operator's actions, acts. The spans within approval play in approvalPlay
// together, or in their own time when they are shorter. Every other span
// longer than quietAfter plays in quietPlay, or in decisionPlay when an
// action ends it; the rest plays in its own time.
func segments(events, acts []time.Time, start, end time.Time, approval interval) ([]Segment, int64, bool) {
	cuts := []time.Time{start, end}
	for _, t := range slices.Concat(events, acts) {
		if t.After(start) && t.Before(end) {
			cuts = append(cuts, t)
		}
	}
	slices.SortFunc(cuts, func(a, b time.Time) int { return a.Compare(b) })
	cuts = slices.CompactFunc(cuts, func(a, b time.Time) bool { return a.Equal(b) })
	out := []Segment{}
	var total int64
	shortened := false
	whole := approval.to.Sub(approval.from)
	for i := 1; i < len(cuts); i++ {
		d := cuts[i].Sub(cuts[i-1])
		play := d
		switch {
		case !approval.from.IsZero() && !cuts[i-1].Before(approval.from) && !cuts[i].After(approval.to):
			if whole > approvalPlay {
				play = time.Duration(d.Milliseconds()*approvalPlay.Milliseconds()/whole.Milliseconds()) * time.Millisecond
				shortened = true
			}
		case d > quietAfter:
			play, shortened = quietPlay, true
			if slices.ContainsFunc(acts, cuts[i].Equal) {
				play = min(d, decisionPlay)
			}
		}
		out = append(out, Segment{From: stamp(cuts[i-1]), To: stamp(cuts[i]), PlayMS: play.Milliseconds()})
		total += play.Milliseconds()
	}
	return out, total, shortened
}

// into copies a public value into the detector type with the same JSON
// names. A detector field without a public counterpart stays zero.
func into(dst, src any) error {
	b, err := json.Marshal(src)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

// demoCase builds a case page from a public case view and the case frame
// of the same moment, which may be nil. at is the time from which the page
// stands.
func demoCase(v Case, f *CaseLive, names Names, at time.Time) (detector.DemoCase, error) {
	cv := detector.CaseView{CaseID: v.CaseID, Title: v.Title, State: v.State, StatusLabel: v.StatusLabel, Severity: v.Severity,
		Signal: v.Signal, FirstSeen: v.FirstSeen, LastSeen: v.LastSeen, OpenedAt: v.OpenedAt, Assessment: v.Assessment,
		Confidence: v.Confidence, Verification: v.Verification, JobSourceMissing: v.JobSourceMissing, EvidenceError: v.EvidenceError,
		Techniques: []detect.Technique{}, Evidence: []detector.EvidenceView{}}
	for _, t := range v.Techniques {
		cv.Techniques = append(cv.Techniques, detect.Technique{ID: t.ID, Name: t.Name})
	}
	step := func(s *OperatorStep) *detector.OperatorAction {
		if s == nil {
			return nil
		}
		return &detector.OperatorAction{By: s.By, At: s.At, Reason: s.Reason}
	}
	cv.Acknowledged, cv.Resolved = step(v.Acknowledged), step(v.Resolved)
	if r := v.Report; r != nil {
		rep := &report.Report{Assessment: report.Assessment(r.Assessment), Source: report.Source(r.Source),
			RecommendedAction: report.Action{Type: report.ActionType(r.RecommendedAction)}}
		if a := r.Attribution; a != nil {
			rep.Attribution = report.Attribution{MatchedRequests: a.MatchedRequests, UnmatchedRequests: a.UnmatchedRequests,
				Coverage: report.Coverage(a.Coverage)}
		}
		for _, h := range r.Hypotheses {
			rep.Hypotheses = append(rep.Hypotheses, report.Hypothesis{Status: report.HypothesisStatus(h.Status), Evidence: h.Evidence})
		}
		cv.Report = rep
	}
	if t := v.Triage; t != nil {
		cv.Triage = &report.Triage{Decision: report.Decision(t.Decision), Evidence: t.Evidence}
	}
	for _, e := range v.Evidence {
		cv.Evidence = append(cv.Evidence, detector.EvidenceView{EvidenceID: e.EvidenceID, Kind: e.Kind, Tool: e.Tool, Label: e.Label,
			Status: e.Status, Coverage: e.Coverage, Truncated: e.Truncated, CollectedAt: e.CollectedAt})
	}
	if h := v.PageHold; h != nil {
		cv.PageHold = &detector.PageHoldView{UpdateNo: h.UpdateNo, State: h.State, Outcome: h.Outcome, Deadline: h.Deadline, Text: h.Text,
			DecidedAt: h.DecidedAt, Evidence: h.Evidence}
	}
	if rc := v.RuleComparison; rc != nil {
		check := func(r *RuleCheck) *detector.RuleCheck {
			if r == nil {
				return nil
			}
			return &detector.RuleCheck{Outcome: r.Outcome, Text: r.Text, EvidenceID: r.EvidenceID, Status: r.Status, Coverage: r.Coverage,
				Requests: r.Requests, WithReceipt: r.WithReceipt, Signed: r.Signed, CheckedAt: r.CheckedAt}
		}
		cv.RuleComparison = &detector.RuleComparison{AtDetection: check(rc.AtDetection), AtDecision: check(rc.AtDecision)}
	}
	if b := v.Baseline; b != nil {
		bv := &detector.BaselineCaseView{Kind: b.Kind, Operation: v.Operation, NoCredential: b.NoCredential, SignIn: b.SignIn,
			Period: b.Period, Members: b.Members, Counted: b.Counted, Windows: []detector.BaselineWindowView{}}
		if !b.SignIn && !b.NoCredential {
			bv.CredentialRef = names.Vendor
		}
		for _, w := range b.Windows {
			bv.Windows = append(bv.Windows, detector.BaselineWindowView{Start: w.Start, End: w.End, Kind: w.Kind, Partial: w.Partial,
				Counted: w.Counted, Members: w.Members, RecordedAt: w.RecordedAt})
		}
		cv.Baseline = bv
	}
	dc := detector.DemoCase{View: cv, Work: workOf(v)}
	containment := v.Containment
	if f != nil {
		dc.CountSource, dc.CountEvidenceID, dc.Page = f.CountSource, f.CountEvidenceID, f.Page.State
		for _, n := range f.Counts {
			dc.Counts = append(dc.Counts, detector.DemoCount{ID: n.ID, Value: n.Value, Label: n.Label, Tone: n.Tone})
		}
		for _, n := range f.Check.Notes {
			dc.CheckNotes = append(dc.CheckNotes, detector.DemoNote{Label: n.Label, Text: n.Text})
		}
		if f.Investigation != nil {
			dc.Investigation = &detector.Investigation{}
			if err := into(dc.Investigation, f.Investigation); err != nil {
				return dc, fmt.Errorf("investigation: %w", err)
			}
		}
		if f.Containment != nil {
			containment = f.Containment
		}
	}
	if containment != nil {
		dc.View.Containment = &detector.ContainmentView{}
		if err := into(dc.View.Containment, containment); err != nil {
			return dc, fmt.Errorf("containment: %w", err)
		}
	}
	// The page stands from at, a little before the view was saved, so an
	// answer after at still shows as sending.
	for _, d := range v.Deliveries {
		e := detector.DemoEmail{Time: "-", What: d.Label, To: d.Recipient, Status: d.StatusText}
		switch {
		case d.At != nil && d.At.After(at):
			e.Status = deliveryStatusText(Delivery{Status: string(cases.DeliveryPending)})
		case d.At != nil:
			e.Time = clock(*d.At) + " UTC"
		}
		dc.Emails = append(dc.Emails, e)
	}
	return dc, nil
}

// summaryOf is the case list's row of a public case view.
func summaryOf(v Case, names Names) detector.IncidentSummary {
	s := detector.IncidentSummary{CaseID: v.CaseID, Title: v.Title, State: v.State, StatusLabel: v.StatusLabel, Severity: v.Severity,
		Signal: v.Signal, Assessment: v.Assessment, FirstSeen: v.FirstSeen, OpenedAt: v.OpenedAt}
	if v.Acknowledged != nil {
		at := v.Acknowledged.At
		s.AcknowledgedAt = &at
	}
	if v.Resolved != nil {
		at := v.Resolved.At
		s.ResolvedAt = &at
	}
	if b := v.Baseline; b != nil {
		s.Baseline = &detector.BaselineSummary{Kind: b.Kind, Operation: v.Operation, NoCredential: b.NoCredential, SignIn: b.SignIn,
			Period: b.Period, Windows: len(b.Windows), Members: b.Members}
		if !b.SignIn && !b.NoCredential {
			s.Baseline.CredentialRef = names.Vendor
		}
	}
	return s
}

// overviewOf is the overview at one moment: the feed, the baseline and the
// followed key of the live frame, and the case, its page and its
// investigator answer. c is nil before the case opens, and the overview
// then shows what a detector without cases shows.
func overviewOf(l Live, c *caseNow, caseID string, names Names) detector.DemoOverview {
	o := detector.DemoOverview{Tone: "healthy", Icon: "check-circle", Label: "Healthy"}
	feed := detector.DemoCard{ID: "feed", Title: "Feed", Icon: "feed", Tone: "gap", Pill: "Not known", Value: "Not known"}
	if fs := l.FeedState; fs != nil {
		feed.Pill, feed.Value = feedPills[fs.State], fs.StateLabel
		feed.Lines = []string{fs.Text}
		if fs.Verified && fs.Gap == nil {
			feed.Tone = "healthy"
		}
	}
	base := detector.DemoCard{ID: "baseline", Title: "Baseline", Icon: "layers", Tone: "neutral", Pill: "Off", Value: "Not running"}
	if w := l.Window; w != nil && w.Baseline != nil {
		b := w.Baseline
		base.Lines = []string{b.Text}
		if b.State == "ready" {
			base.Tone, base.Pill, base.Value = "healthy", "Ready", fmt.Sprintf("%d of %d earlier windows ordinary", b.Ordinary, b.Priors)
		} else {
			base.Tone, base.Pill, base.Value = "gap", "Learning", fmt.Sprintf("%d of the %d ordinary earlier windows it needs", b.Ordinary,
				b.Needed)
		}
	}
	page, verification := "none", ""
	delivery := detector.DemoCard{ID: "delivery", Title: "Delivery", Icon: "send", Tone: "neutral", Pill: "None yet", Value: "No page sent yet",
		Lines: []string{"No page went out yet."}}
	if c != nil {
		page, verification = c.page, c.verification
		delivery.Lines = []string{"No page of " + caseID + " went out."}
	}
	switch page {
	case "accepted":
		delivery.Tone, delivery.Pill, delivery.Value = "healthy", "Delivered", "Page accepted"
		delivery.Lines = []string{"The notifier's provider accepted the page for " + caseID + "."}
	case "failed":
		delivery.Tone, delivery.Pill, delivery.Value = "unexplained", "Failed", "Page for "+caseID+" failed"
		delivery.Lines = []string{"No person got this page."}
	case "not_sent":
		delivery.Pill, delivery.Value = "Not sent", "No page needed"
		delivery.Lines = []string{"The detector's check found no reason to page for " + caseID + "."}
	case "held", "sending":
		delivery.Pill, delivery.Value = "Waiting", "First page waits to go out"
		delivery.Lines = []string{"The page for " + caseID + " is held or sending."}
	}
	inv := detector.DemoCard{ID: "investigator", Title: "Investigator", Icon: "search", Tone: "neutral", Pill: "None yet",
		Value: "No answer yet", Lines: []string{"The investigator answers when a case needs an investigation."}}
	switch verification {
	case "verified":
		inv.Tone, inv.Pill, inv.Value = "healthy", "Verified", "Last answer verified"
		inv.Lines = []string{"On " + caseID + ".", "The detector checked it against the evidence."}
	case "rejected":
		inv.Tone, inv.Pill, inv.Value = "gap", "Rejected", "Last answer rejected"
		inv.Lines = []string{"On " + caseID + ".", "The detector showed the deterministic report instead."}
	case "unverified":
		inv.Tone, inv.Pill, inv.Value = "gap", "Unchecked", "Last answer unchecked"
		inv.Lines = []string{"On " + caseID + ".", "The detector could not check it against the evidence."}
	}
	o.Cards = []detector.DemoCard{feed, base, delivery, inv}
	for _, c := range o.Cards {
		switch {
		case c.Tone == "unexplained":
			o.Tone, o.Icon, o.Label = "unexplained", "alert", "Needs a person"
		case c.Tone == "gap" && o.Tone == "healthy":
			o.Tone, o.Icon, o.Label = "gap", "gap", "Cannot fully see"
		}
	}
	o.Status = "Watching " + names.App + "."
	if fs := l.FeedState; fs != nil {
		o.Status = "Watching " + names.App + ". " + fs.StateLabel + "."
	}
	if c == nil || c.row.State == "resolved" {
		o.Status += " No open cases."
	} else {
		o.Cases = []detector.IncidentSummary{c.row}
		if c.row.State == "needs_human" {
			o.Status += " 1 open case needs a person."
			o.Tone, o.Icon, o.Label = "unexplained", "alert", "Needs a person"
		} else {
			o.Status += " 1 open case."
		}
	}
	if l.Configured && l.Window != nil {
		o.Followed = &detector.DemoFollowed{Name: l.Name, Operation: l.Operation, Window: &detector.LiveWindow{}}
		if err := into(o.Followed.Window, l.Window); err != nil {
			o.Followed = nil
		}
	}
	return o
}

// feedPills are the short pill labels of the feed states, as on the detector.
var feedPills = map[string]string{
	"coverage_impaired":             "Impaired",
	"missing_required_fields":       "Fields missing",
	"waiting_for_first_request":     "Waiting",
	"connected_activity_unverified": "Unverified",
	"receiving_requests":            "Receiving",
}

// operationText finds a "METHOD /path" in a page or a frame.
var operationText = regexp.MustCompile(`\b(GET|HEAD|POST|PUT|PATCH|DELETE) /[A-Za-z0-9/._~-]*`)

// scanRoutes refuses a site whose pages or frames name an operation that
// the route list does not hold. The structured checks keep every route
// out already: a converter names an operation only when the route list
// holds it, and the renderer checks each frame as the converters do. This
// scan of the final bytes is an extra safeguard against a template or a
// converter that adds a route by mistake. It finds only the plain form
// METHOD /path, so it cannot prove a site free of routes by itself.
func scanRoutes(files map[string]*siteFile, routes Routes) error {
	for _, f := range files {
		if f.kind != "html" && f.kind != "json" {
			continue
		}
		if err := scanOperations(f.path, f.data, routes); err != nil {
			return err
		}
	}
	return nil
}

// scanOperations refuses data that names an operation outside routes. The
// error never names the operation, because a route outside the list is
// private.
func scanOperations(name string, data []byte, routes Routes) error {
	for _, m := range operationText.FindAll(data, -1) {
		// A sentence may end right after a path.
		m = bytes.TrimRight(m, ".")
		if !routes.Allows(string(m)) {
			return fmt.Errorf("%s names an operation which the route list does not hold", name)
		}
	}
	return nil
}

// writeSite writes the files into a new directory beside siteDir, writes
// site.json, and renames the directory to siteDir, so siteDir never holds
// a part of a site.
func writeSite(siteDir string, files map[string]*siteFile, entries []site.Entry) (site.Manifest, error) {
	parent := filepath.Dir(filepath.Clean(siteDir))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return site.Manifest{}, fmt.Errorf("create the site directory: %w", err)
	}
	tmp, err := os.MkdirTemp(parent, ".site-*")
	if err != nil {
		return site.Manifest{}, fmt.Errorf("create the site directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	written := map[string]bool{}
	for _, f := range files {
		if written[f.file] {
			continue
		}
		written[f.file] = true
		p := filepath.Join(tmp, filepath.FromSlash(f.file))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return site.Manifest{}, fmt.Errorf("write %s: %w", f.file, err)
		}
		if err := os.WriteFile(p, f.data, 0o644); err != nil {
			return site.Manifest{}, fmt.Errorf("write %s: %w", f.file, err)
		}
	}
	m, err := site.WriteManifest(tmp, entries)
	if err != nil {
		return site.Manifest{}, err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return site.Manifest{}, err
	}
	if err := os.Remove(siteDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return site.Manifest{}, fmt.Errorf("replace the empty site directory: %w", err)
	}
	if err := os.Rename(tmp, siteDir); err != nil {
		return site.Manifest{}, fmt.Errorf("move the site into place: %w", err)
	}
	return m, nil
}
