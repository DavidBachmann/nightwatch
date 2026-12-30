package replay

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// PublicFormat names the layout of public-manifest.json and the files
// that it lists.
const PublicFormat = "nightwatch-public-1"

const publicNotice = "Public replay of a Nightwatch run, converted from a private capture. Review every file before you publish it."

const (
	// maxFrame bounds a file of the capture. The capture saves no answer
	// over 8 MiB.
	maxFrame = 8 << 20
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
// Times are Watchman's. Kind is the signal of the case, from its case
// view. Changes are the changes of the case state and the page state in
// the case frames.
type Index struct {
	CaseID    string       `json:"case_id"`
	Kind      string       `json:"kind"`
	App       string       `json:"app"`
	Vendor    string       `json:"vendor"`
	StartedAt time.Time    `json:"started_at"`
	EndedAt   time.Time    `json:"ended_at"`
	Changes   []Change     `json:"changes"`
	Frames    []IndexFrame `json:"frames"`
	Views     []IndexView  `json:"views"`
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

var viewReasons = []string{capture.PageStart, capture.PageCase, capture.PageState, capture.PageEnd}

// Publish converts the capture in captureDir and writes the public replay
// to outDir, which must be new or empty. It converts every frame and case
// view first, and writes nothing when one of them fails: the error names
// the file and the field. outDir then holds only the files that the
// converters produced, the index and public-manifest.json. routes lists
// the operations that the frames may name.
func Publish(captureDir, outDir string, names Names, routes Routes) (PublicManifest, Index, error) {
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
	p := publisher{dir: captureDir, m: m, names: names, routes: routes, files: map[string][]byte{}}
	if err := p.convert(); err != nil {
		return PublicManifest{}, Index{}, err
	}
	pm, err := p.write(outDir)
	return pm, p.index, err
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
	dir     string
	m       capture.Manifest
	names   Names
	routes  Routes
	scope   Scope
	index   Index
	order   []string
	files   map[string][]byte
	skipped int
}

// entry is one saved answer of the capture, as a frame or a case view.
type entry struct {
	saved  capture.Saved
	reason string
	view   bool
}

func (p *publisher) convert() error {
	var entries []entry
	for _, f := range p.m.Frames {
		entries = append(entries, entry{saved: f})
	}
	for _, v := range p.m.Views {
		entries = append(entries, entry{saved: v.Saved, reason: v.Reason, view: true})
	}
	slices.SortFunc(entries, func(a, b entry) int { return a.saved.Seq - b.saved.Seq })
	if err := p.setScope(); err != nil {
		return err
	}
	p.index = Index{CaseID: p.m.CaseID, App: p.names.App, Vendor: p.names.Vendor, Changes: []Change{}, Frames: []IndexFrame{},
		Views: []IndexView{}}
	livePath, casePath, viewPath := "/live.json", "/cases/"+p.m.CaseID+"/live.json", "/v1/incidents/"+p.m.CaseID
	var last time.Time
	var state, page string
	// rules are the fixed rule's checks of the latest case view, which the
	// case frames after it show as Watchman's frames do.
	var rules *RuleComparison
	for _, e := range entries {
		s := e.saved
		name := fmt.Sprintf("file %d (%s)", s.Seq, s.File)
		if s.Status != http.StatusOK {
			p.skipped++
			continue
		}
		body, err := p.read(s)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		seq := len(p.index.Frames) + len(p.index.Views) + 1
		switch {
		case e.view && s.Path == viewPath:
			var v watchman.CaseView
			if err := decode(body, &v); err != nil {
				return fmt.Errorf("%s: not a case view", name)
			}
			pub, err := PublicCase(v, p.scope)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if pub.CaseID != p.m.CaseID {
				return fmt.Errorf("%s: case_id: not the case of the capture", name)
			}
			if !slices.Contains(viewReasons, e.reason) {
				return fmt.Errorf("%s: reason: not a known reason", name)
			}
			p.index.Kind, rules = pub.Signal, pub.RuleComparison
			file := fmt.Sprintf("views/%06d.json", seq)
			p.index.Views = append(p.index.Views, IndexView{Seq: seq, Reason: e.reason, At: last, File: file})
			p.add(file, pub)
		case !e.view && s.Path == livePath:
			var v watchman.LiveView
			if err := decode(body, &v); err != nil {
				return fmt.Errorf("%s: not a live view", name)
			}
			pub, err := PublicLive(v, p.scope)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			last = pub.UpdatedAt
			file := fmt.Sprintf("live/%06d.json", seq)
			p.index.Frames = append(p.index.Frames, IndexFrame{Seq: seq, Surface: SurfaceLive, At: last, File: file})
			p.add(file, pub)
		case !e.view && s.Path == casePath:
			var v watchman.CaseLive
			if err := decode(body, &v); err != nil {
				return fmt.Errorf("%s: not a case frame", name)
			}
			pub, err := PublicCaseLive(v, p.scope)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if pub.CaseID != p.m.CaseID {
				return fmt.Errorf("%s: case_id: not the case of the capture", name)
			}
			pub.Check.Rules, pub.Check.RuleNote = rules.texts(), ""
			if len(pub.Check.Rules) > 0 {
				pub.Check.RuleNote = ruleNoteText
			}
			last = pub.UpdatedAt
			file := fmt.Sprintf("case/%06d.json", seq)
			p.index.Frames = append(p.index.Frames, IndexFrame{Seq: seq, Surface: SurfaceCase, At: last, File: file})
			if pub.State != state || pub.Page.State != page {
				state, page = pub.State, pub.Page.State
				p.index.Changes = append(p.index.Changes, Change{At: last, State: state, Page: page})
			}
			p.add(file, pub)
		default:
			return fmt.Errorf("%s: a path that the replay does not know", name)
		}
	}
	if len(p.index.Frames) == 0 {
		return errors.New("the capture holds no frame with a 200 answer")
	}
	p.index.StartedAt, p.index.EndedAt = p.index.Frames[0].At, p.index.Frames[0].At
	for _, f := range p.index.Frames {
		p.index.StartedAt, p.index.EndedAt = minTime(p.index.StartedAt, f.At), maxTime(p.index.EndedAt, f.At)
	}
	// A view before the first frame gets the time of the first frame.
	for i := range p.index.Views {
		if p.index.Views[i].At.IsZero() {
			p.index.Views[i].At = p.index.StartedAt
		}
	}
	p.add("index.json", p.index)
	return nil
}

// setScope sets the span of the public times around Watchman's times of
// the frames and the capture's own times. The evidence service stamps the
// evidence calls with its own clock, which may differ from Watchman's.
func (p *publisher) setScope() error {
	var from, to time.Time
	widen := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if from.IsZero() || t.Before(from) {
			from = t
		}
		if to.IsZero() || t.After(to) {
			to = t
		}
	}
	watchmanTime := false
	for _, f := range p.m.Frames {
		if f.UpdatedAt != nil {
			widen(*f.UpdatedAt)
			watchmanTime = true
		}
		widen(f.CapturedAt)
	}
	for _, v := range p.m.Views {
		widen(v.CapturedAt)
	}
	if !watchmanTime {
		return errors.New("no frame of the capture holds Watchman's time")
	}
	p.scope = Scope{Names: p.names, Routes: p.routes, From: from.Add(-lookBack), To: to.Add(lookAhead)}
	return nil
}

// read reads one saved file and checks it against its hash in the
// manifest.
func (p *publisher) read(s capture.Saved) ([]byte, error) {
	f, err := os.Open(filepath.Join(p.dir, filepath.FromSlash(s.File)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFrame+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFrame {
		return nil, fmt.Errorf("the file exceeds %d bytes", maxFrame)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != s.SHA256 {
		return nil, errors.New("the file does not match its hash in the manifest")
	}
	return b, nil
}

// add marshals v as the public file name.
func (p *publisher) add(name string, v any) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		// The public types hold only plain values, so this cannot fail.
		panic(err)
	}
	p.order = append(p.order, name)
	p.files[name] = append(b, '\n')
}

// write writes the files into a new directory beside outDir and renames it
// to outDir, so outDir never holds a part of a replay.
func (p *publisher) write(outDir string) (PublicManifest, error) {
	pm := PublicManifest{Format: PublicFormat, Notice: publicNotice, CaseID: p.m.CaseID, Skipped: p.skipped, Files: []PublicFile{}}
	for _, name := range p.order {
		sum := sha256.Sum256(p.files[name])
		pm.Files = append(pm.Files, PublicFile{File: name, Bytes: len(p.files[name]), SHA256: hex.EncodeToString(sum[:])})
	}
	b, err := json.MarshalIndent(pm, "", "  ")
	if err != nil {
		return PublicManifest{}, err
	}
	p.files["public-manifest.json"] = append(b, '\n')
	p.order = append(p.order, "public-manifest.json")

	parent := filepath.Dir(filepath.Clean(outDir))
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return PublicManifest{}, fmt.Errorf("create the output directory: %w", err)
	}
	tmp, err := os.MkdirTemp(parent, ".publish-*")
	if err != nil {
		return PublicManifest{}, fmt.Errorf("create the output directory: %w", err)
	}
	defer os.RemoveAll(tmp)
	for _, name := range p.order {
		path := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return PublicManifest{}, fmt.Errorf("write %s: %w", name, err)
		}
		if err := os.WriteFile(path, p.files[name], 0o600); err != nil {
			return PublicManifest{}, fmt.Errorf("write %s: %w", name, err)
		}
	}
	// checkOut found outDir missing or empty. An empty one gives way to
	// the new directory.
	if err := os.Remove(outDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return PublicManifest{}, fmt.Errorf("replace the empty output directory: %w", err)
	}
	if err := os.Rename(tmp, outDir); err != nil {
		return PublicManifest{}, fmt.Errorf("move the replay into place: %w", err)
	}
	return pm, nil
}

// decode reads one JSON value into v and refuses trailing data.
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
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
