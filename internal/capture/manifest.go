package capture

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/offline"
)

const (
	// maxManifest bounds manifest.json when ReadManifest reads it.
	maxManifest = 16 << 20
	// maxEntries bounds the files that a manifest lists. A capture of
	// twenty minutes at one poll a second lists a few thousand.
	maxEntries = 50_000
)

// savedName is the form of a file that a capture lists: a plain name in
// one of its three directories.
var savedName = regexp.MustCompile(`^(frames|pages|views)/[0-9]{6}-[A-Za-z0-9-]{1,96}\.(json|html)$`)

// pageReasons are the reasons why the capture saves a page or a case view.
var pageReasons = []string{PageStart, PageCase, PageState, PageEnd}

// ReadManifest reads the manifest.json of the capture in dir. It reads
// Format, FormatV2 and FormatV1. It reads the file as a regular file inside dir,
// refuses a field or a key that a manifest cannot hold, and checks that
// every listed file is a plain name in the directory of its kind and that
// no seq and no file repeats, so a reader of the files never opens one
// outside the capture.
func ReadManifest(dir string) (Manifest, error) {
	d, err := offline.Open(dir, maxManifest)
	if err != nil {
		return Manifest{}, fmt.Errorf("read the capture: %w", err)
	}
	defer d.Close()
	b, err := d.Read("manifest.json", maxManifest)
	if err != nil {
		return Manifest{}, fmt.Errorf("read the capture: %w", err)
	}
	var m Manifest
	if err := offline.Decode(b, &m); err != nil {
		return Manifest{}, fmt.Errorf("manifest.json is not a capture manifest: %w", err)
	}
	if m.Format != Format && m.Format != FormatV2 && m.Format != FormatV1 {
		return Manifest{}, fmt.Errorf("manifest.json has an unknown format; this version reads %s, %s and %s", Format, FormatV2, FormatV1)
	}
	if m.CaseID != "" && !caseIDPattern.MatchString(m.CaseID) {
		return Manifest{}, errors.New("manifest.json names a case ID that does not look like NW-42")
	}
	if m.StopReason != "" && !slices.Contains(stopReasons, m.StopReason) {
		return Manifest{}, errors.New("manifest.json names a stop reason that the capture does not know")
	}
	if m.Mode != "" && !slices.Contains(modes, m.Mode) {
		return Manifest{}, errors.New("manifest.json names a mode that the capture does not know")
	}
	if len(m.Frames)+len(m.Pages)+len(m.Views) > maxEntries {
		return Manifest{}, fmt.Errorf("manifest.json lists more than %d files", maxEntries)
	}
	if m.Views == nil {
		m.Views = []Page{}
	}
	seqs, files := map[int]bool{}, map[string]bool{}
	check := func(kind string, s Saved) error {
		if !savedName.MatchString(s.File) || filepath.Dir(s.File) != kind {
			return fmt.Errorf("manifest.json lists %s file %d outside %s/", kind, s.Seq, kind)
		}
		if s.Seq <= 0 || seqs[s.Seq] {
			return fmt.Errorf("manifest.json lists seq %d twice or below 1", s.Seq)
		}
		if files[s.File] {
			return fmt.Errorf("manifest.json lists the file of seq %d twice", s.Seq)
		}
		seqs[s.Seq], files[s.File] = true, true
		return nil
	}
	for _, s := range m.Frames {
		if err := check("frames", s); err != nil {
			return Manifest{}, err
		}
	}
	for _, kind := range []struct {
		dir   string
		pages []Page
	}{{"pages", m.Pages}, {"views", m.Views}} {
		for _, p := range kind.pages {
			if err := check(kind.dir, p.Saved); err != nil {
				return Manifest{}, err
			}
			if !slices.Contains(pageReasons, p.Reason) {
				return Manifest{}, fmt.Errorf("manifest.json gives %s file %d a reason that the capture does not know", kind.dir, p.Seq)
			}
			if (p.CaseState != "" || p.PageState != "") && (!slices.Contains(caseStates, p.CaseState) || !slices.Contains(pageStates, p.PageState)) {
				return Manifest{}, fmt.Errorf("manifest.json gives %s file %d a state that the capture does not know", kind.dir, p.Seq)
			}
		}
	}
	return m, nil
}
