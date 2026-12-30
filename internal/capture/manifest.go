package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

// maxManifest bounds manifest.json when ReadManifest reads it.
const maxManifest = 16 << 20

// savedName is the form of a file that a capture lists: a plain name in
// one of its three directories.
var savedName = regexp.MustCompile(`^(frames|pages|views)/[0-9]{6}-[A-Za-z0-9-]{1,96}\.(json|html)$`)

// ReadManifest reads the manifest.json of the capture in dir. It reads
// Format and FormatV1. It checks that every listed file is a plain name in
// the directory of its kind, and that no seq repeats, so a reader of the
// files never opens one outside the capture.
func ReadManifest(dir string) (Manifest, error) {
	f, err := os.Open(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Manifest{}, fmt.Errorf("read the capture: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return Manifest{}, fmt.Errorf("read manifest.json: %w", err)
	}
	if len(b) > maxManifest {
		return Manifest{}, fmt.Errorf("manifest.json exceeds %d bytes", maxManifest)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, errors.New("manifest.json is not a capture manifest")
	}
	if m.Format != Format && m.Format != FormatV1 {
		return Manifest{}, fmt.Errorf("manifest.json has an unknown format; this version reads %s and %s", Format, FormatV1)
	}
	if m.CaseID != "" && !caseIDPattern.MatchString(m.CaseID) {
		return Manifest{}, errors.New("manifest.json names a case ID that does not look like NW-42")
	}
	if m.Views == nil {
		m.Views = []Page{}
	}
	seqs := map[int]bool{}
	check := func(kind string, s Saved) error {
		if !savedName.MatchString(s.File) || filepath.Dir(s.File) != kind {
			return fmt.Errorf("manifest.json lists %s file %d outside %s/", kind, s.Seq, kind)
		}
		if s.Seq <= 0 || seqs[s.Seq] {
			return fmt.Errorf("manifest.json lists seq %d twice or below 1", s.Seq)
		}
		seqs[s.Seq] = true
		return nil
	}
	for _, s := range m.Frames {
		if err := check("frames", s); err != nil {
			return Manifest{}, err
		}
	}
	for _, p := range m.Pages {
		if err := check("pages", p.Saved); err != nil {
			return Manifest{}, err
		}
	}
	for _, v := range m.Views {
		if err := check("views", v.Saved); err != nil {
			return Manifest{}, err
		}
	}
	return m, nil
}
