package detector_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/replay"
)

// readTree returns each file under dir by its slash path.
func readTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		out[filepath.ToSlash(rel)] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A real run, captured through every stage and published, holds no
// operator-only value. The capture holds each planted marker, so the
// converters saw them all, and no file of the replay holds one, nor the
// token, a Sprite name, a model ID, an operator's name or any name from
// the detector's config. Every file of the replay is one that the converters
// produced, and it reads back into its public type with no other field.
func TestPublishedReplayOfARealRunHoldsNoPrivateValue(t *testing.T) {
	dir, planted, private := detector.CaptureRunForReplay(t)
	out := filepath.Join(t.TempDir(), "public")
	pm, idx, err := replay.Publish(dir, out, replay.Names{App: "Booking API", Vendor: "Northwind Data"}, replay.Routes{},
		replay.PublishOptions{CaseID: "NW-42"})
	if err != nil {
		t.Fatal(err)
	}

	var captured []byte
	for _, b := range readTree(t, dir) {
		captured = append(captured, b...)
	}
	for _, m := range planted {
		if !bytes.Contains(captured, []byte(m)) {
			t.Errorf("the capture does not hold %q, so the run did not show it to the converters", m)
		}
	}

	files := readTree(t, out)
	listed := []string{"public-manifest.json"}
	for _, f := range pm.Files {
		listed = append(listed, f.File)
	}
	var names []string
	for name, b := range files {
		names = append(names, name)
		if bytes.Contains(b, []byte("zq")) {
			t.Errorf("%s holds a planted marker", name)
		}
		for _, s := range append(slices.Clone(planted), private...) {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s holds the operator-only string %q", name, s)
			}
		}
		var into any
		switch {
		case strings.HasPrefix(name, "live/"):
			into = &replay.Live{}
		case strings.HasPrefix(name, "case/"):
			into = &replay.CaseLive{}
		case strings.HasPrefix(name, "views/"):
			into = &replay.Case{}
		case name == "index.json":
			into = &replay.Index{}
		case name == "public-manifest.json":
			into = &replay.PublicManifest{}
		default:
			t.Errorf("%s is not a file of a replay", name)
			continue
		}
		d := json.NewDecoder(bytes.NewReader(b))
		d.DisallowUnknownFields()
		if err := d.Decode(into); err != nil {
			t.Errorf("%s does not read back into its public type: %v", name, err)
		}
	}
	slices.Sort(names)
	slices.Sort(listed)
	if !slices.Equal(names, listed) {
		t.Errorf("the replay holds %q, and its manifest lists %q", names, listed)
	}

	var changes []string
	for _, c := range idx.Changes {
		changes = append(changes, c.State+"/"+c.Page)
	}
	want := []string{"investigating/held", "needs_human/held", "needs_human/accepted", "resolved/accepted"}
	if idx.Kind != "baseline_volume_surge" || !slices.Equal(changes, want) || len(idx.Views) != 5 || pm.Skipped != 0 {
		t.Errorf("index = %+v with changes %q, want %q and 5 case views", idx, changes, want)
	}
	var last replay.CaseLive
	if err := json.Unmarshal(files[idx.Frames[len(idx.Frames)-1].File], &last); err != nil {
		t.Fatal(err)
	}
	if last.Resolved == nil || last.Resolved.By != "an operator" || last.Acknowledged == nil || last.Investigation == nil ||
		len(last.Investigation.Batches) == 0 || last.Investigation.Handoff == nil {
		t.Errorf("last case frame = %+v, want the resolution, the calls and the handoff", last)
	}
}
