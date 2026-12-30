package site

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// unpack writes each entry of a tar archive into a new directory, and
// returns the directory and the entry names in archive order.
func unpack(t *testing.T, archive []byte) (string, []string) {
	t.Helper()
	dir := t.TempDir()
	var names []string
	tr := tar.NewReader(bytes.NewReader(archive))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return dir, names
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		p := filepath.Join(dir, filepath.FromSlash(h.Name))
		switch h.Typeflag {
		case tar.TypeDir:
			if h.Mode != 0o755 {
				t.Errorf("%s: mode %o, want 755", h.Name, h.Mode)
			}
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		case tar.TypeReg:
			if h.Mode != 0o644 || h.Uid != 0 || h.Uname != "" {
				t.Errorf("%s: mode %o, owner %d %q; want 644 and no owner", h.Name, h.Mode, h.Uid, h.Uname)
			}
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, data, 0o644); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatalf("%s: entry type %q, want a directory or a regular file", h.Name, h.Typeflag)
		}
	}
}

func TestPackHoldsOnlyTheManifestAndItsFiles(t *testing.T) {
	dir := writeTestSite(t)
	var buf bytes.Buffer
	p, err := Pack(dir, &buf)
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	out, names := unpack(t, buf.Bytes())
	want := []string{"assets/", "assets/site.css", "cases/", "cases/NW-51.html", "favicon.ico", "frames/", "frames/000012.json",
		"index.html", "live.html", "robots.txt", ManifestName}
	if !slices.Equal(names, want) {
		t.Errorf("entries = %q, want %q", names, want)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	if p.Files != len(testFiles())+1 || p.Release != hashOf(raw)[:tagLen] {
		t.Errorf("Pack = %+v, want %d files and release %s", p, len(testFiles())+1, hashOf(raw)[:tagLen])
	}
	s, err := Load(out)
	if err != nil {
		t.Fatalf("Load of the unpacked archive: %v", err)
	}
	if !slices.Equal(s.Paths(), loadTestSite(t).Paths()) {
		t.Errorf("the unpacked site serves %q", s.Paths())
	}

	var again bytes.Buffer
	if _, err := Pack(dir, &again); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), again.Bytes()) {
		t.Error("two archives of the same site differ")
	}
}

func TestPackRefuses(t *testing.T) {
	for _, tt := range []struct {
		name      string
		breakSite func(t *testing.T, dir string)
		want      string
	}{
		{"an unlisted file", func(t *testing.T, dir string) {
			writeFiles(t, dir, map[string]string{".env": "SPRITES_TOKEN=x\n"})
		}, `holds ".env", which site.json does not list`},
		{"an unlisted file in a listed directory", func(t *testing.T, dir string) {
			writeFiles(t, dir, map[string]string{"cases/NW-52.html": "<p>other case</p>\n"})
		}, `holds "cases/NW-52.html"`},
		{"a leftover manifest", func(t *testing.T, dir string) {
			writeFiles(t, dir, map[string]string{ManifestName + ".tmp": "{}"})
		}, `holds "site.json.tmp"`},
		{"an empty directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "private"), 0o755); err != nil {
				t.Fatal(err)
			}
		}, `the directory "private"`},
		{"an unlisted symlink", func(t *testing.T, dir string) {
			if err := os.Symlink("/etc/passwd", filepath.Join(dir, "passwd")); err != nil {
				t.Fatal(err)
			}
		}, `the symlink "passwd"`},
		{"a listed file that changed", func(t *testing.T, dir string) {
			writeFiles(t, dir, map[string]string{"robots.txt": "User-agent: *\nDisallow: /\n"})
		}, "file robots.txt holds 26 bytes; the manifest says 24"},
		{"a listed file that is a symlink", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "live.html")
			if err := os.Rename(p, filepath.Join(dir, "real.html")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real.html", p); err != nil {
				t.Fatal(err)
			}
		}, "live.html is a symlink"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeTestSite(t)
			tt.breakSite(t, dir)
			var buf bytes.Buffer
			_, err := Pack(dir, &buf)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Pack = %v, want an error with %q", err, tt.want)
			}
			if buf.Len() != 0 {
				t.Errorf("Pack wrote %d bytes before it refused", buf.Len())
			}
		})
	}
}

func TestPackFileRefusesAnArchiveThatExists(t *testing.T) {
	dir := writeTestSite(t)
	out := filepath.Join(t.TempDir(), "site.tar")
	if err := os.WriteFile(out, []byte("old release"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PackFile(dir, out); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("PackFile = %v, want a refusal", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "old release" {
		t.Errorf("PackFile changed the file that existed: %q", b)
	}
}

func TestPackFileRemovesItsFileWhenItRefuses(t *testing.T) {
	dir := writeTestSite(t)
	writeFiles(t, dir, map[string]string{"notes.txt": "draft\n"})
	out := filepath.Join(t.TempDir(), "site.tar")
	if _, err := PackFile(dir, out); err == nil {
		t.Fatal("PackFile accepted a directory with an unlisted file")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("PackFile left %s: %v", out, err)
	}
}
