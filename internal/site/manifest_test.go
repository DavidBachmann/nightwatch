package site

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	pageText  = "<!doctype html><title>Nightwatch</title><p>The live view replays one case.</p>\n"
	styleText = "body { margin: 0; color: #111; }\n"
)

// testFiles is a small site: pages, a hashed stylesheet, a frame, an icon
// and a text file. The pages repeat their text, so gzip saves bytes.
func testFiles() map[string]string {
	return map[string]string{
		"index.html":         strings.Repeat(pageText, 20),
		"live.html":          strings.Repeat("<p>live</p>\n", 40),
		"cases/NW-51.html":   strings.Repeat("<p>case NW-51</p>\n", 30),
		"frames/000012.json": `{"seq":12,"cases":[` + strings.Repeat(`{"id":"NW-51"},`, 20) + `{"id":"NW-52"}]}`,
		"assets/site.css":    strings.Repeat(styleText, 10),
		"favicon.ico":        "\x00\x00\x01\x00\x01\x00\x10\x10",
		"robots.txt":         "User-agent: *\nDisallow:\n",
	}
}

// testEntries lists the paths of testFiles. The stylesheet's path holds its
// hash tag, so it may be immutable.
func testEntries() []Entry {
	css := testFiles()["assets/site.css"]
	return []Entry{
		{Path: "/", File: "index.html", Type: "html"},
		{Path: "/live", File: "live.html", Type: "html"},
		{Path: "/cases/NW-51", File: "cases/NW-51.html", Type: "html"},
		{Path: "/frames/000012.json", File: "frames/000012.json", Type: "json"},
		{Path: "/assets/site." + hashOf([]byte(css))[:tagLen] + ".css", File: "assets/site.css", Type: "css", Immutable: true},
		{Path: "/favicon.ico", File: "favicon.ico", Type: "ico"},
		{Path: "/robots.txt", File: "robots.txt", Type: "txt"},
	}
}

func writeFiles(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// writeTestSite writes testFiles and their manifest into a new directory.
func writeTestSite(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, testFiles())
	if _, err := WriteManifest(dir, testEntries()); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}
	return dir
}

func loadTestSite(t *testing.T) *Site {
	t.Helper()
	s, err := Load(writeTestSite(t))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return s
}

func TestWriteManifestWritesASiteThatLoads(t *testing.T) {
	dir := writeTestSite(t)
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		t.Fatal(err)
	}
	m, err := DecodeManifest(raw)
	if err != nil {
		t.Fatalf("DecodeManifest: %v\n%s", err, raw)
	}
	if m.Format != Format || len(m.Files) != len(testEntries()) {
		t.Fatalf("manifest = %s with %d files", m.Format, len(m.Files))
	}
	for i := 1; i < len(m.Files); i++ {
		if m.Files[i-1].Path >= m.Files[i].Path {
			t.Errorf("files are not in path order: %s before %s", m.Files[i-1].Path, m.Files[i].Path)
		}
	}
	for _, f := range m.Files {
		body := testFiles()[f.File]
		if f.Size != int64(len(body)) || f.SHA256 != hashOf([]byte(body)) {
			t.Errorf("%s: size %d sha256 %s, want %d %s", f.Path, f.Size, f.SHA256, len(body), hashOf([]byte(body)))
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ManifestName+".tmp")); !os.IsNotExist(err) {
		t.Errorf("the temporary manifest is still there: %v", err)
	}

	s, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if s.Len() != len(testEntries()) {
		t.Errorf("Len = %d, want %d", s.Len(), len(testEntries()))
	}
	var want int64
	for _, body := range testFiles() {
		want += int64(len(body))
	}
	if s.Bytes() != want {
		t.Errorf("Bytes = %d, want %d", s.Bytes(), want)
	}
}

func TestWriteManifestRefusesABadEntry(t *testing.T) {
	for _, tt := range []struct {
		name  string
		entry Entry
		want  string
	}{
		{"file outside the directory", Entry{Path: "/x", File: "../x.html", Type: "html"}, `segment ".." is not allowed`},
		{"absolute file", Entry{Path: "/x", File: "/etc/passwd", Type: "txt"}, "must be relative"},
		{"missing file", Entry{Path: "/x", File: "nope.html", Type: "html"}, "nope.html"},
		{"unknown type", Entry{Path: "/x", File: "index.html", Type: "pdf"}, `type "pdf"`},
		{"immutable without its hash", Entry{Path: "/assets/site.css", File: "assets/site.css", Type: "css", Immutable: true}, "must hold"},
		{"duplicate path", Entry{Path: "/live", File: "index.html", Type: "html"}, `"/live" is listed twice`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFiles(t, dir, testFiles())
			_, err := WriteManifest(dir, append(testEntries(), tt.entry))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("WriteManifest = %v, want an error with %q", err, tt.want)
			}
			if _, err := os.Stat(filepath.Join(dir, ManifestName)); !os.IsNotExist(err) {
				t.Errorf("WriteManifest left a manifest after it refused: %v", err)
			}
		})
	}
}

// manifestJSON returns a manifest with one file and the given changes to
// that file's fields.
func manifestJSON(t *testing.T, change func(f map[string]any)) string {
	t.Helper()
	f := map[string]any{
		"path": "/live", "file": "live.html", "type": "html",
		"size": 3, "sha256": strings.Repeat("a", 64),
	}
	change(f)
	b, err := json.Marshal(map[string]any{"format": Format, "files": []any{f}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDecodeManifestRefuses(t *testing.T) {
	field := func(k string, v any) func(map[string]any) { return func(f map[string]any) { f[k] = v } }
	tests := []struct {
		name, manifest, want string
	}{
		{"unknown top-level field", `{"format":"nightwatch-site-1","files":[],"extra":1}`, "a field that the type does not have"},
		{"unknown file field", manifestJSON(t, field("mode", "0644")), "a field that the type does not have"},
		{"repeated key", `{"format":"nightwatch-site-1","format":"nightwatch-site-1","files":[]}`, "the same key twice"},
		{"trailing data", manifestJSON(t, func(map[string]any) {}) + `{}`, "data after the JSON value"},
		{"other format", `{"format":"nightwatch-capture-1","files":[]}`, "format"},
		{"no files", `{"format":"nightwatch-site-1","files":[]}`, "lists no files"},
		{"not JSON", `format: nightwatch-site-1`, "decode"},
		{"relative path", manifestJSON(t, field("path", "live")), "must start with /"},
		{"trailing slash", manifestJSON(t, field("path", "/live/")), "empty segment"},
		{"double slash", manifestJSON(t, field("path", "//live")), "empty segment"},
		{"dot segment", manifestJSON(t, field("path", "/./live")), `segment "."`},
		{"dot-dot segment", manifestJSON(t, field("path", "/cases/../live")), `segment ".."`},
		{"encoded dots", manifestJSON(t, field("path", "/%2e%2e/live")), "holds a character"},
		{"backslash", manifestJSON(t, field("path", `/cases\live`)), "holds a character"},
		{"query", manifestJSON(t, field("path", "/live?x=1")), "holds a character"},
		{"space", manifestJSON(t, field("path", "/live view")), "holds a character"},
		{"unicode look-alike", manifestJSON(t, field("path", "/l\u0456ve")), "holds a character"},
		{"NUL byte", manifestJSON(t, field("path", "/live\x00")), "holds a character"},
		{"long path", manifestJSON(t, field("path", "/"+strings.Repeat("a", 300))), "longer than"},
		{"health path", manifestJSON(t, field("path", "/healthz")), "reserved"},
		{"operator API", manifestJSON(t, field("path", "/v1/incidents")), "reserved"},
		{"sign-in", manifestJSON(t, field("path", "/sign-in")), "reserved"},
		{"manifest path", manifestJSON(t, field("path", "/site.json")), "reserved"},
		{"file leaves the directory", manifestJSON(t, field("file", "../secret.html")), `segment ".."`},
		{"absolute file", manifestJSON(t, field("file", "/etc/passwd")), "must be relative"},
		{"the manifest as a file", manifestJSON(t, field("file", "site.json")), "cannot be site.json"},
		{"empty file name", manifestJSON(t, field("file", "")), "file name is empty"},
		{"unknown type", manifestJSON(t, field("type", "text/html")), "is not one of"},
		{"short sha256", manifestJSON(t, field("sha256", "abc")), "64 lower-case hex"},
		{"upper-case sha256", manifestJSON(t, field("sha256", strings.Repeat("A", 64))), "64 lower-case hex"},
		{"negative size", manifestJSON(t, field("size", -1)), "size -1"},
		{"file over the bound", manifestJSON(t, field("size", MaxFileBytes+1)), "size"},
		{"immutable page", manifestJSON(t, field("immutable", true)), "cannot be immutable"},
		{"immutable frame", manifestJSON(t, func(f map[string]any) {
			f["path"], f["type"], f["immutable"] = "/frames/aaaaaaaaaaaa.json", "json", true
		}), "cannot be immutable"},
		{"immutable without the hash", manifestJSON(t, func(f map[string]any) {
			f["path"], f["file"], f["type"], f["immutable"] = "/assets/site.css", "site.css", "css", true
		}), "must hold aaaaaaaaaaaa"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeManifest([]byte(tt.manifest))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("DecodeManifest = %v, want an error with %q", err, tt.want)
			}
		})
	}
}

func TestDecodeManifestRefusesASiteOverTheBound(t *testing.T) {
	m := Manifest{Format: Format}
	for i := range MaxSiteBytes/MaxFileBytes + 1 {
		m.Files = append(m.Files, File{
			Path: "/frames/" + strings.Repeat("0", 5) + string(rune('a'+i%26)) + string(rune('a'+i/26)),
			File: "big.json", Type: "json", Size: MaxFileBytes, SHA256: strings.Repeat("b", 64),
		})
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeManifest(b); err == nil || !strings.Contains(err.Error(), "more than 268435456 bytes") {
		t.Fatalf("DecodeManifest = %v, want the site bound", err)
	}
}

func TestDecodeManifestAcceptsAHashedImmutableAsset(t *testing.T) {
	sum := strings.Repeat("c", 64)
	b := manifestJSON(t, func(f map[string]any) {
		f["path"], f["file"], f["type"], f["sha256"], f["immutable"] = "/assets/app."+sum[:tagLen]+".js", "app.js", "js", sum, true
	})
	if _, err := DecodeManifest([]byte(b)); err != nil {
		t.Fatalf("DecodeManifest: %v", err)
	}
}

// rewriteManifest decodes dir's manifest without its checks, changes it and
// writes it back.
func rewriteManifest(t *testing.T, dir string, change func(m *Manifest)) {
	t.Helper()
	p := filepath.Join(dir, ManifestName)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	change(&m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRefuses(t *testing.T) {
	tests := []struct {
		name      string
		breakSite func(t *testing.T, dir string)
		want      string
	}{
		{"a changed file of the same size", func(t *testing.T, dir string) {
			b := []byte(testFiles()["live.html"])
			b[3] = 'P'
			if err := os.WriteFile(filepath.Join(dir, "live.html"), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "path /live: file live.html has SHA-256"},
		{"a file that grew", func(t *testing.T, dir string) {
			writeFiles(t, dir, map[string]string{"robots.txt": "User-agent: *\nDisallow: /\n"})
		}, "file robots.txt holds 26 bytes; the manifest says 24"},
		{"a missing file", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "cases", "NW-51.html")); err != nil {
				t.Fatal(err)
			}
		}, "file cases/NW-51.html"},
		{"a symlinked file", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "live.html")
			if err := os.Rename(p, filepath.Join(dir, "real.html")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real.html", p); err != nil {
				t.Fatal(err)
			}
		}, "live.html is a symlink"},
		{"a symlinked directory that leads outside", func(t *testing.T, dir string) {
			outside := t.TempDir()
			writeFiles(t, outside, map[string]string{"NW-51.html": testFiles()["cases/NW-51.html"]})
			if err := os.RemoveAll(filepath.Join(dir, "cases")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(dir, "cases")); err != nil {
				t.Fatal(err)
			}
		}, "cases is a symlink"},
		{"a symlinked manifest", func(t *testing.T, dir string) {
			p := filepath.Join(dir, ManifestName)
			if err := os.Rename(p, filepath.Join(dir, "real.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real.json", p); err != nil {
				t.Fatal(err)
			}
		}, "site.json is a symlink"},
		{"a directory in place of a file", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "robots.txt")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}, "robots.txt is not a regular file"},
		{"a file over the file bound", func(t *testing.T, dir string) {
			// A sparse file: the bound check needs no 16 MiB on disk.
			if err := os.Truncate(filepath.Join(dir, "robots.txt"), MaxFileBytes+1); err != nil {
				t.Fatal(err)
			}
		}, "more than the 16777216"},
		{"a file outside the directory", func(t *testing.T, dir string) {
			rewriteManifest(t, dir, func(m *Manifest) { m.Files[0].File = "../outside.html" })
		}, `segment ".."`},
		{"a duplicate path", func(t *testing.T, dir string) {
			rewriteManifest(t, dir, func(m *Manifest) { m.Files = append(m.Files, m.Files[0]) })
		}, "is listed twice"},
		{"an unknown type", func(t *testing.T, dir string) {
			rewriteManifest(t, dir, func(m *Manifest) { m.Files[0].Type = "wasm" })
		}, `type "wasm"`},
		{"a site over the bound", func(t *testing.T, dir string) {
			rewriteManifest(t, dir, func(m *Manifest) {
				for i := range m.Files {
					m.Files[i].Size = MaxFileBytes
				}
				for i := range MaxSiteBytes / MaxFileBytes {
					m.Files = append(m.Files, File{Path: "/frames/x" + strings.Repeat("y", i+1), File: "big.json",
						Type: "json", Size: MaxFileBytes, SHA256: strings.Repeat("d", 64)})
				}
			})
		}, "more than 268435456 bytes"},
		{"no manifest", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, ManifestName)); err != nil {
				t.Fatal(err)
			}
		}, "file site.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeTestSite(t)
			tt.breakSite(t, dir)
			s, err := Load(dir)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Load = %v, %v; want an error with %q", s, err, tt.want)
			}
			t.Logf("Load: %v", err)
		})
	}
}

func TestLoadRefusesAMissingDirectory(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("Load of a missing directory succeeded")
	}
}
