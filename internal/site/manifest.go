package site

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Format names the layout of site.json and the files it lists.
const Format = "nightwatch-site-1"

// ManifestName is the manifest's file name at the root of a site directory.
// The server never serves it.
const ManifestName = "site.json"

// Bounds of a site. The server keeps every file and its gzip copy in
// memory, so MaxSiteBytes also bounds its memory.
const (
	MaxFiles         = 50_000
	MaxFileBytes     = 16 << 20
	MaxSiteBytes     = 256 << 20
	MaxManifestBytes = 16 << 20
	maxPathBytes     = 256
	// tagLen is how many hex digits of its SHA-256 an immutable path
	// must hold.
	tagLen = 12
)

// contentTypes maps each type that a manifest may name to the Content-Type
// header that the server sends. The header comes from this table, never
// from the manifest.
var contentTypes = map[string]string{
	"html": "text/html; charset=utf-8",
	"css":  "text/css; charset=utf-8",
	"js":   "text/javascript; charset=utf-8",
	"json": "application/json",
	"svg":  "image/svg+xml",
	"png":  "image/png",
	"ico":  "image/vnd.microsoft.icon",
	"txt":  "text/plain; charset=utf-8",
}

// compressible lists the types that the server also keeps as gzip.
var compressible = map[string]bool{"html": true, "css": true, "js": true, "json": true, "svg": true, "txt": true}

// reservedPaths are Watchman's private routes, the server's own health
// path and the manifest. A public site never serves them, so Verify can
// expect 404 there.
var reservedPaths = []string{healthPath, "/sign-in", "/sign-out", "/v1", "/" + ManifestName}

var (
	segmentPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	sha256Pattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Manifest lists every path that a site serves.
type Manifest struct {
	Format string `json:"format"`
	Files  []File `json:"files"`
}

// File is one served path.
type File struct {
	// Path is a clean absolute URL path, such as / or /cases/NW-51. Its
	// segments hold only ASCII letters, digits, '.', '-' and '_'.
	Path string `json:"path"`
	// File is the file's name in the site directory, with the same
	// characters and '/' between directories.
	File string `json:"file"`
	// Type is a key of contentTypes, such as html or css.
	Type   string `json:"type"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
	// Immutable files get a year of caching. Their path must hold the
	// first 12 hex digits of SHA256, so a changed file gets a new path.
	Immutable bool `json:"immutable,omitempty"`
}

// DecodeManifest parses site.json strictly: it refuses unknown fields,
// trailing data and any file that breaks the rules of the format.
func DecodeManifest(data []byte) (Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("decode %s: %w", ManifestName, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return Manifest{}, fmt.Errorf("decode %s: data after the manifest", ManifestName)
	}
	if err := m.check(); err != nil {
		return Manifest{}, fmt.Errorf("%s: %w", ManifestName, err)
	}
	return m, nil
}

func (m Manifest) check() error {
	switch {
	case m.Format != Format:
		return fmt.Errorf("format %q, want %q", m.Format, Format)
	case len(m.Files) == 0:
		return errors.New("the manifest lists no files")
	case len(m.Files) > MaxFiles:
		return fmt.Errorf("the manifest lists %d files, more than %d", len(m.Files), MaxFiles)
	}
	seen := make(map[string]bool, len(m.Files))
	var total int64
	for _, f := range m.Files {
		if err := f.check(); err != nil {
			return fmt.Errorf("path %q: %w", f.Path, err)
		}
		if seen[f.Path] {
			return fmt.Errorf("path %q is listed twice", f.Path)
		}
		seen[f.Path] = true
		if total += f.Size; total > MaxSiteBytes {
			return fmt.Errorf("the files hold more than %d bytes", MaxSiteBytes)
		}
	}
	return nil
}

func (f File) check() error {
	if err := checkPath(f.Path); err != nil {
		return err
	}
	if err := checkFileName(f.File); err != nil {
		return err
	}
	if _, ok := contentTypes[f.Type]; !ok {
		return fmt.Errorf("type %q is not one of html, css, js, json, svg, png, ico or txt", f.Type)
	}
	if !sha256Pattern.MatchString(f.SHA256) {
		return fmt.Errorf("sha256 %q is not 64 lower-case hex digits", f.SHA256)
	}
	if f.Size < 0 || f.Size > MaxFileBytes {
		return fmt.Errorf("size %d is not between 0 and %d", f.Size, MaxFileBytes)
	}
	if f.Immutable {
		if f.Type == "html" || f.Type == "json" {
			return fmt.Errorf("a %s file cannot be immutable; pages and frames are checked on every visit", f.Type)
		}
		if tag := f.SHA256[:tagLen]; !strings.Contains(path.Base(f.Path), tag) {
			return fmt.Errorf("an immutable path must hold %s, the first %d hex digits of its SHA-256", tag, tagLen)
		}
	}
	return nil
}

// checkPath accepts only clean absolute URL paths, so that a lookup of the
// raw request path is the whole routing.
func checkPath(p string) error {
	if p == "/" {
		return nil
	}
	if len(p) > maxPathBytes {
		return fmt.Errorf("the path is longer than %d bytes", maxPathBytes)
	}
	rest, ok := strings.CutPrefix(p, "/")
	if !ok {
		return errors.New("the path must start with /")
	}
	for _, r := range reservedPaths {
		if p == r || strings.HasPrefix(p, r+"/") {
			return fmt.Errorf("the path %s is reserved; a public site never serves it", r)
		}
	}
	return checkSegments(rest)
}

// checkFileName accepts only a relative name inside the site directory.
func checkFileName(name string) error {
	if name == "" {
		return errors.New("the file name is empty")
	}
	if len(name) > maxPathBytes {
		return fmt.Errorf("the file name is longer than %d bytes", maxPathBytes)
	}
	if name == ManifestName {
		return fmt.Errorf("the file cannot be %s itself", ManifestName)
	}
	if strings.HasPrefix(name, "/") {
		return fmt.Errorf("file name %q must be relative to the site directory", name)
	}
	if err := checkSegments(name); err != nil {
		return fmt.Errorf("file name: %w", err)
	}
	return nil
}

func checkSegments(s string) error {
	for seg := range strings.SplitSeq(s, "/") {
		switch {
		case seg == "":
			return errors.New("empty segment: no trailing slash and no double slash")
		case seg == "." || seg == "..":
			return fmt.Errorf("segment %q is not allowed", seg)
		case !segmentPattern.MatchString(seg):
			return fmt.Errorf("segment %q holds a character other than A-Z, a-z, 0-9, '.', '-' and '_'", seg)
		}
	}
	return nil
}

// Entry is one path that WriteManifest adds to a manifest. Type is html,
// css, js, json, svg, png, ico or txt.
type Entry struct {
	Path      string
	File      string
	Type      string
	Immutable bool
}

// WriteManifest reads the file of each entry in dir, computes its size and
// SHA-256, and writes site.json into dir. It sorts the files by path and
// checks the manifest with Load's rules. So a site that it writes loads,
// unless a file changes afterwards.
func WriteManifest(dir string, entries []Entry) (Manifest, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Manifest{}, fmt.Errorf("open the site directory: %w", err)
	}
	defer root.Close()

	m := Manifest{Format: Format, Files: make([]File, 0, len(entries))}
	var total int64
	for _, e := range entries {
		if err := checkFileName(e.File); err != nil {
			return Manifest{}, fmt.Errorf("path %q: %w", e.Path, err)
		}
		data, err := readFile(root, e.File, MaxFileBytes)
		if err != nil {
			return Manifest{}, fmt.Errorf("path %q: %w", e.Path, err)
		}
		if total += int64(len(data)); total > MaxSiteBytes {
			return Manifest{}, fmt.Errorf("the files hold more than %d bytes", MaxSiteBytes)
		}
		m.Files = append(m.Files, File{
			Path: e.Path, File: e.File, Type: e.Type, Size: int64(len(data)),
			SHA256: hashOf(data), Immutable: e.Immutable,
		})
	}
	slices.SortFunc(m.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	if err := m.check(); err != nil {
		return Manifest{}, err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	// A rename replaces the manifest whole, so a reader never sees half
	// of it.
	tmp := ManifestName + ".tmp"
	if err := root.WriteFile(tmp, append(data, '\n'), 0o644); err != nil {
		return Manifest{}, fmt.Errorf("write %s: %w", ManifestName, err)
	}
	if err := root.Rename(tmp, ManifestName); err != nil {
		return Manifest{}, fmt.Errorf("write %s: %w", ManifestName, err)
	}
	return m, nil
}

// readFile reads name from root. It refuses a symlink anywhere on the way
// and anything other than a regular file. It also refuses a file of more
// than limit bytes. The root already refuses names that leave the
// directory.
func readFile(root *os.Root, name string, limit int64) ([]byte, error) {
	parts := strings.Split(name, "/")
	for i := range parts {
		p := strings.Join(parts[:i+1], "/")
		fi, err := root.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("file %s does not exist", name)
		}
		if err != nil {
			return nil, fmt.Errorf("file %s: %w", name, err)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("file %s: %s is a symlink", name, p)
		}
		if i < len(parts)-1 && !fi.IsDir() {
			return nil, fmt.Errorf("file %s: %s is not a directory", name, p)
		}
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("file %s: %w", name, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("file %s: %w", name, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("file %s is not a regular file", name)
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("file %s holds %d bytes, more than %d", name, fi.Size(), limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("file %s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file %s grew past %d bytes while it was read", name, limit)
	}
	return data, nil
}
