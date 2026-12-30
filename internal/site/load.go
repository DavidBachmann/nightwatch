package site

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"slices"
)

const (
	cacheImmutable  = "public, max-age=31536000, immutable"
	cacheRevalidate = "no-cache"
)

// Site is a loaded site: every file of its manifest, in memory and
// checked. It is safe for concurrent use, because nothing changes it after
// Load.
type Site struct {
	files map[string]*entry
	bytes int64
}

// entry is one served path, ready to send.
type entry struct {
	path         string
	sha256       string
	body         []byte
	contentType  string
	cacheControl string
	etag         string
	// gzipBody is nil when the type is not compressible or gzip saves
	// nothing.
	gzipBody []byte
	gzipETag string
}

// Load reads dir's site.json and every file that it lists into memory. It
// checks each file's size and SHA-256 against the manifest. Any problem
// refuses the whole site.
func Load(dir string) (*Site, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open the site directory: %w", err)
	}
	defer root.Close()

	raw, err := readFile(root, ManifestName, MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	m, err := DecodeManifest(raw)
	if err != nil {
		return nil, err
	}
	s := &Site{files: make(map[string]*entry, len(m.Files))}
	// Two paths may name the same file; it is read and held once.
	bodies := make(map[string][]byte)
	for _, f := range m.Files {
		data, ok := bodies[f.File]
		if !ok {
			if data, err = readFile(root, f.File, MaxFileBytes); err != nil {
				return nil, fmt.Errorf("path %s: %w", f.Path, err)
			}
			bodies[f.File] = data
			s.bytes += int64(len(data))
		}
		if int64(len(data)) != f.Size {
			return nil, fmt.Errorf("path %s: file %s holds %d bytes; the manifest says %d", f.Path, f.File, len(data), f.Size)
		}
		if got := hashOf(data); got != f.SHA256 {
			return nil, fmt.Errorf("path %s: file %s has SHA-256 %s; the manifest says %s", f.Path, f.File, got, f.SHA256)
		}
		e, err := newEntry(f, data)
		if err != nil {
			return nil, fmt.Errorf("path %s: %w", f.Path, err)
		}
		s.files[f.Path] = e
	}
	return s, nil
}

func newEntry(f File, data []byte) (*entry, error) {
	e := &entry{
		path:         f.Path,
		sha256:       f.SHA256,
		body:         data,
		contentType:  contentTypes[f.Type],
		cacheControl: cacheRevalidate,
		etag:         `"` + f.SHA256 + `"`,
	}
	if f.Immutable {
		e.cacheControl = cacheImmutable
	}
	if compressible[f.Type] && len(data) > 0 {
		gz, err := gzipBytes(data)
		if err != nil {
			return nil, err
		}
		if len(gz) < len(data) {
			e.gzipBody = gz
			// A strong ETag names one representation, so the gzip copy
			// gets its own.
			e.gzipETag = `"` + f.SHA256 + `-gzip"`
		}
	}
	return e, nil
}

// gzipBytes compresses data with no name and no time in the header. So the
// same file always gives the same bytes.
func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(data); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Len returns the number of served paths.
func (s *Site) Len() int { return len(s.files) }

// Bytes returns the size of the distinct files, before gzip.
func (s *Site) Bytes() int64 { return s.bytes }

// Paths returns the served paths in order.
func (s *Site) Paths() []string {
	out := make([]string, 0, len(s.files))
	for p := range s.files {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}
