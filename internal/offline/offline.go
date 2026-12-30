// Package offline reads the files of a private capture, of a public replay
// and of a site: nightwatch demo publish and nightwatch demo render use it
// on the operator's computer, and internal/site uses it to load a site.
//
// A Dir reads only inside its directory. It follows no symlink, opens only
// regular files, and checks the size of a file before it reads it. It also
// bounds the bytes that it reads in all. Decode reads one JSON value
// strictly: no unknown field, no repeated key and nothing after the value.
package offline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Dir reads the files of one directory within a total bound.
type Dir struct {
	root *os.Root
	left int64
}

// Open opens dir for reads of at most total bytes in all.
func Open(dir string, total int64) (*Dir, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Dir{root: root, left: total}, nil
}

// Close closes the directory.
func (d *Dir) Close() error { return d.root.Close() }

// Read reads name, a slash path inside the directory, of at most limit
// bytes. It refuses a symlink anywhere on the way, anything other than a
// regular file, a file over limit and a read past the total bound.
func (d *Dir) Read(name string, limit int64) ([]byte, error) {
	limit = min(limit, d.left)
	b, err := readFile(d.root, name, limit)
	if err != nil {
		return nil, err
	}
	d.left -= int64(len(b))
	return b, nil
}

// ReadPath reads the regular file at path, of at most limit bytes. It
// refuses a path whose last part is a symlink.
func ReadPath(path string, limit int64) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readFile(root, filepath.Base(path), limit)
}

// readFile reads for this package and for internal/site: the root refuses
// a name that leaves the directory, and the walk refuses a symlink on the
// way.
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
		// An open of a FIFO waits for a writer, and an open of a device can
		// act on it, so the type is checked before the open.
		if i == len(parts)-1 && !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("file %s is not a regular file", name)
		}
	}
	// The file can change between the check and the open. openFlags keep
	// the open from following a symlink or waiting on a FIFO, and the check
	// of the open file below refuses a file that replaced it.
	f, err := root.OpenFile(name, os.O_RDONLY|openFlags, 0)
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
		return nil, fmt.Errorf("file %s holds %d bytes, more than the %d that this read allows", name, fi.Size(), limit)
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

// Decode reads exactly one JSON value from b into v. It refuses a field
// that v does not have, a key that repeats within an object, and any data
// after the value. Its errors never quote a key or a value.
func Decode(b []byte, v any) error {
	if err := checkKeys(b); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return decodeError(err)
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("data after the JSON value")
	}
	return nil
}

// decodeError describes a decode error without the key or the value
// that caused it. A type error names the field by the path of v's type.
func decodeError(err error) error {
	var te *json.UnmarshalTypeError
	var se *json.SyntaxError
	switch {
	case errors.As(err, &te) && te.Field != "":
		return fmt.Errorf("the field %s holds a value of another type", te.Field)
	case errors.As(err, &se):
		return fmt.Errorf("not valid JSON at byte %d", se.Offset)
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		return errors.New("a field that the type does not have")
	}
	return errors.New("a value that does not fit the type")
}

// checkKeys refuses an object that holds a key twice. encoding/json
// matches keys to fields without regard to case, so keys that differ
// only in case count as the same key.
func checkKeys(b []byte) error {
	type object struct {
		keys    map[string]bool
		wantKey bool
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	// stack holds nil for an array.
	var stack []*object
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("not valid JSON")
		}
		var top *object
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, &object{keys: map[string]bool{}, wantKey: true})
				continue
			case '[':
				stack = append(stack, nil)
				continue
			}
			stack = stack[:len(stack)-1]
			if len(stack) > 0 {
				top = stack[len(stack)-1]
			} else {
				top = nil
			}
		case string:
			if top != nil && top.wantKey {
				k := strings.ToLower(strings.ToUpper(t))
				if top.keys[k] {
					return errors.New("an object holds the same key twice")
				}
				top.keys[k], top.wantKey = true, false
				continue
			}
		}
		// A value ended, so an object wants its next key.
		if top != nil {
			top.wantKey = true
		}
	}
}
