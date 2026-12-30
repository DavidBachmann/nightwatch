package site

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

// packTime is the time of every archive entry. A fixed time keeps the
// archive the same for the same site.
var packTime = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// Packed describes an archive that Pack wrote. Files counts site.json and
// the distinct files that it lists, and Bytes their size. Release is the
// first 12 hex digits of the SHA-256 of site.json, which names one release
// of the site.
type Packed struct {
	Files   int
	Bytes   int64
	Release string
}

// Pack writes a tar archive of the site in dir to w. The archive holds
// site.json, the files that it lists and their directories, and nothing
// else. Pack first runs Load's checks: regular files only, no symlink, and
// each size and SHA-256 as the manifest says. It then refuses a directory
// that holds any other entry, such as an unlisted file, a symlink or an
// empty directory. The archive holds the bytes that the checks read, so a
// file that changes while Pack runs cannot get in.
func Pack(dir string, w io.Writer) (Packed, error) {
	c, err := readSite(dir)
	if err != nil {
		return Packed{}, err
	}
	dirs := map[string]bool{}
	for name := range c.files {
		for d := path.Dir(name); d != "."; d = path.Dir(d) {
			dirs[d] = true
		}
	}
	if err := checkNothingElse(dir, c.files, dirs); err != nil {
		return Packed{}, err
	}

	names := []string{ManifestName}
	for name := range c.files {
		names = append(names, name)
	}
	for d := range dirs {
		names = append(names, d+"/")
	}
	// A directory sorts before its files, because its name is a prefix of
	// theirs.
	slices.Sort(names)

	tw := tar.NewWriter(w)
	p := Packed{Files: len(c.files) + 1, Release: hashOf(c.raw)[:tagLen]}
	for _, name := range names {
		if strings.HasSuffix(name, "/") {
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755, ModTime: packTime}); err != nil {
				return Packed{}, fmt.Errorf("write the archive: %w", err)
			}
			continue
		}
		data := c.files[name]
		if name == ManifestName {
			data = c.raw
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o644, Size: int64(len(data)), ModTime: packTime}); err != nil {
			return Packed{}, fmt.Errorf("write the archive: %w", err)
		}
		if _, err := tw.Write(data); err != nil {
			return Packed{}, fmt.Errorf("write the archive: %w", err)
		}
		p.Bytes += int64(len(data))
	}
	if err := tw.Close(); err != nil {
		return Packed{}, fmt.Errorf("write the archive: %w", err)
	}
	return p, nil
}

// checkNothingElse refuses every entry of dir other than site.json, the
// listed files and the directories on the way to them.
func checkNothingElse(dir string, files map[string][]byte, dirs map[string]bool) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open the site directory: %w", err)
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return fmt.Errorf("read the site directory: %w", err)
		case name == ".":
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			return fmt.Errorf("the site directory holds the symlink %q; it may hold only %s and the files that it lists", name, ManifestName)
		case d.IsDir() && dirs[name]:
			return nil
		case d.IsDir():
			return fmt.Errorf("the site directory holds the directory %q, which holds no file that %s lists; remove it", name, ManifestName)
		case !d.Type().IsRegular():
			return fmt.Errorf("the site directory holds %q, which is not a regular file", name)
		case name == ManifestName:
			return nil
		}
		if _, ok := files[name]; !ok {
			return fmt.Errorf("the site directory holds %q, which %s does not list; remove it, or render the site again", name, ManifestName)
		}
		return nil
	})
}

// PackFile writes the archive of the site in dir to out, a new file. It
// refuses a file that exists, and removes its own file when a step fails.
func PackFile(dir, out string) (Packed, error) {
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return Packed{}, fmt.Errorf("%s already exists; give each release a new archive", out)
	}
	if err != nil {
		return Packed{}, fmt.Errorf("create the archive: %w", err)
	}
	p, err := Pack(dir, f)
	if cerr := f.Close(); err == nil && cerr != nil {
		err = fmt.Errorf("write the archive: %w", cerr)
	}
	if err != nil {
		os.Remove(out)
		return Packed{}, err
	}
	return p, nil
}
