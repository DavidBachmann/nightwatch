package wakesig

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"sync"
)

const (
	// maxStoreRead bounds how much of the file OpenFileStore reads. Of a
	// larger file it reads the end, where the newest lines are.
	maxStoreRead    = 8 << 20
	maxStoreLine    = 256
	minCompactLines = 1024
)

// FileStore is a ReplayStore in a file of JSON lines, one line per accepted
// nonce. Remember appends a line and syncs the file before it returns.
// OpenFileStore drops expired lines and rewrites the file, and Remember
// rewrites it when expired lines make up most of it. It is safe for
// concurrent use.
type FileStore struct {
	path  string
	clock Clock
	// compactAt is the smallest file that Remember rewrites.
	compactAt int

	mu    sync.Mutex
	file  *os.File
	live  map[string]int64
	lines int
}

type storeLine struct {
	Nonce string `json:"nonce"`
	Last  int64  `json:"last"`
}

// OpenFileStore opens the store at path and creates it when it is missing.
// The directory must exist. It skips malformed lines, such as a line that a
// crash cut short.
func OpenFileStore(path string, clock Clock) (*FileStore, error) {
	if clock == nil {
		return nil, errors.New("wakesig: clock is nil")
	}
	lines, err := readLines(path, maxStoreRead)
	if err != nil {
		return nil, fmt.Errorf("wakesig: read replay store: %w", err)
	}
	s := &FileStore{path: path, clock: clock, compactAt: minCompactLines, live: map[string]int64{}}
	now := clock.Now().Unix()
	for _, line := range lines {
		var l storeLine
		if len(line) > maxStoreLine || json.Unmarshal(line, &l) != nil || !validNonce(l.Nonce) || l.Last < now {
			continue
		}
		s.live[l.Nonce] = max(s.live[l.Nonce], l.Last)
	}
	if err := s.compact(); err != nil {
		return nil, err
	}
	return s, nil
}

// Load returns the nonces that had not expired when the store opened, and
// those remembered since.
func (s *FileStore) Load() (map[string]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.live), nil
}

// Remember appends nonce to the file and syncs it.
func (s *FileStore) Remember(nonce string, last int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return errors.New("wakesig: replay store is closed")
	}
	line, err := json.Marshal(storeLine{Nonce: nonce, Last: last})
	if err != nil {
		return err
	}
	if err := appendLine(s.file, line); err != nil {
		return fmt.Errorf("wakesig: write replay store: %w", err)
	}
	s.live[nonce] = last
	s.lines++
	if s.lines < s.compactAt {
		return nil
	}
	now := s.clock.Now().Unix()
	for n, l := range s.live {
		if l < now {
			delete(s.live, n)
		}
	}
	if s.lines > 2*len(s.live) {
		return s.compact()
	}
	return nil
}

// Close closes the file. Remember fails after Close.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file == nil {
		return nil
	}
	err := s.file.Close()
	s.file = nil
	return err
}

// compact rewrites the file with the live nonces only. The caller holds s.mu
// or owns s alone.
func (s *FileStore) compact() error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for n, l := range s.live {
		if err := enc.Encode(storeLine{Nonce: n, Last: l}); err != nil {
			return err
		}
	}
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	if err := replaceFile(s.path, b.Bytes()); err != nil {
		return fmt.Errorf("wakesig: rewrite replay store: %w", err)
	}
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("wakesig: open replay store: %w", err)
	}
	s.file = f
	s.lines = len(s.live)
	return nil
}

// readLines returns the complete lines in the last limit bytes of the file
// at path. A missing file has no lines. It drops a first line that the limit
// cut and a last line without a newline.
func readLines(path string, limit int64) ([][]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	offset := max(info.Size()-limit, 0)
	data, err := io.ReadAll(io.NewSectionReader(f, offset, info.Size()-offset))
	if err != nil {
		return nil, err
	}
	if offset > 0 {
		_, data, _ = bytes.Cut(data, []byte("\n"))
	}
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		return nil, nil
	}
	return bytes.Split(data[:end], []byte("\n")), nil
}

// replaceFile writes data to path through a temporary file and one rename,
// and syncs the file and its directory.
func replaceFile(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func appendLine(f *os.File, line []byte) error {
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}
