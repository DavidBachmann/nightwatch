package notifier

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	// maxJournalRead bounds how much of the receipt file the notifier reads
	// at start. Of a larger file it reads the end, where the newest lines
	// are. Compaction keeps the file far smaller.
	maxJournalRead  = 16 << 20
	maxJournalLine  = 2 << 10
	minCompactLines = 1024
)

// receiptLine is one accepted message in the receipt file.
type receiptLine struct {
	Key      string           `json:"key"`
	StoredAt time.Time        `json:"stored_at"`
	Response acceptedResponse `json:"response"`
}

// receiptJournal is the receipt file on the Sprite's disk: one JSON line per
// accepted message, synced on every append. The disk keeps it while the Sprite
// sleeps.
type receiptJournal struct {
	path  string
	file  *os.File
	lines int
}

// openReceiptJournal reads the receipt file at path, which may be missing.
// It skips malformed lines, such as a line that a crash cut short. The
// caller must call rewrite before append.
func openReceiptJournal(path string) (*receiptJournal, []receiptLine, error) {
	raw, err := readLines(path, maxJournalRead)
	if err != nil {
		return nil, nil, fmt.Errorf("read receipt file: %w", err)
	}
	var lines []receiptLine
	for _, b := range raw {
		var l receiptLine
		if len(b) > maxJournalLine || json.Unmarshal(b, &l) != nil || !validIdempotencyKey(l.Key) || !l.Response.valid() {
			continue
		}
		lines = append(lines, l)
	}
	return &receiptJournal{path: path}, lines, nil
}

// rewrite replaces the file with lines and opens it for appends.
func (j *receiptJournal) rewrite(lines []receiptLine) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, l := range lines {
		if err := enc.Encode(l); err != nil {
			return err
		}
	}
	j.close()
	if err := replaceFile(j.path, b.Bytes()); err != nil {
		return fmt.Errorf("rewrite receipt file: %w", err)
	}
	f, err := os.OpenFile(j.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open receipt file: %w", err)
	}
	j.file, j.lines = f, len(lines)
	return nil
}

func (j *receiptJournal) append(l receiptLine) error {
	if j.file == nil {
		return errors.New("receipt file is closed")
	}
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if _, err := j.file.Write(append(b, '\n')); err != nil {
		return fmt.Errorf("write receipt file: %w", err)
	}
	if err := j.file.Sync(); err != nil {
		return fmt.Errorf("sync receipt file: %w", err)
	}
	j.lines++
	return nil
}

func (j *receiptJournal) close() error {
	if j.file == nil {
		return nil
	}
	err := j.file.Close()
	j.file = nil
	return err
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
