package responder

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
)

const (
	// journalTTL is how long the journal keeps an approval. An action
	// lives at most actionsig.MaxLifetime, so a day is ample.
	journalTTL     = 24 * time.Hour
	maxJournalRead = 4 << 20
)

// The phases of an approval in the journal.
const (
	phaseStarted = "started"
	phaseDone    = "done"
)

// journalLine is one line of the journal file.
type journalLine struct {
	ApprovalID string            `json:"approval_id"`
	Phase      string            `json:"phase"`
	At         time.Time         `json:"at"`
	Result     *actionsig.Result `json:"result,omitempty"`
}

// journal records each approval before the first action request and after
// the last answer. Each record syncs the file before it returns. Without a
// path, as in tests, it lives in memory only.
type journal struct {
	mu   sync.Mutex
	file *os.File
	last map[string]journalLine
	// running holds the approvals whose run is in progress in this
	// process.
	running map[string]bool
}

// openJournal reads the journal at path, keeps the approvals of the last
// day and rewrites the file with them. It skips malformed lines, such as a
// line that a crash cut short.
func openJournal(path string, now time.Time) (*journal, error) {
	j := &journal{last: map[string]journalLine{}, running: map[string]bool{}}
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read the journal: %w", err)
	}
	if len(data) > maxJournalRead {
		data = data[len(data)-maxJournalRead:]
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for sc.Scan() {
		var l journalLine
		if json.Unmarshal(sc.Bytes(), &l) != nil || !actionsig.ValidApprovalID(l.ApprovalID) {
			continue
		}
		if (l.Phase != phaseStarted && l.Phase != phaseDone) || (l.Phase == phaseDone && (l.Result == nil || !l.Result.Valid())) {
			continue
		}
		if now.Sub(l.At) < journalTTL {
			j.last[l.ApprovalID] = l
		}
	}
	var b bytes.Buffer
	for _, l := range j.last {
		line, err := json.Marshal(l)
		if err != nil {
			return nil, err
		}
		b.Write(append(line, '\n'))
	}
	tmp := path + ".new"
	if err := writeSynced(tmp, b.Bytes()); err != nil {
		return nil, fmt.Errorf("rewrite the journal: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, fmt.Errorf("rewrite the journal: %w", err)
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the journal: %w", err)
	}
	j.file = f
	return j, nil
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// claim marks the approval as running in this process and returns its
// last record. busy is true when another request runs it now.
func (j *journal) claim(approvalID string) (last journalLine, found, busy bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.running[approvalID] {
		return journalLine{}, false, true
	}
	j.running[approvalID] = true
	last, found = j.last[approvalID]
	return last, found, false
}

// release ends the run of the approval in this process.
func (j *journal) release(approvalID string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	delete(j.running, approvalID)
}

// record writes one line and syncs it.
func (j *journal) record(l journalLine) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.file != nil {
		b, err := json.Marshal(l)
		if err != nil {
			return err
		}
		if _, err := j.file.Write(append(b, '\n')); err != nil {
			return err
		}
		if err := j.file.Sync(); err != nil {
			return err
		}
	}
	j.last[l.ApprovalID] = l
	return nil
}

func (j *journal) close() {
	if j.file != nil {
		j.file.Close()
	}
}
