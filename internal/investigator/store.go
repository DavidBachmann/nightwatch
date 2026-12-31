package investigator

import (
	"bufio"
	"bytes"
	"container/list"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Bounds of the job store.
const (
	jobTTL = 24 * time.Hour
	// defaultMaxStoredJobs is far above a day of jobs for one installation.
	defaultMaxStoredJobs = 1000
	// defaultMaxFileBytes bounds the job file. An append that passes it
	// rewrites the file from memory, and a rewrite drops the oldest entries
	// until the file is at most half this size.
	defaultMaxFileBytes = 32 << 20
	// maxLineBytes bounds one line on load. The store never writes a line
	// this long, so a longer one means the file is damaged.
	maxLineBytes = 4 << 20

	jobsFileName = "jobs.jsonl"
)

var (
	errJobRunning  = errors.New("job is running")
	errJobConflict = errors.New("job ID belongs to another case")
)

// jobStore remembers each finished job's result for 24 hours, so that a
// retry from the detector gets the first answer instead of a second
// investigation.
//
// After persist, the store also appends each result to a JSON lines file and
// syncs it, and a new process loads that file. A Sprite can restart its
// services when it wakes, so the file is what makes a retry after a wake return the
// stored result. A job that was running when the process died has no result
// on file, so its retry runs it again.
type jobStore struct {
	clock      Clock
	maxEntries int
	maxBytes   int64

	mu sync.Mutex
	// order holds entries oldest first. Every entry lives for the same TTL,
	// so the oldest entry also expires first.
	order   *list.List
	entries map[string]*list.Element
	// running maps the ID of each running job to its case ID.
	running map[string]string
	// path is empty while the store lives in memory only.
	path      string
	file      *os.File
	fileBytes int64
}

// storedJob is one entry, and one line of the job file.
type storedJob struct {
	JobID    string    `json:"job_id"`
	CaseID   string    `json:"case_id"`
	StoredAt time.Time `json:"stored_at"`
	Result   Result    `json:"result"`
}

func newJobStore(clock Clock) *jobStore {
	return &jobStore{
		clock:      clock,
		maxEntries: defaultMaxStoredJobs,
		maxBytes:   defaultMaxFileBytes,
		order:      list.New(),
		entries:    map[string]*list.Element{},
		running:    map[string]string{},
	}
}

// persist loads the job file in dir, drops entries older than 24 hours,
// rewrites the file with the rest and keeps it open for appends. It skips
// lines that do not parse, such as a line cut short by a crash. On error the
// file stays as it was and the store keeps working in memory.
func (s *jobStore) persist(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	path := filepath.Join(dir, jobsFileName)
	loaded, err := readJobFile(path)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	for _, j := range loaded {
		if now.Sub(j.StoredAt) < jobTTL {
			s.put(j)
		}
	}
	s.path = path
	if err := s.rewrite(); err != nil {
		s.path = ""
		return err
	}
	return nil
}

// readJobFile returns the parsable lines of the job file in order. A
// missing file holds no jobs.
func readJobFile(path string) ([]storedJob, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open job file: %w", err)
	}
	defer f.Close()
	var out []storedJob
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), maxLineBytes)
	for sc.Scan() {
		var j storedJob
		if json.Unmarshal(sc.Bytes(), &j) != nil || j.JobID == "" {
			continue
		}
		out = append(out, j)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read job file: %w", err)
	}
	return out, nil
}

// begin returns the stored result of a finished job. Otherwise it claims the
// job ID for the caller, who must call finish. It returns errJobRunning when
// the job is still running and errJobConflict when the ID belongs to a job
// for another case.
func (s *jobStore) begin(jobID, caseID string) (Result, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dropExpired()
	if e, ok := s.entries[jobID]; ok {
		stored := e.Value.(storedJob)
		if stored.CaseID != caseID {
			return Result{}, false, errJobConflict
		}
		return stored.Result, true, nil
	}
	if running, ok := s.running[jobID]; ok {
		if running != caseID {
			return Result{}, false, errJobConflict
		}
		return Result{}, false, errJobRunning
	}
	s.running[jobID] = caseID
	return Result{}, false, nil
}

// finish releases the job ID and stores res when it is not nil. The result
// is in memory even when the error says that writing it to the file failed.
func (s *jobStore) finish(jobID, caseID string, res *Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.running, jobID)
	if res == nil {
		return nil
	}
	j := storedJob{JobID: jobID, CaseID: caseID, StoredAt: s.clock.Now(), Result: *res}
	s.put(j)
	if s.file == nil {
		return nil
	}
	line, err := json.Marshal(j)
	if err != nil {
		return fmt.Errorf("encode job %s: %w", jobID, err)
	}
	switch err := s.appendLine(line); {
	case err != nil:
		// A failed write may leave half a line, which would join the next
		// one. A rewrite from memory starts a clean file.
		return s.rewriteOrForget(fmt.Errorf("append to job file: %w", err))
	case s.fileBytes > s.maxBytes:
		return s.rewriteOrForget(nil)
	}
	return nil
}

// rewriteOrForget rewrites the job file. When that fails, the store stops
// using the file, because its state on disk is no longer known.
func (s *jobStore) rewriteOrForget(cause error) error {
	err := s.rewrite()
	if err == nil {
		return nil
	}
	s.closeFile()
	s.path = ""
	return fmt.Errorf("%w; results stay in memory only", errors.Join(cause, err))
}

func (s *jobStore) appendLine(line []byte) error {
	n, err := s.file.Write(append(line, '\n'))
	s.fileBytes += int64(n)
	if err != nil {
		return err
	}
	return s.file.Sync()
}

// put adds or replaces an entry and keeps at most maxEntries.
func (s *jobStore) put(j storedJob) {
	if e, ok := s.entries[j.JobID]; ok {
		s.order.Remove(e)
	}
	s.entries[j.JobID] = s.order.PushBack(j)
	for s.order.Len() > s.maxEntries {
		s.remove(s.order.Front())
	}
}

// rewrite writes every entry to a new file, syncs it and renames it over the
// job file, so a crash leaves either the old file or the new one. When the
// entries need more than half of maxBytes, it drops the oldest first.
func (s *jobStore) rewrite() error {
	lines := make([][]byte, 0, s.order.Len())
	var total int64
	for e := s.order.Front(); e != nil; e = e.Next() {
		line, err := json.Marshal(e.Value.(storedJob))
		if err != nil {
			return fmt.Errorf("encode job file: %w", err)
		}
		lines = append(lines, line)
		total += int64(len(line)) + 1
	}
	for len(lines) > 0 && total > s.maxBytes/2 {
		total -= int64(len(lines[0])) + 1
		lines = lines[1:]
		s.remove(s.order.Front())
	}

	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create job file: %w", err)
	}
	var buf bytes.Buffer
	for _, line := range lines {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	_, err = f.Write(buf.Bytes())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write job file: %w", err)
	}
	if err := syncDir(filepath.Dir(s.path)); err != nil {
		return err
	}

	s.closeFile()
	s.file, err = os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open job file: %w", err)
	}
	s.fileBytes = total
	return nil
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open state directory: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync state directory: %w", err)
	}
	return nil
}

// persistent reports whether results go to the job file.
func (s *jobStore) persistent() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.file != nil
}

// close closes the job file. Later results stay in memory only.
func (s *jobStore) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeFile()
}

func (s *jobStore) closeFile() {
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
}

func (s *jobStore) dropExpired() {
	now := s.clock.Now()
	for e := s.order.Front(); e != nil; e = s.order.Front() {
		if now.Sub(e.Value.(storedJob).StoredAt) < jobTTL {
			return
		}
		s.remove(e)
	}
}

func (s *jobStore) remove(e *list.Element) {
	delete(s.entries, e.Value.(storedJob).JobID)
	s.order.Remove(e)
}
