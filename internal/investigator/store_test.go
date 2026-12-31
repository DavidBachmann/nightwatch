package investigator

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/model/fake"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

var storeStart = time.Date(2026, 12, 27, 3, 45, 0, 0, time.UTC)

func storedResult(jobID string) *Result {
	return &Result{JobID: jobID, Status: StatusReported, Trace: []TraceEntry{},
		Report: &report.Report{Assessment: report.AssessmentSuspectedMisuse, Summary: "s", Source: report.SourceModel}}
}

// openStore persists a new store on dir and closes it when the test ends.
func openStore(t *testing.T, dir string, clk Clock) *jobStore {
	t.Helper()
	s := newJobStore(clk)
	if err := s.persist(dir); err != nil {
		t.Fatalf("persist: %v", err)
	}
	t.Cleanup(s.close)
	return s
}

func finishJob(t *testing.T, s *jobStore, jobID, caseID string) {
	t.Helper()
	if _, found, err := s.begin(jobID, caseID); found || err != nil {
		t.Fatalf("begin %s: found %t, %v", jobID, found, err)
	}
	if err := s.finish(jobID, caseID, storedResult(jobID)); err != nil {
		t.Fatalf("finish %s: %v", jobID, err)
	}
}

func fileLines(t *testing.T, dir string) []storedJob {
	t.Helper()
	jobs, err := readJobFile(filepath.Join(dir, jobsFileName))
	if err != nil {
		t.Fatal(err)
	}
	return jobs
}

func TestJobStoreSurvivesAReload(t *testing.T) {
	dir := t.TempDir()
	clk := clock.NewFake(storeStart)
	first := openStore(t, dir, clk)
	finishJob(t, first, "job-1", "NW-42")
	first.close()

	second := openStore(t, dir, clk)
	res, found, err := second.begin("job-1", "NW-42")
	if err != nil || !found || res.JobID != "job-1" || res.Report.Assessment != report.AssessmentSuspectedMisuse {
		t.Fatalf("begin after reload = %+v, %t, %v", res, found, err)
	}
	if _, _, err := second.begin("job-1", "NW-43"); !errors.Is(err, errJobConflict) {
		t.Errorf("another case got %v, want errJobConflict", err)
	}
}

func TestJobStoreLoadDropsExpiredAndCompacts(t *testing.T) {
	dir := t.TempDir()
	clk := clock.NewFake(storeStart)
	s := openStore(t, dir, clk)
	finishJob(t, s, "job-old", "NW-1")
	clk.Advance(23 * time.Hour)
	finishJob(t, s, "job-new", "NW-2")
	s.close()

	// A crash can cut the last line short; a duplicate keeps the later copy.
	path := filepath.Join(dir, jobsFileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	dup, _ := json.Marshal(storedJob{JobID: "job-new", CaseID: "NW-2", StoredAt: clk.Now(), Result: Result{JobID: "job-new", Status: StatusNeedsHuman}})
	f.Write(append(dup, '\n'))
	f.WriteString(`{"job_id":"job-torn","case_id":"NW-3","stor`)
	f.Close()

	clk.Advance(2 * time.Hour)
	reloaded := openStore(t, dir, clk)
	if _, found, _ := reloaded.begin("job-old", "NW-1"); found {
		t.Error("an entry older than 24 hours survived the load")
	}
	res, found, _ := reloaded.begin("job-new", "NW-2")
	if !found || res.Status != StatusNeedsHuman {
		t.Errorf("job-new = %+v, %t; want the later copy", res, found)
	}
	lines := fileLines(t, dir)
	if len(lines) != 1 || lines[0].JobID != "job-new" {
		t.Errorf("file after load holds %+v, want only job-new", lines)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "job-torn") {
		t.Error("the torn line survived the compaction")
	}
	if _, err := os.Stat(path + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary file left behind: %v", err)
	}
}

func TestJobStoreAppendsOneSyncedLinePerResult(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir, clock.NewFake(storeStart))
	finishJob(t, s, "job-a", "NW-1")
	finishJob(t, s, "job-b", "NW-1")
	if err := s.finish("job-c", "NW-1", nil); err != nil {
		t.Fatal(err)
	}
	lines := fileLines(t, dir)
	if len(lines) != 2 || lines[0].JobID != "job-a" || lines[1].JobID != "job-b" || !lines[0].StoredAt.Equal(storeStart) {
		t.Errorf("file holds %+v", lines)
	}
}

func TestJobStoreBoundsTheFile(t *testing.T) {
	dir := t.TempDir()
	s := newJobStore(clock.NewFake(storeStart))
	s.maxBytes = 4 << 10
	if err := s.persist(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	for i := range 40 {
		finishJob(t, s, "job-"+string(rune('A'+i)), "NW-1")
	}
	info, err := os.Stat(filepath.Join(dir, jobsFileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > s.maxBytes {
		t.Errorf("job file is %d bytes, bound %d", info.Size(), s.maxBytes)
	}
	lines := fileLines(t, dir)
	if len(lines) == 0 || len(lines) == 40 || lines[len(lines)-1].JobID != "job-"+string(rune('A'+39)) {
		t.Errorf("file holds %d lines; want the newest jobs only", len(lines))
	}
	if _, found, _ := s.begin("job-A", "NW-1"); found {
		t.Error("memory kept an entry the file dropped")
	}
}

func TestJobStoreKeepsWorkingWithoutADisk(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newJobStore(clock.NewFake(storeStart))
	if err := s.persist(notADir); err == nil {
		t.Fatal("persist on a file succeeded")
	}
	finishJob(t, s, "job-1", "NW-1")
	if _, found, _ := s.begin("job-1", "NW-1"); !found || s.persistent() {
		t.Errorf("found %t, persistent %t", found, s.persistent())
	}
}

func TestJobStoreRefusesADamagedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, jobsFileName)
	long := bytes.Repeat([]byte("x"), maxLineBytes+1)
	if err := os.WriteFile(path, long, 0o600); err != nil {
		t.Fatal(err)
	}
	s := newJobStore(clock.NewFake(storeStart))
	if err := s.persist(dir); err == nil || !strings.Contains(err.Error(), bufio.ErrTooLong.Error()) {
		t.Fatalf("persist = %v", err)
	}
	if info, _ := os.Stat(path); info.Size() != int64(len(long)) {
		t.Error("a refused file was changed")
	}
}

// TestRepeatedJobAfterRestartReturnsStoredResult runs a job, starts a new
// investigator on the same state directory, and repeats the job ID.
func TestRepeatedJobAfterRestartReturnsStoredResult(t *testing.T) {
	p := fake.New()
	e := newEnv(t, setup{provider: p})
	e.seedAttack()
	p.Push(e.gather(submit("s1", attackSubmission()))...)
	job := e.job("job-restart", RoleExpert)
	first, firstRaw := e.run(job)
	if first.Status != StatusReported {
		t.Fatalf("first = %s", firstRaw)
	}

	after := fake.New()
	e.start(after)
	job.Grant = e.grant("job-restart-retry", allTools)
	second, secondRaw := e.run(job)

	if !bytes.Equal(bytes.TrimSpace(firstRaw), bytes.TrimSpace(secondRaw)) || second.Report.Source != report.SourceModel {
		t.Errorf("first %s\nsecond %s", firstRaw, secondRaw)
	}
	if n := len(after.Requests()); n != 0 {
		t.Errorf("the new process ran the job again: %d model requests", n)
	}
}
