package demo

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/first-run.jsonl from the demo's output")

// firstRunCapture holds the demo's untouched log output from the requests
// in TestAppRecordsEveryRequest. Tests outside this package read it as a
// developer's first export.
const firstRunCapture = "testdata/first-run.jsonl"

// varying matches the parts of a log line that change between runs: the
// wall-clock time, the random listen port and the random server request IDs.
var varying = []struct {
	pattern *regexp.Regexp
	stable  []byte
}{
	{regexp.MustCompile(`"time":"[^"]*"`), []byte(`"time":"T"`)},
	{regexp.MustCompile(`"addr":"[^"]*"`), []byte(`"addr":"A"`)},
	{regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), []byte("U")},
}

func stableLines(output []byte) [][]byte {
	lines := bytes.Split(bytes.TrimSpace(output), []byte("\n"))
	for i, line := range lines {
		for _, v := range varying {
			line = v.pattern.ReplaceAll(line, v.stable)
		}
		lines[i] = line
	}
	return lines
}

// checkFirstRunCapture keeps the committed capture in step with the demo.
// With -update it writes output as the new capture.
func checkFirstRunCapture(t *testing.T, output []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(firstRunCapture), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(firstRunCapture, output, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	committed, err := os.ReadFile(firstRunCapture)
	if err != nil {
		t.Fatalf("read the capture: %v; run go test ./internal/demo -run TestAppRecordsEveryRequest -update", err)
	}
	got, want := stableLines(output), stableLines(committed)
	if !slices.EqualFunc(got, want, bytes.Equal) {
		t.Errorf("the demo's output no longer matches %s; run go test ./internal/demo -run TestAppRecordsEveryRequest -update\ngot:\n%s\nwant:\n%s",
			firstRunCapture, bytes.Join(got, []byte("\n")), bytes.Join(want, []byte("\n")))
	}
}

func TestFirstRunCaptureMapsAutomatically(t *testing.T) {
	committed, err := os.ReadFile(firstRunCapture)
	if err != nil {
		t.Fatal(err)
	}
	checkFirstRun(t, committed)
}
