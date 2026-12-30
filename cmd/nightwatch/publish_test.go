package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
)

// writePublishCapture writes a small capture of NW-12 that stopped with
// the stop reason: a live frame without a followed key, a case frame, a
// 503 answer, the live frame again and a case view of the end. The case
// frame and the case view show the case in a final state. The live view
// never shows the case.
func writePublishCapture(t *testing.T, stop string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "capture")
	at := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	stamp := at.Format(time.RFC3339)
	m := capture.Manifest{Format: capture.Format, CaseID: "NW-12", StopReason: stop}
	for i, a := range []struct {
		kind, path string
		status     int
		body       string
	}{
		{"frames", "/live.json", 200, fmt.Sprintf(`{"configured":false,"setup":"Add a live section to wm-config.json","updated_at":%q}`, stamp)},
		{"frames", "/cases/NW-12/live.json", 200, fmt.Sprintf(`{"case_id":"NW-12","state":"needs_human","page":{"state":"accepted"},`+
			`"acknowledged":{"by":"dana.operator","at":%q},"updated_at":%q}`, stamp, stamp)},
		{"frames", "/live.json", 503, `{"error":"the live view could not be read"}`},
		{"frames", "/live.json", 200, fmt.Sprintf(`{"configured":false,"setup":"Add a live section to wm-config.json","updated_at":%q}`, stamp)},
		{"views", "/v1/incidents/NW-12", 200, fmt.Sprintf(`{"case_id":"NW-12","state":"needs_human","severity":"critical",`+
			`"signal":"baseline_volume_surge","service":"bookings-internal","first_seen":%q,"last_seen":%q,"opened_at":%q}`, stamp, stamp, stamp)},
	} {
		file := fmt.Sprintf("%s/%06d-x.json", a.kind, i+1)
		if err := os.MkdirAll(filepath.Join(dir, a.kind), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(a.body), 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(a.body))
		s := capture.Saved{Seq: i + 1, Path: a.path, Status: a.status, SHA256: hex.EncodeToString(sum[:]), File: file}
		if a.kind == "frames" && a.status == 200 {
			s.UpdatedAt = &at
		}
		if a.kind == "views" {
			m.Views = append(m.Views, capture.Page{Saved: s, Reason: capture.PageEnd})
		} else {
			m.Frames = append(m.Frames, s)
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// demo publish writes the public replay of a capture and says to review
// it, with the review notes. No operator name, config name or service
// name reaches a file.
func TestDemoPublishWritesTheReplay(t *testing.T) {
	dir := writePublishCapture(t, capture.StopFinal)
	out := filepath.Join(t.TempDir(), "public")
	var stdout, stderr bytes.Buffer
	args := []string{"demo", "publish", "-capture", dir, "-case", "NW-12", "-allow-no-live-case", "-out", out, "-app-name", "Booking API",
		"-vendor-name", "Acme Analytics"}
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("demo publish: %v\n%s", err, stderr.String())
	}
	want := fmt.Sprintf("Published NW-12: 2 live frames, 1 case frame and 1 case view in %s, with 1 answer other than 200 left out. "+
		"Review every file before you publish it.\n"+
		"Review notes: No live frame shows NW-12. 0 live frames showed another case, which publish removed. "+
		"0 live frames from before the case's window left the replay. 0 live frames lost the counts of an earlier window.\n", out)
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, " ") != "case index.json live public-manifest.json views" {
		t.Errorf("output = %q", names)
	}
	err = filepath.WalkDir(out, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, private := range []string{"dana.operator", "wm-config", "bookings-internal", "could not be read"} {
			if bytes.Contains(b, []byte(private)) {
				t.Errorf("%s holds %q", path, private)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// demo publish refuses a capture that stopped before the case reached a
// final state, and says how to publish it anyway. With -allow-incomplete,
// it publishes the replay and says that it is labelled incomplete.
func TestDemoPublishOfAnIncompleteCapture(t *testing.T) {
	dir := writePublishCapture(t, capture.StopMax)
	args := []string{"demo", "publish", "-capture", dir, "-case", "NW-12", "-allow-no-live-case", "-app-name", "Booking API",
		"-vendor-name", "Acme Analytics", "-out"}
	var stdout, stderr bytes.Buffer
	out := filepath.Join(t.TempDir(), "public")
	err := run(append(args, out), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), `stop reason "max"`) || !strings.Contains(err.Error(), "pass -allow-incomplete") {
		t.Fatalf("demo publish of an incomplete capture = %v", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("the output directory exists after a refused run")
	}
	if err := run(append(args, out, "-allow-incomplete"), &stdout, &stderr); err != nil {
		t.Fatalf("demo publish -allow-incomplete: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "The replay is labelled incomplete.") {
		t.Errorf("stdout = %q", stdout.String())
	}
}

// demo publish names a missing flag, and refuses names that a public page
// cannot show.
func TestDemoPublishRefusals(t *testing.T) {
	dir := writePublishCapture(t, capture.StopFinal)
	out := filepath.Join(t.TempDir(), "public")
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"no flags", nil, "demo publish: -capture, -case, -out, -app-name and -vendor-name are required"},
		{"no case", []string{"-capture", dir, "-out", out, "-app-name", "A", "-vendor-name", "B"},
			"demo publish: -capture, -case, -out, -app-name and -vendor-name are required"},
		{"an argument", []string{"-capture", dir, "-case", "NW-12", "-out", out, "-app-name", "A", "-vendor-name", "B", "extra"},
			`demo publish: unexpected argument "extra"`},
		{"markup in a name", []string{"-capture", dir, "-case", "NW-12", "-out", out, "-app-name", "<script>", "-vendor-name", "B"},
			"demo publish: the app name must be"},
		{"another case", []string{"-capture", dir, "-case", "NW-13", "-allow-no-live-case", "-out", out, "-app-name", "A",
			"-vendor-name", "B"}, "demo publish: the capture follows NW-12, not NW-13"},
		{"no live frame with the case", []string{"-capture", dir, "-case", "NW-12", "-out", out, "-app-name", "A", "-vendor-name", "B"},
			"demo publish: no live frame shows the case: the live view never shows NW-12, so the replay would show it only on the " +
				"case page; check that this is the case to publish, or pass -allow-no-live-case"},
	} {
		var stdout, stderr bytes.Buffer
		err := run(append([]string{"demo", "publish"}, tt.args...), &stdout, &stderr)
		if err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want %q", tt.name, err, tt.want)
		}
		if _, err := os.Stat(out); !os.IsNotExist(err) {
			t.Errorf("%s: the output directory exists", tt.name)
		}
	}
}
