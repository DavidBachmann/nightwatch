package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseShard(t *testing.T) {
	for _, tt := range []struct {
		in        string
		shard, of int
		ok        bool
	}{
		{"1/1", 1, 1, true},
		{"2/3", 2, 3, true},
		{"0/3", 0, 3, true}, // demo.Crawl checks the range
		{"2", 0, 0, false},
		{"a/3", 0, 0, false},
		{"2/b", 0, 0, false},
		{"", 0, 0, false},
		{"1/2/3", 0, 0, false},
	} {
		shard, of, err := parseShard(tt.in)
		if (err == nil) != tt.ok || shard != tt.shard || of != tt.of {
			t.Errorf("parseShard(%q) = %d, %d, %v", tt.in, shard, of, err)
		}
	}
}

func TestDemoFlagWiring(t *testing.T) {
	t.Setenv("NIGHTWATCH_DEMO_INTEGRATION_TOKEN", "integration-secret")
	t.Setenv("NIGHTWATCH_BACKFILL_RUN_KEY", "")
	t.Setenv("TEST_BAD_RUN_KEY", "c2hvcnQ=")
	t.Setenv("TEST_RUN_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	crawl := []string{"demo", "crawl", "-target", "http://127.0.0.1:1"}

	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"no job", []string{"demo"}, "no job given"},
		{"unknown job", []string{"demo", "nope"}, `unknown job "nope"`},
		{"crawl without target", []string{"demo", "crawl"}, "-target is required"},
		{"bad shard", append(crawl, "-shard", "x"), "want i/n"},
		{"shard out of range", append(crawl, "-shard", "4/3"), "shard 4/3"},
		{"backfill with a relative start", append(crawl, "-job-id", "backfill-1", "-start", "next-minute"), "-job-id needs -start"},
		{"backfill starting now", append(crawl, "-job-id", "backfill-1"), "-job-id needs -start"},
		{"backfill without a run key", append(crawl, "-job-id", "backfill-1", "-start", "2026-12-27T03:41:00Z"), "NIGHTWATCH_BACKFILL_RUN_KEY is unset"},
		{"backfill with a bad run key", append(crawl, "-job-id", "backfill-1", "-start", "2026-12-27T03:41:00Z", "-run-key-env", "TEST_BAD_RUN_KEY"), "run key has 5 bytes"},
		{"start off the minute", append(crawl, "-start", "2026-12-27T03:41:30Z"), "not on a minute boundary"},
		{"backfill too late", append(crawl, "-job-id", "backfill-1", "-start", "2020-01-01T00:00:00Z", "-run-key-env", "TEST_RUN_KEY"), "too late"},
		{"receipt for next-minute", []string{"demo", "backfill-receipt", "-config", "x.json", "-job-id", "b-1", "-minute", "next-minute"}, "-minute must be an RFC 3339 minute"},
		{"receipt without a run key", []string{"demo", "backfill-receipt", "-config", "x.json", "-job-id", "b-1", "-minute", "2026-12-27T03:41:00Z"}, "NIGHTWATCH_BACKFILL_RUN_KEY is unset"},
		{"keys without generate", []string{"keys"}, "want the generate subcommand"},
		{"keys for an unknown app", []string{"keys", "generate", "-app", "nope"}, `unknown app "nope"`},
	} {
		var stdout, stderr bytes.Buffer
		err := run(tt.args, &stdout, &stderr)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error = %v, want it to contain %q", tt.name, err, tt.want)
		}
		if strings.Contains(stdout.String()+stderr.String(), "integration-secret") {
			t.Errorf("%s: output contains the integration token", tt.name)
		}
	}
}

func TestDemoOutputCommands(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run([]string{"demo", "backfill-plan"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "\nNIGHTWATCH_BACKFILL_JOB_ID=backfill-") || !strings.Contains(stdout.String(), "\nNIGHTWATCH_BACKFILL_RUN_KEY=") {
		t.Errorf("backfill-plan printed:\n%s", stdout.String())
	}

	stdout.Reset()
	if err := run([]string{"keys", "generate", "-app", "nightwatch-demo-crawl"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "# fly secrets import -a nightwatch-demo-crawl\nNIGHTWATCH_DEMO_INTEGRATION_TOKEN=") ||
		strings.Contains(out, "nightwatch-detector") || strings.Contains(out, "PRIVATE_KEY") {
		t.Errorf("keys generate -app printed:\n%s", out)
	}
}

// demo capture refuses bad flags and settings before it creates the
// directory, and never prints the token.
func TestDemoCaptureRefusals(t *testing.T) {
	const token = "capture-cli-operator-token"
	dir := filepath.Join(t.TempDir(), "capture")
	for _, tt := range []struct {
		name       string
		url, token string
		args       []string
		want       string
	}{
		{"no -out", "", token, nil, "demo capture: -out is required"},
		{"an argument", "", token, []string{"-out", dir, "NW-12"}, `demo capture: unexpected argument "NW-12"`},
		{"a bad case ID", "", token, []string{"-out", dir, "-case", "12"}, `demo capture: case ID "12" must look like NW-42`},
		{"plain http to another host, without a token", "http://detector.test:8081", "", []string{"-out", dir},
			"demo capture: set NIGHTWATCH_TOKEN for detector.test:8081: the token that setup saved goes only to an address on this computer"},
		{"plain http to another host", "http://detector.test:8081", token, []string{"-out", dir},
			"demo capture: plain http goes only to a loopback address such as 127.0.0.1, and detector.test is not one; use https"},
		{"a zero interval", "", token, []string{"-out", dir, "-interval", "0s"}, "demo capture: the interval must be more than 0"},
	} {
		t.Setenv("NIGHTWATCH_URL", tt.url)
		t.Setenv("NIGHTWATCH_TOKEN", tt.token)
		var stdout, stderr bytes.Buffer
		err := run(append([]string{"demo", "capture"}, tt.args...), &stdout, &stderr)
		if err == nil || err.Error() != tt.want {
			t.Errorf("%s: error = %v, want %q", tt.name, err, tt.want)
		}
		if strings.Contains(stdout.String()+stderr.String()+fmt.Sprint(err), token) {
			t.Errorf("%s: the output holds the token", tt.name)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("%s: the directory exists", tt.name)
		}
	}
}

// demo capture reads NIGHTWATCH_URL and NIGHTWATCH_TOKEN, writes the
// manifest, and prints a summary that says not to publish the capture.
// With -max 1ns it stops after the start pages and saves the end pages.
func TestDemoCaptureWritesAManifest(t *testing.T) {
	const token = "capture-cli-operator-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, password, _ := r.BasicAuth(); password != token || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", token)
	dir := filepath.Join(t.TempDir(), "capture")

	var stdout, stderr bytes.Buffer
	if err := run([]string{"demo", "capture", "-out", dir, "-max", "1ns"}, &stdout, &stderr); err != nil {
		t.Fatalf("demo capture: %v\n%s", err, stderr.String())
	}
	want := fmt.Sprintf("Captured no case: 0 frames, 12 pages and 0 case views in %s. It stopped because it reached -max. "+
		"Do not publish the capture.\n", dir)
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if !strings.Contains(stderr.String(), "The capture holds private case data. Do not publish it.") {
		t.Errorf("stderr does not warn about private data:\n%s", stderr.String())
	}
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"stop_reason": "max"`) || strings.Contains(string(b)+stdout.String()+stderr.String(), token) {
		t.Errorf("manifest.json:\n%s", b)
	}
}

// demo capture says when the case view of the end failed, because publish
// then refuses the capture unless it labels the replay incomplete.
func TestDemoCaptureSaysThatTheEndFailed(t *testing.T) {
	const token = "capture-cli-operator-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/incidents/NW-12" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		w.Write([]byte("<html></html>"))
	}))
	defer srv.Close()
	t.Setenv("NIGHTWATCH_URL", srv.URL)
	t.Setenv("NIGHTWATCH_TOKEN", token)
	dir := filepath.Join(t.TempDir(), "capture")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"demo", "capture", "-out", dir, "-case", "NW-12", "-max", "1ns"}, &stdout, &stderr); err != nil {
		t.Fatalf("demo capture: %v\n%s", err, stderr.String())
	}
	want := "The end of the capture is not complete: the case view of the end answered 503. nightwatch demo publish converts it " +
		"only with -allow-incomplete, labelled incomplete.\n"
	if !strings.HasSuffix(stdout.String(), want) {
		t.Errorf("stdout = %q, want it to end with %q", stdout.String(), want)
	}
}
