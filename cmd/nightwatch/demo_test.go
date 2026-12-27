package main

import (
	"bytes"
	"encoding/base64"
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
		strings.Contains(out, "nightwatch-watchman") || strings.Contains(out, "PRIVATE_KEY") {
		t.Errorf("keys generate -app printed:\n%s", out)
	}
}
