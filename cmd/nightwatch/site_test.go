package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/site"
)

func writeReplaySite(t *testing.T, page string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte(page), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := site.WriteManifest(dir, []site.Entry{{Path: "/", File: "index.html", Type: "html"}}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDemoServeAndVerifySiteRefusals(t *testing.T) {
	dir := writeReplaySite(t, "<p>replay</p>\n")
	changed := writeReplaySite(t, "<p>replay</p>\n")
	if err := os.WriteFile(filepath.Join(changed, "index.html"), []byte("<p>defaced</p>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"serve without a site", []string{"demo", "serve"}, "demo serve: -site is required"},
		{"serve with an argument", []string{"demo", "serve", "-site", dir, "extra"}, `unexpected argument "extra"`},
		{"serve a changed site", []string{"demo", "serve", "-site", changed, "-listen", "127.0.0.1:0"}, "file index.html holds 15 bytes; the manifest says 14"},
		{"serve a missing site", []string{"demo", "serve", "-site", filepath.Join(dir, "nope")}, "open the site directory"},
		{"serve on a bad address", []string{"demo", "serve", "-site", dir, "-listen", "256.0.0.1:1"}, "demo serve: listen"},
		{"verify without a URL", []string{"demo", "verify-site", "-site", dir}, "-site and -url are required"},
		{"verify over http", []string{"demo", "verify-site", "-site", dir, "-url", "http://127.0.0.1:1"}, "must use https"},
		{"verify with a path", []string{"demo", "verify-site", "-site", dir, "-url", "https://replay.invalid/live"}, "must be an origin"},
		{"verify from a changed local site", []string{"demo", "verify-site", "-site", changed, "-url", "https://replay.invalid"}, "the local site: path /"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := run(tt.args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("run = %v, want an error with %q", err, tt.want)
			}
		})
	}
}

func TestDemoServeAndVerifySiteHelp(t *testing.T) {
	for _, job := range []string{"serve", "verify-site"} {
		var stderr bytes.Buffer
		err := run([]string{"demo", job, "-h"}, io.Discard, &stderr)
		if !errors.Is(err, flag.ErrHelp) || !strings.Contains(stderr.String(), "usage: nightwatch demo "+job) {
			t.Errorf("demo %s -h = %v\n%s", job, err, stderr.String())
		}
	}
}
