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

func TestDemoPackWritesTheArchiveOfTheManifest(t *testing.T) {
	dir := writeReplaySite(t, "<p>replay</p>\n")
	out := filepath.Join(t.TempDir(), "site.tar")
	var stdout bytes.Buffer
	if err := run([]string{"demo", "pack", "-site", dir, "-out", out}, &stdout, io.Discard); err != nil {
		t.Fatalf("demo pack: %v", err)
	}
	if !strings.Contains(stdout.String(), "Packed 2 files") || !strings.Contains(stdout.String(), "Release ") {
		t.Errorf("stdout = %q", stdout.String())
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Errorf("the archive: %v", err)
	}
}

func TestDemoPackAndCheckSpriteRefusals(t *testing.T) {
	dir := writeReplaySite(t, "<p>replay</p>\n")
	extra := writeReplaySite(t, "<p>replay</p>\n")
	if err := os.WriteFile(filepath.Join(extra, "notes.txt"), []byte("draft\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exists := filepath.Join(t.TempDir(), "old.tar")
	if err := os.WriteFile(exists, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// An empty token makes the check stop before any request.
	t.Setenv("SPRITES_TOKEN", "")
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"pack without an archive", []string{"demo", "pack", "-site", dir}, "-site and -out are required"},
		{"pack with an argument", []string{"demo", "pack", "-site", dir, "-out", "x.tar", "extra"}, `unexpected argument "extra"`},
		{"pack over an archive", []string{"demo", "pack", "-site", dir, "-out", exists}, "already exists"},
		{"pack an unlisted file", []string{"demo", "pack", "-site", extra, "-out", filepath.Join(t.TempDir(), "x.tar")}, `holds "notes.txt"`},
		{"check without an organization", []string{"demo", "check-sprite", "-sprite", "public-replay"}, "-sprite and -org are required"},
		{"check without a token", []string{"demo", "check-sprite", "-sprite", "public-replay", "-org", "replay-org"}, "1 of 1 checks failed; keep the URL private"},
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
	for _, job := range []string{"pack", "serve", "verify-site", "check-sprite"} {
		var stderr bytes.Buffer
		err := run([]string{"demo", job, "-h"}, io.Discard, &stderr)
		if !errors.Is(err, flag.ErrHelp) || !strings.Contains(stderr.String(), "usage: nightwatch demo "+job) {
			t.Errorf("demo %s -h = %v\n%s", job, err, stderr.String())
		}
	}
}
