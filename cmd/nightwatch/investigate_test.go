package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	usualRoute  = "/api/v1/items/:itemId"
	exportRoute = "/api/v1/items/:itemId/export.csv"
)

// writeExport writes eight nights of one job: 300 reads at 02:10 UTC from
// one credential. On the last night the final 20 reads use the export route,
// and the last export line appears twice, as a transport repeat would.
func writeExport(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	line := func(day, i int, route string) {
		at := time.Date(2026, 12, day, 2, 10, 0, 0, time.UTC).Add(time.Duration(i) * 100 * time.Millisecond)
		fmt.Fprintf(&b, `{"event":"http.completed","time":%d,"reqId":"r-%d-%d","method":"GET","route":%q,"res":{"statusCode":200},"keyId":"key_1","tenant":"t_%d"}`+"\n",
			at.UnixMilli(), day, i, route, 1+i%7)
	}
	for day := 3; day <= 10; day++ {
		for i := range 300 {
			route := usualRoute
			if day == 10 && i >= 280 {
				route = exportRoute
			}
			line(day, i, route)
		}
	}
	line(10, 299, exportRoute)
	path := filepath.Join(t.TempDir(), "api.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func scripted(answers ...string) (session, *bytes.Buffer) {
	var prompts bytes.Buffer
	in := strings.NewReader(strings.Join(answers, "\n") + "\n")
	return session{interactive: true, in: bufio.NewReader(in), out: &prompts}, &prompts
}

func summary(t *testing.T, out []byte) map[string]any {
	t.Helper()
	var doc struct {
		Summary map[string]any `json:"summary"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("output is not JSON: %v\n%s", err, out)
	}
	return doc.Summary
}

// The first answer needs only the file and a window: no mapping, focus or
// app name. Unsure IDs count every line, and identity fields stay off.
func TestInvestigateFileAloneCountsLinesWhenIDsAreUnsure(t *testing.T) {
	path := writeExport(t)
	for _, tc := range []struct {
		ids          string
		reads, focus float64
	}{
		{"unsure", 301, 21},
		{"yes", 300, 20},
	} {
		t.Run(tc.ids, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			f := investigateFlags{date: "2026-12-10", from: "02:00", to: "02:30", ids: tc.ids, asJSON: true}
			if err := investigate(context.Background(), path, f, session{}, &stdout, &stderr); err != nil {
				t.Fatalf("investigate: %v\n%s", err, stderr.String())
			}
			s := summary(t, stdout.Bytes())
			if s["successful_reads"] != tc.reads || s["focus_reads"] != tc.focus {
				t.Errorf("summary = %v, want %v reads and %v in focus", s, tc.reads, tc.focus)
			}
			if s["credential_known"] != false || s["distinct_tenants_in_focus"] != nil {
				t.Errorf("identity fields were used without approval: %v", s)
			}
		})
	}
}

// The first answer takes three questions: request IDs, one window entry and
// the comparison. Identity fields come after it, one at a time.
func TestInvestigateAsksInOrderAndRereadsWithApprovedField(t *testing.T) {
	path := writeExport(t)
	s, prompts := scripted("unsure", "2026-12-10 02:00-02:30", "y", "n", "y")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, stderr.String())
	}
	before, _, _ := strings.Cut(prompts.String(), "Which credential")
	if n := strings.Count(before, "[yes/no/unsure") + strings.Count(before, "Window in UTC") + strings.Count(before, "[Y/n]"); n != 3 {
		t.Errorf("%d questions before the first answer, want 3:\n%s", n, before)
	}
	order := []string{"unique", "Window in UTC: Enter for 2026-12-10", "Compare routes locally for 2026-12-10 02:00 to 02:30 UTC", "Which credential", "Which customers"}
	text := prompts.String()
	last := -1
	for _, want := range order {
		i := strings.Index(text, want)
		if i < 0 || i < last {
			t.Fatalf("prompt %q missing or out of order in:\n%s", want, text)
		}
		last = i
	}
	out := stdout.String()
	first, again, ok := strings.Cut(out, "The case again")
	if !ok {
		t.Fatalf("no second case after approving the tenant field:\n%s", out)
	}
	if strings.Contains(first, "key_1") || strings.Contains(again, "key_1") {
		t.Error("the credential appears although its question got no")
	}
	if !strings.Contains(again, "t_") {
		t.Error("the second case lists no tenant refs after approval")
	}
}

// Closed input is never an answer. At every prompt, including after a
// partial answer without a newline, the run stops, trusts nothing new and
// writes no file. A case already on screen stays there.
func TestInvestigateStopsCleanlyWhenInputCloses(t *testing.T) {
	path := writeExport(t)
	for _, tc := range []struct {
		name, input string
		caseShown   bool
	}{
		{"at the ID question", "", false},
		{"inside the window entry", "unsure\n2026-12-10 02:00-02:3", false},
		{"at the comparison", "unsure\n2026-12-10 02:00-02:30\n", false},
		{"at the first identity question", "unsure\n\n\n", true},
		{"at the second identity question", "unsure\n\n\nn\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			f := investigateFlags{
				markdownPath:  filepath.Join(dir, "case.md"),
				reconcilePath: filepath.Join(dir, "ids.txt"),
				watchPath:     filepath.Join(dir, "watch.json"),
				saveMapping:   filepath.Join(dir, "mapping.json"),
			}
			var prompts, stdout, stderr bytes.Buffer
			s := session{interactive: true, in: bufio.NewReader(strings.NewReader(tc.input)), out: &prompts}
			err := investigate(context.Background(), path, f, s, &stdout, &stderr)
			if !errors.Is(err, errInputClosed) {
				t.Fatalf("err = %v, want errInputClosed", err)
			}
			if shown := strings.Contains(stdout.String(), "need review"); shown != tc.caseShown {
				t.Errorf("case shown = %v, want %v", shown, tc.caseShown)
			}
			entries, _ := os.ReadDir(dir)
			if len(entries) != 0 {
				t.Errorf("files written after closed input: %v", entries)
			}
		})
	}
}

func TestParseWindowEntry(t *testing.T) {
	for _, tc := range []struct{ entry, date, from, to string }{
		{"2026-12-10", "2026-12-10", "00:00", "24:00"},
		{"2026-12-10 02:00-02:30", "2026-12-10", "02:00", "02:30"},
		{"2026-12-10 02:00 02:30", "2026-12-10", "02:00", "02:30"},
		{"02:00-02:30", "2026-12-09", "02:00", "02:30"},
	} {
		date, from, to, err := parseWindowEntry(tc.entry, "2026-12-09")
		if err != nil || date != tc.date || from != tc.from || to != tc.to {
			t.Errorf("%q = %s %s %s, %v", tc.entry, date, from, to, err)
		}
	}
	if _, _, _, err := parseWindowEntry("tomorrow at noon", "2026-12-09"); err == nil {
		t.Error("a free-text window was accepted")
	}
}

func TestInvestigateWithoutWindowNeverGuesses(t *testing.T) {
	path := writeExport(t)
	var stdout, stderr bytes.Buffer
	err := investigate(context.Background(), path, investigateFlags{ids: "unsure"}, session{}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "2026-12-03") || !strings.Contains(err.Error(), "2026-12-10") {
		t.Fatalf("err = %v, want the dates the file holds", err)
	}
}

func TestInvestigationWindow(t *testing.T) {
	for _, tc := range []struct{ from, to, want string }{
		{"03:30", "04:00", "2026-12-28 03:30 to 04:00 UTC"},
		{"00:00", "24:00", "2026-12-28 00:00 to 24:00 UTC"},
		{"23:30", "00:30", "2026-12-28 23:30 to 00:30 UTC"},
	} {
		w, err := investigationWindow("2026-12-28", tc.from, tc.to, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		if got := windowLabel(w); got != tc.want {
			t.Errorf("%s-%s = %q, want %q", tc.from, tc.to, got, tc.want)
		}
	}
}

func TestImportLabel(t *testing.T) {
	if got := importLabel("/tmp/My Export (1).jsonl"); got != "local-My-Export-1" {
		t.Errorf("importLabel = %q", got)
	}
}
