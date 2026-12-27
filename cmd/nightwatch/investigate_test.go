package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
// the comparison. The operation choice follows it, and then the identity
// fields, one at a time.
func TestInvestigateAsksInOrderAndRereadsWithApprovedField(t *testing.T) {
	path := writeExport(t)
	s, prompts := scripted("unsure", "2026-12-10 02:00-02:30", "y", "", "n", "y", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, stderr.String())
	}
	before, _, _ := strings.Cut(prompts.String(), "Which credential")
	if n := strings.Count(before, "[yes/no/unsure") + strings.Count(before, "Window in UTC") + strings.Count(before, "[Y/n]"); n != 3 {
		t.Errorf("%d questions before the first answer, want 3:\n%s", n, before)
	}
	order := []string{"unique", "Window in UTC: Enter for 2026-12-10", "Compare routes locally for 2026-12-10 02:00 to 02:30 UTC",
		"Type a number to lead the case", "Which credential", "Which customers"}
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
		{"at the operation choice", "unsure\n\n\n", true},
		{"at the first identity question", "unsure\n\n\n\n", true},
		{"at the second identity question", "unsure\n\n\n\nn\n", true},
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

// writeExpressExport writes a stock pino-http export: raw URLs with a
// private path segment and a query, reused integer request IDs, an aborted
// response with status 200, and a client IP header.
func writeExpressExport(t *testing.T) string {
	t.Helper()
	var b bytes.Buffer
	line := func(day, i int, path, msg string) {
		at := time.Date(2026, 12, day, 2, 10, 0, 0, time.UTC).Add(time.Duration(i) * 100 * time.Millisecond)
		fmt.Fprintf(&b, `{"level":30,"time":%d,"pid":1,"hostname":"worker-%d","req":{"id":%d,"method":"GET","url":"%s?email=secret%%40example.invalid","headers":{"x-forwarded-for":"192.0.2.71"}},"res":{"statusCode":200},"responseTime":8,"msg":%q}`+"\n",
			at.UnixMilli(), i%2, 1+i%50, path, msg)
	}
	for day := 3; day <= 10; day++ {
		for i := range 300 {
			path := fmt.Sprintf("/api/v1/items/private-item-%03d", i%40)
			if day == 10 && i >= 280 {
				path += "/export.csv"
			}
			line(day, i, path, "request completed")
		}
	}
	line(10, 299, "/api/v1/items/private-item-001/export.csv", "request aborted")
	path := filepath.Join(t.TempDir(), "express.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func noRawValues(t *testing.T, where string, text string) {
	t.Helper()
	for _, raw := range []string{"private-item-", "secret", "example.invalid", "192.0.2.71", "?email"} {
		if strings.Contains(text, raw) {
			t.Errorf("%s holds the raw value %q", where, raw)
		}
	}
}

// Logs with raw URLs need approved route templates. The suggestions come
// from the whole file, so a route that first appears on the last night is
// offered too, and they hold placeholders, never values.
func TestInvestigateExpressApprovesSuggestedTemplates(t *testing.T) {
	path := writeExpressExport(t)
	s, prompts := scripted("", "2026-12-10 02:00-02:30", "y", "", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s\n%s", err, prompts.String(), stderr.String())
	}
	if !strings.Contains(prompts.String(), "/api/v1/items/:param1/export.csv") {
		t.Errorf("the late export route was not suggested:\n%s", prompts.String())
	}
	if !strings.Contains(stdout.String(), "20 successful completion lines") {
		t.Errorf("the case does not count the 20 export lines; the aborted response must not count:\n%s", stdout.String())
	}
	noRawValues(t, "prompts", prompts.String())
	noRawValues(t, "stdout", stdout.String())
	noRawValues(t, "stderr", stderr.String())
}

func TestInvestigateExpressNeedsApprovedRoutesInScripts(t *testing.T) {
	path := writeExpressExport(t)
	f := investigateFlags{date: "2026-12-10", from: "02:00", to: "02:30", asJSON: true}
	err := investigate(context.Background(), path, f, session{}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "-routes") {
		t.Fatalf("err = %v, want a request for -routes", err)
	}
	noRawValues(t, "error", err.Error())

	f.routes = "/api/v1/items/:item,/api/v1/items/:item/export.csv"
	dir := t.TempDir()
	f.saveMapping = filepath.Join(dir, "mapping.json")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, f, session{}, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, stderr.String())
	}
	sum := summary(t, stdout.Bytes())
	if sum["successful_reads"] != float64(300) || sum["focus_reads"] != float64(20) || sum["credential_known"] != false {
		t.Errorf("summary = %v", sum)
	}
	saved, err := os.ReadFile(f.saveMapping)
	if err != nil {
		t.Fatal(err)
	}
	noRawValues(t, "stdout", stdout.String())
	noRawValues(t, "saved mapping", string(saved))
}

// answerReader serves one answer per Read call and runs a hook before a
// chosen answer, so a test can change the world between two prompts.
type answerReader struct {
	answers []string
	before  map[int]func()
	next    int
}

func (r *answerReader) Read(p []byte) (int, error) {
	if r.next >= len(r.answers) {
		return 0, io.EOF
	}
	if hook := r.before[r.next]; hook != nil {
		hook()
	}
	n := copy(p, r.answers[r.next]+"\n")
	r.next++
	return n, nil
}

// An identity approval covers the file behind the first answer. A file
// replaced in between keeps the first case on screen, saves nothing and
// shows the new file's preview.
func TestInvestigateStopsWhenTheFileChangesBeforeApproval(t *testing.T) {
	path := writeExport(t)
	dir := t.TempDir()
	f := investigateFlags{
		markdownPath:  filepath.Join(dir, "case.md"),
		reconcilePath: filepath.Join(dir, "ids.txt"),
		watchPath:     filepath.Join(dir, "watch.json"),
		saveMapping:   filepath.Join(dir, "mapping.json"),
	}
	swap := func() {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(data, data[:200]...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	in := &answerReader{answers: []string{"unsure", "2026-12-10 02:00-02:30", "y", "", "y", "n"}, before: map[int]func(){4: swap}}
	var prompts, stdout, stderr bytes.Buffer
	s := session{interactive: true, in: bufio.NewReader(in), out: &prompts}
	err := investigate(context.Background(), path, f, s, &stdout, &stderr)
	if !errors.Is(err, errFileChanged) {
		t.Fatalf("err = %v, want errFileChanged", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "need review") || !strings.Contains(out, "The file changed after the first answer") || !strings.Contains(out, "Import preview") {
		t.Errorf("want the first case, the notice and a fresh preview:\n%s", out)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files written after the file changed: %v", entries)
	}
}

// When the approved templates miss a route, the owner sees how many lines
// match none and can add a template inline, without a mapping file.
func TestInvestigateExpressRecoversUnmatchedLinesInline(t *testing.T) {
	path := writeExpressExport(t)
	s, prompts := scripted("/api/v1/items/:item", "/api/v1/items/:item/export.csv", "2026-12-10 02:00-02:30", "y", "", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, prompts.String())
	}
	if !strings.Contains(prompts.String(), "20 completion lines match no approved template") || !strings.Contains(prompts.String(), "Entry 1 added") {
		t.Errorf("the unmatched count or the counted entry is missing:\n%s", prompts.String())
	}
	if !strings.Contains(stdout.String(), "20 successful completion lines") {
		t.Errorf("the recovered export lines are not in the case:\n%s", stdout.String())
	}
	noRawValues(t, "prompts", prompts.String())
	noRawValues(t, "stdout", stdout.String())
}

// writeOneNight writes only the last night of writeExport: no history.
func writeOneNight(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(writeExport(t))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		if strings.Contains(line, `"reqId":"r-10-`) {
			b.WriteString(line + "\n")
		}
	}
	path := filepath.Join(t.TempDir(), "one-night.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// With one night and no history, the operator picks the export from the
// operations in the window, saves its exact request list and previews the
// watch, in one session: no route typed, no approval repeated, and no claim
// that the operation is new.
func TestInvestigateOneNightChoosesOperationInPlace(t *testing.T) {
	path := writeOneNight(t)
	t.Chdir(t.TempDir())
	list := filepath.Join(t.TempDir(), "requests.csv")
	s, prompts := scripted("yes", "2026-12-10 02:00-02:30", "y", "2", "n", "n", "s", list, "w", "y", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, prompts.String())
	}
	if !strings.Contains(prompts.String(), "2. GET "+exportRoute+"  20") {
		t.Errorf("the export is not offered with its count:\n%s", prompts.String())
	}
	_, led, ok := strings.Cut(stdout.String(), "The case, led by the operation you chose:")
	if !ok || !strings.Contains(led, "20 successful requests") {
		t.Fatalf("no case led by the export:\n%s", stdout.String())
	}
	if strings.Contains(led, " new ") || strings.Contains(strings.ToLower(led), "newly") {
		t.Errorf("a one-night case claims novelty:\n%s", led)
	}
	data, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	ids := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "r-10-") {
			ids++
		}
	}
	if ids != 20 {
		t.Errorf("the request list holds %d IDs, want 20:\n%s", ids, data)
	}
	for _, f := range []string{"nightwatch-watch.json", "nightwatch-mapping.json"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s was not saved: %v", f, err)
		}
	}
	if n := strings.Count(prompts.String(), "[yes/no/unsure"); n != 1 {
		t.Errorf("the ID question came %d times", n)
	}
}

func TestInvestigateStopsCleanlyAtTheNewPrompts(t *testing.T) {
	path := writeOneNight(t)
	for _, tc := range []struct{ name, input string }{
		{"at the operation choice", "yes\n2026-12-10 02:00-02:30\ny\n"},
		{"at the identity questions", "yes\n2026-12-10 02:00-02:30\ny\n2\n"},
		{"at the actions", "yes\n2026-12-10 02:00-02:30\ny\n2\nn\nn\n"},
		{"at the list path", "yes\n2026-12-10 02:00-02:30\ny\n2\nn\nn\ns\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			var prompts, stdout, stderr bytes.Buffer
			s := session{interactive: true, in: bufio.NewReader(strings.NewReader(tc.input)), out: &prompts}
			err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr)
			if !errors.Is(err, errInputClosed) {
				t.Fatalf("err = %v, want errInputClosed", err)
			}
			if !strings.Contains(stdout.String(), "need review") && !strings.Contains(stdout.String(), "successful") {
				t.Error("the case on screen is gone")
			}
			if entries, _ := os.ReadDir("."); len(entries) != 0 {
				t.Errorf("files written after closed input: %v", entries)
			}
		})
	}
}

// A template that may keep a customer value needs its own yes, and no is
// the default. Declined with its placeholder form too, it saves nothing:
// its lines count as unmatched, and the value never reaches the case, an
// error or the saved mapping.
func TestInvestigateExpressReviewsPossibleCustomerValues(t *testing.T) {
	var b bytes.Buffer
	for day := 3; day <= 10; day++ {
		for i := range 100 {
			at := time.Date(2026, 12, day, 2, 10, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
			path := "/api/v1/customers/acme/guests"
			if day == 10 && i >= 90 {
				path = fmt.Sprintf("/api/v1/items/private-item-%03d/export.csv", i)
			}
			fmt.Fprintf(&b, `{"time":%d,"req":{"id":%d,"method":"GET","url":"%s"},"res":{"statusCode":200},"msg":"request completed"}`+"\n", at.UnixMilli(), i, path)
		}
	}
	path := filepath.Join(t.TempDir(), "slug.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	f := investigateFlags{saveMapping: filepath.Join(dir, "mapping.json")}
	s, prompts := scripted("", "n", "n", "", "2026-12-10 02:00-02:30", "y", "", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, f, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, prompts.String())
	}
	if !strings.Contains(prompts.String(), "1 more keep a part that may be a customer value") || !strings.Contains(prompts.String(), "completion lines match no approved template") {
		t.Errorf("the review or the unmatched count is missing:\n%s", prompts.String())
	}
	saved, err := os.ReadFile(f.saveMapping)
	if err != nil {
		t.Fatal(err)
	}
	for where, text := range map[string]string{"case": stdout.String(), "stderr": stderr.String(), "saved mapping": string(saved)} {
		if strings.Contains(text, "acme") || strings.Contains(text, "private-item-") {
			t.Errorf("%s holds a customer value or a raw path", where)
		}
	}
}
