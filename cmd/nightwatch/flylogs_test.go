package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// flyLogsMarker sits in every text field of meta in a synthetic fly logs
// --json capture, and flyLogsNumber in every number field. Nightwatch never
// reads meta, so no output may hold either.
const (
	flyLogsMarker = "NW_META_SENTINEL"
	flyLogsNumber = 4815162342
)

// flyLogsRecord is one record of fly logs --json, in flyctl's field order.
type flyLogsRecord struct {
	Level     string `json:"level"`
	Instance  string `json:"instance"`
	Message   string `json:"message"`
	Region    string `json:"region"`
	Timestamp string `json:"timestamp"`
	Meta      struct {
		Instance string
		Region   string
		Event    struct{ Provider string }
		HTTP     struct {
			Request struct {
				ID, Method, Version string
			}
			Response struct {
				StatusCode int `json:"status_code"`
			}
		}
		Error struct {
			Code    int
			Message string
		}
		URL struct{ Full string }
	} `json:"meta"`
}

// flyLogsStart is when the synthetic captures begin.
var flyLogsStart = time.Date(2026, 12, 27, 20, 40, 0, 0, time.UTC)

// flyLogs builds a capture as fly logs -a APP --no-tail --json prints it.
// Every meta field holds the marker.
type flyLogs struct {
	t *testing.T
	b bytes.Buffer
}

// add appends a record that Fly took at second i of the capture.
func (c *flyLogs) add(i int, provider, message string) {
	at := flyLogsStart.Add(time.Duration(i) * time.Second)
	r := flyLogsRecord{Level: "info", Instance: "0e286a2b1c4d58", Message: message, Region: "iad",
		Timestamp: at.Add(time.Millisecond).Format(time.RFC3339Nano)}
	m := &r.Meta
	m.Instance, m.Region, m.Event.Provider = flyLogsMarker+"-instance", flyLogsMarker+"-region", provider+"-"+flyLogsMarker
	m.HTTP.Request.ID, m.HTTP.Request.Method, m.HTTP.Request.Version = flyLogsMarker+"-id", flyLogsMarker+"-method", flyLogsMarker+"-version"
	m.HTTP.Response.StatusCode, m.Error.Code = flyLogsNumber, flyLogsNumber
	m.Error.Message = flyLogsMarker + "-error"
	m.URL.Full = "https://" + flyLogsMarker + ".example.invalid/v1/records?token=" + flyLogsMarker
	data, err := json.MarshalIndent(r, "", "    ")
	if err != nil {
		c.t.Fatal(err)
	}
	c.b.Write(data)
	c.b.WriteByte('\n')
}

func (c *flyLogs) write(name string) string {
	path := filepath.Join(c.t.TempDir(), name)
	if err := os.WriteFile(path, c.b.Bytes(), 0o600); err != nil {
		c.t.Fatal(err)
	}
	return path
}

// writeFlyLogs writes a capture across a deploy of the demo API: 6 requests
// that log msg "request" with the method in the route, 2 runner and 4 proxy
// lines, and 9 requests that log msg "request.completed".
func writeFlyLogs(t *testing.T) string {
	t.Helper()
	c := &flyLogs{t: t}
	app := func(i int, afterDeploy bool) string {
		msg, method, route := "request", "", "GET /v1/records"
		if afterDeploy {
			msg, method, route = "request.completed", `"method":"GET",`, "/v1/records"
		}
		return fmt.Sprintf(`{"time":%q,"level":"INFO","msg":%q,%s"route":%q,"status":200,"outcome":"success","credential_ref":"cred-17","region_ref":"fly-iad","request_ref":"6f1c2d7e-0000-4000-8000-%012d","records":20,"duration_ms":0}`,
			flyLogsStart.Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano), msg, method, route, i)
	}
	for i := range 6 {
		c.add(i, "app", app(i, false))
	}
	c.add(6, "runner", "Pulling container image")
	c.add(7, "runner", "Machine started in 812ms")
	for i := 8; i < 12; i++ {
		c.add(i, "proxy", "could not complete HTTP request to instance: connection closed")
	}
	for i := 12; i < 21; i++ {
		c.add(i, "app", app(i, true))
	}
	return c.write("api.jsonl")
}

func noMetaValues(t *testing.T, where, text string) {
	t.Helper()
	for _, v := range []string{flyLogsMarker, strconv.Itoa(flyLogsNumber), "example.invalid"} {
		if strings.Contains(text, v) {
			t.Errorf("%s holds the meta value %q", where, v)
		}
	}
}

// The first command a Fly developer tries gives a first answer: no mapping
// file, no flags, and only the window, the comparison and the credential
// question to answer.
func TestInvestigateFlyLogsFirstAnswer(t *testing.T) {
	path := writeFlyLogs(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("{\n    \"level\": \"info\",\n")) ||
		strings.Count(string(data), flyLogsMarker) != 21*9 || strings.Count(string(data), strconv.Itoa(flyLogsNumber)) != 21*2 {
		t.Fatalf("the capture does not look like fly logs --json:\n%.300s", data)
	}
	// Window, compare, keep the case at the operation choice, no trust,
	// finish.
	s, prompts := scripted("", "y", "", "n", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s\n%s", err, prompts.String(), stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"local-api                                        Import preview\n",
		"Format          Fly CLI output (fly logs --json)\n",
		"History         fly logs returns only recent lines, 100 by default. This file holds no earlier days, so the case makes no novelty claim.\n",
		"Lines           21 read, 9 completions, 9 accepted\n",
		"Not counted     12 ignored\n",
		"Recognized      time, method, route template, status, region, instance, arrival time, rows\n",
		"the logs show 9 successful completion lines",
		"No prior window has observations, so this case makes no novelty claim and reports only what the window shows.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	asked := prompts.String()
	for _, want := range []string{"Window in UTC", "Compare routes locally", "Which credential"} {
		if strings.Count(asked, want) != 1 {
			t.Errorf("the prompt %q is not asked once:\n%s", want, asked)
		}
	}
	if strings.Contains(asked, "unique") || strings.Contains(asked, "route templates") {
		t.Errorf("a question beyond the first answer's three:\n%s", asked)
	}
	noMetaValues(t, "stdout", out)
	noMetaValues(t, "stderr", stderr.String())
	noMetaValues(t, "prompts", asked)
}

// Every file that a session can write stays free of meta values.
func TestInvestigateFlyLogsSavesNoMetaValue(t *testing.T) {
	path := writeFlyLogs(t)
	dir := t.TempDir()
	f := investigateFlags{
		focus:         "GET /v1/records",
		markdownPath:  filepath.Join(dir, "case.md"),
		reconcilePath: filepath.Join(dir, "requests.csv"),
		watchPath:     filepath.Join(dir, "watch.json"),
		saveMapping:   filepath.Join(dir, "mapping.json"),
	}
	s, prompts := scripted("", "y", "y", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, f, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s\n%s", err, prompts.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "The case again, with the fields you approved") {
		t.Errorf("the approved credential did not read the file again:\n%s", stdout.String())
	}
	noMetaValues(t, "stdout", stdout.String())
	noMetaValues(t, "stderr", stderr.String())
	noMetaValues(t, "prompts", prompts.String())
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 4 {
		t.Fatalf("saved files %v, err %v; want 4\n%s", entries, err, stderr.String())
	}
	for _, e := range entries {
		saved, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		noMetaValues(t, e.Name(), string(saved))
	}
}

func TestInvestigateFlyLogsInScripts(t *testing.T) {
	path := writeFlyLogs(t)
	f := investigateFlags{date: "2026-12-27", from: "20:00", to: "21:00", source: "demo-api", asJSON: true}
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, f, session{}, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, stderr.String())
	}
	if s := summary(t, stdout.Bytes()); s["successful_reads"] != float64(9) || s["credential_known"] != false {
		t.Errorf("summary = %v", s)
	}
	var doc struct {
		Import struct {
			Source string `json:"source"`
			Format string `json:"format"`
		} `json:"import"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil || doc.Import.Source != "demo-api" || doc.Import.Format != "fly_cli" {
		t.Errorf("import %+v, err %v", doc.Import, err)
	}
	noMetaValues(t, "stdout", stdout.String())
	noMetaValues(t, "stderr", stderr.String())
}

// A capture with no completion line stops with the reason, which names no
// meta value.
func TestInvestigateFlyLogsWithoutCompletions(t *testing.T) {
	data, err := os.ReadFile(writeFlyLogs(t))
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, record := range strings.SplitAfter(string(data), "\n}\n") {
		if record != "" && !strings.Contains(record, "request.completed") {
			kept = append(kept, record)
		}
	}
	path := filepath.Join(t.TempDir(), "no-completions.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(kept, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	err = investigate(context.Background(), path, investigateFlags{asJSON: true}, session{}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "cannot map these logs") {
		t.Fatalf("err = %v, want the mapping to stop", err)
	}
	noMetaValues(t, "error", err.Error())
}

// The route suggester frames the file as the reader does. An app that logs
// raw URLs gets templates from the whole capture, so an export that first
// appears in the last record is offered too.
func TestInvestigateFlyLogsSuggestsRoutesFromTheWholeFile(t *testing.T) {
	c := &flyLogs{t: t}
	for i := range 230 {
		url := fmt.Sprintf("/api/v1/items/private-item-%03d", i%40)
		if i == 229 {
			url += "/export.csv"
		}
		c.add(i, "app", fmt.Sprintf(`{"level":30,"time":%d,"req":{"id":%d,"method":"GET","url":"%s?email=secret%%40example.invalid"},"res":{"statusCode":200},"msg":"request completed"}`,
			flyLogsStart.Add(time.Duration(i)*time.Second).UnixMilli(), i, url))
	}
	path := c.write("express.jsonl")
	s, prompts := scripted("", "", "y", "", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s\n%s", err, prompts.String(), stderr.String())
	}
	for _, want := range []string{"1. /api/v1/items/:param1\n", "2. /api/v1/items/:param1/export.csv\n", "Approved 2 route templates"} {
		if !strings.Contains(prompts.String(), want) {
			t.Errorf("prompts lack %q:\n%s", want, prompts.String())
		}
	}
	if !strings.Contains(stdout.String(), "Lines           230 read, 230 completions, 230 accepted\n") {
		t.Errorf("not every record was accepted:\n%s", stdout.String())
	}
	noRawValues(t, "prompts", prompts.String())
	noRawValues(t, "stdout", stdout.String())
	noMetaValues(t, "prompts", prompts.String())
	noMetaValues(t, "stdout", stdout.String())
}
