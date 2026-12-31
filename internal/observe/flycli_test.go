package observe

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// cliMachine is a fictional Machine ID.
const cliMachine = "0e286a2b1c4d58"

// cliEntry is one record of fly logs --json, in flyctl's field order.
type cliEntry struct {
	Level     string        `json:"level"`
	Instance  string        `json:"instance"`
	Message   string        `json:"message"`
	Region    string        `json:"region"`
	Timestamp string        `json:"timestamp"`
	Meta      cliMetaFields `json:"meta"`
}

type cliMetaFields struct {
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
}

func cliRecordOf(provider, message string, at time.Time) cliEntry {
	e := cliEntry{Level: "info", Instance: cliMachine, Message: message, Region: "iad",
		Timestamp: at.Add(500 * time.Microsecond).Format(time.RFC3339Nano)}
	e.Meta.Instance, e.Meta.Region, e.Meta.Event.Provider = cliMachine, "iad", provider
	return e
}

var cliStart = time.Date(2026, 12, 27, 20, 40, 0, 0, time.UTC)

// demoLine is the demo API's line for request i. Before the deploy it logs
// msg "request" with the method in the route. After it, it logs
// msg "request.completed" with the method apart.
func demoLine(i int, afterDeploy bool) string {
	r := row{
		"time": cliStart.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano), "level": "INFO",
		"msg": "request", "route": "GET /v1/records", "status": 200, "outcome": "success",
		"credential_ref": "cred-17", "region_ref": "fly-iad",
		"request_ref": fmt.Sprintf("6f1c2d7e-0000-4000-8000-%012d", i), "records": 20, "duration_ms": 0,
	}
	if afterDeploy {
		r["msg"], r["method"], r["route"] = "request.completed", "GET", "/v1/records"
	}
	return string(mustJSON(r))
}

// deployCapture is a capture of fly logs --json across a deploy: 6 requests
// before it, the proxy and runner lines of the deploy, and 9 requests after
// it.
func deployCapture() []cliEntry {
	var out []cliEntry
	at := func(i int) time.Time { return cliStart.Add(time.Duration(i) * time.Second) }
	for i := range 6 {
		out = append(out, cliRecordOf("app", demoLine(i, false), at(i)))
	}
	for i, msg := range []string{"Pulling container image", "Machine started in 812ms"} {
		out = append(out, cliRecordOf("runner", msg, at(6+i)))
	}
	for i := range 4 {
		e := cliRecordOf("proxy", "could not complete HTTP request to instance: connection closed", at(8+i))
		e.Meta.HTTP.Request.ID, e.Meta.HTTP.Request.Method = "01JFAKEPROXYREQ"+strconv.Itoa(i), "GET"
		e.Meta.URL.Full = "https://demo-api.fly.dev/v1/records?page=" + strconv.Itoa(i)
		out = append(out, e)
	}
	for i := range 9 {
		out = append(out, cliRecordOf("app", demoLine(12+i, true), at(12+i)))
	}
	return out
}

func cliExport(entries []cliEntry) string {
	values := make([]any, len(entries))
	for i, e := range entries {
		values[i] = e
	}
	return indented(values...)
}

// With caller_region, the region is the one that the app logged. Without a
// value it is unknown, and never the one of the Machine.
func TestCallerRegionReplacesTheMachineRegion(t *testing.T) {
	m := Mapping{Version: 1, Source: "nw-demo", Completed: Completion{Field: "msg", Equals: "request.completed"},
		Fields:   Fields{Time: "time", Method: "method", RouteTemplate: "route", Status: "status", CallerRegion: "region_ref"},
		TimeUnit: TimeRFC3339}
	line := demoLine(1, true)
	for in, want := range map[string]string{
		line: "fly-iad",
		strings.Replace(line, `"fly-iad"`, `""`, 1):                       "",
		strings.Replace(line, `"region_ref":"fly-iad"`, `"other":"x"`, 1): "",
	} {
		imp := readString(t, cliExport([]cliEntry{cliRecordOf("app", in, cliStart)}), m)
		if len(imp.Observations) != 1 || imp.Observations[0].Region != want {
			t.Errorf("%s: observations = %+v, want region %q", in, imp.Observations, want)
		}
	}
	m.Fields.CallerRegion = ""
	if imp := readString(t, cliExport([]cliEntry{cliRecordOf("app", line, cliStart)}), m); imp.Observations[0].Region != "iad" {
		t.Errorf("region = %q, want the one of the Machine", imp.Observations[0].Region)
	}
}

// cliSample frames a capture as the command's sample does.
func cliSample(t *testing.T, export string) [][]byte {
	t.Helper()
	sc := NewRecordScanner(strings.NewReader(export), 0)
	var out [][]byte
	for sc.Scan() {
		out = append(out, bytes.Clone(sc.Bytes()))
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// A capture of fly logs --json maps with no answer but the source. Across
// a deploy, only the lines with the completion marker are completions.
// The older request lines, the proxy and the runner are ignored.
func TestFlyCLIAcrossADeploy(t *testing.T) {
	export := cliExport(deployCapture())
	if !strings.HasPrefix(export, "{\n    \"level\": \"info\",\n    \"instance\": \""+cliMachine) {
		t.Fatalf("the capture does not look like fly logs --json:\n%.200s", export)
	}
	m, questions := Propose(cliSample(t, export))
	if m.Completed != (Completion{Field: "msg", Equals: "request.completed"}) {
		t.Fatalf("completion rule %+v", m.Completed)
	}
	want := Fields{Time: "time", Method: "method", RouteTemplate: "route", Status: "status", CredentialRef: "credential_ref", Rows: "records"}
	if m.Fields != want || m.TimeUnit != TimeRFC3339 || m.Source != "" {
		t.Errorf("proposal %+v", m)
	}
	if !reflect.DeepEqual(kinds(questions), []string{"trust:credential_ref:credential_ref"}) {
		t.Errorf("questions %v, want one trust question", kinds(questions))
	}

	m.Source = "local-api"
	imp := readString(t, export, m)
	wantStats := Stats{Lines: 21, Completions: 9, Accepted: 9, Ignored: 12, Success: 9, RejectedBy: map[string]int{}}
	if !reflect.DeepEqual(imp.Stats, wantStats) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, wantStats)
	}
	checkBalance(t, imp.Stats)
	if imp.Format != FormatFlyCLI {
		t.Errorf("format %q", imp.Format)
	}
	for i, o := range imp.Observations {
		at := cliStart.Add(time.Duration(12+i) * time.Second)
		if o.Operation != "GET /v1/records" || o.Service != "local-api" || o.Source != "local-api" ||
			o.Instance != cliMachine || o.Region != "iad" || !o.Time.Equal(at) || !o.Arrived.Equal(at.Add(500*time.Microsecond)) {
			t.Errorf("observation %d = %+v", i, o)
		}
	}

	text := NewPreview(imp, m).Text()
	for _, line := range []string{
		"Format          Fly CLI output (fly logs --json)\n",
		"History         fly logs returns only recent lines, 100 by default. This file holds no earlier days, so the case makes no novelty claim.\n",
		"Lines           21 read, 9 completions, 9 accepted\n",
		"Not counted     12 ignored\n",
	} {
		if !strings.Contains(text, line) {
			t.Errorf("preview lacks %q:\n%s", line, text)
		}
	}
}

// Only a record with every field of fly logs --json is one. An application
// line that has a message field stays an application line.
func TestFlyCLIRecordIsStrict(t *testing.T) {
	m := testMapping()
	full := func(change func(row)) string {
		r := row{"message": done(), "timestamp": "2026-12-28T03:41:00.5Z", "instance": cliMachine, "region": "iad", "meta": row{}}
		change(r)
		return string(mustJSON(r))
	}
	tests := []struct {
		name string
		line string
		cli  bool
	}{
		{"record", full(func(row) {}), true},
		{"meta is not an object", full(func(r row) { r["meta"] = "x" }), false},
		{"no meta", full(func(r row) { delete(r, "meta") }), false},
		{"no instance", full(func(r row) { delete(r, "instance") }), false},
		{"numeric region", full(func(r row) { r["region"] = 1 }), false},
		{"numeric timestamp", full(func(r row) { r["timestamp"] = 1798429260 }), false},
		{"a fly key", full(func(r row) { r["fly"] = row{"region": "iad"} }), false},
		{"app line with a message", done("message", `"request done"`, "timestamp", `"2026-12-28T03:41:00Z"`), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := readString(t, lines(tt.line), m)
			if got := imp.Format == FormatFlyCLI; got != tt.cli {
				t.Errorf("read as a fly logs record = %v, want %v; stats %+v", got, tt.cli, imp.Stats)
			}
			if tt.cli && (imp.Stats.Accepted != 1 || imp.Observations[0].Instance != cliMachine) {
				t.Errorf("stats %+v, observations %+v", imp.Stats, imp.Observations)
			}
		})
	}
	t.Run("app line is read as before", func(t *testing.T) {
		imp := readString(t, lines(tests[len(tests)-1].line), m)
		if imp.Stats.Accepted != 1 || imp.Observations[0].Instance != "" {
			t.Errorf("stats %+v", imp.Stats)
		}
	})
	t.Run("a file with other lines is no fly logs output", func(t *testing.T) {
		imp := readString(t, lines(tests[0].line, done("id", `"r2"`)), m)
		if imp.Stats.Accepted != 2 || imp.Format != "" {
			t.Errorf("stats %+v, format %q", imp.Stats, imp.Format)
		}
	})
	t.Run("rejected fields", func(t *testing.T) {
		imp := readString(t, lines(
			full(func(r row) { r["message"] = `{"event":` }),
			full(func(r row) { r["instance"] = "no spaces allowed" }),
			full(func(r row) { r["region"] = "" }),
			full(func(r row) { r["message"] = "Starting init" }),
		), m)
		want := []Problem{{Line: 1, Path: "message", Code: ReasonInvalidJSON},
			{Line: 2, Field: "instance", Path: "instance", Code: ReasonInvalidField},
			{Line: 3, Field: "region", Path: "region", Code: ReasonInvalidField}}
		if !reflect.DeepEqual(imp.Problems, want) || imp.Stats.Ignored != 1 {
			t.Errorf("problems %v, stats %+v", imp.Problems, imp.Stats)
		}
	})
}

// The live feed reads only Fly's NATS envelope. A fly logs record there is
// not an envelope, as before, even when its message is broken.
func TestLineDecoderRefusesFlyCLIRecords(t *testing.T) {
	d := liveDecoder(t, kitMapping(t, "fly"))
	for _, message := range []string{string(mustJSON(kitCompletion(3))), `{"event":`, "Starting init"} {
		line := mustJSON(cliRecordOf("app", message, cliStart))
		if _, v := d.Decode(line); v != (Verdict{Kind: VerdictRejected, Reason: ReasonNotEnvelope}) {
			t.Errorf("verdict %+v for message %.20q", v, message)
		}
	}
}

// cliMetaMarker sits in every meta field of a capture. The reader never
// reads meta, so no output may hold it.
const (
	cliMetaMarker = "NW_META_SENTINEL"
	cliMetaNumber = 4815162342
)

func markMeta(e cliEntry) cliEntry {
	mark := func(field string) string { return cliMetaMarker + "-" + field }
	e.Meta.Instance, e.Meta.Region, e.Meta.Event.Provider = mark("instance"), mark("region"), mark("provider")
	e.Meta.HTTP.Request.ID, e.Meta.HTTP.Request.Method, e.Meta.HTTP.Request.Version = mark("id"), mark("method"), mark("version")
	e.Meta.HTTP.Response.StatusCode, e.Meta.Error.Code = cliMetaNumber, cliMetaNumber
	e.Meta.Error.Message = mark("error")
	e.Meta.URL.Full = "https://" + mark("host") + ".example.invalid/v1/records?token=" + mark("query")
	return e
}

func checkNoMeta(t *testing.T, label, output string) {
	t.Helper()
	for _, v := range []string{cliMetaMarker, strconv.Itoa(cliMetaNumber), "example.invalid"} {
		if strings.Contains(output, v) {
			t.Errorf("%s holds the meta value %q", label, v)
		}
	}
}

func TestFlyCLIMetaNeverLeaves(t *testing.T) {
	entries := deployCapture()
	for i := range entries {
		entries[i] = markMeta(entries[i])
	}
	export := cliExport(entries)
	if strings.Count(export, cliMetaMarker) != 9*len(entries) || !strings.Contains(export, strconv.Itoa(cliMetaNumber)) {
		t.Fatal("the capture lacks its meta markers, so the test proves nothing")
	}
	sample := cliSample(t, export)
	proposal, questions := Propose(sample)
	checkNoMeta(t, "proposal", string(mustJSON(proposal)))
	checkNoMeta(t, "questions", string(mustJSON(questions)))
	proposal.Source = "local-api"
	path := filepath.Join(t.TempDir(), "mapping.json")
	if err := proposal.Save(path); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	checkNoMeta(t, "saved mapping", string(saved))

	// A mapping that names meta's paths still reads nothing from meta, and
	// neither does the route suggester.
	metaPaths := Mapping{Version: 1, Source: "local-api", Completed: Completion{Field: "meta.Event.Provider", Equals: cliMetaMarker + "-provider"},
		Fields: Fields{Time: "timestamp", Method: "meta.HTTP.Request.Method", RawURL: "meta.URL.Full",
			Status: "meta.HTTP.Response.status_code", RequestID: "meta.HTTP.Request.ID"},
		TimeUnit: TimeRFC3339, TrustedFields: []string{}, AllowedRoutes: []string{"/v1/records"}}
	if err := metaPaths.Validate(); err != nil {
		t.Fatal(err)
	}
	if templates := suggestTemplates(sample, metaPaths); len(templates) != 0 {
		t.Errorf("the suggester read meta: %v", templates)
	}

	for name, m := range map[string]Mapping{"proposal": proposal, "meta paths": metaPaths} {
		imp := readString(t, export, m)
		if name == "meta paths" && (imp.Stats.Completions != 0 || imp.Stats.Ignored != len(entries)) {
			t.Errorf("a mapping on meta found completions: %+v", imp.Stats)
		}
		if name == "proposal" && imp.Stats.Accepted != 9 {
			t.Errorf("stats %+v", imp.Stats)
		}
		preview := NewPreview(imp, m)
		checkNoMeta(t, name+" observations", fmt.Sprintf("%+v", imp.Observations))
		checkNoMeta(t, name+" import", string(mustJSON(imp)))
		checkNoMeta(t, name+" preview text", preview.Text())
		checkNoMeta(t, name+" preview JSON", string(mustJSON(preview)))
	}

	broken := entries[0]
	broken.Message, broken.Instance = `{"msg":"request.completed",`, "bad instance"
	bad := entries[13]
	bad.Instance = "bad instance"
	imp := readString(t, cliExport([]cliEntry{broken, bad}), proposal)
	if imp.Stats.Rejected != 2 {
		t.Fatalf("stats %+v", imp.Stats)
	}
	for _, p := range imp.Problems {
		checkNoMeta(t, "problem", p.String())
	}
	checkNoMeta(t, "rejected import", string(mustJSON(imp)))

	// With only proxy and runner records, nothing maps, and the reason
	// names no meta value.
	_, questions = Propose(cliSample(t, cliExport(entries[6:12])))
	if len(questions) != 1 || questions[0].Kind != QuestionUnsupported {
		t.Fatalf("questions %+v", questions)
	}
	checkNoMeta(t, "unsupported question", questions[0].Text)
}
