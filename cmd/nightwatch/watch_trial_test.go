package main

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	guestExport = "../../fixtures/guest-api.jsonl"
	guestWatch  = "../../fixtures/guest-list-watch.json"
)

var trialStart = time.Date(2026, 12, 30, 22, 0, 0, 0, time.UTC)

// trialLine is one completed request after offset from trialStart.
func trialLine(offset time.Duration, route, caller string, status int, id string) string {
	return fmt.Sprintf(`{"event":"request.completed","time":%q,"method":"GET","route":%q,"status":%d,"request_id":%q,"credential_ref":%q}`,
		trialStart.Add(offset).Format(time.RFC3339Nano), route, status, id, caller)
}

func writeTrialFile(t *testing.T, name, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeTrialWatch(t *testing.T, rule string) string {
	t.Helper()
	return writeTrialFile(t, "watch.json", `{"version": 1, "scope": {"source": "my-api", "environment": "production"}, "rule": {`+rule+`}}`)
}

// trialMap is a mapping of trialLine. Each edit replaces one text by another.
func trialMap(t *testing.T, edits ...string) string {
	t.Helper()
	text := `{"version": 1, "source": "local-api", "completed": {"field": "event", "equals": "request.completed"},
		"fields": {"time": "time", "method": "method", "route_template": "route", "status": "status", "request_id": "request_id", "credential_ref": "credential_ref"},
		"time_unit": "rfc3339", "trusted_fields": ["credential_ref"], "allowed_routes": [], "request_ids_unique": true}`
	for i := 0; i < len(edits); i += 2 {
		if !strings.Contains(text, edits[i]) {
			t.Fatalf("the mapping has no %s", edits[i])
		}
		text = strings.Replace(text, edits[i], edits[i+1], 1)
	}
	return writeTrialFile(t, "mapping.json", text)
}

// The detector's store opens its first case at the match that the trial
// names. It opens no case on a day that the trial leaves out, whenever
// somebody resolves the cases. The export is unordered and repeats lines.
func TestWatchTrialAgreesWithTheStore(t *testing.T) {
	ctx := context.Background()
	openings := 0
	for seed := range uint64(24) {
		r := rand.New(rand.NewPCG(seed, 7))
		count := 1 + r.IntN(4)
		req := detector.AddWatchRequest{Source: "my-api", Service: "my-api", Environment: "production", Operation: "GET /v1/export",
			RouteOnly: true, Outcome: "denied", Count: &count}
		if count > 1 {
			req.Within = 5
		}
		var lines []string
		// Steps of whole minutes put many spans exactly on the border, and the
		// sequence crosses midnight.
		for i, at := 0, time.Duration(0); i < 40; i++ {
			at += time.Duration(r.IntN(8)) * time.Minute
			lines = append(lines, trialLine(at, "/v1/export", "key_1", []int{403, 403, 403, 200}[r.IntN(4)], fmt.Sprintf("r-%d", i)))
		}
		lines = append(lines, lines[3], lines[17])
		r.Shuffle(len(lines), func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
		export, mapping := writeTrialFile(t, "api.jsonl", strings.Join(lines, "\n")), trialMap(t)
		trial, err := tryWatch(ctx, req, export, mapping)
		if err != nil {
			t.Fatal(err)
		}
		days := map[string]bool{}
		for _, at := range trial.reached {
			days[at.Format(time.DateOnly)] = true
		}

		m, err := trialMapping(ctx, req, export, mapping)
		if err != nil {
			t.Fatal(err)
		}
		imp, err := observe.ReadFile(ctx, export, m, observe.ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// resolves is how many of four cases somebody resolves at once.
		for resolves := range 5 {
			s, err := cases.Open(ctx, filepath.Join(t.TempDir(), "nightwatch.db"), cases.Options{CaseIDStart: 1, Destination: "primary", CaseLinkBase: "https://nightwatch.example/cases/"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.AddWatch(ctx, trial.rule, 1, "jon", trialStart); err != nil {
				t.Fatal(err)
			}
			var opened []time.Time
			var open int64
			for _, o := range imp.Observations {
				if _, err := s.RecordObservations(ctx, "feed", []observe.Observation{o}, o.Time); err != nil {
					t.Fatal(err)
				}
				ev, err := s.EvaluateWatches(ctx, o.Time, 10)
				if err != nil {
					t.Fatal(err)
				}
				for _, res := range ev.Results {
					if res.Opened {
						opened, open = append(opened, o.Time), res.Incident.ID
					}
				}
				if open != 0 && r.IntN(4) < resolves {
					if _, err := s.Resolve(ctx, open, "jon", "checked", "", o.Time); err != nil {
						t.Fatal(err)
					}
					open = 0
				}
			}
			p, err := s.PreviewWatch(ctx, trial.rule)
			if err != nil {
				t.Fatal(err)
			}
			s.Close()
			if p.Past.Matches != len(trial.matches) || (len(opened) > 0) != (len(trial.reached) > 0) ||
				len(opened) > 0 && !opened[0].Equal(trial.reached[0]) || (trial.highest >= count) != (len(opened) > 0) {
				t.Fatalf("seed %d, count %d: the store has %d matches and opened %v, the trial %d and %v, highest %d",
					seed, count, p.Past.Matches, opened, len(trial.matches), trial.reached, trial.highest)
			}
			for _, at := range opened {
				if !days[at.Format(time.DateOnly)] {
					t.Errorf("seed %d, count %d: the store opened a case at %s, and the trial reached the count at %v", seed, count, at, trial.reached)
				}
			}
			openings += len(opened)
		}
	}
	if openings < 100 {
		t.Errorf("only %d cases opened, so the test shows little", openings)
	}
}

// The highest number is the largest group of matches within the time, its
// border included.
func TestWatchTrialHighest(t *testing.T) {
	count := 3
	for _, tt := range []struct {
		minutes []time.Duration
		highest int
		cases   int
	}{
		{[]time.Duration{0, 5, 10}, 3, 1},
		{[]time.Duration{0, 5, 11}, 2, 0},
		{[]time.Duration{20, 0, 21, 1, 22, 30, 23}, 5, 1},
	} {
		var lines []string
		for i, at := range tt.minutes {
			lines = append(lines, trialLine(at*time.Minute, "/v1/export", "key_1", 200, fmt.Sprint(i)))
		}
		req := detector.AddWatchRequest{Source: "my-api", Service: "my-api", Environment: "production", Operation: "GET /v1/export", RouteOnly: true, Count: &count, Within: 10}
		trial, err := tryWatch(context.Background(), req, writeTrialFile(t, "api.jsonl", strings.Join(lines, "\n")), "")
		if err != nil || trial.highest != tt.highest || len(trial.reached) != tt.cases {
			t.Errorf("%v: highest %d, reached %v, %v", tt.minutes, trial.highest, trial.reached, err)
		}
	}
}

func TestWatchTrialSaysWhyNothingMatches(t *testing.T) {
	const secret = "customer-acme"
	export := writeTrialFile(t, "api.jsonl", strings.Join([]string{
		trialLine(0, "/v1/guests", secret, 200, "a"),
		trialLine(time.Minute, "/v1/guests", secret, 403, "b"),
		trialLine(time.Minute, "/v1/guests", "key_1", 200, "c"),
		trialLine(time.Minute, "/v1/rooms/:id", "key_2", 200, "d"),
		trialLine(time.Minute, "/v1/customers/"+secret, "key_2", 200, "e"),
		trialLine(time.Minute, "/v1/health", "", 200, "f"),
		trialLine(time.Minute, "/v1/old", "", 302, "g"),
	}, "\n"))
	envelope := writeTrialFile(t, "fly.jsonl",
		`{"fly":{"app":{"name":"`+secret+`","instance":"m1"},"region":"fra"},"timestamp":"2026-12-28T03:41:01Z","message":`+fmt.Sprintf("%q", trialLine(0, "/v1/guests", "key_1", 200, "a"))+`}`)
	anyGuests := `"operation": "GET /v1/guests", "route_only": true`
	for _, tt := range []struct {
		name, rule, log, mapping string
		flags                    []string
		want                     []string
	}{
		{"another route", `"operation": "GET /v1/room/:roomId", "route_only": true`, export, trialMap(t), nil,
			[]string{"No counted request is for this operation. 1 operation is not shown here",
				"Nearest in the export: GET /v1/rooms/:id (1 request), GET /v1/guests (3 requests), GET /v1/health (1 request). The lines under Left out may hold some."}},
		{"another method", `"operation": "POST /v1/guests", "route_only": true`, export, trialMap(t), nil, []string{"Nearest in the export: GET /v1/guests (3 requests)"}},
		{"a route without approval", `"operation": "GET /v1/guest", "route_only": true`, export, trialMap(t, `"allowed_routes": []`, `"allowed_routes": ["/v1/guests", "/v1/health"]`), nil,
			[]string{"The mapping does not approve the route /v1/guest. Nearest in the mapping: /v1/guests, /v1/health.", "Left out   Lines of the export: 1 unsupported status, 2 outside the allowed routes."}},
		{"a caller of other operations", `"operation": "GET /v1/guests", "credential_ref": "key_2"`, export, trialMap(t), nil,
			[]string{"No counted request for this operation names this caller. The operation has 3 counted requests. The caller makes 2 requests for other operations. The lines under Left out may hold some."}},
		{"an unknown caller", `"operation": "GET /v1/guests", "credential_ref": "key_9"`, export, trialMap(t), nil,
			[]string{"No counted request names this caller. The operation has 3 counted requests. The lines under Left out may hold some."}},
		{"requests without a caller", `"operation": "GET /v1/health", "credential_ref": "key_1"`, export, trialMap(t), nil,
			[]string{"The operation has 1 counted request, and none names a caller."}},
		{"other outcomes", anyGuests + `, "outcome": "server_error"`, export, trialMap(t), nil,
			[]string{"No counted request has the outcome of the file. Counted for this operation: 2 successful requests, 1 denied request."}},
		{"other outcomes of the caller", `"operation": "GET /v1/guests", "credential_ref": "key_1", "outcome": "denied"`, export, trialMap(t), nil,
			[]string{"No counted request by this caller has the outcome of the file. Counted for this operation: 1 successful request."}},
		{"a mapping for another app", anyGuests, export, trialMap(t, "local-api", "shop-api"), nil,
			[]string{"No request of my-api in production.", "The mapping is for shop-api in production. The scope of the file names my-api in production."}},
		{"another app by flag", anyGuests, export, trialMap(t, "local-api", "my-api"), []string{"-app", "shop-api"},
			[]string{"The mapping is for my-api in production. The scope of the file names shop-api in production."}},
		{"lines of another app", anyGuests, envelope, trialMap(t), nil, []string{"1 line names another Fly app than my-api."}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runWatchCLI(t, append([]string{"check", writeTrialWatch(t, tt.rule), "-log", tt.log, "-mapping", tt.mapping}, tt.flags...)...)
			if err != nil {
				t.Fatal(err)
			}
			wantLines(t, out, tt.want...)
			if strings.Contains(out, "\nCase ") || strings.Contains(out, secret) {
				t.Errorf("the output has a Case line or a value of the export:\n%s", out)
			}
		})
	}
}

// An export or a mapping that the trial cannot read is an error before any
// output. The error holds no value of the export.
func TestWatchTrialErrors(t *testing.T) {
	line := trialLine(0, "/v1/guests", "key_1", 200, "a")
	raw := `{"msg":"request completed","time":1798429260000,"req":{"method":"GET","url":"/v1/guests?email=secret"},"res":{"statusCode":200}}`
	export := func(text string) []string { return []string{"-log", writeTrialFile(t, "my api.jsonl", text)} }
	everyone, one := `"operation": "GET /v1/guests", "route_only": true`, `"operation": "GET /v1/guests", "credential_ref": "key_1"`
	for _, tt := range []struct {
		name, rule, want string
		args             []string
	}{
		{"an empty export", everyone, "watch check: the log export is empty", export("")},
		{"an empty export with a mapping", everyone, "watch check: the log export is empty", append(export(""), "-mapping", trialMap(t))},
		{"no such export", everyone, "no such file", []string{"-log", "missing.jsonl"}},
		{"no such mapping", everyone, "no such file", append(export(line), "-mapping", "missing.json")},
		{"a mapping that is no mapping", everyone, "mapping: ", append(export(line), "-mapping", guestWatch)},
		{"a mapping without an export", everyone, "-mapping needs a log export; pass it with -log", []string{"-mapping", trialMap(t)}},
		{"no completed request", everyone, `none has "done" in event`, append(export(line), "-mapping", trialMap(t, "request.completed", "done"))},
		{"a field that no line has", everyone, "the first problem is line 1: status (code): missing_field", append(export(line), "-mapping", trialMap(t, `"status": "status"`, `"status": "code"`))},
		{"no JSON", everyone, "the first problem is line 1: invalid_json", append(export("secret"), "-mapping", trialMap(t))},
		{"no request to propose a mapping from", everyone, "cannot map these logs: No line in the sample looks like a completed request", export(`{"secret":"secret"}`)},
		{"a caller without a mapping", one, "my api.jsonl' -source my-api -trust credential_ref -date 2026-12-30 -from 00:00 -to 24:00 -yes -save-mapping mapping.json\n", export(line)},
		{"a mapping without trust in the caller", one, "the mapping names no trusted caller field", append(export(line), "-mapping", trialMap(t, `["credential_ref"]`, `[]`))},
		{"a mapping without a caller", one, "the mapping names no trusted caller field", append(export(line), "-mapping",
			trialMap(t, `, "credential_ref": "credential_ref"`, "", `["credential_ref"]`, `[]`))},
		{"a path that is no file", everyone, "is not a regular file", []string{"-log", os.DevNull}},
		{"raw URLs without a mapping", everyone, "my api.jsonl' -source my-api -routes /v1/guests -date 2026-12-28 -from 00:00 -to 24:00 -yes -save-mapping mapping.json\n", export(raw)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runWatchCLI(t, append([]string{"check", writeTrialWatch(t, tt.rule)}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "secret") || out != "" {
				t.Errorf("error %v, output %q, want %q", err, out, tt.want)
			}
		})
	}
}

// The command that the error names makes the mapping that the trial needs,
// without a question.
func TestWatchTrialNamesTheMappingCommand(t *testing.T) {
	watch := writeTrialWatch(t, `"operation": "GET /v1/guests", "credential_ref": "thumbnail-worker"`)
	_, err := runWatchCLI(t, "check", watch, "-log", guestExport)
	if err == nil {
		t.Fatal("the trial trusts a field that nobody approved")
	}
	_, command, _ := strings.Cut(err.Error(), "  nightwatch investigate ")
	command, _, _ = strings.Cut(command, "\n")
	mapping := filepath.Join(t.TempDir(), "mapping.json")
	var out, stderr bytes.Buffer
	if err := runInvestigate(strings.Fields(strings.Replace(command, "mapping.json", mapping, 1)), &out, &stderr); err != nil {
		t.Fatalf("nightwatch investigate %s: %v\n%s", command, err, stderr.String())
	}
	got, err := runWatchCLI(t, "check", watch, "-log", guestExport, "-mapping", mapping)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, got, "Matches    1 successful request.\n",
		"Case       The first would open at 2026-12-28 03:41:15 UTC.", "Days       A case could open on 1 of the 8 days.\n")
	if strings.Contains(got, "booking-app") {
		t.Errorf("the trial names another caller:\n%s", got)
	}
}

// The trial only adds lines to the output of watch check, and never counts
// the cases of a busy operation.
func TestWatchTrialOutput(t *testing.T) {
	plain, err := runWatchCLI(t, "check", guestWatch)
	if err != nil {
		t.Fatal(err)
	}
	out, err := runWatchCLI(t, "check", guestWatch, "-log", guestExport)
	if err != nil {
		t.Fatal(err)
	}
	trial, ok := strings.CutPrefix(out, plain+"\nTrial on guest-api.jsonl")
	if !ok {
		t.Fatalf("the trial changes the output:\n%s", out)
	}
	wantLines(t, trial, "\nExport     24 requests on 8 days, 2026-12-21 03:41:05 UTC to 2026-12-28 03:41:15 UTC.\n"+
		"Matches    16 successful requests.\n"+
		"Busiest    2 within 10 minutes, at 2026-12-21 03:41:15 UTC. Your count is 1.\n"+
		"Case       The first would open at 2026-12-21 03:41:10 UTC. Later matches join it until you resolve it.\n"+
		"Days       A case could open on 8 of the 8 days.\n")
	if regexp.MustCompile(`\d+ cases`).MatchString(trial) {
		t.Errorf("the trial counts cases:\n%s", trial)
	}

	logs := writeFlyLogs(t)
	out, err = runWatchCLI(t, "check", writeTrialWatch(t, `"operation": "GET /v1/records", "route_only": true, "count": 2, "within": "1m"`), "-log", logs)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "9 requests on 1 day", "fly logs returns only recent lines", "Busiest    9 within 1 minute, at ", "Your count is 2.")
	noMetaValues(t, "the trial", out)
}

// A caller that only some lines name is found, also when the first lines name
// none. An empty value is no caller.
func TestWatchTrialWithFewCallers(t *testing.T) {
	refused := `"operation": "GET /v1/guests", "credential_ref": "key_1"`
	var lines []string
	for i := range proposalLines {
		line := trialLine(0, "/v1/guests", "", 401, fmt.Sprint(i))
		lines = append(lines, strings.Replace(line, `,"credential_ref":""`, "", 1))
	}
	late := strings.Join(append(lines, trialLine(time.Minute, "/v1/guests", "key_1", 200, "late")), "\n")
	_, err := runWatchCLI(t, "check", writeTrialWatch(t, refused), "-log", writeTrialFile(t, "late.jsonl", late))
	if err == nil || !strings.Contains(err.Error(), "Nightwatch found no caller field in the first 200 lines. Name it in credential_ref and trusted_fields of a mapping, and pass it with -mapping") {
		t.Errorf("error %v", err)
	}
	empty := trialLine(0, "/v1/guests", "", 401, "a") + "\n" + strings.Replace(trialLine(0, "/v1/guests", "", 401, "b"), `""`, "null", 1) + "\n" +
		trialLine(time.Minute, "/v1/guests", "key_1", 200, "c")
	_, err = runWatchCLI(t, "check", writeTrialWatch(t, refused), "-log", writeTrialFile(t, "empty.jsonl", empty))
	if err == nil || !strings.Contains(err.Error(), "-trust credential_ref") {
		t.Errorf("error %v", err)
	}
	for log, text := range map[string]string{"late.jsonl": late, "empty.jsonl": empty} {
		out, err := runWatchCLI(t, "check", writeTrialWatch(t, refused), "-log", writeTrialFile(t, log, text), "-mapping", trialMap(t))
		if err != nil {
			t.Fatal(err)
		}
		wantLines(t, out, "Matches    1 successful request.\n", "Case       The first would open at 2026-12-30 22:01:00 UTC.")
	}
	out, err := runWatchCLI(t, "check", writeTrialWatch(t, refused+`, "outcome": "denied"`), "-log", writeTrialFile(t, "api.jsonl", trialLine(0, "/v1/guests", "", 401, "a")), "-mapping", trialMap(t))
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "Matches    None. The operation has 1 counted request, and none names a caller.\n")
}

// A count that the matches never reach opens nothing.
func TestWatchTrialBelowTheCount(t *testing.T) {
	out, err := runWatchCLI(t, "check", writeTrialWatch(t, `"operation": "GET /v1/guests", "route_only": true, "count": 3, "within": "10m"`), "-log", guestExport)
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "Your count is 3.\nCase       None. The matches never reach 3 within 10 minutes.\n")
	if strings.Contains(out, "\nDays ") {
		t.Errorf("the trial names days without a case:\n%s", out)
	}
}

// Lines that share a request ID get a warning.
func TestWatchTrialSharedRequestIDs(t *testing.T) {
	export := writeTrialFile(t, "api.jsonl", trialLine(0, "/v1/guests", "key_1", 403, "a")+"\n"+trialLine(0, "/v1/guests", "key_1", 200, "a"))
	watch := writeTrialWatch(t, `"operation": "GET /v1/guests", "route_only": true, "outcome": "denied"`)
	for mapping, want := range map[string]string{
		trialMap(t): "1 line has the request ID of an earlier line, but other values. Only the first line counts. The detector may count none of them, so the real result can differ.",
		trialMap(t, `"request_ids_unique": true`, `"request_ids_unique": false`): "1 line repeats the request ID of an earlier line.",
	} {
		out, err := runWatchCLI(t, "check", watch, "-log", export, "-mapping", mapping)
		if err != nil {
			t.Fatal(err)
		}
		wantLines(t, out, "Warning    "+want)
	}
}

// Each command of the documentation that tries a log export prints the lines
// that the documentation shows.
func TestWatchTrialOfTheDocs(t *testing.T) {
	t.Chdir("../..")
	command := regexp.MustCompile("(?s)go run ./cmd/nightwatch watch check ([^\n]* -log [^\n]*)\n```\n\n(?:```text\n(.*?)```|> ([^\n]*))")
	shown := 0
	for _, guide := range []string{"README.md", "docs/scenarios.md", "docs/cookbook.md"} {
		text, err := os.ReadFile(guide)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range command.FindAllStringSubmatch(strings.ReplaceAll(string(text), "\\\n", ""), -1) {
			out, err := runWatchCLI(t, append([]string{"check"}, strings.Fields(m[1])...)...)
			if err != nil {
				t.Errorf("%s: %s: %v", guide, m[1], err)
			}
			if want := m[2] + m[3]; !strings.Contains(out, want) {
				t.Errorf("%s shows\n%s\nand the command prints\n%s", guide, want, out)
			}
			shown++
		}
	}
	if shown != 3 {
		t.Errorf("the guides show %d trials, want 3", shown)
	}
}
