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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const (
	guestsRoute  = "/api/v1/hotels/:hotelId/guests"
	guestsExport = "/api/v1/hotels/:hotelId/guests/export.csv"
	usualKey     = "int_7f3a"
	secondKey    = "int_9c21"
	lateWindow   = "2026-12-28 03:30-04:00"
)

// writeLines writes JSON lines of the fictionalco API: per night, 859 reads
// at 03:41 UTC, 65 ms apart, with unique request IDs. route and key give
// each read's route template and credential.
func writeLines(t *testing.T, days []int, route, key func(day, i int) string) string {
	t.Helper()
	var b bytes.Buffer
	for _, day := range days {
		at := time.Date(2026, 12, day, 3, 41, 0, 0, time.UTC)
		for i := range 859 {
			fmt.Fprintf(&b, `{"event":"http.completed","time":%d,"reqId":"sl-%d-%d","method":"GET","route":%q,"res":{"statusCode":200},"accountKeyId":%q,"hotelId":"hotel_%03d"}`+"\n",
				at.Add(time.Duration(i)*65*time.Millisecond).UnixMilli(), day, i, route(day, i), key(day, i), 1+i%83)
		}
	}
	path := filepath.Join(t.TempDir(), "api.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// lateIDs are the request IDs of the last 47 reads on December 28.
func lateIDs() []string {
	var out []string
	for i := 812; i < 859; i++ {
		out = append(out, fmt.Sprintf("sl-28-%d", i))
	}
	return out
}

// listedIDs reads the request IDs from a saved request list.
func listedIDs(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		if id, _, ok := strings.Cut(line, ","); ok && strings.HasPrefix(id, "sl-") {
			out = append(out, id)
		}
	}
	return out
}

// A second credential on a route that one credential served every night
// leads a scripted run: the request list holds its 47 requests, and the
// saved watch names the route and that credential, so no read by the usual
// credential matches it. Without the credential field, the case keeps the
// route view.
func TestInvestigateSecondCredentialOnAFamiliarRoute(t *testing.T) {
	path := writeLines(t, []int{21, 22, 23, 24, 25, 26, 27, 28},
		func(int, int) string { return guestsExport },
		func(day, i int) string {
			if day == 28 && i >= 812 {
				return secondKey
			}
			return usualKey
		})
	for _, trust := range []string{"accountKeyId", ""} {
		t.Run(fmt.Sprintf("trusted=%t", trust != ""), func(t *testing.T) {
			dir := t.TempDir()
			f := investigateFlags{date: "2026-12-28", from: "03:30", to: "04:00", ids: "yes", trust: trust, asJSON: true,
				source: "fictionalco-api", reconcilePath: filepath.Join(dir, "requests.csv"),
				watchPath: filepath.Join(dir, "watch.json"), saveMapping: filepath.Join(dir, "mapping.json")}
			var stdout, stderr bytes.Buffer
			if err := investigate(context.Background(), path, f, session{}, &stdout, &stderr); err != nil {
				t.Fatalf("investigate: %v\n%s", err, stderr.String())
			}
			var doc struct {
				Headline struct {
					Kind string `json:"kind"`
				} `json:"headline"`
				Summary map[string]any `json:"summary"`
				Watch   *struct{}      `json:"watch"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if trust == "" {
				if doc.Headline.Kind != "observed_counts" || doc.Summary["focus_reads"] != nil || doc.Watch != nil ||
					strings.Contains(stdout.String(), secondKey) {
					t.Errorf("without the credential field: headline %s, summary %v", doc.Headline.Kind, doc.Summary)
				}
				return
			}
			if doc.Headline.Kind != "new_caller" || doc.Summary["successful_reads"] != float64(859) || doc.Summary["focus_reads"] != float64(47) {
				t.Errorf("headline %s, summary %v", doc.Headline.Kind, doc.Summary)
			}
			if got := listedIDs(t, f.reconcilePath); !slices.Equal(got, lateIDs()) {
				t.Errorf("the request list holds %d IDs, want the 47 late ones: %v", len(got), got)
			}
			w, _, err := inquiry.LoadWatch(f.watchPath)
			if err != nil {
				t.Fatal(err)
			}
			if w.Rule.Operation != "GET "+guestsExport || w.Rule.Credential != secondKey {
				t.Fatalf("watch rule = %+v", w.Rule)
			}
			m, err := observe.LoadMapping(f.saveMapping)
			if err != nil {
				t.Fatal(err)
			}
			imp, err := observe.ReadFile(context.Background(), path, m, observe.ReadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			rule := detect.Watch{Source: w.Rule.Source, Service: w.Rule.Service, Environment: w.Rule.Environment,
				Operation: w.Rule.Operation, CredentialRef: w.Rule.Credential}
			matched := 0
			for _, o := range imp.Observations {
				if rule.Matches(o) {
					matched++
				}
				if o.CredentialRef == usualKey && rule.Matches(o) {
					t.Fatalf("the rule matches %s by the usual credential", o.RequestID)
				}
			}
			if matched != 47 {
				t.Errorf("the rule matches %d of %d reads, want 47", matched, len(imp.Observations))
			}
		})
	}
}

// promptCounts counts the prompts of an interactive run by kind.
type promptCounts struct {
	beforeFirst, selection, identity, save int
}

func countPrompts(prompts string) promptCounts {
	before, _, _ := strings.Cut(prompts, "Operations in the window")
	return promptCounts{
		beforeFirst: strings.Count(before, "[yes/no/unsure") + strings.Count(before, "Window in UTC") + strings.Count(before, "[Y/n]"),
		selection:   strings.Count(prompts, "Type a number to lead the case"),
		identity:    strings.Count(prompts, "Which credential") + strings.Count(prompts, "Which customers") + strings.Count(prompts, "Which integration"),
		save: strings.Count(prompts, "Next: [s]") + strings.Count(prompts, "Save the private request list to") +
			strings.Count(prompts, "Save this watch and its mapping together"),
	}
}

// One night with no history: the operator chooses the export from the list
// right after the first answer, approves the credential field, and saves
// the request list and the watch in one session. Ten more frequent routes
// put the export on the second page.
func TestInvestigateChoosesTheExportBeforeIdentityQuestions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		routes []string
		choose []string
		listed []string
		counts promptCounts
	}{
		{"second operation", []string{guestsRoute}, []string{"2"},
			[]string{"1. GET " + guestsRoute + "  812", "2. GET " + guestsExport + "  47"},
			promptCounts{beforeFirst: 3, selection: 1, identity: 2, save: 5}},
		{"eleventh operation", tenRoutes(), []string{"m", "11"},
			[]string{"1 to 10 of 11:", "Operations 11 to 11 of 11:", "11. GET " + guestsExport + "  47"},
			promptCounts{beforeFirst: 3, selection: 2, identity: 2, save: 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeLines(t, []int{28},
				func(_, i int) string {
					if i >= 812 {
						return guestsExport
					}
					return tc.routes[i%len(tc.routes)]
				},
				func(int, int) string { return usualKey })
			t.Chdir(t.TempDir())
			list := filepath.Join(t.TempDir(), "requests.csv")
			answers := append([]string{"yes", lateWindow, "y"}, tc.choose...)
			answers = append(answers, "y", "n", "s", list, "w", "y", "")
			// The file is gone while the operator chooses, so the choice cannot
			// read it again. The identity yes reads it again.
			hidden := path + ".hidden"
			in := &answerReader{answers: answers, before: map[int]func(){
				3:                  func() { mustRename(t, path, hidden) },
				3 + len(tc.choose): func() { mustRename(t, hidden, path) },
			}}
			var prompts, stdout, stderr bytes.Buffer
			s := session{interactive: true, in: bufio.NewReader(in), out: &prompts}
			if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
				t.Fatalf("investigate: %v\n%s", err, prompts.String())
			}
			for _, want := range tc.listed {
				if !strings.Contains(prompts.String(), want) {
					t.Errorf("the list lacks %q:\n%s", want, prompts.String())
				}
			}
			if got := countPrompts(prompts.String()); got != tc.counts {
				t.Errorf("prompts = %+v, want %+v:\n%s", got, tc.counts, prompts.String())
			}
			if n := strings.Count(prompts.String(), "[yes/no/unsure"); n != 1 {
				t.Errorf("the ID question came %d times", n)
			}
			_, led, ok := strings.Cut(stdout.String(), "The case, led by the operation you chose:")
			if !ok || !strings.Contains(led, "47 successful requests for GET "+guestsExport) {
				t.Fatalf("no case led by the export:\n%s", stdout.String())
			}
			_, again, ok := strings.Cut(led, "The case again, with the fields you approved:")
			if !ok || !strings.Contains(again, "Focus          GET "+guestsExport) ||
				!strings.Contains(again, "47 successful requests for GET "+guestsExport+" from credential "+usualKey) {
				t.Errorf("the case after the identity yes lost the focus:\n%s", again)
			}
			for _, word := range []string{"need review", " new ", "newly"} {
				if strings.Contains(led, word) {
					t.Errorf("a case without history says %q:\n%s", word, led)
				}
			}
			if got := listedIDs(t, list); !slices.Equal(got, lateIDs()) {
				t.Errorf("the request list holds %d IDs, want the 47 exports: %v", len(got), got)
			}
			if !strings.Contains(prompts.String(), "Preview only") {
				t.Errorf("no watch preview:\n%s", prompts.String())
			}
			w, _, err := inquiry.LoadWatch("nightwatch-watch.json")
			if err != nil || w.Rule.Operation != "GET "+guestsExport {
				t.Errorf("saved watch = %+v, %v", w.Rule, err)
			}
		})
	}
}

// tenRoutes are ten ordinary routes. 812 reads across them give each more
// than the 47 exports.
func tenRoutes() []string {
	var out []string
	for _, word := range []string{"guests", "rooms", "rates", "bookings", "invoices", "reviews", "photos", "staff", "events", "offers"} {
		out = append(out, "/api/v1/hotels/:hotelId/"+word)
	}
	return out
}

func mustRename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

// A window with one operation and no history leads with the window, so the
// choice still offers that operation. Chosen, it has a request list, in
// time ranges and counts because the IDs are not confirmed unique, and a
// watch that saves with its mapping.
func TestInvestigateOffersTheOnlyOperation(t *testing.T) {
	path := writeLines(t, []int{28}, func(int, int) string { return "/v1/records" }, func(int, int) string { return usualKey })
	t.Chdir(t.TempDir())
	list := filepath.Join(t.TempDir(), "requests.csv")
	s, prompts := scripted("unsure", lateWindow, "y", "1", "n", "s", list, "w", "y", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, prompts.String())
	}
	if !strings.Contains(prompts.String(), "1. GET /v1/records  859") {
		t.Fatalf("the only operation is not offered:\n%s", prompts.String())
	}
	if _, led, ok := strings.Cut(stdout.String(), "The case, led by the operation you chose:"); !ok ||
		!strings.Contains(led, "859 successful completion lines for GET /v1/records") {
		t.Errorf("no case led by the operation:\n%s", stdout.String())
	}
	data, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Split(line, ",")
		if len(fields) == 4 && fields[2] == "GET /v1/records" {
			var n int
			if _, err := fmt.Sscan(fields[3], &n); err != nil {
				t.Fatal(err)
			}
			total += n
		}
	}
	if total != 859 || !strings.Contains(string(data), "from_utc,to_utc,operation,count") || strings.Contains(string(data), "sl-") {
		t.Errorf("the request list counts %d lines, want 859 in time ranges and no IDs:\n%s", total, data)
	}
	for _, f := range []string{"nightwatch-watch.json", "nightwatch-mapping.json"} {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("%s was not saved: %v", f, err)
		}
	}
}

// A chosen route never hides a new credential. Before the credential field
// is approved, the operator chooses the export route. After the yes, the
// case on the route shows the second credential, and b leads with it: its
// 47 request IDs and a watch for the route and that credential. With Enter
// instead of the choice, the case leads with the credential on its own.
func TestInvestigateChosenRouteShowsTheSecondCredential(t *testing.T) {
	path := writeLines(t, []int{21, 22, 23, 24, 25, 26, 27, 28},
		func(int, int) string { return guestsExport },
		func(day, i int) string {
			if day == 28 && i >= 812 {
				return secondKey
			}
			return usualKey
		})
	lead := "47 successful requests for GET " + guestsExport + " come from credential " + secondKey +
		", which the 7 observed prior windows do not show on this operation. Type b to lead the case with them."
	for _, tc := range []struct {
		name, choice string
		actions      []string
	}{
		{"choose the route", "1", []string{"b"}},
		{"keep the case", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			list := filepath.Join(t.TempDir(), "requests.csv")
			answers := append([]string{"yes", lateWindow, "y", tc.choice, "y", "n"}, tc.actions...)
			answers = append(answers, "s", list, "w", "y", "")
			s, prompts := scripted(answers...)
			var stdout, stderr bytes.Buffer
			if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
				t.Fatalf("investigate: %v\n%s", err, prompts.String())
			}
			if !strings.Contains(prompts.String(), "1. GET "+guestsExport+"  859") {
				t.Errorf("the route is not offered:\n%s", prompts.String())
			}
			_, again, ok := strings.Cut(stdout.String(), "The case again, with the fields you approved:")
			if !ok {
				t.Fatalf("no case after the credential yes:\n%s", stdout.String())
			}
			again, narrowed, _ := strings.Cut(again, "The case, led by that credential on the operation:")
			if tc.choice == "" {
				if !strings.HasPrefix(strings.TrimSpace(again), "47 successful requests for GET "+guestsExport+" come from credential "+secondKey+", which is new") ||
					strings.Contains(prompts.String(), "Type b") {
					t.Errorf("the case without a choice does not lead with the credential:\n%s", again)
				}
			} else {
				for _, want := range []string{
					"Focus          GET " + guestsExport + "\n",
					"Of the 859 successful requests for GET " + guestsExport + " in the window, 47 come from credential " + secondKey,
					"Credential " + secondKey + " is new to this operation.",
				} {
					if !strings.Contains(again, want) {
						t.Errorf("the case on the route lacks %q:\n%s", want, again)
					}
				}
				if !strings.Contains(prompts.String(), lead) {
					t.Errorf("no narrower lead offered:\n%s", prompts.String())
				}
				if !strings.Contains(narrowed, "Focus          GET "+guestsExport+", credential "+secondKey) {
					t.Errorf("b did not lead with the credential:\n%s", narrowed)
				}
			}
			if got := listedIDs(t, list); !slices.Equal(got, lateIDs()) {
				t.Errorf("the request list holds %d IDs, want the 47 late ones", len(got))
			}
			w, _, err := inquiry.LoadWatch("nightwatch-watch.json")
			if err != nil || w.Rule.Operation != "GET "+guestsExport || w.Rule.Credential != secondKey {
				t.Errorf("saved watch = %+v, %v", w.Rule, err)
			}
		})
	}
}

// A misspelled focus leads with no successful completion, so the choice
// still offers the window's one operation.
func TestInvestigateOffersTheOperationAfterAMisspelledFocus(t *testing.T) {
	path := writeLines(t, []int{28}, func(int, int) string { return "/v1/records" }, func(int, int) string { return usualKey })
	t.Chdir(t.TempDir())
	s, prompts := scripted("unsure", lateWindow, "y", "1", "n", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{focus: "GET /v1/record"}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, prompts.String())
	}
	first, led, ok := strings.Cut(stdout.String(), "The case, led by the operation you chose:")
	if !strings.Contains(first, "Check the operation name.") || !strings.Contains(prompts.String(), "1. GET /v1/records  859") {
		t.Fatalf("no list after the misspelled focus:\n%s\n%s", first, prompts.String())
	}
	if !ok || !strings.Contains(led, "859 successful completion lines for GET /v1/records") {
		t.Errorf("no case led by the operation:\n%s", stdout.String())
	}
}

// The choice takes only a listed number: a number on a page not yet shown
// and a number past the end are refused, and m past the last page says so.
func TestInvestigateChoiceTakesOnlyListedNumbers(t *testing.T) {
	path := writeLines(t, []int{28},
		func(_, i int) string {
			if i >= 812 {
				return guestsExport
			}
			return tenRoutes()[i%10]
		},
		func(int, int) string { return usualKey })
	t.Chdir(t.TempDir())
	s, prompts := scripted("yes", lateWindow, "y", "11", "m", "12", "m", "11", "n", "n", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, prompts.String())
	}
	for _, want := range []string{
		`Type a number from 1 to 10, not "11".`,
		`Type a number from 1 to 11, not "12".`,
		"The list above holds every operation in the window.",
	} {
		if !strings.Contains(prompts.String(), want) {
			t.Errorf("prompts lack %q:\n%s", want, prompts.String())
		}
	}
	if _, led, ok := strings.Cut(stdout.String(), "The case, led by the operation you chose:"); !ok || !strings.Contains(led, "GET "+guestsExport) {
		t.Errorf("no case led by the export:\n%s", stdout.String())
	}
}

// Closed input at each new prompt stops the run, keeps the case on screen
// and writes no file.
func TestInvestigateStopsCleanlyAtTheChoiceAndAfterIt(t *testing.T) {
	path := writeLines(t, []int{28},
		func(_, i int) string {
			if i >= 812 {
				return guestsExport
			}
			return tenRoutes()[i%10]
		},
		func(int, int) string { return usualKey })
	first := "yes\n" + lateWindow + "\ny\n"
	for _, tc := range []struct{ name, input string }{
		{"at the first page", first},
		{"at the second page", first + "m\n"},
		{"at the first identity question", first + "m\n11\n"},
		{"at the second identity question", first + "m\n11\ny\n"},
		{"at the actions", first + "m\n11\ny\nn\n"},
		{"at the list path", first + "m\n11\ny\nn\ns\n"},
		{"at the watch save", first + "m\n11\ny\nn\nw\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			dir := t.TempDir()
			f := investigateFlags{markdownPath: filepath.Join(dir, "case.md"), reconcilePath: filepath.Join(dir, "ids.csv"),
				watchPath: filepath.Join(dir, "watch.json"), saveMapping: filepath.Join(dir, "mapping.json")}
			var prompts, stdout, stderr bytes.Buffer
			s := session{interactive: true, in: bufio.NewReader(strings.NewReader(tc.input)), out: &prompts}
			err := investigate(context.Background(), path, f, s, &stdout, &stderr)
			if !errors.Is(err, errInputClosed) {
				t.Fatalf("err = %v, want errInputClosed", err)
			}
			if !strings.Contains(stdout.String(), "successful requests") {
				t.Error("the case on screen is gone")
			}
			for _, d := range []string{".", dir} {
				if entries, _ := os.ReadDir(d); len(entries) != 0 {
					t.Errorf("files written after closed input: %v", entries)
				}
			}
		})
	}
}

// writeSlugExport writes raw URLs over eight nights: the guests of each
// customer slug, and on the last night ten exports with private item IDs.
// Every URL holds a query with an email address.
func writeSlugExport(t *testing.T, customers ...string) string {
	t.Helper()
	var b bytes.Buffer
	for day := 3; day <= 10; day++ {
		for i := range 100 {
			at := time.Date(2026, 12, day, 2, 10, 0, 0, time.UTC).Add(time.Duration(i) * time.Second)
			url := "/api/v1/customers/" + customers[i%len(customers)] + "/guests"
			if day == 10 && i >= 90 {
				url = fmt.Sprintf("/api/v1/items/private-item-%03d/export.csv", i)
			}
			fmt.Fprintf(&b, `{"time":%d,"req":{"id":%d,"method":"GET","url":"%s?email=secret%%40example.invalid"},"res":{"statusCode":200},"msg":"request completed"}`+"\n",
				at.UnixMilli(), i, url)
		}
	}
	path := filepath.Join(t.TempDir(), "slug.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A declined customer value comes back as the same template with a
// placeholder, in the same session, so its lines match and no file needs
// the value. Two customers already merge into a placeholder, with no
// review. Either way the slug and the raw URL reach no output and no file.
func TestInvestigateReplacesADeclinedCustomerValue(t *testing.T) {
	for _, tc := range []struct {
		name      string
		customers []string
		review    []string
	}{
		{"one customer", []string{"acme"}, []string{"n", "y"}},
		{"two customers", []string{"acme", "fictionalco"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeSlugExport(t, tc.customers...)
			t.Chdir(t.TempDir())
			dir := t.TempDir()
			list := filepath.Join(dir, "requests.csv")
			f := investigateFlags{markdownPath: filepath.Join(dir, "case.md")}
			answers := append([]string{""}, tc.review...)
			answers = append(answers, "2026-12-10 02:00-02:30", "y", "1", "s", list, "w", "y", "")
			s, prompts := scripted(answers...)
			var stdout, stderr bytes.Buffer
			if err := investigate(context.Background(), path, f, s, &stdout, &stderr); err != nil {
				t.Fatalf("investigate: %v\n%s", err, prompts.String())
			}
			p := prompts.String()
			reviewed := strings.Contains(p, "may be a customer value")
			switch {
			case reviewed != (tc.review != nil):
				t.Errorf("review asked = %t:\n%s", reviewed, p)
			case reviewed && !strings.Contains(p, "Approve /api/v1/customers/:param1/guests instead?"):
				t.Errorf("no placeholder offered after the no:\n%s", p)
			case !reviewed && !strings.Contains(p, "/api/v1/customers/:param1/guests"):
				t.Errorf("the merged template is not suggested:\n%s", p)
			}
			if strings.Contains(p, "match no approved template") {
				t.Errorf("lines stayed unmatched:\n%s", p)
			}
			if !strings.Contains(stdout.String(), "GET /api/v1/customers/:param1/guests: 90 successful completion lines") &&
				!strings.Contains(stdout.String(), "90 successful completion lines for GET /api/v1/customers/:param1/guests") {
				t.Errorf("the case does not count the 90 guest lines:\n%s", stdout.String())
			}
			outputs := map[string]string{"stdout": stdout.String(), "stderr": stderr.String()}
			if !reviewed {
				outputs["prompts"] = p
			}
			for name, file := range map[string]string{"case": f.markdownPath, "request list": list,
				"mapping": "nightwatch-mapping.json", "watch": "nightwatch-watch.json"} {
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				outputs[name] = string(data)
			}
			for name, text := range outputs {
				noRawValues(t, name, text)
				for _, slug := range tc.customers {
					if strings.Contains(text, slug) || strings.Contains(text, "/customers/"+slug) {
						t.Errorf("%s holds the slug %q", name, slug)
					}
				}
			}
		})
	}
}

// When an approved template already matches the placeholder form, the
// declined template adds nothing: no second question and no duplicate.
func TestReviewMarkedAddsNoDuplicate(t *testing.T) {
	s, prompts := scripted("n")
	got, err := reviewMarked([]string{"/api/v1/customers/:customer/guests"},
		[]observe.Suggestion{{Template: "/api/v1/customers/acme/guests", Review: true, Positions: []int{3}}}, s)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"/api/v1/customers/:customer/guests"}) || strings.Contains(prompts.String(), "instead?") ||
		!strings.Contains(prompts.String(), "already matches these paths") {
		t.Errorf("templates %q, prompts:\n%s", got, prompts.String())
	}
}

// Twenty routes, each more frequent than the export, fill the suggestions.
// The 47 late exports then show as unmatched lines, and the operator adds
// their template in the session, with no mapping file, and chooses the
// export from the third page.
func TestInvestigateRecoversALateExportBelowTwentyRoutes(t *testing.T) {
	words := []string{"guests", "rooms", "rates", "bookings", "invoices", "reviews", "photos", "amenities",
		"staff", "events", "offers", "policies", "taxes", "fees", "payments", "refunds", "messages",
		"notes", "tags", "groups"}
	var b bytes.Buffer
	at := time.Date(2026, 12, 28, 3, 31, 0, 0, time.UTC)
	line := func(n int, rest string) {
		url := fmt.Sprintf("/api/v1/hotels/private-hotel-%03d/%s?email=secret%%40example.invalid", 1+n%83, rest)
		fmt.Fprintf(&b, `{"time":%d,"req":{"id":%d,"method":"GET","url":%q},"res":{"statusCode":200},"msg":"request completed"}`+"\n",
			at.Add(time.Duration(n)*time.Second).UnixMilli(), n, url)
	}
	n := 0
	for i := range 50 * len(words) {
		line(n, words[i%len(words)])
		n++
	}
	for range 47 {
		line(n, "guests/export.csv")
		n++
	}
	path := filepath.Join(t.TempDir(), "late.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	s, prompts := scripted("", "/api/v1/hotels/:hotel/guests/export.csv", lateWindow, "y", "m", "m", "21", "")
	var stdout, stderr bytes.Buffer
	if err := investigate(context.Background(), path, investigateFlags{}, s, &stdout, &stderr); err != nil {
		t.Fatalf("investigate: %v\n%s", err, prompts.String())
	}
	for _, want := range []string{
		"47 completion lines match no approved template",
		"Entry 1 added.",
		"21. GET /api/v1/hotels/:hotel/guests/export.csv  47",
	} {
		if !strings.Contains(prompts.String(), want) {
			t.Errorf("prompts lack %q:\n%s", want, prompts.String())
		}
	}
	if _, led, ok := strings.Cut(stdout.String(), "The case, led by the operation you chose:"); !ok ||
		!strings.Contains(led, "47 successful completion lines for GET /api/v1/hotels/:hotel/guests/export.csv") {
		t.Errorf("no case led by the 47 exports:\n%s", stdout.String())
	}
	noRawValues(t, "prompts", prompts.String())
	noRawValues(t, "stdout", stdout.String())
	if entries, _ := os.ReadDir("."); len(entries) != 0 {
		t.Errorf("files written without a request: %v", entries)
	}
}

// A run without a terminal never prints a suggested template, because an
// unreviewed one can hold a customer value.
func TestInvestigateUnattendedPrintsNoSuggestedPath(t *testing.T) {
	path := writeSlugExport(t, "acme")
	var stdout, stderr bytes.Buffer
	f := investigateFlags{date: "2026-12-10", from: "02:00", to: "02:30", asJSON: true}
	err := investigate(context.Background(), path, f, session{}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "-routes") {
		t.Fatalf("err = %v, want a request for -routes", err)
	}
	for name, text := range map[string]string{"error": err.Error(), "stdout": stdout.String(), "stderr": stderr.String()} {
		noRawValues(t, name, text)
		if strings.Contains(text, "acme") || strings.Contains(text, "/api/v1/customers") || strings.Contains(text, "/api/v1/items") {
			t.Errorf("%s holds a suggested path: %s", name, text)
		}
	}
}
