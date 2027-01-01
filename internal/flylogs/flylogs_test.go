package flylogs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const testToken = "FlyV1 fm2_secret-do-not-show"

// now makes a fetch end at end, and start a week before it.
var (
	end   = time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	start = end.Add(-week)
	now   = end.Add(settle)
)

func completion(i int, at time.Time) record {
	return record{Level: "info", Instance: "0e286a2b1c4d58", Region: "iad", Timestamp: at.Format(time.RFC3339Nano),
		Message: fmt.Sprintf(`{"time":%q,"msg":"done","method":"GET","route":"/v1/guests","status":200,"id":"r-%d"}`,
			at.Format(time.RFC3339Nano), i)}
}

// fakeFly answers as the API does: the first lines after next_token, and the
// time of the last one as the next token.
type fakeFly struct {
	lines []record
	size  int
	// inclusive also sends the lines of the cursor's own time.
	inclusive bool
	// noToken leaves next_token out, and null sends null for an empty page.
	noToken, null bool
	// reversed turns each page around.
	reversed bool
}

func at(r record) int64 {
	t, _ := time.Parse(time.RFC3339Nano, r.Timestamp)
	return t.UnixNano()
}

func (f fakeFly) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cursor, _ := strconv.ParseInt(r.URL.Query().Get("next_token"), 10, 64)
	if r.URL.Path != "/api/v1/apps/my-api/logs" || r.URL.Query().Get("limit") != "500" || r.Header.Get("Authorization") != testToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var out []record
	next := cursor
	for _, l := range f.lines {
		t := at(l)
		if t < cursor || t == cursor && !f.inclusive || len(out) == f.size {
			continue
		}
		out, next = append(out, l), t
	}
	token := strconv.FormatInt(next, 10)
	if f.noToken {
		token = ""
	}
	if f.reversed {
		slices.Reverse(out)
		if len(out) > 0 {
			token = strconv.FormatInt(at(out[len(out)-1]), 10)
		}
	}
	if f.null && len(out) == 0 {
		fmt.Fprint(w, `{"data":null,"meta":{"next_token":""}}`)
		return
	}
	writePage(w, token, out...)
}

func writePage(w io.Writer, token string, lines ...record) {
	data := []any{}
	for i, l := range lines {
		data = append(data, map[string]any{"id": strconv.Itoa(i), "type": "log", "attributes": map[string]any{
			"timestamp": l.Timestamp, "message": l.Message, "level": l.Level, "instance": l.Instance, "region": l.Region,
			"meta": map[string]any{"url": map[string]any{"full": "https://my-api.fly.dev/?email=private"}}}})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data, "meta": map[string]any{"next_token": token}})
}

func newClient(t *testing.T, h http.Handler) (*Client, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(testToken, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	waits := &[]time.Duration{}
	var mu sync.Mutex
	c.sleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		defer mu.Unlock()
		*waits = append(*waits, d)
		return ctx.Err()
	}
	return c, waits
}

// get fetches with r into a new directory. It fails the test when anything
// but the one private file stays there.
func get(t *testing.T, c *Client, r Request) (string, Result, error) {
	t.Helper()
	r.App, r.Now = "my-api", now
	dir := t.TempDir()
	res, err := c.Fetch(t.Context(), filepath.Join(dir, "logs"), r)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if info, _ := e.Info(); e.Name() != "logs" || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
			t.Errorf("the fetch left %s with mode %v", e.Name(), info.Mode())
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "logs"))
	if int64(len(b)) != res.Bytes {
		t.Errorf("the file holds %d bytes, the result says %d", len(b), res.Bytes)
	}
	return string(b), res, err
}

// fetchOne fetches the newest part alone, for the tests of one worker.
func fetchOne(c *Client) (Result, error) {
	dir, err := os.MkdirTemp("", "flylogs-")
	if err != nil {
		return Result{}, err
	}
	defer os.RemoveAll(dir)
	p := &part{from: end.Add(-partLength), to: end, path: filepath.Join(dir, "0"), stop: func() {}}
	f := &fetch{Request: Request{App: "my-api", MaxLines: DefaultMaxLines, MaxBytes: DefaultMaxBytes}, parts: []*part{p}, started: 1, end: 1}
	err = c.fetchPart(context.Background(), f, p)
	return f.result(), err
}

func messages(t *testing.T, out string) []string {
	t.Helper()
	var got []string
	for line := range strings.Lines(out) {
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		got = append(got, r.Message)
	}
	return got
}

// Every variant of the API's undocumented edges gives each line once.
func TestFetchGivesEachLineOnce(t *testing.T) {
	var lines []record
	for i := range 250 {
		lines = append(lines, completion(i, start.Add(time.Duration(i)*time.Minute)))
	}
	// A burst at one time crosses every page border, with two equal lines in
	// it. More lines lie on the border of two parts, and a quiet day before
	// the last line.
	burst := start.Add(300 * time.Minute)
	for i := range 90 {
		lines = append(lines, completion(1000+i/2, burst))
	}
	for i := range 5 {
		lines = append(lines, completion(2000+i, start.Add(partLength)))
	}
	lines = append(lines, completion(3000, start.Add(40*time.Hour)), completion(3001, end.Add(-time.Nanosecond)))
	var want []string
	for _, l := range lines {
		want = append(want, l.Message)
	}
	// None of these lines lies in the period.
	all := slices.Concat([]record{completion(-1, start.Add(-time.Nanosecond))}, lines, []record{completion(-2, end), completion(-3, now)})
	for _, f := range []fakeFly{
		{size: 500}, {size: 100}, {size: 100, inclusive: true}, {size: 100, noToken: true}, {size: 100, null: true},
		{size: 100, reversed: true}, {size: 97, inclusive: true, noToken: true},
	} {
		f.lines = all
		t.Run(fmt.Sprintf("size=%d inclusive=%v noToken=%v null=%v reversed=%v", f.size, f.inclusive, f.noToken, f.null, f.reversed), func(t *testing.T) {
			c, _ := newClient(t, f)
			out, res, err := get(t, c, Request{})
			if err != nil {
				t.Fatal(err)
			}
			got := messages(t, out)
			if f.reversed {
				slices.Sort(got)
				want = slices.Sorted(slices.Values(want))
			}
			if !slices.Equal(got, want) {
				t.Errorf("%d lines, want %d", len(got), len(want))
			}
			if res.Limit != "" || res.Lines != len(lines) || !res.First.Equal(start) || !res.Last.Equal(end.Add(-time.Nanosecond)) ||
				!res.From.Equal(start) || !res.To.Equal(end) {
				t.Errorf("result = %+v", res)
			}
			if strings.Contains(out, "email") {
				t.Error("the output holds the request URL of meta")
			}
		})
	}
}

// Fly can give no more than one page of lines with one exact time. The fetch
// goes on behind them.
func TestFetchPassesABurstLargerThanAPage(t *testing.T) {
	var lines []record
	for i := range 30 {
		lines = append(lines, completion(i, start.Add(time.Hour)))
	}
	lines = append(lines, completion(99, start.Add(2*time.Hour)))
	for _, inclusive := range []bool{false, true} {
		c, _ := newClient(t, fakeFly{lines: lines, size: 10, inclusive: inclusive})
		out, res, err := get(t, c, Request{})
		if err != nil || res.Lines != 11 || !strings.Contains(out, "r-99") {
			t.Errorf("inclusive %v: result = %+v, %v", inclusive, res, err)
		}
	}
}

func TestFetchWithoutLines(t *testing.T) {
	for _, null := range []bool{false, true} {
		c, _ := newClient(t, fakeFly{size: 100, null: null})
		_, res, err := get(t, c, Request{})
		if err != nil || res.Lines != 0 || !res.First.IsZero() || !res.From.Equal(start) || !res.To.Equal(end) {
			t.Errorf("result = %+v, %v", res, err)
		}
	}
}

// The output must read as the output of fly logs --json does.
func TestReadFileAcceptsTheOutput(t *testing.T) {
	lines := []record{completion(1, start), {Timestamp: start.Add(time.Second).Format(time.RFC3339Nano),
		Message: "Machine started <in> 812ms"}, completion(2, start.Add(2*time.Second))}
	c, _ := newClient(t, fakeFly{lines: lines, size: 2})
	out, _, err := get(t, c, Request{})
	if err != nil {
		t.Fatal(err)
	}
	m := observe.Mapping{Version: 1, Source: "my-api", TimeUnit: observe.TimeRFC3339,
		Completed: observe.Completion{Field: "msg", Equals: "done"},
		Fields:    observe.Fields{Time: "time", Method: "method", RouteTemplate: "route", Status: "status", RequestID: "id"}}
	imp, err := observe.Read(t.Context(), strings.NewReader(out), m, observe.ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if imp.Format != observe.FormatFlyCLI || imp.Stats.Accepted != 2 || imp.Stats.Ignored != 1 || imp.Observations[1].RequestID != "r-2" {
		t.Errorf("import = %+v", imp)
	}
}

// A limit leaves out the oldest logs, and what stays has no hole.
func TestFetchStopsAtALimit(t *testing.T) {
	var lines []record
	for i := range 7 * 24 * 4 {
		lines = append(lines, completion(i, start.Add(time.Duration(i)*15*time.Minute)))
	}
	perPart := int(partLength / (15 * time.Minute))
	c, _ := newClient(t, fakeFly{lines: lines, size: 10})
	for _, tt := range []struct {
		r    Request
		want Limit
	}{
		{Request{MaxLines: 5*perPart + 3}, LimitLines}, {Request{MaxLines: perPart + 1}, LimitLines},
		{Request{MaxBytes: 5 * 24 * 200}, LimitBytes}, {Request{MaxLines: 15}, LimitLines}, {Request{MaxTime: time.Nanosecond}, LimitTime},
	} {
		out, res, err := get(t, c, tt.r)
		if err != nil || res.Limit != tt.want {
			t.Errorf("%+v: result = %+v, %v", tt.r, res, err)
			continue
		}
		var want []string
		for _, l := range lines {
			if ts := at(l); ts >= res.From.UnixNano() && ts <= res.Last.UnixNano() {
				want = append(want, l.Message)
			}
		}
		got := messages(t, out)
		if tt.want == LimitTime {
			if len(got) != 0 {
				t.Errorf("%d lines without any time", len(got))
			}
			continue
		}
		if !slices.Equal(got, want) || len(got) == 0 || tt.r.MaxLines > perPart && !res.To.Equal(end) {
			t.Errorf("%+v: %d lines from %s to %s, want %d", tt.r, len(got), res.From, res.To, len(want))
		}
		if tt.r.MaxLines == 15 && !res.From.Equal(end.Add(-partLength)) {
			t.Errorf("the newest part is not the one that stays: %+v", res)
		}
	}
}

// Four workers read at a time, and the newest part comes first.
func TestFetchReadsSideBySide(t *testing.T) {
	var mu sync.Mutex
	var cursors []time.Time
	inFlight, most := 0, 0
	full := make(chan struct{})
	c, _ := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cursor, _ := strconv.ParseInt(r.URL.Query().Get("next_token"), 10, 64)
		mu.Lock()
		cursors = append(cursors, time.Unix(0, cursor+1).UTC())
		inFlight++
		most = max(most, inFlight)
		if len(cursors) == workers {
			close(full)
		}
		mu.Unlock()
		<-full
		mu.Lock()
		inFlight--
		mu.Unlock()
		writePage(w, "")
	}))
	var progress []Result
	if _, _, err := get(t, c, Request{Progress: func(r Result) { progress = append(progress, r) }}); err != nil {
		t.Fatal(err)
	}
	if most != workers || len(cursors) != 28 {
		t.Errorf("%d requests at a time, %d in all", most, len(cursors))
	}
	for _, at := range cursors[:workers] {
		if at.Before(end.Add(-workers * partLength)) {
			t.Errorf("one of the first requests starts at %s", at)
		}
	}
	if len(progress) != 28 || !progress[27].From.Equal(start) {
		t.Errorf("progress = %+v", progress)
	}
}

// When Fly stops answering, the newer logs stay usable.
func TestFetchKeepsTheNewerPartsOnAnError(t *testing.T) {
	lines := []record{completion(1, start.Add(time.Hour)), completion(2, end.Add(-time.Hour))}
	good := fakeFly{lines: lines, size: 10}
	c, _ := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cursor, _ := strconv.ParseInt(r.URL.Query().Get("next_token"), 10, 64); cursor < end.Add(-3*24*time.Hour).UnixNano()-1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		good.ServeHTTP(w, r)
	}))
	out, res, err := get(t, c, Request{})
	if err == nil || !strings.Contains(err.Error(), "HTTP 502") || !res.From.Equal(end.Add(-3*24*time.Hour)) || !res.To.Equal(end) ||
		len(messages(t, out)) != 1 {
		t.Errorf("result = %+v, %v", res, err)
	}
}

// A hostile or changed API never makes the fetch loop or guess.
func TestFetchRefusesABrokenAPI(t *testing.T) {
	one := completion(1, end.Add(-time.Hour))
	token := func(d time.Duration) string { return strconv.FormatInt(end.Add(-d).UnixNano(), 10) }
	tests := map[string]struct {
		answer func(w http.ResponseWriter, call int)
		want   string
	}{
		"backwards token": {func(w http.ResponseWriter, call int) {
			writePage(w, token(time.Duration(call)*time.Hour), completion(call, end.Add(-time.Hour)))
		}, "does not move on"},
		"repeated token": {func(w http.ResponseWriter, call int) {
			writePage(w, token(time.Hour), completion(call, end.Add(-time.Hour)))
		}, "does not move on"},
		"token is no time": {func(w http.ResponseWriter, _ int) { writePage(w, "abc", one) }, "next_token is not a time"},
		"no time": {func(w http.ResponseWriter, _ int) {
			fmt.Fprint(w, `{"data":[{"attributes":{"message":"x"}}]}`)
		}, "without its time"},
		"odd time": {func(w http.ResponseWriter, _ int) {
			fmt.Fprint(w, `{"data":[{"attributes":{"timestamp":"yesterday"}}]}`)
		}, "not RFC 3339"},
		"other shape": {func(w http.ResponseWriter, _ int) { fmt.Fprint(w, `{"logs":[]}`) }, "not a list"},
		"no JSON":     {func(w http.ResponseWriter, _ int) { fmt.Fprint(w, `<html>`+testToken) }, "not a list"},
		"large answer": {func(w http.ResponseWriter, _ int) {
			_, _ = w.Write(bytes.Repeat([]byte(" "), maxPageBytes+1))
		}, "larger than 32 MiB"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			call := 0
			c, _ := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				call++
				if call > 10 {
					t.Error("the fetch goes on")
					w.WriteHeader(http.StatusNotFound)
					return
				}
				tt.answer(w, call)
			}))
			res, err := fetchOne(c)
			if err == nil || !strings.Contains(err.Error(), tt.want) || strings.Contains(err.Error(), "secret") || res.To.Equal(end) {
				t.Errorf("result = %+v, %v", res, err)
			}
		})
	}
}

func TestFetchAnswersStatusCodes(t *testing.T) {
	good := fakeFly{lines: []record{completion(1, end.Add(-time.Hour))}, size: 10}
	tests := map[string]struct {
		codes  []int
		header map[string]string
		want   error
		text   string
		waits  []time.Duration
	}{
		"401":           {codes: []int{401}, want: ErrRefused},
		"403":           {codes: []int{403}, want: ErrRefused},
		"404":           {codes: []int{404}, want: ErrNotFound},
		"400":           {codes: []int{400}, text: "HTTP 400"},
		"redirect":      {codes: []int{302}, header: map[string]string{"Location": "https://example.com/"}, text: "HTTP 302"},
		"5xx then good": {codes: []int{500, 503}, waits: []time.Duration{firstWait, 2 * firstWait}},
		"5xx for good": {codes: []int{502, 502, 502, 502, 502}, text: "HTTP 502, 5 times in a row",
			waits: []time.Duration{firstWait, 2 * firstWait, 4 * firstWait, 8 * firstWait}},
		"429 in seconds": {codes: []int{429}, header: map[string]string{"Retry-After": "7"}, waits: []time.Duration{7 * time.Second}},
		"429 with a date": {codes: []int{429}, waits: []time.Duration{90 * time.Second}, header: map[string]string{
			"Date": "Fri, 01 Jan 2027 00:00:00 GMT", "Retry-After": "Fri, 01 Jan 2027 00:01:30 GMT"}},
		"429 too long":     {codes: []int{429}, header: map[string]string{"Retry-After": "3600"}, text: "asks for a long wait"},
		"429 far too long": {codes: []int{429}, header: map[string]string{"Retry-After": "99999999999999999999"}, text: "asks for a long wait"},
		"429 negative":     {codes: []int{429}, header: map[string]string{"Retry-After": "-5"}, waits: []time.Duration{firstWait}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			call := 0
			c, waits := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if call++; call <= len(tt.codes) {
					for k, v := range tt.header {
						w.Header().Set(k, v)
					}
					w.WriteHeader(tt.codes[call-1])
					fmt.Fprint(w, r.Header.Get("Authorization"))
					return
				}
				good.ServeHTTP(w, r)
			}))
			res, err := fetchOne(c)
			if !slices.Equal(*waits, tt.waits) {
				t.Errorf("waits = %v, want %v", *waits, tt.waits)
			}
			if tt.want == nil && tt.text == "" {
				if err != nil || res.Lines != 1 || !res.To.Equal(end) {
					t.Errorf("result = %+v, %v", res, err)
				}
				return
			}
			if err == nil || tt.want != nil && !errors.Is(err, tt.want) || !strings.Contains(err.Error(), tt.text) ||
				strings.Contains(err.Error(), "secret") || res.To.Equal(end) {
				t.Errorf("result = %+v, %v", res, err)
			}
		})
	}
}

// A cut answer is tried again, and the page is written once.
func TestFetchRetriesACutAnswer(t *testing.T) {
	good, call := fakeFly{lines: []record{completion(1, end.Add(-time.Hour))}, size: 10}, 0
	c, waits := newClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if call++; call == 1 {
			w.Header().Set("Content-Length", "5000")
			fmt.Fprint(w, `{"data":[`)
			return
		}
		good.ServeHTTP(w, r)
	}))
	res, err := fetchOne(c)
	if err != nil || res.Lines != 1 || len(*waits) != 1 {
		t.Errorf("result = %+v, %v after %v", res, err, *waits)
	}
}

func TestFetchTimesOut(t *testing.T) {
	c, _ := newClient(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	c.http.Timeout = 10 * time.Millisecond
	_, err := fetchOne(c)
	if err == nil || !strings.Contains(err.Error(), "5 times in a row") || strings.Contains(err.Error(), "http://") {
		t.Errorf("error = %v", err)
	}
}

// Go's transport quotes what a server sends in place of HTTP.
func TestErrorsNeverQuoteABrokenAnswer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(conn, "private-line of a customer\r\n\r\n")
			conn.Close()
		}
	}()
	c, err := New(testToken, "http://"+l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.sleep = func(context.Context, time.Duration) error { return nil }
	if _, err = fetchOne(c); err == nil || !strings.Contains(err.Error(), "the connection to fly failed, 5 times in a row") ||
		strings.Contains(err.Error(), "private") {
		t.Errorf("error = %v", err)
	}
}

func TestFetchStopsWhenCancelled(t *testing.T) {
	lines := []record{completion(1, end.Add(-2*time.Hour)), completion(2, end.Add(-time.Hour))}
	c, _ := newClient(t, fakeFly{lines: lines, size: 1})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dir := t.TempDir()
	_, err := c.Fetch(ctx, filepath.Join(dir, "logs"), Request{App: "my-api", Now: now, Progress: func(Result) { cancel() }})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("the fetch left %v", left)
	}
	if err := sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("sleep = %v", err)
	}
}

// A problem of this computer is not one of Fly.
func TestFetchNamesALocalProblem(t *testing.T) {
	c, _ := newClient(t, fakeFly{size: 10})
	if _, err := c.Fetch(t.Context(), filepath.Join(t.TempDir(), "missing", "logs"), Request{App: "my-api", Now: now}); !errors.Is(err, ErrDisk) {
		t.Errorf("error = %v", err)
	}
}

func TestFetchRefusesAnAppThatIsAPath(t *testing.T) {
	c, _ := newClient(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("a request went out") }))
	if _, err := c.Fetch(t.Context(), filepath.Join(t.TempDir(), "logs"), Request{App: "../orgs", Now: now}); err == nil {
		t.Error("the fetch ran")
	}
}

func TestNewChecksTheAddress(t *testing.T) {
	for base, ok := range map[string]bool{
		"": true, "https://api.fly.io": true, "http://127.0.0.1:9": true, "http://[::1]:9": true,
		"http://api.fly.io": false, "http://localhost:9": false, "http://127.0.0.1.example.com": false, "ftp://127.0.0.1": false,
		"https://user:pw@api.fly.io": false, "https://api.fly.io?x=1": false, "api.fly.io": false,
	} {
		if _, err := New(testToken, base); (err == nil) != ok {
			t.Errorf("New(%q) = %v", base, err)
		}
	}
}

func TestAuthorizationFollowsFlyctl(t *testing.T) {
	for token, want := range map[string]string{
		"FlyV1 fm2_a,fm2_b":         "FlyV1 fm2_a,fm2_b",
		" fm2_a \n":                 "FlyV1 fm2_a",
		"Bearer FlyV1 fm1r_a,oauth": "FlyV1 fm1r_a",
		"oauth":                     "Bearer oauth",
		"bearer oauth":              "Bearer oauth",
		"":                          "",
		"fm2_a\r\nX-Evil: 1":        "",
	} {
		got, err := authorization(token)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("authorization(%q) = %q, %v, want %q", token, got, err, want)
		}
	}
}

func TestAPrintedClientHidesTheToken(t *testing.T) {
	c, err := New(testToken, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if s := fmt.Sprintf(format, c); strings.Contains(s, "secret") {
			t.Errorf("%s shows the token: %s", format, s)
		}
	}
}
