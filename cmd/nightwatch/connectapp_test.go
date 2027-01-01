package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/setup"
)

const (
	fakeCloudEnv = "NIGHTWATCH_TEST_FLY_CLOUD"
	fakeFailEnv  = "NIGHTWATCH_TEST_FLY_FAIL"

	loginTokenForTests = "FlyV1 fm2_login-token-for-tests"
	readTokenForTests  = "FlyV1 fm2_read-token-for-tests"
)

// cloudState is what the fake fly keeps between its processes.
type cloudState struct {
	Apps, Volumes map[string]bool
	Secrets       map[string]map[string]string
	Machines      map[string]int
	IPs           map[string]bool
	Files         map[string]string
}

// fakeCloud plays a whole Fly organization. The detector refuses a config
// whose mapping or log token is missing, as the real one does.
func fakeCloud(dir string, args []string, fail func(string)) {
	path := filepath.Join(dir, "cloud.json")
	st := cloudState{Apps: map[string]bool{}, Volumes: map[string]bool{}, Secrets: map[string]map[string]string{},
		Machines: map[string]int{}, IPs: map[string]bool{}, Files: map[string]string{}}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &st)
	}
	save := func() {
		b, _ := json.Marshal(st)
		os.WriteFile(path, b, 0o600)
	}
	line := strings.Join(args, " ")
	if f := os.Getenv(fakeFailEnv); f != "" && strings.Contains(line, f) {
		fail("Error: this step fails in the test")
	}
	flagOf := func(name string) string {
		if i := slices.Index(args, name); i >= 0 {
			return args[i+1]
		}
		return ""
	}
	app := flagOf("--app")
	names := func(m map[string]bool) {
		out := []map[string]string{}
		for n := range m {
			out = append(out, map[string]string{"Name": n})
		}
		json.NewEncoder(os.Stdout).Encode(out)
	}
	has := func(words string) bool { return strings.HasPrefix(line+" ", words+" ") }
	switch {
	case has("version"):
		fmt.Println("fly v0.5.45 darwin/arm64")
	case has("auth token -q"):
		fmt.Println(loginTokenForTests)
	case has("auth"):
	case has("orgs list"):
		fmt.Println(`{"personal": "Test"}`)
	case has("apps list"):
		names(st.Apps)
	case has("apps create"):
		st.Apps[args[2]] = true
		save()
	case has("volumes list"):
		own := map[string]bool{}
		for v := range st.Volumes {
			if a, name, _ := strings.Cut(v, "/"); a == app {
				own[name] = true
			}
		}
		names(own)
	case has("volumes create"):
		st.Volumes[app+"/"+args[2]] = true
		save()
	case has("secrets list"):
		own := map[string]bool{}
		for n := range st.Secrets[app] {
			own[n] = true
		}
		names(own)
	case has("secrets import --stage"):
		in, _ := io.ReadAll(os.Stdin)
		if st.Secrets[app] == nil {
			st.Secrets[app] = map[string]string{}
		}
		for l := range strings.Lines(string(in)) {
			n, v, _ := strings.Cut(strings.TrimSpace(l), "=")
			st.Secrets[app][n] = v
		}
		save()
	case has("tokens create readonly"):
		fmt.Println(readTokenForTests)
	case has("tokens create org"):
		fmt.Println("FlyV1 fm2_org-token-for-tests")
	case has("ips allocate-v6"):
		st.IPs[app] = true
		save()
	case has("ips list"):
		if st.IPs[app] {
			fmt.Println(`[{"Address": "fdaa:0:1a2b:0:1::8", "Type": "private_v6"}]`)
		}
	case has("machine list"):
		if st.Machines[app] > 0 {
			fmt.Println(`[{"state": "started", "config": {"metadata": {"fly_process_group": "app"}}}]`)
		}
	case has("deploy") && slices.Contains(args, "--build-only"):
		fmt.Println("image built")
	case has("deploy"):
		if strings.HasSuffix(app, "-detector") {
			b, err := os.ReadFile(filepath.Join(args[1], "deploy", "generated", "detector.json"))
			var c config.Config
			if err != nil || json.Unmarshal(b, &c) != nil {
				fail("Error: no config")
			}
			for _, f := range c.Feeds {
				if _, ok := st.Files[app+f.MappingPath]; !ok || st.Secrets[app][f.TokenEnv] == "" {
					fail("Error: the detector refuses its config")
				}
			}
			os.WriteFile(filepath.Join(dir, "running.json"), b, 0o600)
		}
		st.Machines[app] = 1
		save()
		fmt.Printf("deployed %s\n", app)
	case has("ssh sftp put"):
		if _, ok := st.Files[app+args[4]]; ok {
			fail("Error: remote file " + args[4] + " already exists. flyctl sftp doesn't overwrite existing files for safety")
		}
		b, err := os.ReadFile(args[3])
		if err != nil {
			fail(err.Error())
		}
		st.Files[app+args[4]] = string(b)
		save()
	case has("ssh sftp get"):
		b, ok := st.Files[app+args[3]]
		if !ok {
			fail("Error: get: remote path " + args[3] + ": file does not exist")
		}
		os.WriteFile(args[4], []byte(b), 0o600)
	case has("ssh console"), has("sprites exec") && strings.Contains(line, "doctor"):
		fmt.Println("PASS  check: fine\n1 passed, 0 warned, 0 failed")
	case has("sprites"):
	default:
		fail("the fake fly does not know: " + line)
	}
}

// connectHarness is a computer with a finished setup, an app on Fly with a
// week of logs, and a detector.
type connectHarness struct {
	*flyHarness
	t    *testing.T
	now  time.Time
	deps connectDeps

	mu sync.Mutex
	// lines are the app's stored logs, in order. logStatus is the answer of
	// the log API, when it is not 200.
	lines     []logLine
	logStatus int
	logCalls  int
	// onLog runs at each call of the log API, and onSleep at each wait.
	onLog   func(call int)
	onSleep func()
	// failProxy breaks every connection to the detector.
	failProxy bool
	// live says that the app gets requests.
	live     bool
	excluded int64
	imports  []detector.HistoryUpload
	held     [][2]time.Time
	// state is the feed's state while the app is live, and lastRequest the
	// time of the newest stored request.
	state       string
	lastRequest time.Time
	// quiet stops the requests that come in between two questions to the
	// detector.
	quiet bool
	// cutoff is the first live request, which an import names.
	cutoff time.Time
	// duplicates is how many requests of each import the detector has from an
	// earlier pairing.
	duplicates int
	// failImport fails the import with this number.
	failImport int
}

type logLine struct {
	at      time.Time
	message string
}

func newConnectHarness(t *testing.T) *connectHarness {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	h := &connectHarness{t: t, now: time.Date(2027, 1, 1, 1, 0, 30, 0, time.UTC), live: true}
	h.state, h.lastRequest, h.cutoff = "receiving_requests", h.now, h.now
	h.flyHarness = newFlyHarness(t)
	t.Setenv(fakeCloudEnv, "1")
	t.Setenv(fakeFailEnv, "")
	t.Setenv("NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT", "1")
	t.Setenv("SPRITES_TOKEN", "sprites-org-token-for-tests")
	// The command's temporary files must be visible to the test.
	tmp := filepath.Join(h.dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)

	for _, f := range []string{
		"Dockerfile", "deploy/detector.example.json", "deploy/demo-app.example.json", "deploy/demo-sync.example.json",
		"deploy/investigator.example.json", "deploy/notifier.example.json", "deploy/responder.example.json",
		"fixtures/evidence/evidence.example.json", "deploy/fly/detector.toml", "deploy/fly/evidence.toml", "deploy/fly/demo.toml",
		"deploy/fly/demo-sync.toml",
	} {
		b, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		h.write(t, filepath.Join(h.repo, f), string(b))
	}
	h.write(t, filepath.Join(h.repo, "cmd/nightwatch/main.go"), "package main\n")
	api := httptest.NewServer(http.HandlerFunc(h.detectorAPI))
	t.Cleanup(api.Close)
	t.Setenv(fakeUpstreamEnv, api.Listener.Addr().String())
	logs := httptest.NewServer(http.HandlerFunc(h.logAPI))
	t.Cleanup(logs.Close)

	h.deps = connectDeps{fly: &setup.CLI{Path: flyPath(), Out: io.Discard}, logs: logs.URL, now: func() time.Time { return h.now },
		sleep: func(ctx context.Context, _ time.Duration) error {
			if h.onSleep != nil {
				h.onSleep()
			}
			return ctx.Err()
		}}
	h.deps.setup = setup.Deps{Fly: h.deps.fly, Builder: noBuild{}, HTTP: &http.Client{Transport: newFakePlatform()}, Getenv: os.Getenv,
		Sleep: h.deps.sleep, Prompter: setup.Auto{}, Now: h.deps.now}
	if err := setup.Run(context.Background(), setup.Options{Repo: h.repo, Org: "personal", Email: "ops@nightwatch.test", Yes: true}, h.deps.setup, io.Discard); err != nil {
		t.Fatalf("setup: %v", err)
	}
	h.cloud(func(st *cloudState) { st.Apps["my-api"] = true })
	h.week(4)
	os.Remove(filepath.Join(h.dir, "argv"))
	return h
}

type noBuild struct{}

func (noBuild) BuildLinux(_ context.Context, _, out, _ string) error {
	return os.WriteFile(out, []byte("binary"), 0o755)
}

func (h *connectHarness) cloud(change func(*cloudState)) cloudState {
	h.t.Helper()
	var st cloudState
	if err := json.Unmarshal([]byte(h.log("cloud.json")), &st); err != nil {
		h.t.Fatal(err)
	}
	change(&st)
	b, _ := json.Marshal(st)
	h.write(h.t, filepath.Join(h.dir, "cloud.json"), string(b))
	return st
}

// week gives the app seven days of traffic: a booking app all day, with a
// request every few minutes, a nightly job, and a health check without a
// caller.
func (h *connectHarness) week(every int) {
	h.lines = nil
	from := h.now.Add(-7 * 24 * time.Hour).Truncate(time.Hour)
	for m := range 7*24*60 + 1 {
		at := from.Add(time.Duration(m) * time.Minute)
		if m%every == 0 {
			h.request(at, "GET", "/v1/guests/:id", 200, "booking-app")
		}
		if m%30 == 0 {
			h.request(at.Add(time.Second), "GET", "/health", 200, "")
			h.lines = append(h.lines, logLine{at.Add(2 * time.Second), "cache warmed for guest private-name"})
		}
		if at.Hour() == 3 && m%2 == 0 {
			h.request(at.Add(3*time.Second), "GET", "/v1/export", 200, "nightly-sync")
		}
		if m%1000 == 0 {
			h.request(at.Add(4*time.Second), "GET", "/v1/customers/acme/rooms", 200, "booking-app")
			h.lines = append(h.lines, logLine{at.Add(5 * time.Second), `{"event":"request.completed","time":"` + at.Format(time.RFC3339) +
				`","method":"GET","route":"/v1/guests/:id","status":"broken private-name"}`})
		}
	}
}

func (h *connectHarness) request(at time.Time, method, route string, status int, caller string) {
	m := map[string]any{"event": "request.completed", "time": at.Format(time.RFC3339Nano), "method": method, "route": route, "status": status,
		"request_id": fmt.Sprintf("3f2a7c1e-0000-4000-8000-%012d", len(h.lines))}
	if caller != "" {
		m["credential_ref"] = caller
	}
	b, _ := json.Marshal(m)
	h.lines = append(h.lines, logLine{at, string(b)})
}

// logAPI answers as Fly does: 500 lines after the cursor.
func (h *connectHarness) logAPI(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.logCalls++
	if h.onLog != nil {
		h.onLog(h.logCalls)
	}
	if r.URL.Path != "/api/v1/apps/my-api/logs" || r.Header.Get("Authorization") != loginTokenForTests {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if h.logStatus != 0 {
		w.WriteHeader(h.logStatus)
		fmt.Fprint(w, loginTokenForTests)
		return
	}
	cursor, _ := strconv.ParseInt(r.URL.Query().Get("next_token"), 10, 64)
	i, _ := slices.BinarySearchFunc(h.lines, cursor+1, func(l logLine, c int64) int { return int(min(1, max(-1, l.at.UnixNano()-c))) })
	data, token := []any{}, ""
	for _, l := range h.lines[i:min(len(h.lines), i+500)] {
		data = append(data, map[string]any{"attributes": map[string]any{"timestamp": l.at.Format(time.RFC3339Nano), "message": l.message,
			"level": "info", "instance": "0e286a2b1c4d58", "region": "iad"}})
		token = strconv.FormatInt(l.at.UnixNano(), 10)
	}
	json.NewEncoder(w).Encode(map[string]any{"data": data, "meta": map[string]any{"next_token": token}})
}

// detectorAPI is the running detector: it knows the feeds of the deployed
// config, and refuses history that it holds.
func (h *connectHarness) detectorAPI(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failProxy {
		panic(http.ErrAbortHandler)
	}
	saved, _ := os.ReadFile(filepath.Join(h.dir, "config", "nightwatch", "nightwatch.operator-token"))
	if r.Header.Get("Authorization") != "Bearer "+strings.TrimSpace(string(saved)) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var running config.Config
	json.Unmarshal([]byte(h.log("running.json")), &running)
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/watches":
		io.WriteString(w, `{}`)
	case "/v1/coverage":
		resp := detector.CoverageResponse{Feeds: []detector.FeedCoverage{}}
		if !h.quiet {
			h.lastRequest = h.lastRequest.Add(time.Second)
		}
		for _, f := range running.Feeds {
			fc := detector.FeedCoverage{Name: f.Name, FlyApp: f.FlyApp, Environment: f.Environment, State: "waiting_for_first_request",
				StateLabel: "Waiting for first verified request", Counts: detector.FeedCounts{Excluded: h.excluded}}
			if h.live {
				fc.State, fc.StateLabel, fc.FirstVerifiedRequest, fc.LastValidObservation = h.state, "Receiving requests", &h.now, &h.lastRequest
				if h.state == "coverage_impaired" {
					fc.StateLabel = "Coverage impaired"
				}
			}
			resp.Feeds = append(resp.Feeds, fc)
		}
		json.NewEncoder(w).Encode(resp)
	case "/v1/feeds/my-api/history":
		var up detector.HistoryUpload
		json.NewDecoder(r.Body).Decode(&up)
		if len(running.Feeds) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if h.failImport > 0 && len(h.imports)+1 == h.failImport {
			h.failImport = 0
			w.WriteHeader(http.StatusServiceUnavailable)
			io.WriteString(w, `{"error": "the history was not stored"}`)
			return
		}
		first, last := up.Observations[0].Time, up.Observations[len(up.Observations)-1].Time
		for _, held := range h.held {
			if !first.After(held[1]) && !last.Before(held[0]) {
				w.WriteHeader(http.StatusConflict)
				json.NewEncoder(w).Encode(map[string]string{"error": (&cases.HistoryOverlapError{First: held[0], Last: held[1]}).Error()})
				return
			}
		}
		h.imports, h.held = append(h.imports, up), append(h.held, [2]time.Time{first, last})
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(detector.HistoryResponse{Feed: "my-api", ImportID: 1, Accepted: len(up.Observations),
			Stored: len(up.Observations) - h.duplicates, Duplicates: h.duplicates, Cutoff: h.cutoff})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// fakePlatform answers for the Sprites API and OpenRouter.
type fakePlatform struct {
	mu       sync.Mutex
	sprites  map[string]map[string]any
	policies map[string]any
	conns    []map[string]any
}

func newFakePlatform() *fakePlatform {
	p := &fakePlatform{sprites: map[string]map[string]any{}, policies: map[string]any{}}
	for id, label := range map[string]string{"resend": setup.LabelNotifier, "openrouter": setup.LabelInvestigator} {
		p.conns = append(p.conns, map[string]any{"id": "conn_" + id, "provider": id, "sprite_count": 1,
			"access_policy": map[string]any{"sprite_labels": []string{label}}})
	}
	return p
}

func (p *fakePlatform) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec := httptest.NewRecorder()
	var body map[string]any
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&body)
	}
	reply := func(v any) { json.NewEncoder(rec).Encode(v) }
	path := strings.TrimPrefix(r.URL.Path, "/v1")
	name, isPolicy := strings.CutSuffix(strings.TrimPrefix(path, "/sprites/"), "/policy/network")
	switch {
	case r.URL.Host == "openrouter.ai":
		io.WriteString(rec, `{"data": [{"id": "deepseek/deepseek-v4.1-flash-1214", "pricing": {"prompt": "0.00000015", "completion": "0.0000006"},
			"supported_parameters": ["tools"]}]}`)
	case r.URL.Host != "api.sprites.dev":
		return nil, errors.New("no fake for " + r.URL.Host)
	case isPolicy && r.Method == http.MethodPost:
		p.policies[name] = body["rules"]
		reply(body)
	case isPolicy:
		rules := p.policies[name]
		if rules == nil {
			rules = []any{}
		}
		reply(map[string]any{"rules": rules})
	case path == "/sprites":
		n := body["name"].(string)
		p.sprites[n] = map[string]any{"name": n, "url": "https://" + n + "-abcd.sprites.app", "labels": body["labels"],
			"url_settings": map[string]any{"auth": "sprite"}, "status": "running"}
		reply(p.sprites[n])
	case strings.HasPrefix(path, "/sprites/"):
		if p.sprites[name] == nil {
			rec.WriteHeader(http.StatusNotFound)
			break
		}
		reply(p.sprites[name])
	case path == "/tokens":
		reply(map[string]any{"id": "tok_1", "token": "sprites-child-token-for-tests", "expires_at": "2027-12-27T00:00:00Z"})
	case path == "/oauth/connections":
		reply(map[string]any{"connections": p.conns})
	case path == "/oauth/connections/fly":
		p.conns = append(p.conns, map[string]any{"id": "conn_fly", "provider": "fly", "sprite_count": 1, "access_policy": body["access_policy"]})
		reply(map[string]any{"connection": map[string]any{"id": "conn_fly"}})
	default:
		return nil, errors.New("no fake for " + r.URL.Path)
	}
	return rec.Result(), nil
}

// answerer answers setup's questions. It fails the test for any but the one
// about the plan.
type answerer struct {
	setup.Auto
	t     *testing.T
	out   io.Writer
	yes   bool
	asked *[]string
}

func (a answerer) Interactive() bool { return true }

func (a answerer) Confirm(_ context.Context, q string, _ bool) (bool, error) {
	*a.asked = append(*a.asked, q)
	if q != "Apply this plan?" {
		a.t.Errorf("setup asked %q", q)
	}
	fmt.Fprintf(a.out, "%s [Y/n]: y\n", q)
	return a.yes, nil
}

func (a answerer) Ask(_ context.Context, q, def string) (string, error) {
	a.t.Errorf("setup asked %q", q)
	return def, nil
}

// connect runs the command with a person who gives these answers, or
// without one for nil.
func (h *connectHarness) connect(f connectFlags, answers []string) (string, error) {
	h.t.Helper()
	return h.connectWith(context.Background(), f, answers, true)
}

func (h *connectHarness) connectWith(ctx context.Context, f connectFlags, answers []string, plan bool) (string, error) {
	h.t.Helper()
	var s session
	if answers != nil {
		s, _ = scripted(answers...)
	}
	return h.connectAs(ctx, f, s, plan)
}

// connectReading is connect with a person who types into in.
func (h *connectHarness) connectReading(ctx context.Context, in io.Reader) (string, error) {
	return h.connectAs(ctx, connectFlags{}, session{interactive: true, in: bufio.NewReader(in)}, true)
}

func (h *connectHarness) connectAs(ctx context.Context, f connectFlags, s session, plan bool) (string, error) {
	h.t.Helper()
	var out bytes.Buffer
	f.app = cmp.Or(f.app, "my-api")
	deps := h.deps
	deps.setup.Prompter = planOnly{}
	if s.interactive {
		s.stop = ctx.Done()
		deps.setup.Prompter = answerer{t: h.t, out: &out, yes: plan, asked: new([]string)}
	}
	if f.yes {
		deps.setup.Prompter = setup.Auto{}
	}
	s.out = &out
	fly := *h.deps.fly
	fly.Out = &out
	deps.fly, deps.setup.Fly = &fly, &fly
	err := connectApp(ctx, h.repo, f, s, deps, &out)
	h.check(out.String(), err)
	return out.String(), err
}

// check proves after every run that no log stays on the computer, and that
// no token and no log line reaches an output, a command line or a file of
// the checkout.
func (h *connectHarness) check(out string, err error) {
	h.t.Helper()
	left, _ := os.ReadDir(filepath.Join(h.dir, "tmp"))
	for _, e := range left {
		h.t.Errorf("the run left the temporary file %s", e.Name())
	}
	text := out + h.log("argv")
	if err != nil {
		text += err.Error()
	}
	filepath.WalkDir(h.repo, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			b, _ := os.ReadFile(path)
			text += string(b)
		}
		return nil
	})
	saved, _ := os.ReadFile(filepath.Join(h.dir, "config", "nightwatch", "nightwatch.operator-token"))
	for _, secret := range []string{"fm2_", "sprites-org-token", "sprites-child-token", strings.TrimSpace(string(saved)), "private-name"} {
		if strings.Contains(text, secret) {
			h.t.Errorf("a token or a log line leaked: %.12s\n%s", secret, out)
		}
	}
}

func (h *connectHarness) sentRequests() (n int) {
	for _, up := range h.imports {
		n += len(up.Observations)
	}
	return n
}

func (h *connectHarness) changes() []string {
	var out []string
	for line := range strings.Lines(h.log("argv")) {
		for _, c := range []string{"apps create", "secrets import", "tokens create", "deploy", "ssh sftp put", "sprites file", "sprites services"} {
			if strings.HasPrefix(line, c) {
				out = append(out, strings.TrimSpace(line))
			}
		}
	}
	return out
}

// firstAnswers are the answers of a first run: the IDs are unique, the
// caller is set by the app, no to the doubtful route, and the token.
var firstAnswers = []string{"yes", "y", "n", "y"}

func TestConnect(t *testing.T) {
	h := newConnectHarness(t)
	out, err := h.connect(connectFlags{}, firstAnswers)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("first run:\n%s", out)
	for _, want := range []string{"only you can read", "my-api in production", "Create it and store it", "Live logs: working.",
		"Sees ", "nightly-sync works only from 03:00 to 04:00 UTC", "at each of the next 24 hours", "Left out: ", "Rejected: 11 lines", watchGuide} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q", want)
		}
	}
	// The requests of the last minute and of the left-out route stay behind.
	if n := h.sentRequests(); n < 3000 || !strings.Contains(out, fmt.Sprintf("the detector stored %s as history", countOf(n, "request"))) {
		t.Errorf("sent %d requests", n)
	}

	// The detector accepts the config that runs.
	running := []byte(h.log("running.json"))
	var c config.Config
	if err := json.Unmarshal(running, &c); err != nil || len(c.Feeds) != 1 {
		t.Fatalf("running config: %v, %+v", err, c.Feeds)
	}
	f := c.Feeds[0]
	local := filepath.Join(t.TempDir(), "mapping.json")
	h.write(t, local, h.cloud(func(*cloudState) {}).Files["nightwatch-detector"+f.MappingPath])
	loadable := filepath.Join(t.TempDir(), "detector.json")
	h.write(t, loadable, strings.Replace(string(running), f.MappingPath, local, 1))
	secrets := h.cloud(func(*cloudState) {}).Secrets["nightwatch-detector"]
	if _, err := config.Load(loadable, func(k string) string { return secrets[k] }); err != nil {
		t.Errorf("the detector would refuse the config: %v", err)
	}
	if secrets[defaultFeedTokenEnv] != readTokenForTests || !slices.Equal(f.AllowedRoutes, []string{"/health", "/v1/export", "/v1/guests/:id"}) {
		t.Errorf("routes = %q", f.AllowedRoutes)
	}

	before, calls := h.changes(), h.logCalls
	out, err = h.connect(connectFlags{}, []string{})
	t.Logf("second run:\n%s", out)
	if err != nil || !strings.Contains(out, "my-api is connected already: Receiving requests. Nothing changed.") {
		t.Errorf("second run: %v\n%s", err, out)
	}
	if !slices.Equal(h.changes(), before) || h.logCalls != calls || len(h.imports) != 1 {
		t.Errorf("the second run did something: %q", h.changes()[len(before):])
	}
}

// A run that fails anywhere continues: nothing happens twice, and nobody
// answers the questions about the fields again.
func TestConnectContinues(t *testing.T) {
	for _, step := range []string{"tokens create readonly", "deploy", "console", "import"} {
		t.Run(step, func(t *testing.T) {
			h := newConnectHarness(t)
			if step == "import" {
				h.week(1)
				h.failImport = 2
			} else {
				t.Setenv(fakeFailEnv, step)
			}
			out, err := h.connect(connectFlags{}, firstAnswers)
			if err == nil || strings.Count(err.Error(), " again") != 1 || !strings.Contains(err.Error(), "run nightwatch connect my-api again") {
				t.Fatalf("the first run: %v\n%s", err, out)
			}
			t.Setenv(fakeFailEnv, "")
			first := h.sentRequests()
			out, err = h.connect(connectFlags{}, []string{"n", "y"})
			if err != nil || !strings.Contains(out, "Live logs: working.") || !strings.Contains(out, "at each of the next 24 hours") {
				t.Fatalf("the second run: %v\n%s", err, out)
			}
			if strings.Contains(out, "Which credential") || strings.Contains(out, "Is request_id unique") {
				t.Errorf("the second run asks about the fields again:\n%s", out)
			}
			seen := map[string]bool{}
			for _, up := range h.imports {
				for _, o := range up.Observations {
					if seen[o.RequestID] {
						t.Fatalf("%s was sent twice", o.RequestID)
					}
					seen[o.RequestID] = true
				}
			}
			if len(seen) == first && step == "import" || len(seen) == 0 {
				t.Errorf("%d requests after %d in the first run", len(seen), first)
			}
			if n := strings.Count(strings.Join(h.changes(), "\n"), "tokens create readonly"); n != 1 && step != "tokens create readonly" {
				t.Errorf("%d tokens", n)
			}
			if out, err := h.connect(connectFlags{}, []string{}); err != nil || !strings.Contains(out, "connected already") {
				t.Errorf("the third run: %v\n%s", err, out)
			}
		})
	}
}

// Ctrl-C ends the run at once. The harness checks that no log stays.
func TestConnectStops(t *testing.T) {
	for _, during := range []string{"fetch", "question", "deploy"} {
		t.Run(during, func(t *testing.T) {
			h := newConnectHarness(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			answers := firstAnswers
			switch during {
			case "fetch":
				h.onLog = func(call int) {
					if call == 6 {
						cancel()
					}
				}
			case "question":
				h.onLog = func(int) { time.AfterFunc(300*time.Millisecond, cancel) }
				answers = nil
			case "deploy":
				h.onSleep = cancel
				h.failProxy = true
			}
			var out string
			var err error
			if during == "question" {
				r, w := io.Pipe()
				defer w.Close()
				out, err = h.connectReading(ctx, r)
			} else {
				out, err = h.connectWith(ctx, connectFlags{}, answers, true)
			}
			if !errors.Is(err, context.Canceled) || !strings.Contains(out, "Run nightwatch connect my-api again to continue.") {
				t.Errorf("%v\n%s", err, out)
			}
			if said := strings.Contains(out, "nightwatch-detector does not answer yet. The command tries again for 20 seconds."); said != (during == "deploy") {
				t.Errorf("the output about the detector:\n%s", out)
			}
			if during != "deploy" && len(h.changes()) > 0 {
				t.Errorf("changes = %q", h.changes())
			}
		})
	}
}

// A no changes nothing outside the saved answers.
func TestConnectTakesANo(t *testing.T) {
	h := newConnectHarness(t)
	out, err := h.connect(connectFlags{}, []string{"yes", "y", "n", "n"})
	if err != nil || !strings.Contains(out, "Nothing changed. Without the token") || len(h.changes()) > 0 {
		t.Errorf("no token: %v, %q\n%s", err, h.changes(), out)
	}
	out, err = h.connectWith(t.Context(), connectFlags{}, []string{"n", "y"}, false)
	if err != nil || !strings.HasSuffix(out, "Nothing changed.\n") || len(h.changes()) > 0 {
		t.Errorf("no plan: %v, %q\n%s", err, h.changes(), out)
	}
	if _, err := os.Stat(filepath.Join(h.repo, "deploy", "detector.json")); err == nil {
		t.Error("a declined plan wrote deploy/detector.json")
	}
	// A person who does not trust the caller field gets a connection that
	// names no caller.
	os.Remove(filepath.Join(h.repo, "deploy", "my-api.mapping.json"))
	out, err = h.connect(connectFlags{}, []string{"", "", "n", "y"})
	if err != nil || !strings.Contains(out, "No request names its caller") {
		t.Errorf("no caller: %v\n%s", err, out)
	}
}

// Without a terminal, only an approved mapping connects an app, and -yes
// approves no doubtful route.
func TestConnectWithoutATerminal(t *testing.T) {
	h := newConnectHarness(t)
	out, err := h.connect(connectFlags{yes: true}, nil)
	if err == nil || !strings.Contains(err.Error(), "pass an approved mapping with -mapping") || h.logCalls > 0 {
		t.Errorf("no mapping: %v\n%s", err, out)
	}
	mapping := filepath.Join(h.dir, "mapping.json")
	h.write(t, mapping, `{"version": 1, "source": "my-api", "completed": {"field": "event", "equals": "request.completed"}, "time_unit": "rfc3339",
		"fields": {"time": "time", "method": "method", "route_template": "route", "status": "status", "request_id": "request_id", "credential_ref": "credential_ref"},
		"trusted_fields": ["credential_ref"], "allowed_routes": [], "request_ids_unique": true}`)
	t.Setenv("SPRITES_TOKEN", "")
	if out, err = h.connect(connectFlags{mappingPath: mapping}, nil); err == nil || !strings.Contains(err.Error(), "set SPRITES_TOKEN") || h.logCalls > 0 {
		t.Errorf("no Sprites token: %v, %d log calls\n%s", err, h.logCalls, out)
	}
	t.Setenv("SPRITES_TOKEN", "sprites-org-token-for-tests")
	out, err = h.connect(connectFlags{mappingPath: mapping}, nil)
	if err == nil || !strings.Contains(err.Error(), "run the command again with -yes") || !strings.Contains(out, "create  log token") || len(h.changes()) > 0 {
		t.Errorf("without -yes: %v, %q\n%s", err, h.changes(), out)
	}
	out, err = h.connect(connectFlags{mappingPath: mapping, yes: true}, nil)
	if err != nil || !strings.Contains(out, "The feed leaves out 1 route that may hold a customer's name.") || !strings.Contains(out, "Live logs: working.") {
		t.Errorf("with -yes: %v\n%s", err, out)
	}
	if strings.Contains(h.log("running.json")+out, "acme") || strings.Contains(out, "[y/N]") {
		t.Errorf("-yes accepted a doubtful route, or the run asked:\n%s", out)
	}
	// The mapping lives only on the detector's volume now.
	if out, err = h.connect(connectFlags{}, nil); err != nil || !strings.Contains(out, "connected already") {
		t.Errorf("second run: %v\n%s", err, out)
	}
}

func TestConnectWithoutUsableLogs(t *testing.T) {
	approved := func(t *testing.T, h *connectHarness, routes string) string {
		path := filepath.Join(h.dir, "mapping.json")
		h.write(t, path, `{"version": 1, "source": "my-api", "completed": {"field": "event", "equals": "request.completed"}, "time_unit": "rfc3339",
			"fields": {"time": "time", "method": "method", "route_template": "route", "status": "status"},
			"trusted_fields": [], "allowed_routes": [`+routes+`], "request_ids_unique": false}`)
		return path
	}
	for name, tt := range map[string]struct {
		broken  func(h *connectHarness)
		problem string
	}{
		"no logs":     {func(h *connectHarness) { h.lines = nil }, "Fly stores no log line of my-api from the last 7 days."},
		"API refuses": {func(h *connectHarness) { h.logStatus = http.StatusUnauthorized }, "Fly's log API did not give the logs: fetch logs: fly refused the token"},
		"API fails":   {func(h *connectHarness) { h.logStatus = http.StatusBadRequest }, "Fly's log API did not give the logs: fetch logs: fly answered HTTP 400"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newConnectHarness(t)
			tt.broken(h)
			out, err := h.connect(connectFlags{}, firstAnswers)
			if err == nil || !strings.Contains(out, tt.problem) || !strings.Contains(err.Error(), "nightwatch connect my-api -export my-api.jsonl") || len(h.changes()) > 0 {
				t.Errorf("without a mapping: %v\n%s", err, out)
			}
			out, err = h.connect(connectFlags{mappingPath: approved(t, h, `"/v1/guests/:id"`)}, []string{"y"})
			if err != nil || !strings.Contains(out, "Nightwatch then knows no earlier days") || !strings.Contains(out, "knows no earlier days of my-api.\nCatches now: Far more requests than usual, from 500 in 10 minutes.") ||
				strings.Contains(out, "history of my-api") || len(h.imports) > 0 {
				t.Errorf("with a mapping: %v\n%s", err, out)
			}

			// The logs are still missing, then they come back.
			out, err = h.connect(connectFlags{}, []string{"y"})
			if err != nil || !strings.Contains(out, tt.problem) || !strings.HasSuffix(out, "Nothing changed. Try again later.\n") {
				t.Errorf("another try without logs: %v\n%s", err, out)
			}
			h.logStatus = 0
			h.week(4)
			out, err = h.connect(connectFlags{}, []string{"n"})
			if err != nil || len(h.imports) > 0 || !strings.Contains(out, "Nightwatch knows no earlier days of my-api") {
				t.Errorf("a no to the earlier days: %v\n%s", err, out)
			}
			out, err = h.connect(connectFlags{}, []string{""})
			if err != nil || len(h.imports) != 1 || !strings.Contains(out, "at each of the next 24 hours") || strings.Contains(out, "== Changing deploy") {
				t.Errorf("the earlier days: %v, %d imports\n%s", err, len(h.imports), out)
			}
			if out, err = h.connect(connectFlags{}, []string{}); err != nil || strings.Contains(out, "earlier days") {
				t.Errorf("after them: %v\n%s", err, out)
			}
		})
	}
	t.Run("no requests", func(t *testing.T) {
		h := newConnectHarness(t)
		h.lines = []logLine{{h.now.Add(-time.Hour), "Machine started"}}
		out, err := h.connect(connectFlags{}, firstAnswers)
		if err == nil || !strings.Contains(err.Error(), "No line in the sample looks like a completed request") || !strings.Contains(err.Error(), "docs/agent-setup.md") {
			t.Errorf("%v\n%s", err, out)
		}
	})
}

// A busy app gets fewer days, and the command says so.
func TestConnectABusyApp(t *testing.T) {
	h := newConnectHarness(t)
	h.deps.maxLines = 1000
	out, err := h.connect(connectFlags{}, firstAnswers)
	if err != nil || !strings.Contains(out, "my-api logs a lot, so the command took only the newest 2 days.") ||
		!strings.Contains(out, "Still learns  A new caller or a new operation on these routes.") || h.sentRequests() > 1000 {
		t.Errorf("%v, %d requests\n%s", err, h.sentRequests(), out)
	}
}

// An export replaces the fetch, and stays where it is. A quiet app is
// pending, not broken.
func TestConnectWithAnExportAndNoLiveRequest(t *testing.T) {
	h := newConnectHarness(t)
	h.live = false
	var b bytes.Buffer
	for _, l := range h.lines {
		if strings.HasPrefix(l.message, "{") {
			fmt.Fprintln(&b, l.message)
		}
	}
	export := filepath.Join(h.dir, "my-api.jsonl")
	h.write(t, export, b.String())
	out, err := h.connect(connectFlags{exportPath: export}, firstAnswers)
	if err != nil || h.logCalls > 0 || !strings.Contains(out, "Live logs: pending. No request of my-api came in yet. Check later with: nightwatch coverage") ||
		strings.Contains(out, "gone from this computer") || !strings.Contains(out, "at each of the next 24 hours") {
		t.Errorf("%v, %d calls\n%s", err, h.logCalls, out)
	}
	if _, err := os.Stat(export); err != nil {
		t.Errorf("the export: %v", err)
	}
}

// pairByHand pairs the app as the operator did before this command existed.
func pairByHand(t *testing.T, h *connectHarness) {
	t.Helper()
	if out, err := h.connect(connectFlags{}, firstAnswers); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	state := filepath.Join(h.repo, "deploy", "generated", "setup-state.json")
	var s map[string]any
	b, _ := os.ReadFile(state)
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	delete(s, "feeds")
	b, _ = json.Marshal(s)
	h.write(t, state, string(b))
	os.Remove(filepath.Join(h.repo, "deploy", "my-api.mapping.json"))
}

func TestConnectAPairedApp(t *testing.T) {
	h := newConnectHarness(t)
	pairByHand(t, h)
	before, imports := len(h.changes()), len(h.imports)
	out, err := h.connect(connectFlags{}, []string{})
	if err != nil || !strings.Contains(out, "my-api is connected already") || len(h.changes()) != before || len(h.imports) != imports {
		t.Errorf("the same mapping: %v, %q\n%s", err, h.changes()[before:], out)
	}

	// The operator removed the token, because it ends after a year.
	h.cloud(func(st *cloudState) { delete(st.Secrets["nightwatch-detector"], defaultFeedTokenEnv) })
	out, err = h.connect(connectFlags{}, []string{"y"})
	if err != nil || !strings.Contains(out, "nightwatch-detector has no log token") || !strings.Contains(out, "== Changing deploy nightwatch-detector") ||
		len(h.imports) != imports || !strings.Contains(out, "Live logs: working.") {
		t.Errorf("no token: %v, %d imports\n%s", err, len(h.imports), out)
	}

	// The connection of this command gets a new token without the logs. The
	// requests from before do not prove that the token works, whatever the
	// clocks say.
	h.cloud(func(st *cloudState) { delete(st.Secrets["nightwatch-detector"], defaultFeedTokenEnv) })
	calls := h.logCalls
	h.quiet = true
	out, err = h.connect(connectFlags{}, []string{"y"})
	if err != nil || h.logCalls != calls || !strings.Contains(out, "Live logs: pending. No request of my-api came in yet.") || strings.Contains(out, "Catches now") ||
		strings.Contains(out, "earlier days") {
		t.Errorf("a new token: %v\n%s", err, out)
	}
	h.quiet = false

	// A feed that stopped has another next step than a watch.
	h.state = "coverage_impaired"
	out, err = h.connect(connectFlags{}, []string{})
	if err != nil || !strings.Contains(out, "Next: find out why the live logs stopped.") || strings.Contains(out, watchGuide) {
		t.Errorf("an impaired feed: %v\n%s", err, out)
	}
	h.state = "receiving_requests"

	// The app got a route. The feed keeps the others, and so its history.
	h.excluded = 12
	for i := range 20 {
		h.request(h.now.Add(-time.Duration(40-i)*time.Minute), "GET", "/v1/invoices", 200, "booking-app")
	}
	slices.SortStableFunc(h.lines, func(a, b logLine) int { return a.at.Compare(b.at) })
	out, err = h.connect(connectFlags{}, []string{"y", "y", "n"})
	if err != nil || !strings.Contains(out, "only adds routes, so Nightwatch keeps what it learned") || strings.Contains(out, "Catches now") ||
		!strings.Contains(out, "Added: /v1/invoices.\nNightwatch learns what is usual there from now on.") || !strings.Contains(h.log("running.json"), "/v1/invoices") ||
		len(h.imports) != imports || strings.Contains(out, "Pair it again?") {
		t.Errorf("a new route: %v\n%s", err, out)
	}

	// Another mapping starts the learning again, so it needs its own yes.
	h.excluded = 0
	var f config.Config
	json.Unmarshal([]byte(h.log("running.json")), &f)
	other := filepath.Join(h.dir, "other.json")
	h.write(t, other, strings.Replace(h.cloud(func(*cloudState) {}).Files["nightwatch-detector"+f.Feeds[0].MappingPath], `"request_ids_unique": true`, `"request_ids_unique": false`, 1))
	before = len(h.changes())
	out, err = h.connect(connectFlags{mappingPath: other}, []string{"n", "n"})
	if err != nil || !strings.Contains(out, "starts the learning again") || !strings.HasSuffix(out, "Nothing changed.\n") || len(h.changes()) != before {
		t.Errorf("another mapping, and a no: %v\n%s", err, out)
	}
	h.held, h.duplicates = nil, 7
	out, err = h.connect(connectFlags{mappingPath: other}, []string{"n", "y"})
	if err != nil || !strings.Contains(out, "Live logs: working.") || len(h.imports) == imports || strings.Contains(out, "Catches now") ||
		!strings.Contains(out, "It has the other 7 from an earlier pairing, and cannot count them again.") {
		t.Errorf("another mapping: %v\n%s", err, out)
	}
	if n := len(h.cloud(func(*cloudState) {}).Files); n != 2 {
		t.Errorf("%d mapping files on the volume, want the old and the new one", n)
	}
}

func TestConnectNeedsASetupAndAnApp(t *testing.T) {
	h := newConnectHarness(t)
	if _, err := h.connect(connectFlags{app: "my-apo"}, firstAnswers); err == nil || !strings.Contains(err.Error(), "the Fly organization personal has no app my-apo") {
		t.Errorf("an unknown app: %v", err)
	}
	if _, err := h.connect(connectFlags{app: "../my-api"}, firstAnswers); err == nil || !strings.Contains(err.Error(), "name a Fly app") {
		t.Errorf("a path: %v", err)
	}
	config := filepath.Join(h.repo, "deploy", "detector.json")
	h.write(t, config, `{"feeds": [{"name": "my-api", "fly_app": "other-app", "environment": "production"}]}`)
	if _, err := h.connect(connectFlags{}, firstAnswers); err == nil || !strings.Contains(err.Error(), "the feed of other-app in") {
		t.Errorf("a feed of another app with the name: %v", err)
	}
	os.Remove(config)
	// This test has no terminal.
	if _, _, err := h.run("connect", "my-api"); err == nil || !strings.Contains(err.Error(), "only a person can say which log fields to trust") {
		t.Errorf("no terminal: %v", err)
	}
	t.Setenv("NIGHTWATCH_APP_PREFIX", "acme")
	h.saveToken(t, "acme", "token-of-acme")
	if _, err := h.connect(connectFlags{}, firstAnswers); err == nil || !strings.Contains(err.Error(), "names the deployment acme, but this checkout set up nightwatch") {
		t.Errorf("another prefix: %v", err)
	}
	t.Setenv("NIGHTWATCH_APP_PREFIX", "")
	os.RemoveAll(filepath.Join(h.repo, "deploy", "generated"))
	if _, err := h.connect(connectFlags{}, firstAnswers); err == nil || !strings.Contains(err.Error(), "run nightwatch setup there first") {
		t.Errorf("no setup: %v", err)
	}
	t.Chdir(t.TempDir())
	if _, _, err := h.run("connect", "my-api"); err == nil || !strings.Contains(err.Error(), "go to the Nightwatch checkout where you ran nightwatch setup") {
		t.Errorf("no checkout: %v", err)
	}
	if len(h.changes()) > 0 || h.logCalls > 0 {
		t.Errorf("changes = %q, %d log calls", h.changes(), h.logCalls)
	}
}

// The command reads the detector's own words for history that it holds.
func TestHeldHistory(t *testing.T) {
	at := func(s float64) time.Time {
		return time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC).Add(time.Duration(s * float64(time.Second)))
	}
	held := &cases.HistoryOverlapError{First: at(10.5), Last: at(20.7)}
	from, to, ok := heldHistory(fmt.Errorf("POST /v1/feeds/my-api/history: %s (HTTP 409)", held))
	if !ok || !from.Equal(at(10)) || !to.Equal(at(21)) {
		t.Fatalf("held from %s to %s, %v", from, to, ok)
	}
	var obs []detector.HistoryObservation
	for _, s := range []float64{1, 9.9, 10.2, 15, 20.9, 21, 30} {
		obs = append(obs, detector.HistoryObservation{Time: at(s)})
	}
	if before, after := around(obs, from, to); len(before) != 2 || len(after) != 2 {
		t.Errorf("%d before, %d after", len(before), len(after))
	}
	for _, err := range []error{nil, errors.New("HTTP 409")} {
		if _, _, ok := heldHistory(err); ok {
			t.Errorf("%v counts as held history", err)
		}
	}
}

func TestHistoryParts(t *testing.T) {
	start := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	var up detector.HistoryUpload
	for i := range 2*historyPart + 5 {
		// Three requests in each second.
		up.Observations = append(up.Observations, detector.HistoryObservation{Time: start.Add(time.Duration(i) * time.Second / 3)})
	}
	parts := historyParts(up)
	total := 0
	for i, p := range parts {
		total += len(p.Observations)
		if i > 0 {
			before := parts[i-1].Observations
			if before[len(before)-1].Time.Unix() >= p.Observations[0].Time.Unix() {
				t.Errorf("part %d starts in the last second of the one before", i)
			}
		}
	}
	if len(parts) != 3 || total != len(up.Observations) {
		t.Errorf("%d parts with %d requests", len(parts), total)
	}
	heavy := detector.HistoryUpload{Observations: []detector.HistoryObservation{
		{Time: start, RecordRefs: make([]string, 10*historyPart)}, {Time: start.Add(time.Second)}}}
	if n := len(historyParts(heavy)); n != 2 || len(historyParts(detector.HistoryUpload{})) != 0 {
		t.Errorf("%d parts for a request with many records", n)
	}
}

// Each part of the count has its own words, and none is there without a
// number.
func TestLeftOut(t *testing.T) {
	excluded := []routeCount{{completions: 3}, {completions: 2}}
	for _, tt := range []struct {
		p    feedPairing
		want string
	}{
		{feedPairing{}, ""},
		{feedPairing{valueLines: 5}, "Left out: 5 requests with another word where an accepted route has a placeholder."},
		{feedPairing{excluded: excluded, valueLines: 1}, "Left out: 5 requests on 2 routes that you did not accept, and 1 request with another word where an accepted route has a placeholder."},
		// This feed stores the other routes too.
		{feedPairing{excluded: excluded, entry: config.Feed{DetectNewRoutes: true}}, ""},
	} {
		if got := (&connection{pairing: tt.p}).leftOut(); got != tt.want {
			t.Errorf("left out = %q, want %q", got, tt.want)
		}
	}
}

// A setup error names this command, and gives one hint to run it again.
func TestRunAgain(t *testing.T) {
	c := &connection{connectFlags: connectFlags{app: "my-api"}}
	const hint = "run nightwatch connect my-api again"
	for text, want := range map[string]string{
		"setup: deploy x: fly failed": "setup: deploy x: fly failed\nWhen that is solved, " + hint + ". It continues where this run stopped",
		"setup: the doctor failed; fix each FAIL, then run nightwatch setup again": "setup: the doctor failed; fix each FAIL, then " + hint,
		"setup: a file changed; run it again":                                      "setup: a file changed; run it again",
	} {
		if got := c.runAgain(errors.New(text)).Error(); got != want {
			t.Errorf("%q became %q", text, got)
		}
	}
}

// A common word beside a placeholder can be a route of its own, such as an
// export. Only a person knows, so the command asks and never drops it
// silently.
func TestConnectAsksAboutRouteWords(t *testing.T) {
	traffic := func(h *connectHarness, routes ...string) {
		h.lines = nil
		for m := range 7 * 24 * 60 {
			h.request(h.now.Add(time.Duration(m-7*24*60)*time.Minute), "GET", routes[m%len(routes)], 200, "booking-app")
		}
	}
	routes := func(h *connectHarness) []string {
		var c config.Config
		json.Unmarshal([]byte(h.log("running.json")), &c)
		return c.Feeds[0].AllowedRoutes
	}
	t.Run("yes", func(t *testing.T) {
		h := newConnectHarness(t)
		traffic(h, "/v1/orders/:id", "/v1/orders/export", "/v1/health")
		out, err := h.connect(connectFlags{}, []string{"yes", "y", "y", "y"})
		if err != nil || !slices.Equal(routes(h), []string{"/v1/health", "/v1/orders/:id", "/v1/orders/export"}) ||
			!strings.Contains(out, "Is /v1/orders/export a fixed route of your app, without a customer's name? After a no, Nightwatch does not watch it. [y/N]") {
			t.Errorf("a yes: %v, %q\n%s", err, routes(h), out)
		}
		t.Logf("first run:\n%s", out)

	})
	t.Run("no", func(t *testing.T) {
		h := newConnectHarness(t)
		traffic(h, "/:org/projects", "/health", "/login", "/:team/projects", "/acme/members", "/acme/projects")
		out, err := h.connect(connectFlags{}, []string{"yes", "y", "n", "y", "n", "n", "y"})
		if err != nil || !slices.Equal(routes(h), []string{"/:org/projects"}) ||
			!strings.Contains(out, "could stand:\n  /health\n  /login\nAre they all fixed routes of your app, without a customer's name?") || !strings.Contains(out, "Is /acme/members a fixed route") ||
			!strings.Contains(out, "The feed leaves out 1 route that may hold a customer's name.\n  /acme/projects\n") {
			t.Errorf("a no: %v, %q\n%s", err, routes(h), out)
		}
	})
}

// A run that only adds a route and stops goes on without the logs, and
// nobody offers earlier days that the detector has.
func TestConnectContinuesAnAddedRoute(t *testing.T) {
	h := newConnectHarness(t)
	if out, err := h.connect(connectFlags{}, firstAnswers); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	h.excluded = 12
	t.Setenv(fakeFailEnv, "deploy")
	if out, err := h.connect(connectFlags{}, []string{"y", "y"}); err == nil || !strings.Contains(out, "only adds routes") {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Setenv(fakeFailEnv, "")
	calls, imports := h.logCalls, len(h.imports)
	out, err := h.connect(connectFlags{}, []string{"y"})
	if err != nil || h.logCalls != calls || len(h.imports) != imports || !strings.Contains(out, "Added: /v1/customers/acme/rooms.") || strings.Contains(out, "Catches now") {
		t.Errorf("%v, %d imports\n%s", err, len(h.imports), out)
	}
	h.excluded = 0
	if out, err = h.connect(connectFlags{}, []string{}); err != nil || strings.Contains(out, "earlier days") {
		t.Errorf("the next run: %v\n%s", err, out)
	}
}

// Logs without a request on the accepted routes are no reason to ask again.
func TestConnectSaysOnceThatNoRequestFits(t *testing.T) {
	h := newConnectHarness(t)
	mapping := filepath.Join(h.dir, "mapping.json")
	h.write(t, mapping, `{"version": 1, "source": "my-api", "completed": {"field": "event", "equals": "request.completed"}, "time_unit": "rfc3339",
		"fields": {"time": "time", "method": "method", "route_template": "route", "status": "status"},
		"trusted_fields": [], "allowed_routes": ["/v1/other"], "request_ids_unique": false}`)
	const none = "The stored logs hold no request on the routes that you accepted."
	if out, err := h.connect(connectFlags{mappingPath: mapping}, []string{"y"}); err != nil || !strings.Contains(out, none) {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := h.connect(connectFlags{}, []string{}); err != nil || strings.Contains(out, "earlier days") || strings.Contains(out, none) {
		t.Errorf("the next run: %v\n%s", err, out)
	}
}

// The summary counts what the history holds, and not what the live feed
// covers.
func TestConnectSummaryEndsAtTheCutoff(t *testing.T) {
	h := newConnectHarness(t)
	h.cutoff = h.now.Add(-24 * time.Hour).Truncate(time.Hour)
	out, err := h.connect(connectFlags{}, firstAnswers)
	if err != nil || !strings.Contains(out, "from 2026-12-25 01:00 to 2026-12-31 00:56 UTC") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestConnectNeedsTheMappingHash(t *testing.T) {
	h := newConnectHarness(t)
	h.write(t, filepath.Join(h.repo, "deploy", "detector.json"), `{"feeds": [{"name": "my-api", "fly_app": "my-api", "environment": "production", "mapping_path": "/data/x.json"}]}`)
	if _, err := h.connect(connectFlags{}, []string{}); err == nil || !strings.Contains(err.Error(), "the feed has no mapping_sha256; pass the mapping with -mapping") {
		t.Errorf("err = %v", err)
	}
}
