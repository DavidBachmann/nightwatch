package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

const (
	runMainEnv      = "NIGHTWATCH_TEST_RUN_MAIN"
	fakeFlyEnv      = "NIGHTWATCH_TEST_FAKE_FLY"
	fakeFlyDirEnv   = "NIGHTWATCH_TEST_FLY_DIR"
	fakeFlyModeEnv  = "NIGHTWATCH_TEST_FLY_MODE"
	fakeUpstreamEnv = "NIGHTWATCH_TEST_UPSTREAM"
)

// TestMain keeps every test away from the real fly, the real browser and the
// token files of this computer. The test binary also plays fly and nightwatch.
func TestMain(m *testing.M) {
	switch {
	case os.Getenv(fakeFlyEnv) != "":
		fakeFly(os.Args[1:])
		return
	case os.Getenv(runMainEnv) != "":
		casePagePort, _ = strconv.Atoi(os.Getenv(runMainEnv))
		main()
		return
	}
	dir, err := os.MkdirTemp("", "nightwatch-cli-")
	if err != nil {
		panic(err)
	}
	self, err := os.Executable()
	if err != nil {
		panic(err)
	}
	bin := filepath.Join(dir, "bin")
	os.Mkdir(bin, 0o755)
	for name, script := range map[string]string{
		"fly":      fakeFlyEnv + `=1 exec "` + self + `" "$@"`,
		"open":     `[ -z "$` + fakeFlyDirEnv + `" ] || echo "$@" >> "$` + fakeFlyDirEnv + `/browser"`,
		"xdg-open": `exec open "$@"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			panic(err)
		}
	}
	os.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	os.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	for _, name := range []string{"NIGHTWATCH_URL", "NIGHTWATCH_TOKEN", "NIGHTWATCH_APP_PREFIX"} {
		os.Unsetenv(name)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// fakeFly logs its arguments and forwards the local port of fly proxy to the
// test server.
func fakeFly(args []string) {
	dir, mode := os.Getenv(fakeFlyDirEnv), os.Getenv(fakeFlyModeEnv)
	if dir == "" {
		fmt.Fprintln(os.Stderr, "this test must not start fly")
		os.Exit(1)
	}
	appendLine(filepath.Join(dir, "argv"), strings.Join(args, " "))
	fail := func(text string) {
		fmt.Fprintln(os.Stderr, text)
		os.Exit(1)
	}
	if os.Getenv(fakeCloudEnv) != "" && args[0] != "proxy" {
		fakeCloud(dir, args, fail)
		return
	}
	if args[0] == "auth" {
		if mode == "logged-out" {
			fail("Error: no access token available. Please login with 'flyctl auth login'")
		}
		return
	}
	switch mode {
	case "logged-out":
		fail("Error: no access token available. Please login with 'flyctl auth login'")
	case "no-app":
		fail(`Error: get app network: Could not find App "` + args[len(args)-1] + `"`)
	case "broken":
		fail("Error: can't establish agent")
	}
	local, _, _ := strings.Cut(args[1], ":")
	l, err := net.Listen("tcp", "127.0.0.1:"+local)
	if err != nil {
		fail("Error: " + err.Error())
	}
	appendLine(filepath.Join(dir, "pids"), strconv.Itoa(os.Getpid()))
	fmt.Printf("Proxying localhost:%s to remote [fdaa::1]:8081\n", local)
	go func() {
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, os.Interrupt)
		<-sigs
		os.Exit(0)
	}()
	if slices.Contains(args, "--watch-stdin") {
		go func() { io.Copy(io.Discard, os.Stdin); os.Exit(0) }()
	}
	if mode == "dies" {
		time.AfterFunc(200*time.Millisecond, func() { os.Exit(1) })
	}
	for {
		in, err := l.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", os.Getenv(fakeUpstreamEnv))
		if err != nil {
			in.Close()
			continue
		}
		go func() { io.Copy(out, in); out.Close() }()
		go func() { io.Copy(in, out); in.Close() }()
	}
}

func appendLine(path, line string) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

// flyHarness is a computer after setup: a fake fly, a detector behind it and
// saved tokens. Its working directory is a checkout without a last setup.
type flyHarness struct {
	dir, repo string
	seen      chan string
}

func newFlyHarness(t *testing.T, prefixes ...string) *flyHarness {
	t.Helper()
	h := &flyHarness{dir: t.TempDir(), repo: t.TempDir(), seen: make(chan string, 100)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		h.seen <- token + " " + r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		switch {
		case !strings.HasPrefix(token, "token-of-"):
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/v1/incidents/NW-42":
			io.WriteString(w, `{"case_id": "NW-42"}`)
		case r.URL.Path == "/v1/incidents/NW-43":
			appendLine(filepath.Join(h.dir, "slow"), "asked")
			<-r.Context().Done()
		case r.URL.Path == "/v1/incidents/NW-44":
			w.WriteHeader(http.StatusNotFound)
		default:
			io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(h.dir, "config"))
	t.Setenv(fakeFlyDirEnv, h.dir)
	t.Setenv(fakeUpstreamEnv, srv.Listener.Addr().String())
	for _, name := range []string{"NIGHTWATCH_URL", "NIGHTWATCH_TOKEN", "NIGHTWATCH_APP_PREFIX"} {
		t.Setenv(name, "")
	}
	for _, p := range prefixes {
		h.saveToken(t, p, "token-of-"+p)
	}
	h.write(t, filepath.Join(h.repo, "go.mod"), "module "+modulePath+"\n")
	t.Chdir(h.repo)
	t.Cleanup(func() { h.noProxyLeft(t) })
	return h
}

func (h *flyHarness) write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (h *flyHarness) saveToken(t *testing.T, prefix, token string) {
	t.Helper()
	h.write(t, filepath.Join(h.dir, "config", "nightwatch", prefix+".operator-token"), token+"\n")
}

func (h *flyHarness) lastSetup(t *testing.T, prefix string) {
	t.Helper()
	h.write(t, filepath.Join(h.repo, "deploy", "generated", "setup-state.json"), `{"prefix": "`+prefix+`"}`)
}

func (h *flyHarness) log(name string) string {
	b, _ := os.ReadFile(filepath.Join(h.dir, name))
	return string(b)
}

// waitLog waits until the file name holds a line.
func (h *flyHarness) waitLog(t *testing.T, name string) string {
	t.Helper()
	for range 200 {
		if s := h.log(name); strings.HasSuffix(s, "\n") {
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("nothing wrote %s", name)
	return ""
}

func (h *flyHarness) noProxyLeft(t *testing.T) {
	t.Helper()
	for line := range strings.Lines(h.log("pids")) {
		pid, _ := strconv.Atoi(strings.TrimSpace(line))
		p, err := os.FindProcess(pid)
		if err == nil && p.Signal(syscall.Signal(0)) == nil {
			t.Errorf("fly proxy %d still runs", pid)
			p.Kill()
		}
	}
}

func (h *flyHarness) run(args ...string) (stdout, stderr string, err error) {
	var out, errOut bytes.Buffer
	err = run(args, &out, &errOut)
	return out.String(), errOut.String(), err
}

// Without any variable, a command takes the saved token, starts a proxy to
// that deployment and stops it, also after an error. Only one line goes to
// stderr, and the token goes nowhere but the detector.
func TestOperatorCommandStartsItsOwnProxy(t *testing.T) {
	h := newFlyHarness(t, "acme")
	stdout, stderr, err := h.run("inspect", "NW-42", "-json")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "{\n  \"case_id\": \"NW-42\"\n}\n" || stderr != "Connecting to acme-detector\n" {
		t.Errorf("stdout = %q, stderr = %q", stdout, stderr)
	}
	argv := h.log("argv")
	if !strings.HasPrefix(argv, "proxy ") || !strings.HasSuffix(argv, ":8081 --app acme-detector --watch-stdin\n") || strings.Contains(argv, "18081:") {
		t.Errorf("fly ran with %q", argv)
	}
	h.noProxyLeft(t)
	if got := []string{<-h.seen, <-h.seen}; got[0] != "token-of-acme /v1/watches" || got[1] != "token-of-acme /v1/incidents/NW-42" {
		t.Errorf("the detector saw %q", got)
	}

	if _, _, err := h.run("inspect", "NW-44"); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("a missing case: %v", err)
	}
	h.noProxyLeft(t)
}

func TestEveryOperatorCommandStartsAProxy(t *testing.T) {
	for _, args := range [][]string{
		{"incidents"}, {"coverage"}, {"inspect", "NW-42"}, {"acknowledge", "NW-42"}, {"resolve", "NW-42", "-reason", "done"},
		{"test-page"}, {"watch", "list"}, {"watch", "test", "W-1"}, {"watch", "enable", "W-1"}, {"watch", "case-files", "W-1"},
		{"watch", "release", "W-1"}, {"watch", "observe", "W-1"}, {"watch", "pause", "W-1"}, {"watch", "disconnect", "W-1"},
		{"watch", "question", "W-1", "-remove"}, {"demo", "capture", "-max", "1ns", "-out", "capture"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			h := newFlyHarness(t, "acme")
			_, stderr, _ := h.run(args...)
			if !strings.HasPrefix(stderr, "Connecting to acme-detector\n") || h.log("pids") == "" {
				t.Errorf("no proxy; stderr = %q", stderr)
			}
			if got := <-h.seen; got != "token-of-acme /v1/watches" {
				t.Errorf("the detector saw %q", got)
			}
		})
	}
}

// A command that reads a file first and previews it uses the proxy too. The
// preview names the detector, not the local port.
func TestCommandsWithAFileStartAProxy(t *testing.T) {
	configPath, export := pairedForHistory(t)
	h := newFlyHarness(t, "acme")
	_, stderr, _ := h.run("history", "import", export, "-feed", pairApp, "-config", configPath)
	if !strings.Contains(stderr, "Connecting to acme-detector\n") || !strings.Contains(stderr, pairApp+" at acme-detector\n") {
		t.Errorf("history import: stderr = %q", stderr)
	}

	h = newFlyHarness(t, "acme")
	h.write(t, filepath.Join(h.repo, "watch.json"), `{"version": 1, "mapping_version": 1,
		"scope": {"source": "my-api", "service": "my-api", "environment": "production"},
		"rule": {"match": "exact_operation", "operation": "GET /v1/export", "route_only": true, "outcome": "success", "mode": "observe_only"}}`)
	if _, stderr, err := h.run("watch", "add", "watch.json"); err == nil || !strings.Contains(err.Error(), "-yes") ||
		!strings.Contains(stderr, "Connecting to acme-detector\n") {
		t.Errorf("watch add: err = %v, stderr = %q", err, stderr)
	}
}

// Local commands, help and wrong arguments start nothing and need no token.
func TestLocalCommandsStartNothing(t *testing.T) {
	h := newFlyHarness(t)
	for _, args := range [][]string{
		{"help"}, {"version"}, {"watch", "help"}, {"watch", "list", "-h"}, {"open", "-h"}, {"incidents", "-h"}, {"test-page", "-h"}, {"connect", "-h"},
		{"demo", "capture", "-h"}, {"history", "import", "-h"}, {"watch", "check", "missing.json"}, {"watch", "add", "missing.json"},
		{"resolve", "NW-42"}, {"open", "42"}, {"open", "NW-42", "NW-43"},
		{"history", "import", "missing.jsonl", "-feed", "a", "-config", "missing.json"},
	} {
		if _, _, err := h.run(args...); err != nil && strings.Contains(err.Error(), "token") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if argv := h.log("argv"); argv != "" {
		t.Errorf("fly ran with %q", argv)
	}
}

func TestDeploymentChoice(t *testing.T) {
	for _, tt := range []struct {
		name            string
		saved           []string
		env, last, want string
	}{
		{name: "the only token", saved: []string{"acme"}, want: "Connecting to acme-detector\n"},
		{name: "the last setup of the checkout", saved: []string{"acme", "beta"}, last: "beta", want: "Connecting to beta-detector\n"},
		{name: "the variable wins", saved: []string{"acme", "beta"}, env: "acme", last: "beta", want: "Connecting to acme-detector\n"},
		{name: "two tokens", saved: []string{"acme", "beta"}, want: "the operator tokens of 2 deployments: acme, beta. Choose one with NIGHTWATCH_APP_PREFIX=acme"},
		{name: "no token", want: "run nightwatch setup, or copy the file <prefix>.operator-token"},
		{name: "an unknown prefix", saved: []string{"acme"}, env: "other", want: "NIGHTWATCH_APP_PREFIX names the deployment other, but"},
		{name: "a last setup without its token", saved: []string{"acme"}, last: "beta", want: "beta.operator-token does not exist. This computer has the tokens of: acme."},
		{name: "a prefix that is a path", saved: []string{"acme"}, env: "../acme", want: "the app prefix in NIGHTWATCH_APP_PREFIX:"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newFlyHarness(t, tt.saved...)
			t.Setenv("NIGHTWATCH_APP_PREFIX", tt.env)
			if tt.last != "" {
				h.lastSetup(t, tt.last)
			}
			_, stderr, err := h.run("incidents")
			if strings.HasPrefix(tt.want, "Connecting") {
				if err != nil || stderr != tt.want {
					t.Errorf("err = %v, stderr = %q", err, stderr)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) || !strings.Contains(err.Error(), "NIGHTWATCH_TOKEN") {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
			if h.log("argv") != "" {
				t.Error("fly ran")
			}
		})
	}
}

// The variables win over the saved token and the proxy. The saved token
// goes to an address in NIGHTWATCH_URL only when it is on this computer.
func TestOperatorVariables(t *testing.T) {
	h := newFlyHarness(t, "acme")
	local := "http://" + os.Getenv(fakeUpstreamEnv)
	t.Setenv("NIGHTWATCH_URL", local)
	t.Setenv("NIGHTWATCH_TOKEN", "token-of-env")
	if _, stderr, err := h.run("incidents"); err != nil || stderr != "" {
		t.Errorf("both variables: err = %v, stderr = %q", err, stderr)
	}
	if got := <-h.seen; got != "token-of-env /v1/incidents" {
		t.Errorf("the detector saw %q", got)
	}

	t.Setenv("NIGHTWATCH_TOKEN", "")
	if _, _, err := h.run("incidents"); err != nil {
		t.Errorf("a local address and the saved token: %v", err)
	}
	if got := <-h.seen; got != "token-of-acme /v1/watches" {
		t.Errorf("the detector saw %q", got)
	}

	for _, address := range []string{"https://detector.test", "http://10.0.0.1:8081", "http://localhost.detector.test", "http://127.0.0.1@detector.test"} {
		t.Setenv("NIGHTWATCH_URL", address)
		if _, _, err := h.run("incidents"); err == nil || !strings.HasPrefix(err.Error(), "set NIGHTWATCH_TOKEN for ") {
			t.Errorf("%s: %v", address, err)
		}
	}

	t.Setenv("NIGHTWATCH_TOKEN", "token-of-env")
	t.Setenv("NIGHTWATCH_URL", "")
	_, a, err := connectOperator(context.Background(), io.Discard)
	if err != nil || a.base != "http://localhost:18081" || a.token != "token-of-env" {
		t.Errorf("only the token: %+v, %v", a, err)
	}
	if h.log("argv") != "" {
		t.Error("fly ran")
	}
}

func TestConnectionErrors(t *testing.T) {
	for _, tt := range []struct{ name, mode, want string }{
		{"logged out", "logged-out", "fly is not logged in, or cannot reach Fly; try fly auth login"},
		{"no app", "no-app", "your Fly login sees no app acme-detector. Check the prefix acme"},
		{"fly fails", "broken", "no connection to acme-detector: fly proxy: exited early: exit status 1: Error: can't establish agent. See its state with fly status -a acme-detector"},
		{"a wrong token", "", "acme-detector refused the operator token in "},
		{"a silent detector", "", "acme-detector does not answer at http://127.0.0.1:"},
		{"no fly", "", "fly is not installed; install it from"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newFlyHarness(t, "acme")
			t.Setenv(fakeFlyModeEnv, tt.mode)
			switch tt.name {
			case "a wrong token":
				h.saveToken(t, "acme", "old-secret")
			case "a silent detector":
				t.Setenv(fakeUpstreamEnv, "127.0.0.1:1")
			case "no fly":
				t.Setenv("PATH", t.TempDir())
			}
			_, _, err := h.run("incidents")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "old-secret") {
				t.Errorf("the error holds the token: %v", err)
			}
		})
	}
}

func TestOperatorHint(t *testing.T) {
	t.Setenv("NIGHTWATCH_TOKEN", "set")
	if got := operatorHint(fmt.Errorf("GET: %w", detector.ErrUnauthorized)); !strings.Contains(got, "unset it") {
		t.Errorf("a refused token: %q", got)
	}
	if got := operatorHint(&net.OpError{Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}); !strings.Contains(got, "fly proxy") {
		t.Errorf("no proxy: %q", got)
	}
	other := operatorHint(errors.New("other"))
	t.Setenv("NIGHTWATCH_TOKEN", "")
	if got := other + operatorHint(detector.ErrUnauthorized); got != "" {
		t.Errorf("a hint for nothing: %q", got)
	}
}

// startMain runs nightwatch in its own process, for the tests of signals.
func startMain(t *testing.T, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, args...)
	cmd.Env = append(os.Environ(), runMainEnv+"="+strconv.Itoa(casePagePort))
	out := &bytes.Buffer{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, out
}

// The signal goes only to nightwatch, so fly ends only if nightwatch stops it.
func TestInterruptStopsTheProxy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signals")
	}
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		h := newFlyHarness(t, "acme")
		cmd, out := startMain(t, "inspect", "NW-43")
		h.waitLog(t, "slow")
		cmd.Process.Signal(sig)
		cmd.Wait()
		if code := cmd.ProcessState.ExitCode(); code != 130 || out.String() != "Connecting to acme-detector\nnightwatch: stopped\n" {
			t.Errorf("%v: exit code %d, output %q", sig, code, out.String())
		}
		h.noProxyLeft(t)
	}

	defer func(port int) { casePagePort = port }(casePagePort)
	casePagePort = testPort(t)
	h := newFlyHarness(t, "acme")
	cmd, out := startMain(t, "open")
	h.waitLog(t, "browser")
	cmd.Process.Signal(os.Interrupt)
	if err := cmd.Wait(); err != nil {
		t.Errorf("open: %v\n%s", err, out)
	}
	h.noProxyLeft(t)
}

// fly watches its input, so a killed nightwatch leaves no tunnel open.
func TestKillStopsTheProxy(t *testing.T) {
	h := newFlyHarness(t, "acme")
	cmd, _ := startMain(t, "inspect", "NW-43")
	h.waitLog(t, "slow")
	cmd.Process.Kill()
	cmd.Wait()
	pid, _ := strconv.Atoi(strings.TrimSpace(h.log("pids")))
	fly, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for fly.Signal(syscall.Signal(0)) == nil && time.Since(start) < 10*time.Second {
		time.Sleep(20 * time.Millisecond)
	}
	h.noProxyLeft(t)
}

// Another program can take the port of a proxy that ended, so the command
// ends with it and sends the token no more.
func TestCommandEndsWithItsProxy(t *testing.T) {
	h := newFlyHarness(t, "acme")
	t.Setenv(fakeFlyModeEnv, "dies")
	ctx, api, err := connectOperator(context.Background(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	c, err := detector.NewOperatorClient(api.base, api.token)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the context outlives the proxy")
	}
	for len(h.seen) > 0 {
		<-h.seen
	}
	if _, _, err := c.Incident(ctx, "NW-42"); !errors.Is(err, errProxyStopped) {
		t.Errorf("err = %v", err)
	}
	if len(h.seen) > 0 {
		t.Errorf("sent %q after the proxy ended", <-h.seen)
	}
}

func TestLoopback(t *testing.T) {
	for host, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true,
		"LOCALHOST": false, "localhost.": false, "localhost.example.com": false, "0.0.0.0": false, "detector.example": false} {
		if got := loopback(host); got != want {
			t.Errorf("loopback(%q) = %v", host, got)
		}
	}
}

func testPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// A question on the terminal ends at once too.
func TestStopEndsAQuestion(t *testing.T) {
	stop := make(chan struct{})
	close(stop)
	r, w := io.Pipe()
	defer w.Close()
	s, _ := scripted("")
	s.in.Reset(r)
	s.stop = stop
	if _, err := s.confirm("Add it?", true); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

// open shows the page through its own proxy until Ctrl-C. It takes the
// port of the links in emails when that is free.
func TestOpen(t *testing.T) {
	h := newFlyHarness(t, "acme")
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func(port int) { casePagePort = port }(casePagePort)
	casePagePort = busy.Addr().(*net.TCPAddr).Port

	// The proxy ends by itself here, so the command does too.
	t.Setenv(fakeFlyModeEnv, "dies")
	stdout, stderr, err := h.run("open", "NW-42")
	if err == nil || !strings.Contains(err.Error(), "fly proxy stopped") {
		t.Errorf("err = %v", err)
	}
	if !strings.Contains(stderr, fmt.Sprintf("Port %d is in use", casePagePort)) || strings.Contains(stdout, fmt.Sprint(casePagePort)) {
		t.Errorf("a taken port: stdout = %q, stderr = %q", stdout, stderr)
	}

	busy.Close()
	// A late write of the first browser would look like the second one.
	h.waitLog(t, "browser")
	os.Remove(filepath.Join(h.dir, "browser"))
	stdout, stderr, _ = h.run("open", "NW-42")
	address := fmt.Sprintf("http://localhost:%d/cases/NW-42", casePagePort)
	tokenPath := filepath.Join(h.dir, "config", "nightwatch", "acme.operator-token")
	if !strings.Contains(stdout, "Opening "+address+"\n") || !strings.Contains(stdout, tokenPath) || stderr != "Connecting to acme-detector\n" {
		t.Errorf("stdout = %q, stderr = %q", stdout, stderr)
	}
	if got := h.waitLog(t, "browser"); got != address+"\n" {
		t.Errorf("the browser opened %q", got)
	}
	if strings.Contains(stdout+stderr+h.log("browser")+h.log("argv"), "token-of-acme") {
		t.Error("the output, the address or the process list holds the token")
	}
}

func TestOpenWithAnAddress(t *testing.T) {
	h := newFlyHarness(t)
	t.Setenv("NIGHTWATCH_URL", "http://localhost:18081/")
	if stdout, _, err := h.run("open"); err != nil || stdout != "Opening http://localhost:18081/cases\n" {
		t.Errorf("stdout = %q, err = %v", stdout, err)
	}
	if got := h.waitLog(t, "browser"); got != "http://localhost:18081/cases\n" || h.log("argv") != "" {
		t.Errorf("the browser opened %q, fly ran with %q", got, h.log("argv"))
	}
	t.Setenv("NIGHTWATCH_URL", "file:///etc/passwd")
	if _, _, err := h.run("open"); err == nil {
		t.Error("open took a file address")
	}
}
