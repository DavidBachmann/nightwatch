package setup

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

func TestFlyJSONParsing(t *testing.T) {
	for _, tt := range []struct {
		out  string
		want []string
	}{
		{"null", nil},
		{"", nil},
		{"  null\n", nil},
		{"[]", nil},
		{`[{"Name": "b"}, {"Name": "a"}]`, []string{"a", "b"}},
		{`[{"name": "detector_data", "id": "vol_1"}, {"name": "detector_data", "id": "vol_2"}]`, []string{"detector_data"}},
		{`[{"Name": "", "name": "x"}]`, []string{"x"}},
	} {
		got, err := listNames([]byte(tt.out), "fly list")
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("listNames(%q) = %q, %v; want %q", tt.out, got, err, tt.want)
		}
	}
	if _, err := listNames([]byte("Error: not logged in"), "fly list"); err == nil {
		t.Error("listNames accepted text")
	}

	orgs, err := parseOrgs([]byte(`{"personal": "David", "acme": "Acme Inc"}`))
	if err != nil || !slices.Equal(orgs, []string{"acme", "personal"}) {
		t.Errorf("parseOrgs = %q, %v", orgs, err)
	}
	if orgs, err := parseOrgs([]byte("null")); err != nil || orgs != nil {
		t.Errorf("parseOrgs(null) = %q, %v", orgs, err)
	}

	machines := `[
		{"id": "1", "state": "started", "config": {"metadata": {"fly_process_group": "app"}}},
		{"id": "2", "state": "destroyed", "config": {"metadata": {"fly_process_group": "app"}}},
		{"id": "3", "state": "started", "config": {"metadata": {"fly_process_group": "other"}}},
		{"id": "4", "state": "stopped", "config": {}}
	]`
	if n, err := countAppMachines([]byte(machines)); err != nil || n != 1 {
		t.Errorf("countAppMachines = %d, %v", n, err)
	}
	if n, err := countAppMachines([]byte("null")); err != nil || n != 0 {
		t.Errorf("countAppMachines(null) = %d, %v", n, err)
	}

	// fly ips list --json renders fly-go's IPAddress struct, which has no
	// JSON tags.
	ips, err := parseIPs([]byte(`[
		{"ID": "", "Address": "66.241.124.10", "Type": "shared_v4", "Region": "global", "CreatedAt": "2026-12-20T10:00:00Z", "ServiceName": "", "Network": null},
		{"ID": "", "Address": "fdaa:0:1a2b:0:1::7", "Type": "private_v6", "Region": "global", "Network": {"Name": "", "Organization": {"Slug": "personal"}}},
		{"address": "2a09:8280:1::6:9f2", "type": "v6"}
	]`))
	wantIPs := []doctor.IPAddress{{Address: "66.241.124.10", Type: "shared_v4"}, {Address: "fdaa:0:1a2b:0:1::7", Type: "private_v6"}, {Address: "2a09:8280:1::6:9f2", Type: "v6"}}
	if err != nil || !slices.Equal(ips, wantIPs) {
		t.Errorf("parseIPs = %v, %v", ips, err)
	}
	for _, out := range []string{"null", "[]", ""} {
		if ips, err := parseIPs([]byte(out)); err != nil || len(ips) != 0 {
			t.Errorf("parseIPs(%q) = %v, %v", out, ips, err)
		}
	}
	for _, out := range []string{`[{"Type": "v6"}]`, `[{"Address": "1.2.3.4; rm -rf ~", "Type": "v4"}]`, "Error: app not found"} {
		if _, err := parseIPs([]byte(out)); err == nil {
			t.Errorf("parseIPs(%q) has no error", out)
		}
	}

	tok, err := parseOrgToken([]byte("Your token:\nFlyV1 fm2_abc,def\n\nKeep it safe.\n"))
	if err != nil || tok != "FlyV1 fm2_abc,def" {
		t.Errorf("parseOrgToken = %q, %v", tok, err)
	}
	if _, err := parseOrgToken([]byte("no token here")); err == nil || strings.Contains(err.Error(), "no token here") {
		t.Errorf("parseOrgToken error = %v; it must not quote the output", err)
	}
	if got := commandName([]string{"secrets", "import", "--stage", "--app", "x"}); got != "secrets import" {
		t.Errorf("commandName = %q", got)
	}
	for v, want := range map[string]bool{"0.5.41": true, "0.5.42": false, "0.6.0": false, "1.0.0": false, "0.4.99": true} {
		if got := older(v, minFlyVersion); got != want {
			t.Errorf("older(%s) = %v", v, got)
		}
	}
}

// stubFly writes a stand-in for fly at an absolute path. The tests run it
// by that path only, so the real fly can never run.
func stubFly(t *testing.T, script string) *CLI {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fly")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &CLI{Path: path}
}

func TestCLIKeepsSecretsOutOfArgvAndErrors(t *testing.T) {
	const secret = "NIGHTWATCH_GRANT_KEY=very-secret-value-for-tests"
	dir := t.TempDir()
	// The stub saves its argv and stdin, echoes stdin to stderr and fails,
	// as a fly that quotes a bad line would.
	cli := stubFly(t, `echo "$@" > "`+dir+`/argv"; cat > "`+dir+`/stdin"; cat "`+dir+`/stdin" >&2; exit 1`)
	err := cli.ImportSecrets(context.Background(), "acme-detector", []byte(secret+"\n"))
	if err == nil {
		t.Fatal("no error from a failing fly")
	}
	if strings.Contains(err.Error(), "very-secret") {
		t.Errorf("the error quotes the secret: %v", err)
	}
	argv, _ := os.ReadFile(filepath.Join(dir, "argv"))
	if strings.TrimSpace(string(argv)) != "secrets import --stage --app acme-detector" {
		t.Errorf("argv = %q", argv)
	}
	stdin, _ := os.ReadFile(filepath.Join(dir, "stdin"))
	if string(stdin) != secret+"\n" {
		t.Errorf("stdin = %q", stdin)
	}

	// A command without secrets shows the end of fly's standard error.
	cli = stubFly(t, `echo "Error: Validation failed: Name has already been taken" >&2; exit 1`)
	err = cli.CreateApp(context.Background(), "personal", "acme-detector")
	var taken *NameTakenError
	if !errors.As(err, &taken) || !strings.Contains(err.Error(), "-prefix") {
		t.Errorf("CreateApp error = %v, want a NameTakenError", err)
	}

	cli = stubFly(t, `echo "FlyV1 fm2_secret-org-token"; echo "warning: something" >&2; exit 1`)
	if _, err := cli.CreateOrgToken(context.Background(), "personal", "acme-private-network"); err == nil || strings.Contains(err.Error(), "fm2_secret") || strings.Contains(err.Error(), "warning") {
		t.Errorf("CreateOrgToken error = %v", err)
	}

	cli = stubFly(t, `echo "fly v0.5.42 darwin/arm64 Commit: abc BuildDate: 2026-12-24"`)
	if v, err := cli.Version(context.Background()); err != nil || v != "0.5.42" {
		t.Errorf("Version = %q, %v", v, err)
	}
	cli = stubFly(t, `echo null`)
	if apps, err := cli.Apps(context.Background(), "personal"); err != nil || len(apps) != 0 {
		t.Errorf("Apps(null) = %q, %v", apps, err)
	}

	missing := &CLI{Path: filepath.Join(t.TempDir(), "no-fly-here")}
	if _, err := missing.Version(context.Background()); err == nil {
		t.Error("a missing fly binary gave no error")
	}
}

func TestCLIArgs(t *testing.T) {
	dir := t.TempDir()
	cli := stubFly(t, `echo "$@" >> "`+dir+`/argv"`)
	ctx := context.Background()
	cli.SpriteExec(ctx, "personal", "acme-notifier", "sprite-env", "connectors", "find", "resend")
	cli.SpritePush(ctx, "personal", "acme-notifier", "/tmp/nightwatch", "/home/sprite/nightwatch/releases/r/nightwatch")
	cli.SpriteService(ctx, ServiceRequest{Org: "personal", Sprite: "acme-notifier", Name: "http", Port: 8080, Description: "Nightwatch notifier",
		Argv: []string{"/home/sprite/nightwatch/current/nightwatch", "notifier"}})
	cli.BuildImage(ctx, BuildRequest{Repo: "/r", App: "acme-detector", Config: "/r/deploy/fly/detector.toml", Dockerfile: "/r/Dockerfile", Label: "nightwatch-1", Version: "v1"})
	cli.Deploy(ctx, DeployRequest{Repo: "/r", App: "acme-evidence", Config: "/r/deploy/fly/evidence.toml", Image: "registry.fly.io/acme-detector:nightwatch-1"})
	cli.SSH(ctx, "acme-detector", "/usr/local/bin/nightwatch doctor -role detector")
	cli.IPs(ctx, "acme-demo")
	cli.AllocateFlycast(ctx, "personal", "acme-evidence")
	got, _ := os.ReadFile(filepath.Join(dir, "argv"))
	want := []string{
		"sprites exec --sprite acme-notifier --org personal --no-stdin -- sprite-env connectors find resend",
		"sprites file push --sprite acme-notifier --org personal --parents /tmp/nightwatch /home/sprite/nightwatch/releases/r/nightwatch",
		"sprites services register --sprite acme-notifier --org personal http --port 8080 --restart always --description Nightwatch notifier -- /home/sprite/nightwatch/current/nightwatch notifier",
		"sprites services restart --sprite acme-notifier --org personal --yes http",
		"deploy /r --app acme-detector --config /r/deploy/fly/detector.toml --dockerfile /r/Dockerfile --remote-only --build-only --push --image-label nightwatch-1 --build-arg VERSION=v1 --yes",
		"deploy /r --app acme-evidence --config /r/deploy/fly/evidence.toml --image registry.fly.io/acme-detector:nightwatch-1 --ha=false --no-public-ips --flycast --yes",
		"ssh console --app acme-detector --command /usr/local/bin/nightwatch doctor -role detector",
		"ips list --app acme-demo --json",
		"ips allocate-v6 --private --org personal --app acme-evidence",
	}
	if lines := strings.Split(strings.TrimSpace(string(got)), "\n"); !slices.Equal(lines, want) {
		t.Errorf("argv:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

// A connection to the local port proves nothing: another program can hold it.
// Only the line that fly prints after it listens does.
func TestStartProxyTrustsOnlyItsOwnFly(t *testing.T) {
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	port := other.Addr().(*net.TCPAddr).Port
	if PortFree(port) {
		t.Errorf("port %d counts as free", port)
	}
	cli := stubFly(t, `sleep 1; echo "Error: address already in use" >&2; exit 1`)
	if _, err := cli.StartProxy(context.Background(), "acme-detector", port, operatorPort); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Errorf("err = %v", err)
	}

	cli = stubFly(t, `echo "Proxying localhost:${2%:*} to remote [fdaa::1]:8081"; exec sleep 60`)
	base, stop, err := cli.Proxy(context.Background(), "acme-detector", operatorPort)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	u, err := url.Parse(base)
	if err != nil || u.Hostname() != "127.0.0.1" {
		t.Fatalf("base = %q", base)
	}
	if free, _ := strconv.Atoi(u.Port()); !PortFree(free) {
		t.Errorf("port %d is taken after stop", free)
	}

	// Ctrl-C while fly still connects ends fly too.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	cli = stubFly(t, `exec sleep 60`)
	if _, err := cli.StartProxy(ctx, "acme-detector", port, operatorPort); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}
