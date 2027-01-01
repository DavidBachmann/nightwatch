package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

// Fly runs the fly CLI. Every method that lists something tolerates the
// null that fly prints for an empty list.
type Fly interface {
	// Version returns the version that fly version prints, such as 0.5.42.
	Version(ctx context.Context) (string, error)
	// WhoAmI fails when fly is not logged in.
	WhoAmI(ctx context.Context) error
	// Orgs returns the slugs of the operator's Fly organizations.
	Orgs(ctx context.Context) ([]string, error)
	Apps(ctx context.Context, org string) ([]string, error)
	// CreateApp returns a *NameTakenError when the name belongs to someone
	// else.
	CreateApp(ctx context.Context, org, app string) error
	Volumes(ctx context.Context, app string) ([]string, error)
	CreateVolume(ctx context.Context, app, name, region string, sizeGB int) error
	SecretNames(ctx context.Context, app string) ([]string, error)
	// ImportSecrets stages NAME=VALUE lines without a restart. The values
	// go on standard input, never into argv.
	ImportSecrets(ctx context.Context, app string, env []byte) error
	// CreateOrgToken returns a short-lived Fly organization token.
	CreateOrgToken(ctx context.Context, org, name string) (string, error)
	// CreateReadToken returns a Fly token that can only read, for the whole
	// organization.
	CreateReadToken(ctx context.Context, org, name string, expiry time.Duration) (string, error)
	// PutFile copies a local file to the app's Machine. fly refuses a
	// remote file that exists.
	PutFile(ctx context.Context, app, local, remote string) error
	// GetFile copies a file of the app's Machine to local, which must not
	// exist yet.
	GetFile(ctx context.Context, app, remote, local string) error
	// BuildImage builds the image once and pushes it to the registry of
	// req.App. It returns the image reference.
	BuildImage(ctx context.Context, req BuildRequest) (string, error)
	Deploy(ctx context.Context, req DeployRequest) error
	// AppMachines counts the app's Machines in the process group app.
	AppMachines(ctx context.Context, app string) (int, error)
	// IPs lists the app's IP addresses with the type that fly ips list
	// prints, such as shared_v4 or private_v6.
	IPs(ctx context.Context, app string) ([]doctor.IPAddress, error)
	// AllocateFlycast gives the app a Flycast address on the private network
	// of org.
	AllocateFlycast(ctx context.Context, org, app string) error
	// SpriteExec runs argv inside a Sprite and returns its standard output,
	// also when the command fails.
	SpriteExec(ctx context.Context, org, sprite string, argv ...string) ([]byte, error)
	SpritePush(ctx context.Context, org, sprite, local, remote string) error
	// SpriteService registers the service, which replaces one of the same
	// name, and restarts it.
	SpriteService(ctx context.Context, req ServiceRequest) error
	// SSH runs a command on the app's Machine and returns its standard
	// output, also when the command fails.
	SSH(ctx context.Context, app, command string) ([]byte, error)
	// Proxy forwards a local port to remotePort on the app's Machine. It
	// returns the local base URL and a function that stops the proxy.
	Proxy(ctx context.Context, app string, remotePort int) (string, func(), error)
}

// BuildRequest builds the one image of the Fly apps.
type BuildRequest struct {
	Repo, App, Config, Dockerfile, Label, Version string
}

// DeployRequest deploys a built image to one app.
type DeployRequest struct {
	Repo, App, Config, Image string
}

// ServiceRequest registers a Sprite's http service.
type ServiceRequest struct {
	Org, Sprite, Name, Description string
	Port                           int
	Argv                           []string
}

// NameTakenError means a Fly app name belongs to someone else.
type NameTakenError struct{ App string }

func (e *NameTakenError) Error() string {
	return fmt.Sprintf("the Fly app name %s is taken; choose another app prefix with -prefix", e.App)
}

const (
	maxFlyOutput = 16 << 20
	maxFlyStderr = 64 << 10
)

// CLI runs the real fly binary.
type CLI struct {
	// Path is the fly binary.
	Path string
	// Out receives the build and deploy output, so the operator sees
	// progress.
	Out io.Writer
}

type runOpts struct {
	stdin []byte
	// stream sends standard output and standard error to CLI.Out.
	stream bool
	// secret keeps fly's output out of errors, because the input holds
	// secrets that fly might echo.
	secret bool
}

// FlyError is a failed fly command.
type FlyError struct {
	Command string
	Err     error
	// Stderr is the end of fly's standard error, or empty.
	Stderr string
}

func (e *FlyError) Error() string {
	if e.Stderr == "" {
		return fmt.Sprintf("fly %s: %v", e.Command, e.Err)
	}
	return fmt.Sprintf("fly %s: %v: %s", e.Command, e.Err, e.Stderr)
}

func (e *FlyError) Unwrap() error { return e.Err }

func (c *CLI) run(ctx context.Context, o runOpts, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, c.Path, args...)
	stdout := &capWriter{max: maxFlyOutput}
	stderr := &capWriter{max: maxFlyStderr}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if o.stream && c.Out != nil {
		cmd.Stdout = io.MultiWriter(stdout, c.Out)
		cmd.Stderr = io.MultiWriter(stderr, c.Out)
	}
	if o.stdin != nil {
		cmd.Stdin = bytes.NewReader(o.stdin)
	}
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	fe := &FlyError{Command: commandName(args), Err: err}
	if !o.secret {
		fe.Stderr = lastLines(stderr.String(), 3)
	}
	return stdout.Bytes(), fe
}

// commandName is the subcommand without flags or values, such as
// "apps create".
func commandName(args []string) string {
	var words []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") || len(words) == 3 {
			break
		}
		words = append(words, a)
	}
	return strings.Join(words, " ")
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(printable(s, true)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	out := strings.Join(lines, " / ")
	if len(out) > 400 {
		out = out[:400] + "..."
	}
	return out
}

var versionPattern = regexp.MustCompile(`v?(\d+)\.(\d+)\.(\d+)`)

func (c *CLI) Version(ctx context.Context) (string, error) {
	out, err := c.run(ctx, runOpts{}, "version")
	if err != nil {
		return "", err
	}
	m := versionPattern.FindStringSubmatch(string(out))
	if m == nil {
		return "", errors.New("fly version printed no version number")
	}
	return m[1] + "." + m[2] + "." + m[3], nil
}

func (c *CLI) WhoAmI(ctx context.Context) error {
	_, err := c.run(ctx, runOpts{}, "auth", "whoami")
	return err
}

// Orgs reads fly orgs list --json, which prints an object that maps each
// slug to the organization's name.
func (c *CLI) Orgs(ctx context.Context) ([]string, error) {
	out, err := c.run(ctx, runOpts{}, "orgs", "list", "--json")
	if err != nil {
		return nil, err
	}
	return parseOrgs(out)
}

func (c *CLI) Apps(ctx context.Context, org string) ([]string, error) {
	out, err := c.run(ctx, runOpts{}, "apps", "list", "--org", org, "--json")
	if err != nil {
		return nil, err
	}
	return listNames(out, "fly apps list")
}

func (c *CLI) CreateApp(ctx context.Context, org, app string) error {
	_, err := c.run(ctx, runOpts{}, "apps", "create", app, "--org", org)
	var fe *FlyError
	if errors.As(err, &fe) && nameTaken.MatchString(fe.Stderr) {
		return &NameTakenError{App: app}
	}
	return err
}

var nameTaken = regexp.MustCompile(`(?i)taken|already exists`)

func (c *CLI) Volumes(ctx context.Context, app string) ([]string, error) {
	out, err := c.run(ctx, runOpts{}, "volumes", "list", "--app", app, "--json")
	if err != nil {
		return nil, err
	}
	return listNames(out, "fly volumes list")
}

func (c *CLI) CreateVolume(ctx context.Context, app, name, region string, sizeGB int) error {
	_, err := c.run(ctx, runOpts{}, "volumes", "create", name, "--app", app, "--region", region,
		"--size", strconv.Itoa(sizeGB), "--yes")
	return err
}

func (c *CLI) SecretNames(ctx context.Context, app string) ([]string, error) {
	out, err := c.run(ctx, runOpts{}, "secrets", "list", "--app", app, "--json")
	if err != nil {
		return nil, err
	}
	return listNames(out, "fly secrets list")
}

func (c *CLI) ImportSecrets(ctx context.Context, app string, env []byte) error {
	_, err := c.run(ctx, runOpts{stdin: env, secret: true}, "secrets", "import", "--stage", "--app", app)
	return err
}

// CreateOrgToken keeps fly's output out of any error, because it holds the
// token.
func (c *CLI) CreateOrgToken(ctx context.Context, org, name string) (string, error) {
	out, err := c.run(ctx, runOpts{secret: true}, "tokens", "create", "org", "--org", org, "--expiry", "24h", "--name", name)
	if err != nil {
		return "", err
	}
	return parseOrgToken(out)
}

// CreateReadToken keeps fly's output out of any error, as CreateOrgToken
// does.
func (c *CLI) CreateReadToken(ctx context.Context, org, name string, expiry time.Duration) (string, error) {
	out, err := c.run(ctx, runOpts{secret: true}, "tokens", "create", "readonly", "--org", org, "--expiry", expiry.String(), "--name", name)
	if err != nil {
		return "", err
	}
	return parseOrgToken(out)
}

// LoginToken returns the token of fly's own login. It is a secret, and fly's
// output stays out of any error.
func (c *CLI) LoginToken(ctx context.Context) (string, error) {
	out, err := c.run(ctx, runOpts{secret: true}, "auth", "token", "-q")
	return strings.TrimSpace(string(out)), err
}

func (c *CLI) PutFile(ctx context.Context, app, local, remote string) error {
	_, err := c.run(ctx, runOpts{}, "ssh", "sftp", "put", local, remote, "--app", app)
	return err
}

func (c *CLI) GetFile(ctx context.Context, app, remote, local string) error {
	_, err := c.run(ctx, runOpts{}, "ssh", "sftp", "get", remote, local, "--app", app)
	return err
}

func (c *CLI) BuildImage(ctx context.Context, r BuildRequest) (string, error) {
	_, err := c.run(ctx, runOpts{stream: true}, "deploy", r.Repo, "--app", r.App, "--config", r.Config,
		"--dockerfile", r.Dockerfile, "--remote-only", "--build-only", "--push", "--image-label", r.Label,
		"--build-arg", "VERSION="+r.Version, "--yes")
	if err != nil {
		return "", err
	}
	return "registry.fly.io/" + r.App + ":" + r.Label, nil
}

// Deploy never gives an app a public IP address. fly allocates addresses
// only on the first deploy of an app with a Fly service and no address. The
// demo app gets one Flycast address that way; --no-public-ips alone would
// give it none. The evidence app has its address before its deploy.
func (c *CLI) Deploy(ctx context.Context, r DeployRequest) error {
	_, err := c.run(ctx, runOpts{stream: true}, "deploy", r.Repo, "--app", r.App, "--config", r.Config,
		"--image", r.Image, "--ha=false", "--no-public-ips", "--flycast", "--yes")
	return err
}

func (c *CLI) AppMachines(ctx context.Context, app string) (int, error) {
	out, err := c.run(ctx, runOpts{}, "machine", "list", "--app", app, "--json")
	if err != nil {
		return 0, err
	}
	return countAppMachines(out)
}

func (c *CLI) IPs(ctx context.Context, app string) ([]doctor.IPAddress, error) {
	out, err := c.run(ctx, runOpts{}, "ips", "list", "--app", app, "--json")
	if err != nil {
		return nil, err
	}
	return parseIPs(out)
}

func (c *CLI) AllocateFlycast(ctx context.Context, org, app string) error {
	_, err := c.run(ctx, runOpts{}, "ips", "allocate-v6", "--private", "--org", org, "--app", app)
	return err
}

func (c *CLI) SpriteExec(ctx context.Context, org, sprite string, argv ...string) ([]byte, error) {
	args := append([]string{"sprites", "exec", "--sprite", sprite, "--org", org, "--no-stdin", "--"}, argv...)
	return c.run(ctx, runOpts{}, args...)
}

func (c *CLI) SpritePush(ctx context.Context, org, sprite, local, remote string) error {
	_, err := c.run(ctx, runOpts{}, "sprites", "file", "push", "--sprite", sprite, "--org", org, "--parents", local, remote)
	return err
}

func (c *CLI) SpriteService(ctx context.Context, r ServiceRequest) error {
	args := append([]string{"sprites", "services", "register", "--sprite", r.Sprite, "--org", r.Org, r.Name,
		"--port", strconv.Itoa(r.Port), "--restart", "always", "--description", r.Description, "--"}, r.Argv...)
	if _, err := c.run(ctx, runOpts{}, args...); err != nil {
		return err
	}
	_, err := c.run(ctx, runOpts{}, "sprites", "services", "restart", "--sprite", r.Sprite, "--org", r.Org, "--yes", r.Name)
	return err
}

func (c *CLI) SSH(ctx context.Context, app, command string) ([]byte, error) {
	return c.run(ctx, runOpts{}, "ssh", "console", "--app", app, "--command", command)
}

// Proxy starts fly proxy on a free local port. See StartProxy.
func (c *CLI) Proxy(ctx context.Context, app string, remotePort int) (string, func(), error) {
	port, err := freePort()
	if err != nil {
		return "", nil, err
	}
	p, err := c.StartProxy(ctx, app, port, remotePort)
	if err != nil {
		return "", nil, err
	}
	return p.URL, p.Stop, nil
}

const (
	proxyStartTimeout = 60 * time.Second
	// proxyStopDelay bounds the wait for a process that fly left behind with
	// its output open.
	proxyStopDelay = 5 * time.Second
)

// RunningProxy is a fly proxy that listens on a local port.
type RunningProxy struct {
	URL string
	// Exited closes when fly ends, by itself or through Stop.
	Exited <-chan struct{}
	cancel context.CancelFunc
}

// Stop ends the proxy and waits until fly is gone.
func (p *RunningProxy) Stop() {
	p.cancel()
	<-p.Exited
}

// StartProxy starts fly proxy and waits until fly says that it listens on
// localPort. A connection to the port would not prove that: another program
// can take the port first, and would then get the operator token. ctx ends
// only the wait, and Stop ends the proxy.
func (c *CLI) StartProxy(ctx context.Context, app string, localPort, remotePort int) (*RunningProxy, error) {
	port := strconv.Itoa(localPort)
	pctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	cmd := exec.CommandContext(pctx, c.Path, "proxy", fmt.Sprintf("%s:%d", port, remotePort), "--app", app, "--watch-stdin")
	cmd.WaitDelay = proxyStopDelay
	ownGroup(cmd)
	// fly watches this pipe, so it also ends when nightwatch is killed.
	if _, err := cmd.StdinPipe(); err != nil {
		cancel()
		return nil, &FlyError{Command: "proxy", Err: err}
	}
	stderr := &capWriter{max: maxFlyStderr}
	listens := &findWriter{want: port, found: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = listens, stderr
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, &FlyError{Command: "proxy", Err: err}
	}
	exited := make(chan struct{})
	var exitErr error
	go func() {
		exitErr = cmd.Wait()
		close(exited)
	}()
	p := &RunningProxy{URL: "http://" + net.JoinHostPort("127.0.0.1", port), Exited: exited, cancel: cancel}
	select {
	case <-listens.found:
		return p, nil
	case <-exited:
		cancel()
		return nil, &FlyError{Command: "proxy", Err: fmt.Errorf("exited early: %v", exitErr), Stderr: lastLines(stderr.String(), 3)}
	case <-ctx.Done():
		p.Stop()
		return nil, ctx.Err()
	case <-time.After(proxyStartTimeout):
		p.Stop()
		return nil, fmt.Errorf("fly proxy to %s did not open port %s within %s", app, port, proxyStartTimeout)
	}
}

// findWriter closes found when the output holds want.
type findWriter struct {
	want  string
	found chan struct{}
	buf   capWriter
	done  bool
}

func (w *findWriter) Write(p []byte) (int, error) {
	if !w.done {
		w.buf.max = maxFlyStderr
		w.buf.Write(p)
		if w.done = strings.Contains(w.buf.String(), w.want); w.done {
			close(w.found)
		}
	}
	return len(p), nil
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("find a free local port: %w", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func parseOrgs(out []byte) ([]string, error) {
	out = bytes.TrimSpace(out)
	if len(out) == 0 || string(out) == "null" {
		return nil, nil
	}
	var bySlug map[string]any
	if err := json.Unmarshal(out, &bySlug); err != nil {
		return nil, fmt.Errorf("parse fly orgs list output: %w", err)
	}
	slugs := make([]string, 0, len(bySlug))
	for slug := range bySlug {
		slugs = append(slugs, slug)
	}
	return sortedUnique(slugs), nil
}

// jsonList decodes a fly JSON list. fly prints null, or nothing, for an
// empty list.
func jsonList(out []byte, what string) ([]map[string]any, error) {
	out = bytes.TrimSpace(out)
	if len(out) == 0 {
		return nil, nil
	}
	var list []map[string]any
	if err := json.Unmarshal(out, &list); err != nil {
		return nil, fmt.Errorf("parse %s output: %w", what, err)
	}
	return list, nil
}

// listNames returns the name of each entry. fly spells the key Name or
// name, depending on the command.
func listNames(out []byte, what string) ([]string, error) {
	list, err := jsonList(out, what)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range list {
		if n := field(e, "Name", "name"); n != "" {
			names = append(names, n)
		}
	}
	return sortedUnique(names), nil
}

func field(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func countAppMachines(out []byte) (int, error) {
	list, err := jsonList(out, "fly machine list")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, m := range list {
		if field(m, "state") == "destroyed" {
			continue
		}
		cfg, _ := m["config"].(map[string]any)
		meta, _ := cfg["metadata"].(map[string]any)
		if field(meta, "fly_process_group") == "app" {
			n++
		}
	}
	return n, nil
}

// parseIPs reads fly ips list --json, which renders fly-go's IPAddress
// struct without JSON tags, so its keys are Address and Type. It refuses an
// address that is not an IP, because the doctor prints each one inside a
// command for the operator to run.
func parseIPs(out []byte) ([]doctor.IPAddress, error) {
	list, err := jsonList(out, "fly ips list")
	if err != nil {
		return nil, err
	}
	var ips []doctor.IPAddress
	for _, e := range list {
		ip := doctor.IPAddress{Address: field(e, "Address", "address"), Type: field(e, "Type", "type")}
		if _, err := netip.ParseAddr(ip.Address); err != nil {
			return nil, fmt.Errorf("fly ips list printed %q, which is not an IP address", printable(ip.Address, false))
		}
		ips = append(ips, ip)
	}
	return ips, nil
}

func parseOrgToken(out []byte) (string, error) {
	for line := range strings.Lines(string(out)) {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "FlyV1 ") {
			return t, nil
		}
	}
	return "", errors.New("fly tokens create printed no FlyV1 token")
}

// capWriter keeps at most max bytes and drops the rest.
type capWriter struct {
	buf bytes.Buffer
	max int
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - w.buf.Len(); room > 0 {
		w.buf.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

func (w *capWriter) Bytes() []byte  { return w.buf.Bytes() }
func (w *capWriter) String() string { return w.buf.String() }
