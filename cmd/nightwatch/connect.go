package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/setup"
)

// defaultOperatorURL is where a proxy that the operator runs answers. Only a
// token from NIGHTWATCH_TOKEN goes there without NIGHTWATCH_URL.
const defaultOperatorURL = "http://localhost:18081"

// casePagePort is the local port of the case links in emails.
var casePagePort = 18081

var errProxyStopped = errors.New("fly proxy stopped; run the command again")

// operatorAccess is how one command reaches the operator API.
type operatorAccess struct {
	base, token string
	// name is the destination as a preview shows it.
	name string
	// close stops the proxy, if the command started one.
	close func()
}

// connectOperator uses NIGHTWATCH_TOKEN and NIGHTWATCH_URL when they are
// set. Otherwise it takes the token that setup saved and starts a proxy of
// its own. It never sends the saved token to a proxy that it only found on
// the default port: that port can lead to another app. Send requests with the
// context that it returns. It ends with errProxyStopped when the proxy does,
// because another program can then take the port.
func connectOperator(ctx context.Context, stderr io.Writer) (context.Context, operatorAccess, error) {
	base, token := os.Getenv("NIGHTWATCH_URL"), os.Getenv("NIGHTWATCH_TOKEN")
	if token != "" {
		base = cmp.Or(base, defaultOperatorURL)
		return ctx, operatorAccess{base: base, token: token, name: base, close: func() {}}, nil
	}
	if base != "" {
		u, err := parseOperatorURL(base)
		if err != nil {
			return nil, operatorAccess{}, err
		}
		if !loopback(u.Hostname()) {
			return nil, operatorAccess{}, fmt.Errorf("set NIGHTWATCH_TOKEN for %s: the token that setup saved goes only to an address on this computer", u.Host)
		}
	}
	d, err := savedDeployment()
	if err != nil {
		return nil, operatorAccess{}, fmt.Errorf("%w, or set NIGHTWATCH_TOKEN", err)
	}
	if base != "" {
		if err := d.Check(ctx, base); err != nil {
			return nil, operatorAccess{}, err
		}
		return ctx, operatorAccess{base: base, token: d.Token, name: base, close: func() {}}, nil
	}
	return proxied(ctx, d, stderr)
}

// proxied reaches the operator API of d through a proxy of its own. See
// connectOperator.
func proxied(ctx context.Context, d setup.Deployment, stderr io.Writer) (context.Context, operatorAccess, error) {
	p, err := startProxy(ctx, d, 0, stderr)
	if err != nil {
		return nil, operatorAccess{}, err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	go func() {
		<-p.Exited
		cancel(errProxyStopped)
	}()
	return ctx, operatorAccess{base: p.URL, token: d.Token, name: d.Detector(), close: p.Stop}, nil
}

// operatorClient connects for a command that only calls the operator API.
// Ctrl-C ends the context, and done stops the proxy.
func operatorClient(stderr io.Writer) (ctx context.Context, c *detector.OperatorClient, done func(), err error) {
	ctx, stop := signalContext()
	ctx, api, err := connectOperator(ctx, stderr)
	if err != nil {
		stop()
		return nil, nil, nil, err
	}
	done = func() {
		api.close()
		stop()
	}
	if c, err = detector.NewOperatorClient(api.base, api.token); err != nil {
		done()
		return nil, nil, nil, err
	}
	return ctx, c, done, nil
}

func savedDeployment() (setup.Deployment, error) {
	// Outside a checkout there is no last setup to read.
	repo, _ := findRepo()
	return setup.SavedDeployment(os.Getenv, repo)
}

func startProxy(ctx context.Context, d setup.Deployment, localPort int, stderr io.Writer) (*setup.RunningProxy, error) {
	fmt.Fprintf(stderr, "Connecting to %s\n", d.Detector())
	return d.Connect(ctx, &setup.CLI{Path: flyPath()}, localPort)
}

func parseOperatorURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("NIGHTWATCH_URL must be an absolute http or https URL")
	}
	return u, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	// Go sends a name like LOCALHOST through HTTP_PROXY, and localhost not.
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// operatorHint says what to do next when a command that used
// NIGHTWATCH_TOKEN could not reach the detector or was refused.
func operatorHint(err error) string {
	switch {
	case os.Getenv("NIGHTWATCH_TOKEN") == "":
	case errors.Is(err, detector.ErrUnauthorized):
		return "Correct NIGHTWATCH_TOKEN, or unset it to use the token that nightwatch setup saved."
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Start fly proxy for that address, or unset NIGHTWATCH_URL and NIGHTWATCH_TOKEN. Nightwatch then starts its own proxy."
	}
	return ""
}

const openUsage = `usage: nightwatch open [NW-42]

Open the list of cases, or one case, in your browser. The command starts fly
proxy to the detector and stays until Ctrl-C. The page asks for the operator
token. With NIGHTWATCH_URL set, it only opens that address.
`

var caseIDPattern = regexp.MustCompile(`^NW-[1-9][0-9]{0,17}$`)

func runOpen(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("open", stderr)
	fs.Usage = func() { fmt.Fprint(stderr, openUsage) }
	if err := fs.Parse(args); err != nil {
		return err
	}
	path := "/cases"
	switch {
	case fs.NArg() > 1:
		fs.Usage()
		return fmt.Errorf("open: unexpected argument %q", fs.Arg(1))
	case fs.NArg() == 1 && !caseIDPattern.MatchString(fs.Arg(0)):
		return fmt.Errorf("open: case ID %q must look like NW-42", fs.Arg(0))
	case fs.NArg() == 1:
		path += "/" + fs.Arg(0)
	}
	if base := os.Getenv("NIGHTWATCH_URL"); base != "" {
		if _, err := parseOperatorURL(base); err != nil {
			return fmt.Errorf("open: %w", err)
		}
		showPage(strings.TrimSuffix(base, "/")+path, stdout)
		return nil
	}

	ctx, stop := signalContext()
	defer stop()
	d, err := savedDeployment()
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	port := casePagePort
	if !setup.PortFree(port) {
		fmt.Fprintf(stderr, "Port %d is in use, perhaps by a fly proxy that you started. This page gets another port. Links in emails open port %d.\n",
			port, port)
		port = 0
	}
	p, err := startProxy(ctx, d, port, stderr)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer p.Stop()
	// The links in emails say localhost, and a browser keeps the sign-in of
	// localhost apart from the one of 127.0.0.1.
	showPage(strings.Replace(p.URL, "127.0.0.1", "localhost", 1)+path, stdout)
	fmt.Fprintf(stdout, "To sign in, paste the operator token. It is in %s\n", d.TokenPath)
	fmt.Fprintln(stdout, "The page works until you press Ctrl-C here.")
	select {
	case <-ctx.Done():
		return nil
	case <-p.Exited:
		return errors.New("open: fly proxy stopped, so the page no longer works; run nightwatch open again")
	}
}

// showPage prints the address, because a computer without a browser opens
// nothing.
func showPage(address string, stdout io.Writer) {
	fmt.Fprintf(stdout, "Opening %s\n", address)
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", address)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", address)
	default:
		cmd = exec.Command("xdg-open", address)
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stdout, "No browser started. Open the address yourself.")
		return
	}
	go cmd.Wait()
}
