package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	tokenFileSuffix = ".operator-token"
	checkTimeout    = 30 * time.Second
)

// Deployment is an installation whose operator token setup saved on this
// computer.
type Deployment struct {
	Prefix    string
	TokenPath string
	Token     string
}

// Detector is the name of the deployment's detector app.
func (d Deployment) Detector() string { return names{prefix: d.Prefix}.detector() }

// SavedDeployment picks the deployment that NIGHTWATCH_APP_PREFIX names, or
// else the one that setup made from the checkout repo, or else the only one
// with a saved token. It never guesses between two. repo is "" outside a
// checkout.
func SavedDeployment(getenv func(string) string, repo string) (Deployment, error) {
	prefix, chosenBy := getenv("NIGHTWATCH_APP_PREFIX"), "NIGHTWATCH_APP_PREFIX"
	if prefix == "" && repo != "" {
		s, err := loadState(repo)
		if err != nil {
			return Deployment{}, err
		}
		prefix, chosenBy = s.Prefix, statePath(repo)
	}
	if prefix != "" {
		if err := checkPrefix(prefix); err != nil {
			return Deployment{}, fmt.Errorf("the app prefix in %s: %w", chosenBy, err)
		}
	}
	pattern, err := OperatorTokenPath(getenv, "*")
	if err != nil {
		return Deployment{}, err
	}
	saved, err := savedPrefixes(filepath.Dir(pattern))
	if err != nil {
		return Deployment{}, err
	}
	if prefix == "" {
		switch len(saved) {
		case 0:
			return Deployment{}, fmt.Errorf("no operator token is saved in %s: run nightwatch setup, or copy the file <prefix>%s "+
				"from the computer that ran it", filepath.Dir(pattern), tokenFileSuffix)
		case 1:
			prefix = saved[0]
		default:
			return Deployment{}, fmt.Errorf("this computer has the operator tokens of %d deployments: %s. Choose one with "+
				"NIGHTWATCH_APP_PREFIX=%s, run the command in the checkout that set it up",
				len(saved), strings.Join(saved, ", "), saved[0])
		}
	}
	d := Deployment{Prefix: prefix}
	if d.TokenPath, err = OperatorTokenPath(getenv, prefix); err != nil {
		return Deployment{}, err
	}
	if d.Token, err = readOperatorToken(d.TokenPath); err != nil {
		return Deployment{}, fmt.Errorf("read the operator token: %w", err)
	}
	if d.Token == "" {
		others := ""
		if len(saved) > 0 {
			others = " This computer has the tokens of: " + strings.Join(saved, ", ") + "."
		}
		return Deployment{}, fmt.Errorf("%s names the deployment %s, but %s does not exist.%s Correct the prefix, or copy the file "+
			"from the computer that ran nightwatch setup", chosenBy, prefix, d.TokenPath, others)
	}
	return d, nil
}

// savedPrefixes lists the deployments with a token file in dir, in order.
func savedPrefixes(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if prefix, ok := strings.CutSuffix(e.Name(), tokenFileSuffix); ok && checkPrefix(prefix) == nil {
			out = append(out, prefix)
		}
	}
	return out, nil
}

var appNotFound = regexp.MustCompile(`(?i)could not find app|app not found`)

// Connect starts fly proxy from localPort, or from a free port when
// localPort is 0, to the detector's operator API. It then checks that the
// detector answers and accepts the saved token.
func (d Deployment) Connect(ctx context.Context, fly *CLI, localPort int) (*RunningProxy, error) {
	app := d.Detector()
	if localPort == 0 {
		var err error
		if localPort, err = freePort(); err != nil {
			return nil, err
		}
	}
	p, err := fly.StartProxy(ctx, app, localPort, operatorPort)
	if err != nil {
		var fe *FlyError
		switch {
		case errors.Is(err, exec.ErrNotFound):
			return nil, errors.New("fly is not installed; install it from https://fly.io/docs/flyctl/install/")
		case errors.As(err, &fe) && appNotFound.MatchString(fe.Stderr):
			return nil, fmt.Errorf("your Fly login sees no app %s. Check the prefix %s, and the account with fly auth whoami", app, d.Prefix)
		}
		loginErr := fly.WhoAmI(ctx)
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case loginErr != nil:
			return nil, fmt.Errorf("fly is not logged in, or cannot reach Fly; try fly auth login: %w", loginErr)
		}
		return nil, fmt.Errorf("no connection to %s: %w. See its state with fly status -a %s", app, err, app)
	}
	if err := d.Check(ctx, p.URL); err != nil {
		p.Stop()
		return nil, err
	}
	return p, nil
}

// Check asks the operator API at base one small question with the saved
// token. Without it, each command would report a wrong token or a silent
// detector in its own words.
func (d Deployment) Check(ctx context.Context, base string) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(base, "/")+"/v1/watches", nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+d.Token)
	// A redirect could carry the token to another host.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if errors.Is(err, context.Canceled) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%s does not answer at %s: %w. See its state with fly status -a %s, and its logs with fly logs -a %s",
			d.Detector(), base, errors.Unwrap(err), d.Detector(), d.Detector())
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, maxFlyOutput))
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%s refused the operator token in %s (HTTP 401). If setup ran on another computer since, copy the file from there. "+
			"Otherwise delete the file and run nightwatch setup in the checkout that set it up, which makes a new token", d.Detector(), d.TokenPath)
	}
	return nil
}

// PortFree reports whether a browser that opens localhost:port can reach
// only a program that starts to listen there now. The browser may try ::1
// first. macOS lets a program take 127.0.0.1 while another one holds the
// port on every interface, so a free port also refuses a connection.
func PortFree(port int) bool {
	for _, host := range []string{"127.0.0.1", "::1"} {
		addr := net.JoinHostPort(host, strconv.Itoa(port))
		l, err := net.Listen("tcp", addr)
		if errors.Is(err, syscall.EADDRINUSE) {
			return false
		}
		if err != nil {
			continue
		}
		l.Close()
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			conn.Close()
			return false
		}
	}
	return true
}
