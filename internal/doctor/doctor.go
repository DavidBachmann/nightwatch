package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"unicode"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/responder"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// Status is the outcome of one check.
type Status string

// The outcomes. Only Fail makes a report fail.
const (
	Pass Status = "PASS"
	Warn Status = "WARN"
	Fail Status = "FAIL"
)

// Check is the result of one check. NextStep is set for Warn and Fail.
type Check struct {
	Name     string `json:"name"`
	Status   Status `json:"status"`
	Detail   string `json:"detail"`
	NextStep string `json:"next_step,omitempty"`
}

// Role names the host that a doctor run checks.
type Role string

// The roles.
const (
	RoleInvestigator Role = "investigator"
	RoleNotifier     Role = "notifier"
	RoleResponder    Role = "responder"
	RoleDetector     Role = "detector"
	RoleOrg          Role = "org"
)

// ParseRole accepts the name of a role.
func ParseRole(s string) (Role, error) {
	switch r := Role(s); r {
	case RoleInvestigator, RoleNotifier, RoleResponder, RoleDetector, RoleOrg:
		return r, nil
	default:
		return "", fmt.Errorf("unknown role %q, want investigator, notifier, responder, detector or org", s)
	}
}

// The labels that connector access policies name. With containment on,
// the investigator and the responder share the Fly private network
// connection, whose policy names LabelNetwork, which both carry.
const (
	LabelInvestigator = "nightwatch-investigator"
	LabelNotifier     = "nightwatch-notifier"
	LabelResponder    = "nightwatch-responder"
	LabelNetwork      = "nightwatch-network"
)

// Defaults for Options. They follow the default app prefix, nightwatch, as
// nightwatch setup names the Sprites <prefix>-investigator and
// <prefix>-notifier.
const (
	DefaultNotifierSprite     = "nightwatch-notifier"
	DefaultInvestigatorSprite = "nightwatch-investigator"
	DefaultEvidenceAddr       = "nightwatch-evidence.flycast:8080"
)

// The Sprites API and the version header it needs on every route the
// doctor calls.
const (
	spritesAPI        = "https://api.sprites.dev/v1"
	spritesAPIVersion = "2026-12-01"
)

var spriteNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// DefaultConfigPath returns where the role's config file lives on its host:
// the release that nightwatch setup installs on a Sprite, or the
// image's config directory on the detector. The org role reads the rendered
// notifier config in the repo, to learn which delivery connectors it uses.
func DefaultConfigPath(r Role) string {
	switch r {
	case RoleInvestigator, RoleNotifier, RoleResponder:
		return "/home/sprite/nightwatch/current/" + string(r) + ".json"
	case RoleDetector:
		return "/etc/nightwatch/detector.json"
	case RoleOrg:
		return "deploy/generated/notifier.json"
	default:
		return ""
	}
}

// Options selects the role and the names the checks need.
type Options struct {
	Role Role
	// ConfigPath is the role's config file. Empty means DefaultConfigPath.
	ConfigPath string
	// NotifierSprite and InvestigatorSprite name the Sprites for the
	// detector role's exec checks and the org role's name prefix checks.
	NotifierSprite     string
	InvestigatorSprite string
	// EvidenceAddr is the host:port that must not answer inside the
	// notifier Sprite. The org role expects its host in the investigator's
	// egress policy.
	EvidenceAddr string
	// AfterSleep says that the Sprites had no traffic long enough to sleep
	// before this run, so the detector role's wake checks meet cold Sprites.
	AfterSleep bool
	// ResponderSprite names the responder Sprite when containment is on.
	// Empty checks a deployment without one.
	ResponderSprite string
	// AdminAddr is the host:port of an application's admin port. The
	// investigator must not get it to act, and the notifier must not reach
	// it. The org role expects its host in the responder's egress policy.
	AdminAddr string
	// EvidenceApp names the evidence service's Fly app, whose IP addresses
	// the org role checks. Empty skips the check.
	EvidenceApp string
	// DemoApp names the demo's Fly app, whose IP addresses the org role
	// checks. Empty checks a deployment without the demo.
	DemoApp string
}

func (o Options) withDefaults() Options {
	if o.ConfigPath == "" {
		o.ConfigPath = DefaultConfigPath(o.Role)
	}
	if o.NotifierSprite == "" {
		o.NotifierSprite = DefaultNotifierSprite
	}
	if o.InvestigatorSprite == "" {
		o.InvestigatorSprite = DefaultInvestigatorSprite
	}
	if o.EvidenceAddr == "" {
		o.EvidenceAddr = DefaultEvidenceAddr
	}
	return o
}

// HTTPClient sends one request. It must not follow redirects, because a
// redirect to a sign-in page means the Sprites token was refused.
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// Dialer opens network connections.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// HostResolver looks up the addresses of a host name.
type HostResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// IPAddress is one IP address of a Fly app. Type is the type that fly ips
// list prints, such as shared_v4, v6 or private_v6.
type IPAddress struct {
	Address string
	Type    string
}

// IPLister lists the IP addresses of a Fly app.
type IPLister interface {
	IPs(ctx context.Context, app string) ([]IPAddress, error)
}

// Deps holds everything the checks use to reach the outside world.
type Deps struct {
	Connectors connector.Resolver
	HTTP       HTTPClient
	Dialer     Dialer
	DNS        HostResolver
	Getenv     func(string) string
	Clock      wakesig.Clock
	// IPs runs the fly CLI, so only the org role on the operator's
	// computer uses it.
	IPs IPLister
}

// SystemDeps returns the real dependencies. HTTP requests skip any proxy
// from the environment, because gateway and private network requests must
// never pass through one, and follow no redirects. IPs stays nil: the
// caller sets it, because the fly runner lives in package setup, which
// imports this package.
func SystemDeps() Deps {
	return Deps{
		Connectors: connector.SpriteEnv{},
		HTTP: &http.Client{
			Transport: connector.WithoutProxy(nil),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Dialer: &net.Dialer{},
		DNS:    net.DefaultResolver,
		Getenv: os.Getenv,
		Clock:  clock.System{},
	}
}

// Report holds the checks of one role in the order they ran.
type Report struct {
	Role   Role    `json:"role"`
	Checks []Check `json:"checks"`
}

// Count returns how many checks ended with status s.
func (r Report) Count(s Status) int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == s {
			n++
		}
	}
	return n
}

// Failed reports whether any check failed.
func (r Report) Failed() bool { return r.Count(Fail) > 0 }

// WriteText writes one line per check, a "next:" line under each warning or
// failure, and a summary line. It drops control characters, because details
// can quote text from the platform.
func (r Report) WriteText(w io.Writer) error {
	var b strings.Builder
	if r.Role == RolePublicSprite {
		b.WriteString("nightwatch demo check-sprite\n")
	} else {
		fmt.Fprintf(&b, "nightwatch doctor -role %s\n", r.Role)
	}
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "%-4s  %s: %s\n", c.Status, printable(c.Name), printable(c.Detail))
		if c.NextStep != "" {
			fmt.Fprintf(&b, "      next: %s\n", printable(c.NextStep))
		}
	}
	fmt.Fprintf(&b, "%d passed, %d warned, %d failed\n", r.Count(Pass), r.Count(Warn), r.Count(Fail))
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteJSON writes the report as one JSON object with an ok field.
func (r Report) WriteJSON(w io.Writer) error {
	checks := r.Checks
	if checks == nil {
		checks = []Check{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Role   Role    `json:"role"`
		OK     bool    `json:"ok"`
		Checks []Check `json:"checks"`
	}{r.Role, !r.Failed(), checks})
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// Run runs every check of opts.Role and returns the report. It never
// returns early on a failed check unless later checks depend on it.
func Run(ctx context.Context, opts Options, deps Deps) Report {
	opts = opts.withDefaults()
	r := &run{ctx: ctx, opts: opts, deps: deps}
	switch opts.Role {
	case RoleInvestigator:
		cfg, err := investigator.LoadConfig(opts.ConfigPath)
		if err != nil {
			r.configFailed(err)
			break
		}
		r.investigator(cfg)
	case RoleNotifier:
		cfg, err := notifier.LoadConfig(opts.ConfigPath)
		if err != nil {
			r.configFailed(err)
			break
		}
		r.notifier(cfg)
	case RoleResponder:
		cfg, err := responder.LoadConfig(opts.ConfigPath)
		if err != nil {
			r.configFailed(err)
			break
		}
		r.responder(cfg)
	case RoleDetector:
		cfg, err := loadDetectorConfig(opts.ConfigPath)
		if err != nil {
			r.configFailed(err)
			break
		}
		r.detector(cfg)
	case RoleOrg:
		if cfg, err := notifier.LoadConfig(opts.ConfigPath); err != nil {
			r.configFailed(err)
		} else {
			r.org(cfg)
		}
		r.evidenceAddresses()
		r.demoAddresses()
	default:
		r.fail("role", fmt.Sprintf("unknown role %q", opts.Role), "pass -role investigator, notifier, responder, detector or org")
	}
	return Report{Role: opts.Role, Checks: r.checks}
}

// run collects the checks of one doctor run.
type run struct {
	ctx    context.Context
	opts   Options
	deps   Deps
	checks []Check
}

func (r *run) pass(name, detail string) {
	r.checks = append(r.checks, Check{Name: name, Status: Pass, Detail: detail})
}

func (r *run) warn(name, detail, next string) {
	r.checks = append(r.checks, Check{Name: name, Status: Warn, Detail: detail, NextStep: next})
}

func (r *run) fail(name, detail, next string) {
	r.checks = append(r.checks, Check{Name: name, Status: Fail, Detail: detail, NextStep: next})
}

func (r *run) configFailed(err error) {
	r.fail("config", err.Error(), fmt.Sprintf("fix %s, or pass -config with the right path", r.opts.ConfigPath))
}
