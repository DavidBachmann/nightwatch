package setup

import (
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strings"
)

// Defaults of the questions and flags.
const (
	DefaultPrefix = "nightwatch"
	// DefaultFrom is Resend's shared test sender. It delivers only to the
	// address of the operator's own Resend account.
	DefaultFrom = "Nightwatch <onboarding@resend.dev>"
	// DefaultTokenActions is the only action the detector's Sprites token needs
	// when a request alone wakes a cold Sprite.
	DefaultTokenActions = "proxy"
)

// The labels that connector access policies name. They match the doctor's.
// With containment on, the investigator and the responder share the Fly
// private network connection, whose policy names LabelNetwork.
const (
	LabelInvestigator = "nightwatch-investigator"
	LabelNotifier     = "nightwatch-notifier"
	LabelResponder    = "nightwatch-responder"
	LabelNetwork      = "nightwatch-network"
)

const (
	region = "iad"
	// caseLinkBase is the operator view behind fly proxy 18081:8081, so a
	// case link carries no credential and opens only for someone who can
	// reach the detector app. The local port is not 8081, because React
	// Native's Metro dev server uses 8081 by default.
	caseLinkBase = "http://localhost:18081/cases"
	operatorPort = 8081
	servicePort  = 8080
	// adminPort is the demo app's admin port, which only the Fly private
	// network reaches.
	adminPort     = 8081
	spriteHome    = "/home/sprite/nightwatch"
	detectorBin   = "/usr/local/bin/nightwatch"
	volumeSizeGB  = 1
	tokenTTL      = 365 * 24 * 60 * 60
	maxPrefixSize = 40
)

var (
	namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	orgPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
)

// Options holds the flags of one setup run. Empty strings mean "not given":
// setup then asks, or uses the answer of the last run, or a default.
type Options struct {
	// Repo is the root of the Nightwatch checkout. Setup renders configs
	// into its deploy/generated directory and deploys from it.
	Repo string

	Org                string
	Prefix             string
	Email              string
	From               string
	InvestigatorSprite string
	NotifierSprite     string
	ExpertModel        string
	GuardModel         string
	// Demo is nil when the flag was not given.
	Demo *bool
	// JobReceipts connects the evidence service to a scheduler that signs
	// job receipts: in the demo, its sync job. It is nil when the flag was
	// not given; then setup keeps the choice of the last run, or follows
	// Demo, because without the demo nothing signs a receipt.
	JobReceipts *bool
	// Containment turns on assisted containment for the demo app. Nil
	// when the flag was not given.
	Containment     *bool
	ResponderSprite string

	RotateKeys         bool
	RotateSpritesToken bool
	// Reinstall installs the current release on both Sprites again, also
	// when nothing changed.
	Reinstall bool
	// TokenActions are the actions of the detector's Sprites token: proxy, and
	// start if a request alone does not wake a cold Sprite. Empty means the
	// flag was not given, and a new token gets DefaultTokenActions.
	TokenActions []string

	// Yes runs without questions. Every answer then comes from a flag, the
	// last run or a default.
	Yes bool
	// TestEmail asks for the test email. With Yes, it is the only way to
	// send one.
	TestEmail bool

	// Feed is an app that this run connects too, or nil. Its command says
	// what comes next, so setup then offers no test email and no next steps.
	Feed *Feed

	// SourceVersion goes into the image and the Sprite binary, for
	// nightwatch version.
	SourceVersion string
}

// ParseTokenActions accepts a comma-separated list of proxy and start.
func ParseTokenActions(s string) ([]string, error) {
	var actions []string
	for a := range strings.SplitSeq(s, ",") {
		a = strings.TrimSpace(a)
		switch a {
		case "proxy", "start":
		default:
			return nil, fmt.Errorf("token action %q is not allowed: use proxy, or proxy,start", a)
		}
		if !slices.Contains(actions, a) {
			actions = append(actions, a)
		}
	}
	if !slices.Contains(actions, "proxy") {
		return nil, errors.New("the token actions must include proxy, which the Sprite URLs need")
	}
	slices.Sort(actions)
	return actions, nil
}

// validate checks the syntax of the flags that the operator gave, before
// setup calls anything.
func (o Options) validate() error {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if o.Org != "" && !orgPattern.MatchString(o.Org) {
		add("-org %q is not a Fly organization slug", o.Org)
	}
	if o.Prefix != "" {
		if err := checkPrefix(o.Prefix); err != nil {
			add("-prefix: %v", err)
		}
	}
	if o.Email != "" {
		if err := checkEmail(o.Email); err != nil {
			add("-email: %v", err)
		}
	}
	if o.From != "" {
		if err := checkFrom(o.From); err != nil {
			add("-from: %v", err)
		}
	}
	for flag, name := range map[string]string{"-investigator-sprite": o.InvestigatorSprite, "-notifier-sprite": o.NotifierSprite,
		"-responder-sprite": o.ResponderSprite} {
		if name != "" {
			if err := checkSpriteName(name); err != nil {
				add("%s: %v", flag, err)
			}
		}
	}
	if o.InvestigatorSprite != "" && o.InvestigatorSprite == o.NotifierSprite {
		add("-investigator-sprite and -notifier-sprite must name two different Sprites")
	}
	for flag, id := range map[string]string{"-expert-model": o.ExpertModel, "-guard-model": o.GuardModel} {
		if id != "" && !modelIDPattern.MatchString(id) {
			add("%s %q is not an OpenRouter model ID such as deepseek/deepseek-v4.1-flash-1214", flag, id)
		}
	}
	if len(problems) == 0 {
		return nil
	}
	slices.Sort(problems)
	return fmt.Errorf("setup: %s", strings.Join(problems, "; "))
}

func checkPrefix(p string) error {
	if len(p) > maxPrefixSize || !namePattern.MatchString(p) || strings.Contains(p, "--") {
		return fmt.Errorf("%q must be at most %d lower-case letters, digits and single dashes, and start and end with a letter or digit", p, maxPrefixSize)
	}
	return nil
}

// checkSpriteName refuses "--", because a Sprite's service URL uses "--" to
// separate the service, the Sprite and the cluster.
func checkSpriteName(n string) error {
	if len(n) > 63 || !namePattern.MatchString(n) || strings.Contains(n, "--") {
		return fmt.Errorf("%q must be at most 63 lower-case letters, digits and single dashes", n)
	}
	return nil
}

func checkEmail(s string) error {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return fmt.Errorf("%q must be one bare email address such as you@example.com", s)
	}
	return nil
}

func checkFrom(s string) error {
	if _, err := mail.ParseAddress(s); err != nil {
		return fmt.Errorf("%q must be an address such as Nightwatch <alerts@your-domain.com>", s)
	}
	return nil
}

var modelIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

// names derives every name from the app prefix and the Sprite names. The
// responder exists only with containment.
type names struct {
	prefix       string
	investigator string
	notifier     string
	responder    string
	containment  bool
}

func (n names) app(role string) string { return n.prefix + "-" + role }
func (n names) detector() string       { return n.app("detector") }
func (n names) evidence() string       { return n.app("evidence") }

// evidenceHost is the evidence app's Flycast name. The Fly proxy stops the
// evidence Machine when it is idle, and only a request through Flycast
// starts it again.
func (n names) evidenceHost() string { return n.evidence() + ".flycast" }

// directEvidenceHost is the host that installations from before the Flycast
// address use. Setup moves its own connection away from it.
func (n names) directEvidenceHost() string { return n.evidence() + ".internal" }
func (n names) evidenceURL() string {
	return fmt.Sprintf("http://%s:%d", n.evidenceHost(), servicePort)
}
func (n names) detectorURL() string {
	return fmt.Sprintf("http://%s.internal:%d", n.detector(), servicePort)
}

// demoURL is the demo app's Flycast address. The app has no public address,
// so only the traffic generators on the private network reach it. Unlike a
// direct .internal connection, Flycast keeps the Fly proxy in the path: it
// adds its request headers, applies the concurrency limits and starts a
// stopped Machine.
func (n names) demoURL() string  { return "http://" + n.app("demo") + ".flycast" }
func (n names) demoHost() string { return n.app("demo") + ".internal" }
func (n names) adminURL() string {
	return fmt.Sprintf("http://%s:%d", n.demoHost(), adminPort)
}

// appRoles lists the Fly apps in creation order. The demo apps come only
// with the demo.
func appRoles(demo bool) []string {
	if demo {
		return []string{"detector", "evidence", "demo", "demo-sync", "demo-crawl"}
	}
	return []string{"detector", "evidence"}
}

// deployRoles are the apps with a long-running Machine, in deploy order. The
// crawl app only runs short-lived Machines from the demo app's image. The
// evidence service comes first, and setup deploys it before it installs the
// Sprites: it refuses unknown fields, so an old evidence service would
// refuse the fields that a new detector or investigator sends, while a new
// evidence service accepts old ones.
func deployRoles(demo bool) []string {
	if demo {
		return []string{"evidence", "detector", "demo", "demo-sync"}
	}
	return []string{"evidence", "detector"}
}

// alwaysOn counts the Machines that never stop. The evidence Machine stops
// when it is idle, but the demo app sends it records all the time.
func alwaysOn(demo bool) int {
	if demo {
		return len(deployRoles(true))
	}
	return 1
}

// spriteRole is one Nightwatch Sprite.
type spriteRole struct {
	role  string
	name  string
	label string
}

func (n names) sprites() []spriteRole {
	out := []spriteRole{
		{"investigator", n.investigator, LabelInvestigator},
		{"notifier", n.notifier, LabelNotifier},
	}
	if n.containment {
		out = append(out, spriteRole{"responder", n.responder, LabelResponder})
	}
	return out
}

// labels are every label that a Sprite carries. With containment, the
// investigator and the responder carry the network label too, which the
// shared Fly private network connection names.
func (n names) labels(sp spriteRole) []string {
	if n.containment && (sp.role == "investigator" || sp.role == "responder") {
		return []string{sp.label, LabelNetwork}
	}
	return []string{sp.label}
}
