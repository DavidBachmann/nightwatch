package setup

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// minFlyVersion is the first fly release with the fly sprites commands
// that setup uses.
var minFlyVersion = [3]int{0, 5, 42}

// ErrDeclined means the operator said no to the plan.
var ErrDeclined = errors.New("setup: you declined the plan, so nothing changed")

// Deps holds everything setup uses to reach the outside world.
type Deps struct {
	Fly      Fly
	Prompter Prompter
	Builder  Builder
	// HTTP calls the Sprites API, OpenRouter's model list, the doctor's org
	// checks and the test page route. It must not follow redirects.
	HTTP   *http.Client
	Getenv func(string) string
	// Sleep waits for d, or until ctx ends.
	Sleep func(ctx context.Context, d time.Duration) error
	Now   func() time.Time
	// NewSprites returns the Sprites API client. Nil means SpritesClient.
	NewSprites func(token string) Sprites
}

// Builder builds the nightwatch binary for the Sprites.
type Builder interface {
	BuildLinux(ctx context.Context, repo, out, version string) error
}

// GoBuilder builds with the local Go toolchain.
type GoBuilder struct{}

func (GoBuilder) BuildLinux(ctx context.Context, repo, out, version string) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-ldflags", "-X main.version="+version, "-o", out, "./cmd/nightwatch")
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build for linux/amd64: %v: %s", err, lastLines(string(output), 5))
	}
	return nil
}

// SleepContext waits for d, or until ctx ends.
func SleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// run is one setup run. The checks fill the facts, and the applies use
// and update them.
type run struct {
	opts  Options
	deps  Deps
	out   io.Writer
	p     Prompter
	state *State

	n           names
	routes      notifierRoutes
	org         string
	orgs        []string
	demo        bool
	jobReceipts bool
	containment bool
	email       string
	from        string
	expertModel string
	guardModel  string
	provider    string
	actions     []string
	tokenPath   string
	sprites     Sprites
	spritesKey  string
	// flyToken is the token of the connection step, for the step that ends
	// a change of the connection.
	flyToken string
	prices   model.PriceTable

	apps        map[string]bool
	secretNames map[string][]string
	spriteInfo  map[string]Sprite
	conns       ConnectionList
	fresh       secretSet
	passwords   []demoPassword
	secrets     secretsPlan
	wake        wakeKey
	rendered    map[string][]byte
	source      string

	image  string
	binary string
	tmp    string
	steps  []*step
}

// Run runs setup from the preflight to the next steps.
func Run(ctx context.Context, opts Options, deps Deps, out io.Writer) error {
	if err := opts.validate(); err != nil {
		return err
	}
	if err := checkRepo(opts.Repo); err != nil {
		return err
	}
	state, err := loadState(opts.Repo)
	if err != nil {
		return err
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Sleep == nil {
		deps.Sleep = SleepContext
	}
	r := &run{opts: opts, deps: deps, out: out, p: deps.Prompter, state: state,
		apps: map[string]bool{}, secretNames: map[string][]string{}, spriteInfo: map[string]Sprite{}}
	defer r.cleanup()
	if err := r.run(ctx); err != nil {
		if state.DetectorBehind {
			r.say("\nUntil setup finishes, pages still go out, but investigations can fail, so run nightwatch setup again.")
		}
		return err
	}
	return nil
}

func (r *run) run(ctx context.Context) error {
	if err := r.preflight(ctx); err != nil {
		return err
	}
	if err := r.answer(ctx); err != nil {
		return err
	}
	if err := r.connectSprites(ctx); err != nil {
		return err
	}
	if err := r.loadModels(ctx); err != nil {
		return err
	}
	var err error
	if r.source, err = sourceDigest(r.opts.Repo); err != nil {
		return err
	}
	r.steps = r.buildSteps()
	todo, err := r.plan(ctx)
	if err != nil {
		return err
	}
	if todo {
		ok, err := r.p.Confirm(ctx, "Apply this plan?", true)
		if err != nil {
			return err
		}
		if !ok {
			return ErrDeclined
		}
		if err := r.apply(ctx); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(r.out, "\nEverything exists. Nothing to change.")
	}
	if r.opts.Feed != nil {
		return r.feedDone()
	}
	if err := r.testEmail(ctx); err != nil {
		return err
	}
	r.nextSteps()
	return nil
}

func (r *run) cleanup() {
	if r.fresh.blocks != nil {
		r.fresh.wipe()
	}
	if r.tmp != "" {
		os.RemoveAll(r.tmp)
	}
}

// checkRepo makes sure setup runs from a Nightwatch checkout, because it
// renders the configs there and deploys from there.
func checkRepo(repo string) error {
	for _, f := range []string{"go.mod", "Dockerfile", "deploy/detector.example.json", "deploy/fly/detector.toml"} {
		if _, err := os.Stat(filepath.Join(repo, f)); err != nil {
			return fmt.Errorf("setup: %s has no %s; run nightwatch setup from a Nightwatch checkout", repo, f)
		}
	}
	return nil
}

func (r *run) say(format string, args ...any) { fmt.Fprintf(r.out, format+"\n", args...) }

func (r *run) preflight(ctx context.Context) error {
	r.say("Checking the fly CLI")
	v, err := r.deps.Fly.Version(ctx)
	if errors.Is(err, exec.ErrNotFound) {
		return errors.New("setup: fly is not installed; install it from https://fly.io/docs/flyctl/install/")
	}
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	if older(v, minFlyVersion) {
		return fmt.Errorf("setup: fly %s has no fly sprites commands; run fly version upgrade to get %d.%d.%d or later",
			v, minFlyVersion[0], minFlyVersion[1], minFlyVersion[2])
	}
	if err := r.deps.Fly.WhoAmI(ctx); err != nil {
		return errors.New("setup: fly is not logged in; run fly auth login")
	}
	if r.orgs, err = r.deps.Fly.Orgs(ctx); err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	r.say("fly %s is installed and logged in", v)
	return nil
}

func older(v string, want [3]int) bool {
	var got [3]int
	for i, part := range strings.SplitN(v, ".", 3) {
		got[i], _ = strconv.Atoi(part)
	}
	return slices.Compare(got[:], want[:]) < 0
}

// answer fills every answer from a flag, a question, the last run or a
// default, in that order. A run with -yes asks nothing, and fails with the
// list of flags it still needs.
func (r *run) answer(ctx context.Context) error {
	o, s := r.opts, r.state
	var missing []string
	var err error
	if r.routes, err = readRoutes(o.Repo); err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	if r.routes.resend == "" && (o.Email != "" || o.From != "") {
		return errors.New("setup: -email and -from need a resend section in deploy/notifier.json")
	}

	r.org = o.Org
	if r.org != "" && len(r.orgs) > 0 && !slices.Contains(r.orgs, r.org) {
		return fmt.Errorf("setup: you are not a member of the Fly organization %s; fly orgs list shows %s", r.org, strings.Join(r.orgs, ", "))
	}
	if r.org == "" {
		def := ""
		switch {
		case slices.Contains(r.orgs, s.Org):
			def = s.Org
		case len(r.orgs) == 1:
			def = r.orgs[0]
		case slices.Contains(r.orgs, "personal"):
			def = "personal"
		}
		r.org = def
		if r.p.Interactive() && len(r.orgs) > 1 {
			var err error
			r.org, err = r.askValid(ctx, "Fly organization ("+strings.Join(r.orgs, ", ")+")", def, func(a string) error {
				if !slices.Contains(r.orgs, a) {
					return fmt.Errorf("%q is not one of your organizations", a)
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		if r.org == "" {
			missing = append(missing, "-org")
		}
	}

	prefix, prefixSet := o.Prefix, o.Prefix != ""
	if !prefixSet {
		if env := r.deps.Getenv("NIGHTWATCH_APP_PREFIX"); env != "" {
			prefix, prefixSet = env, true
		}
	}
	if prefix == "" {
		prefix = cmp.Or(s.Prefix, DefaultPrefix)
	}
	if !prefixSet && r.p.Interactive() {
		r.say("\nEvery Fly app name starts with the app prefix, for example %s-detector.", prefix)
		var err error
		if prefix, err = r.askValid(ctx, "App prefix", prefix, checkPrefix); err != nil {
			return err
		}
	}
	if err := checkPrefix(prefix); err != nil {
		return fmt.Errorf("setup: app prefix: %w", err)
	}
	// deploy/generated holds one deployment: its Sprite names, wake key and
	// connection. Another prefix would mix two deployments.
	if s.Prefix != "" && prefix != s.Prefix {
		return fmt.Errorf("setup: this checkout set up the prefix %q, not %q; use another checkout or delete deploy/generated", s.Prefix, prefix)
	}

	// A fresh installation watches the operator's own application, so the
	// demo, which serves and generates the traffic to catch, is opt-in. An
	// installation keeps the choice of its last run.
	r.demo = false
	switch {
	case o.Demo != nil:
		r.demo = *o.Demo
	case s.Demo != nil:
		r.demo = *s.Demo
	}
	if o.Demo == nil && r.p.Interactive() {
		var err error
		q := fmt.Sprintf("Deploy the demo app to try Nightwatch? It adds %d Machines and keeps the evidence Machine on, about %s a month.",
			len(deployRoles(true))-len(deployRoles(false)), dollars(demoMonth()))
		if r.demo, err = r.p.Confirm(ctx, q, r.demo); err != nil {
			return err
		}
	}
	// Job receipts need a scheduler that signs them. Without the demo,
	// nothing signs one, so the evidence service gets no scheduler unless
	// the operator asks for it.
	r.jobReceipts = r.demo
	switch {
	case o.JobReceipts != nil:
		r.jobReceipts = *o.JobReceipts
	case s.JobReceipts != nil:
		r.jobReceipts = *s.JobReceipts
	}

	// Containment is opt-in too, and only the demo app has an admin port
	// for it. An installation keeps the choice of its last run.
	switch {
	case o.Containment != nil:
		r.containment = *o.Containment
	case s.Containment != nil:
		r.containment = *s.Containment
	}
	if r.containment && !r.demo {
		if o.Containment != nil {
			return errors.New("setup: -containment needs the demo app, whose admin port is the only one Nightwatch can act on; add -demo")
		}
		r.containment = false
	}
	if o.Containment == nil && r.demo && r.p.Interactive() {
		r.say("\nAssisted containment lets a person approve, from a case, the revoke of the demo key that the case names.")
		r.say("A third Sprite, the responder, carries it out, and the detector checks the effect. No model takes part.")
		var err error
		if r.containment, err = r.p.Confirm(ctx, "Turn on assisted containment for the demo app?", r.containment); err != nil {
			return err
		}
	}

	if r.routes.resend != "" {
		email, err := r.answerEmail(ctx)
		if err != nil {
			return err
		}
		if !email {
			missing = append(missing, "-email")
		}
	} else {
		r.say("\nThe notifier config has no resend section, so Nightwatch sends no case files.")
	}

	provider, expert, guard, err := investigatorProvider(r.opts.Repo)
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	r.provider = provider
	r.expertModel = cmp.Or(o.ExpertModel, s.ExpertModel, expert)
	earlier := investigator.ModelConfig{ExpertModel: s.ExpertModel, GuardModel: s.GuardModel}
	if s.ExpertModel == "" && s.GuardModel == "" {
		earlier = investigator.ModelConfig{ExpertModel: expert, GuardModel: guard}
	}
	r.guardModel = investigator.TriageModel(o.GuardModel, r.expertModel, earlier)
	r.actions = o.TokenActions
	if len(r.actions) == 0 {
		r.actions = []string{DefaultTokenActions}
	}
	r.n = names{
		prefix:       prefix,
		investigator: cmp.Or(o.InvestigatorSprite, s.InvestigatorSprite, prefix+"-investigator"),
		notifier:     cmp.Or(o.NotifierSprite, s.NotifierSprite, prefix+"-notifier"),
		responder:    cmp.Or(o.ResponderSprite, s.ResponderSprite, prefix+"-responder"),
		containment:  r.containment,
	}
	for _, sp := range r.n.sprites() {
		if err := checkSpriteName(sp.name); err != nil {
			return fmt.Errorf("setup: Sprite name: %w", err)
		}
	}
	if r.n.investigator == r.n.notifier {
		return errors.New("setup: the investigator and the notifier need two different Sprites")
	}
	if r.containment && (r.n.responder == r.n.investigator || r.n.responder == r.n.notifier) {
		return errors.New("setup: the responder needs a Sprite of its own")
	}
	if r.tokenPath, err = OperatorTokenPath(r.deps.Getenv, prefix); err != nil {
		return fmt.Errorf("setup: %w", err)
	}

	r.spritesKey = r.deps.Getenv("SPRITES_TOKEN")
	if r.spritesKey == "" {
		if r.p.Interactive() && len(missing) == 0 {
			r.say("\nSetup needs a Sprites organization token from the Sprites dashboard. It never stores or prints it.")
			if r.spritesKey, err = r.p.Secret(ctx, "Sprites token"); err != nil {
				return err
			}
		}
		if r.spritesKey == "" {
			missing = append(missing, "SPRITES_TOKEN in the environment")
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("setup: a run without questions needs %s", strings.Join(missing, ", "))
	}
	return nil
}

// answerEmail fills the recipient and the sender of the resend section. It
// returns false when a run without questions lacks the recipient.
func (r *run) answerEmail(ctx context.Context) (bool, error) {
	o, s := r.opts, r.state
	r.email = cmp.Or(o.Email, s.Email)
	if o.Email == "" && r.p.Interactive() {
		if r.routes.primary == notifier.ProviderResend || r.routes.primary == "" {
			r.say("\nNightwatch sends each page by email through your Resend connector. Without a verified")
		} else {
			r.say("\nNightwatch sends each case file by email through your Resend connector. Without a verified")
		}
		r.say("domain, the sender is onboarding@resend.dev, which delivers only to the address of")
		r.say("your own Resend account.")
		var err error
		if r.email, err = r.askValid(ctx, "Alert email address", r.email, checkEmail); err != nil {
			return false, err
		}
	}
	r.from = cmp.Or(o.From, s.From, DefaultFrom)
	if o.From == "" && r.p.Interactive() {
		var err error
		if r.from, err = r.askValid(ctx, "Sender address", r.from, checkFrom); err != nil {
			return false, err
		}
	}
	if r.from != DefaultFrom {
		r.say("The sender %s must be on a domain that you own and may send from.", r.from)
		r.say("Your Resend key may be able to send from other domains; setup never picks a sender for you.")
	}
	return r.email != "", nil
}

// askValid asks until the answer passes check.
func (r *run) askValid(ctx context.Context, question, def string, check func(string) error) (string, error) {
	for {
		a, err := r.p.Ask(ctx, question, def)
		if err != nil {
			return "", err
		}
		if err := check(a); err != nil {
			if !r.p.Interactive() {
				return "", fmt.Errorf("setup: %s: %w", question, err)
			}
			r.say("%v", err)
			continue
		}
		return a, nil
	}
}

func (r *run) connectSprites(ctx context.Context) error {
	if r.deps.NewSprites != nil {
		r.sprites = r.deps.NewSprites(r.spritesKey)
	} else {
		r.sprites = &SpritesClient{HTTP: r.deps.HTTP, Token: r.spritesKey}
	}
	conns, err := r.sprites.Connections(ctx)
	var apiErr *APIError
	if errors.As(err, &apiErr) && (apiErr.Status == http.StatusUnauthorized || apiErr.Status == http.StatusForbidden) {
		return fmt.Errorf("setup: the Sprites API refused the token (%v); use an organization token from the Sprites dashboard", err)
	}
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	r.conns = conns
	r.say("The Sprites API accepts the token")
	return nil
}

func (r *run) loadModels(ctx context.Context) error {
	if r.provider != "openrouter" {
		r.say("Model: %s, through the %s provider; its price comes from the investigator config", r.expertModel, r.provider)
		if r.guardModel != r.expertModel {
			r.say("Triage model: %s", r.guardModel)
		}
		return nil
	}
	prices, err := fetchPrices(ctx, r.deps.HTTP, sortedUnique([]string{r.expertModel, r.guardModel}))
	if err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	r.prices = prices
	show := func(label, id string) {
		p := prices[id]
		r.say("%s: %s, $%s and $%s per million input and output tokens", label, id, money(p.InputPerMTok), money(p.OutputPerMTok))
	}
	show("Model", r.expertModel)
	if r.guardModel != r.expertModel {
		show("Triage model", r.guardModel)
	}
	return nil
}

func money(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// plan runs every check and prints the plan and the expected cost. It
// returns whether anything is left to do, and an error when a check found
// something that setup must not touch.
func (r *run) plan(ctx context.Context) (bool, error) {
	r.say("\nChecking what exists")
	for _, s := range r.steps {
		s.status, s.detail = s.Check(ctx)
	}
	r.say("\nPlan for the app prefix %s in the Fly organization %s:", r.n.prefix, r.org)
	counts := map[Status]int{}
	var stops []*step
	for _, s := range r.steps {
		counts[s.status]++
		r.printStep(s.status, s)
		if s.status == Stop {
			stops = append(stops, s)
		}
	}
	r.say("%s", summary(counts))
	if len(stops) > 0 {
		r.say("\nSetup stops before it changes anything:")
		for _, s := range stops {
			r.say("- %s: %s", s.name, indent(s.detail, "  "))
		}
		return false, fmt.Errorf("setup: %d checks found something that setup must not change; see above", len(stops))
	}
	todo := counts[Exists] != len(r.steps)
	if todo {
		r.printCost()
	}
	return todo, nil
}

func (r *run) printStep(st Status, s *step) {
	line := fmt.Sprintf("%-6s  %s", st, s.name)
	if s.detail != "" && st != Stop {
		line += ": " + indent(s.detail, "          ")
	} else if st == Stop {
		line += ": see below"
	}
	r.say("%s", printable(line, true))
}

func indent(s, prefix string) string { return strings.ReplaceAll(s, "\n", "\n"+prefix) }

func summary(c map[Status]int) string {
	parts := []string{fmt.Sprintf("%d exist", c[Exists])}
	for _, p := range []struct {
		s    Status
		text string
	}{{Create, "to create"}, {Change, "to change"}, {Manual, "for you to add"}, {CheckStatus, "to check"}, {Stop, "stop setup"}} {
		if c[p.s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[p.s], p.text))
		}
	}
	return strings.Join(parts, ", ")
}

// The December 2026 prices, for 30 days in iad.
const (
	machineMonth  = 2.19
	volumeGBMonth = 0.15
	// rootfsMonth is the storage of one stopped Machine: an image of less
	// than 0.07 GB at $0.15 per GB.
	rootfsMonth    = 0.01
	spriteHour     = 0.06
	awakeMinutes   = 180
	expertInTokens = 50_000
	expertOutTok   = 5_000
	guardInTokens  = 5_000
	guardOutTokens = 1_000
	// costTarget is the monthly cost that Nightwatch aims to stay below
	// when it watches one small application.
	costTarget = 3.0
)

func demoMonth() float64 {
	return float64(alwaysOn(true)-alwaysOn(false)) * machineMonth
}

// printCost shows the expected monthly cost and the assumptions behind it,
// so the operator sees them before approving the plan.
func (r *run) printCost() {
	machines := alwaysOn(r.demo)
	m := float64(machines) * machineMonth
	var stopped float64
	if !r.demo {
		stopped = rootfsMonth
	}
	v := 2 * volumeSizeGB * volumeGBMonth
	sp := spriteHour * awakeMinutes / 60
	total := m + stopped + v + sp
	sprites := len(r.n.sprites())
	r.say("\nExpected monthly cost at December 2026 prices, for 30 days:")
	r.say("  %-58s $%.2f", fmt.Sprintf("%s, shared-cpu-1x with 256 MB in %s", plural(machines, "always-on Fly Machine"), region), m)
	if !r.demo {
		r.say("  %-58s $%.2f", "1 evidence Machine that sleeps, for its storage", stopped)
	}
	r.say("  2 volumes of %d GB                                          $%.2f", volumeSizeGB, v)
	r.say("  %d Sprites, about %d awake minutes at $%.2f an hour          $%.2f", sprites, awakeMinutes, spriteHour, sp)
	r.say("  Total before model calls and other usage                   $%.2f", total)
	r.say("  Other usage is Sprite storage, transfer and delivery.")
	// Machines and volumes bill for every day; the Sprite minutes follow
	// the cases, not the length of the month.
	r.say("  A 31-day month costs $%.2f.", (m+stopped+v)*31/30+sp)
	if !r.demo {
		r.say("  The evidence Machine runs while something calls it, at $%.3f an hour. An app that sends it", machineMonth/(30*24))
		r.say("  records every few minutes keeps it on, for up to %s more a month.", dollars(machineMonth))
	}
	if total < costTarget {
		r.say("  Nightwatch aims for less than %s a month for one small application. That leaves %s",
			dollars(costTarget), dollars(costTarget-total))
		r.say("  for model calls and other usage.")
	} else {
		r.say("  Nightwatch aims for less than %s a month for one small application. This plan costs %s more.",
			dollars(costTarget), dollars(total-costTarget))
		if r.demo {
			r.say("  The demo's %d Machines, and the evidence Machine that they keep on, cost %s of it.",
				len(deployRoles(true))-len(deployRoles(false)), dollars(demoMonth()))
		}
	}
	e, ok := r.priceOf(r.expertModel)
	if !ok {
		return
	}
	g, _ := r.priceOf(r.guardModel)
	ec, gc := e.Cost(expertInTokens, expertOutTok), g.Cost(guardInTokens, guardOutTokens)
	r.say("  Model calls: about %s for each investigation (%s input and %s output tokens)",
		dollars(ec), thousands(expertInTokens), thousands(expertOutTok))
	r.say("  and %s for each triage call (%s and %s tokens). A case with one of each costs %s,",
		dollars(gc), thousands(guardInTokens), thousands(guardOutTokens), dollars(ec+gc))
	r.say("  so 100 cases a month add %s and 1,000 add %s. Each retry costs its call again.",
		dollars(100*(ec+gc)), dollars(1000*(ec+gc)))
	r.say("  The investigator config caps the spend of one case. It sets no monthly limit.")
}

// dollars shows cents, or four decimals for an amount below one cent.
func dollars(v float64) string {
	if v >= 0.01 || v == 0 {
		return fmt.Sprintf("$%.2f", v)
	}
	return fmt.Sprintf("$%.4f", v)
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func (r *run) priceOf(id string) (model.Price, bool) {
	if p, ok := r.prices[id]; ok {
		return p, true
	}
	return model.Price{}, false
}

// apply runs the apply of every step that is not done yet, in order.
func (r *run) apply(ctx context.Context) error {
	s := r.state
	s.Org, s.Prefix = r.org, r.n.prefix
	if r.routes.resend != "" {
		s.Email, s.From = r.email, r.from
	}
	demo, containment := r.demo, r.containment
	s.Demo, s.Containment = &demo, &containment
	if r.opts.JobReceipts != nil {
		receipts := *r.opts.JobReceipts
		s.JobReceipts = &receipts
	}
	s.InvestigatorSprite, s.NotifierSprite = r.n.investigator, r.n.notifier
	if r.containment {
		s.ResponderSprite = r.n.responder
	}
	s.ExpertModel, s.GuardModel = r.expertModel, r.guardModel
	s.DoctorPassed, s.TestEmailReceipt = false, ""
	if err := r.saveState(); err != nil {
		return err
	}
	for _, st := range r.steps {
		if st.status == Exists {
			continue
		}
		r.say("\n== %s %s", verb(st.status), st.name)
		if err := st.Apply(ctx); err != nil {
			var stopped *stoppedError
			switch {
			case errors.As(err, &stopped):
				return fmt.Errorf("setup: %w", err)
			case ctx.Err() != nil:
				return fmt.Errorf("setup: stopped during %s; run nightwatch setup again to continue", st.name)
			}
			return fmt.Errorf("setup: %s: %w", st.name, err)
		}
	}
	return nil
}

func verb(s Status) string {
	switch s {
	case Create:
		return "Creating"
	case Change:
		return "Changing"
	case Manual:
		return "Waiting for"
	case CheckStatus:
		return "Running"
	}
	return string(s)
}

// saveState keeps the record of every other app as it is in the file,
// because a second run can have changed it.
func (r *run) saveState() error {
	disk, err := loadState(r.opts.Repo)
	if err != nil {
		return err
	}
	if disk.Feeds != nil {
		if f := r.opts.Feed; f != nil {
			if mine, ok := r.state.Feeds[f.App]; ok {
				disk.Feeds[f.App] = mine
			}
		}
		r.state.Feeds = disk.Feeds
	}
	if err := r.state.save(r.opts.Repo); err != nil {
		return fmt.Errorf("setup: save %s: %w", statePath(r.opts.Repo), err)
	}
	return nil
}

// tempDir returns a private temporary directory that cleanup removes.
func (r *run) tempDir() (string, error) {
	if r.tmp == "" {
		dir, err := os.MkdirTemp("", "nightwatch-setup-")
		if err != nil {
			return "", err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			os.RemoveAll(dir)
			return "", err
		}
		r.tmp = dir
	}
	return r.tmp, nil
}

func (r *run) nextSteps() {
	r.say("\nNext steps")
	if !r.demo && !hasFeed(r.rendered["detector"]) {
		r.say("  Connect your app. Nightwatch watches nothing before that:")
		r.say("    nightwatch connect my-api")
	}
	r.say("  Open the case page:")
	r.say("    nightwatch open")
	r.say("    Then paste the operator token to sign in. It is in %s.", r.tokenPath)
	r.say("  The other nightwatch commands read the token and reach the detector by themselves. Try:")
	r.say("    nightwatch coverage")
	switch {
	case r.demo && r.jobReceipts:
		r.say("  Run the demo, an attack and then an approved backfill:")
		r.say("    NIGHTWATCH_APP_PREFIX=%s scripts/demo-attack.sh", r.n.prefix)
		r.say("    NIGHTWATCH_APP_PREFIX=%s scripts/demo-control.sh", r.n.prefix)
	case r.demo:
		// The approved backfill needs a signed receipt, so it needs job
		// receipts.
		r.say("  Run the demo attack. No job history is connected, so the detector pages at detection:")
		r.say("    NIGHTWATCH_APP_PREFIX=%s scripts/demo-attack.sh", r.n.prefix)
	}
	if _, ok := feedOf(r.rendered["detector"], r.n.app("demo")); r.demo && !ok {
		r.say("  The detector sees the demo's sign-ins only through a paired log feed of %s. Pair the feed as", r.n.app("demo"))
		r.say("  \"Pair a live feed\" in docs/deploy.md explains, with these routes:")
		r.say("    -routes %s", strings.Join(slices.Concat([]string{"/v1/records", "/v1/bookings"}, demoSignInRoutes), ","))
		r.say("  Then run setup again. It gives the feed its sign_in section and binds the demo's session records")
		r.say("  to the feed's environment.")
	}
}
