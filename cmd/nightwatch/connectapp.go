package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/flylogs"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/profile"
	"github.com/DavidBachmann/nightwatch/internal/setup"
)

const connectUsage = `usage: nightwatch connect APP [flags]

Connect a Fly app to the Nightwatch that this checkout set up. The command
reads the app's stored logs, asks you which fields to trust, deploys the
connection, and teaches Nightwatch what is usual. Then it shows what it knows.

Run it again after a failure: it continues where it stopped.

flags:
`

const (
	// connectSample is how many of the newest lines may propose a mapping.
	connectSample = 5000
	// maxRouteQuestions bounds the routes that the operator confirms one by
	// one.
	maxRouteQuestions = 20
	// historyPart is the size of one import. It keeps far inside the
	// detector's time limit of 30 seconds, also over a slow connection.
	historyPart = 10_000
	// firstRequestWait is how long the command waits for a live request.
	firstRequestWait = time.Minute
	detectorPoll     = 5 * time.Second
	// detectorTries bounds the attempts to reach a detector that just started.
	detectorTries = 5
	watchGuide    = "https://" + modulePath + "/blob/main/docs/cookbook.md"
)

type connectFlags struct {
	app, environment, mappingPath, exportPath string
	yes                                       bool
}

// connectDeps reach the outside world.
type connectDeps struct {
	fly *setup.CLI
	// logs is the log API. Empty means Fly's. maxLines bounds a fetch, and 0
	// means the default.
	logs     string
	maxLines int
	setup    setup.Deps
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
}

func runConnect(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("connect", stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, connectUsage)
		fs.PrintDefaults()
	}
	var f connectFlags
	fs.StringVar(&f.environment, "environment", "", `the app's environment (default "production")`)
	fs.StringVar(&f.mappingPath, "mapping", "", "an approved mapping of the app's logs; without it, the command proposes one and asks")
	fs.StringVar(&f.exportPath, "export", "", "read this log export, and not the logs that Fly stores")
	fs.BoolVar(&f.yes, "yes", false, "make the changes without asking; it never approves a log field or a doubtful route")
	app, err := parseOneArg(fs, args, "the name of your Fly app")
	if err != nil {
		return err
	}
	f.app = app
	repo, err := findRepo()
	if err != nil {
		return errors.New("connect: go to the Nightwatch checkout where you ran nightwatch setup, and run the command there; its last step deploys from that checkout")
	}
	ctx, stop := signalContext()
	defer stop()
	s := session{interactive: isTerminal(os.Stdin), in: bufio.NewReader(os.Stdin), out: stdout, stop: ctx.Done()}
	var p setup.Prompter = &setup.Terminal{In: os.Stdin, Out: stdout}
	if !s.interactive {
		p = planOnly{}
	}
	if f.yes {
		p = setup.Auto{}
	}
	d := connectDeps{fly: &setup.CLI{Path: flyPath(), Out: stdout}, setup: setupDeps(p, stdout), now: time.Now, sleep: setup.SleepContext}
	return connectApp(ctx, repo, f, s, d, stdout)
}

// planOnly stops a run without a terminal at setup's plan.
type planOnly struct{ setup.Auto }

var errPlanOnly = errors.New("nothing changed; read the plan, then run the command again with -yes")

func (planOnly) Confirm(context.Context, string, bool) (bool, error) { return false, errPlanOnly }

// connection is one run of nightwatch connect.
type connection struct {
	connectFlags
	s    session
	deps connectDeps
	out  io.Writer
	repo string

	opts     setup.Options
	deployed setup.Deployment
	// config is deploy/detector.json, or what it starts with, and baseline
	// its comparison settings. newConfig says that the file does not exist.
	config    []byte
	newConfig bool
	baseline  config.FeedBaseline
	// old is the feed that the config already pairs with the app. begun says
	// that an earlier run of this command paired it, and state how far it
	// came.
	old   *config.Feed
	begun bool
	state setup.FeedState
	// secrets are the names of the detector's secrets.
	secrets []string

	mapping observe.Mapping
	// mappingData are the bytes of the mapping file.
	mappingData []byte
	known       bool
	// wantRoutes looks for routes that the old feed leaves out, wantHistory
	// loads the earlier days that an earlier run did not get, and noLogs says
	// that the rest of the work needs no logs.
	wantRoutes, wantHistory, noLogs bool

	logs    string
	fetched flylogs.Result
	pairing feedPairing
	// added are the routes that a new entry adds to a feed that keeps what
	// the detector learned.
	added    []string
	history  []detector.HistoryUpload
	requests []observe.Observation
	// missing says which requests the detector did not store, or is empty.
	missing string
	// cutoff is when the live feed took over, as the detector says it.
	cutoff time.Time
}

func connectApp(ctx context.Context, repo string, f connectFlags, s session, deps connectDeps, out io.Writer) error {
	c := &connection{connectFlags: f, s: s, deps: deps, out: out, repo: repo}
	err := c.run(ctx)
	if err != nil && ctx.Err() != nil {
		fmt.Fprintf(out, "\nStopped. Run nightwatch connect %s again to continue.\n", f.app)
		return context.Canceled
	}
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	return nil
}

func (c *connection) say(format string, args ...any) { fmt.Fprintf(c.out, format+"\n", args...) }

func (c *connection) run(ctx context.Context) error {
	if err := c.look(ctx); err != nil {
		return err
	}
	if done, err := c.connected(ctx); done || err != nil {
		return err
	}
	if (c.yes || !c.s.interactive) && c.deps.setup.Getenv("SPRITES_TOKEN") == "" {
		return errors.New("setup cannot ask for the Sprites token in this run; set SPRITES_TOKEN in the environment first")
	}
	dir, err := os.MkdirTemp("", "nightwatch-logs-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if !c.noLogs {
		if err := c.readLogs(ctx, filepath.Join(dir, "logs.jsonl")); err != nil {
			return err
		}
	}
	if c.wantHistory && c.logs == "" {
		c.say("Nothing changed. Try again later.")
		return nil
	}
	routes, err := c.approve(ctx)
	if err != nil {
		return err
	}
	if c.wantRoutes && routes == nil {
		c.say("No route was added. Nothing changed.")
		return nil
	}
	app, err := c.pair(ctx, routes)
	if app == nil || err != nil {
		return err
	}
	// Nothing below reads the logs again.
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if c.fetched.Lines > 0 {
		c.say("The fetched logs are gone from this computer.")
	}
	c.opts.Feed = app
	c.say("\nNightwatch setup now checks the deployment and shows one plan for everything.\n")
	err = setup.Run(ctx, c.opts, c.deps.setup, c.out)
	switch {
	case errors.Is(err, setup.ErrDeclined):
		c.say("Nothing changed.")
		return nil
	case err != nil:
		return c.runAgain(err)
	}
	c.report(c.firstRequest(ctx, app.Deployed && c.old != nil && entryDigest(*c.old) == app.Digest))
	return nil
}

var saysAgain = regexp.MustCompile(`(?i)\brun (it|the command|nightwatch connect \S+) again`)

// runAgain turns an error of setup into one of this command, with one hint
// to run it again.
func (c *connection) runAgain(err error) error {
	if errors.Is(err, setup.ErrBrokenCopy) {
		return err
	}
	text := strings.NewReplacer("nightwatch setup again", "nightwatch connect "+c.app+" again",
		"run setup again", "run nightwatch connect "+c.app+" again").Replace(err.Error())
	if !saysAgain.MatchString(text) {
		text += "\nWhen that is solved, run nightwatch connect " + c.app + " again. It continues where this run stopped"
	}
	return errors.New(text)
}

// look reads what exists: the last setup, its config and the app.
func (c *connection) look(ctx context.Context) error {
	if !feed.ValidFlyApp(c.app) {
		return errors.New("name a Fly app: lowercase letters, digits and '-'")
	}
	var feeds map[string]setup.FeedState
	var err error
	if c.opts, feeds, err = setup.LastRun(c.repo); err != nil {
		return err
	}
	c.opts.Yes, c.opts.SourceVersion = c.yes, gitVersion(c.repo)
	c.state, c.begun = feeds[c.app]
	if c.deployed, err = setup.SavedDeployment(c.deps.setup.Getenv, c.repo); err != nil {
		return err
	}
	if c.deployed.Prefix != c.opts.Prefix {
		return fmt.Errorf("NIGHTWATCH_APP_PREFIX names the deployment %s, but this checkout set up %s; unset the variable or go to the other checkout",
			c.deployed.Prefix, c.opts.Prefix)
	}

	path := setup.OperatorConfigPath(c.repo, "detector")
	c.config, err = os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if c.config, err = os.ReadFile(filepath.Join(c.repo, "deploy", "detector.example.json")); err != nil {
			return err
		}
		c.newConfig = true
	}
	if err != nil {
		return err
	}
	_, _, entries, err := feedsValue(c.config)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	sameName := ""
	for i, raw := range entries {
		var e config.Feed
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("%s: feeds[%d]: %w", path, i, err)
		}
		switch {
		case e.FlyApp == c.app:
			c.old = &e
		case e.Name == c.app:
			sameName = e.FlyApp
		}
	}
	if c.old == nil && sameName != "" {
		return fmt.Errorf("the feed of %s in %s has the name %s. Pair %s by hand with another -name, as \"Pair a live feed\" in docs/deploy.md shows",
			sameName, path, c.app, c.app)
	}
	var settings struct {
		Baseline config.FeedBaseline `json:"baseline"`
	}
	if err := json.Unmarshal(c.config, &settings); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	c.baseline = settings.Baseline.OrDefaults()
	if c.environment == "" {
		c.environment = "production"
		if c.old != nil {
			c.environment = c.old.Environment
		}
	}

	c.say("Looking for %s in the Fly organization %s", c.app, c.opts.Org)
	apps, err := c.deps.fly.Apps(ctx, c.opts.Org)
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return errors.New("fly is not installed; install it from https://fly.io/docs/flyctl/install/")
	case err != nil:
		return fmt.Errorf("cannot list your apps; if you are not logged in, run fly auth login: %w", err)
	case !slices.Contains(apps, c.app):
		return fmt.Errorf("the Fly organization %s has no app %s. Nightwatch can connect only the apps of its own organization; fly apps list shows them",
			c.opts.Org, c.app)
	}
	if c.secrets, err = c.deps.fly.SecretNames(ctx, c.deployed.Detector()); err != nil {
		return fmt.Errorf("list the secrets of %s: %w", c.deployed.Detector(), err)
	}
	return c.findMapping(ctx)
}

// draftPath is where the command keeps a mapping that a person approved, so
// that a later run does not ask again.
func (c *connection) draftPath() string {
	return filepath.Join(c.repo, "deploy", c.app+".mapping.json")
}

// findMapping looks for a mapping that a person approved before.
func (c *connection) findMapping(ctx context.Context) error {
	draft, err := os.ReadFile(c.draftPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	switch {
	case c.mappingPath != "":
		c.mappingData, err = os.ReadFile(c.mappingPath)
	case c.old != nil && draft != nil && hexSum(draft) == strings.ToLower(c.old.MappingSHA256):
		c.mappingData = draft
	case c.old != nil && c.old.MappingSHA256 == "":
		err = errors.New("the feed has no mapping_sha256; pass the mapping with -mapping")
	case c.old != nil:
		if c.mappingData, err = setup.ReadRemote(ctx, c.deps.fly, c.deployed.Detector(), c.old.MappingPath); err != nil {
			err = fmt.Errorf("%s is paired already, but its mapping %s on %s cannot be read: %w. Pass the mapping with -mapping",
				c.app, c.old.MappingPath, c.deployed.Detector(), err)
		} else if hexSum(c.mappingData) != strings.ToLower(c.old.MappingSHA256) {
			err = fmt.Errorf("%s on %s is not the mapping that the feed approved; pass the right one with -mapping", c.old.MappingPath, c.deployed.Detector())
		}
	case draft != nil:
		c.mappingData = draft
		c.say("Using the mapping that you approved before, deploy/%s. Delete the file to answer the questions again.", filepath.Base(c.draftPath()))
	case !c.s.interactive:
		return errors.New("only a person can say which log fields to trust; run the command in a terminal, or pass an approved mapping with -mapping")
	default:
		return nil
	}
	if err != nil {
		return err
	}
	c.known = true
	c.mapping, err = observe.ParseMapping(c.mappingData)
	return err
}

// sameMapping says that the config pairs the app with this mapping already.
func (c *connection) sameMapping() bool {
	return c.old != nil && strings.ToLower(c.old.MappingSHA256) == hexSum(c.mappingData)
}

// changed says that this run asks for another mapping or environment than the
// config has.
func (c *connection) changed() bool { return !c.sameMapping() || c.old.Environment != c.environment }

// connected ends the run of an app that is connected already.
func (c *connection) connected(ctx context.Context) (bool, error) {
	if c.changed() || c.exportPath != "" && !c.begun {
		return false, nil
	}
	if c.begun && c.state.Done != entryDigest(*c.old) {
		c.say("%s is paired, but an earlier run did not finish. This run continues it.", c.app)
		c.added = c.state.Added
		c.noLogs = len(c.added) > 0
		return false, nil
	}
	if !slices.Contains(c.secrets, c.old.TokenEnv) {
		c.say("%s is paired, but %s has no log token.", c.app, c.deployed.Detector())
		c.noLogs = c.begun
		return false, nil
	}
	fc, found, err := c.coverage(ctx)
	if err != nil {
		return false, fmt.Errorf("%s is paired already, but its state is unknown: %w", c.app, err)
	}
	if !c.begun && (!found || fc.FirstVerifiedRequest == nil) {
		c.say("%s is paired in deploy/detector.json, but the detector has seen no request yet. This run finishes the connection.", c.app)
		return false, nil
	}
	c.say("%s is connected already: %s. Nothing changed.", c.app, stateText(fc))
	if c.wantHistory, err = c.offerHistory(fc); c.wantHistory || err != nil {
		return false, err
	}
	// A list of routes in the mapping needs another mapping, not other logs.
	if len(c.mapping.AllowedRoutes) == 0 {
		c.wantRoutes = c.exportPath != ""
	}
	if fc.Counts.Excluded > 0 {
		c.say("The feed left out %s on routes that you did not accept.", countOf(fc.Counts.Excluded, "request"))
		if len(c.mapping.AllowedRoutes) == 0 && !c.wantRoutes {
			if c.wantRoutes, err = c.s.confirm("Look for those routes in the logs that Fly stores?", false); err != nil {
				return false, err
			}
		}
	}
	switch {
	case c.wantRoutes:
		return false, nil
	case notWorking(fc):
		c.say("\nNext: find out why the live logs stopped. nightwatch coverage shows since when. If the log token ended,\n" +
			"\"Connect your app\" in docs/deploy.md shows how to replace it.")
	default:
		c.nextStep()
	}
	return true, nil
}

// notWorking says that the detector does not get what it needs from the
// live logs. A quiet app is no problem.
func notWorking(fc detector.FeedCoverage) bool {
	return fc.State == string(feed.StateImpaired) || fc.State == string(feed.StateMissingFields)
}

// offerHistory asks about the earlier days when the last run got no logs. The
// detector takes only requests from before the first live one, and Fly keeps
// seven days.
func (c *connection) offerHistory(fc detector.FeedCoverage) (bool, error) {
	if !c.state.NoHistory || fc.FirstVerifiedRequest != nil && fc.FirstVerifiedRequest.Before(c.deps.now().Add(-7*24*time.Hour)) {
		return false, nil
	}
	c.say("Nightwatch knows no earlier days of %s, because the run that connected it got no logs.", c.app)
	if c.yes {
		return true, nil
	}
	if !c.s.interactive {
		c.say("To load them, run the command again with -yes.")
		return false, nil
	}
	return c.s.confirm("Load them now?", true)
}

// readLogs fills c.logs, or leaves it empty when there are none and the run
// can go on without them.
func (c *connection) readLogs(ctx context.Context, path string) error {
	if c.exportPath != "" {
		c.logs = c.exportPath
		return nil
	}
	problem, err := c.fetchLogs(ctx, path)
	if err != nil {
		return err
	}
	if problem == "" {
		c.logs = path
		return nil
	}
	c.say("%s", problem)
	if !c.known || len(c.mapping.AllowedRoutes) == 0 && (c.old == nil || len(c.old.AllowedRoutes) == 0) {
		return fmt.Errorf("without logs, nothing shows the fields and the routes of %s. Save some with\n"+
			"  fly logs -a %s --no-tail --json > %s.jsonl\nand run nightwatch connect %s -export %s.jsonl", c.app, c.app, c.app, c.app, c.app)
	}
	if !c.wantHistory {
		c.say("The connection works without them. Nightwatch then knows no earlier days, and learns what is usual from now on.")
	}
	return nil
}

// fetchLogs asks Fly for the stored logs. problem says why there are none.
func (c *connection) fetchLogs(ctx context.Context, path string) (problem string, err error) {
	c.say("\nFetching up to 7 days of logs with your fly login. They come to this computer only, into a temporary file that\n" +
		"only you can read. The command deletes the file before it deploys anything, and also when it stops.")
	token, err := c.deps.fly.LoginToken(ctx)
	if err != nil {
		return fmt.Sprintf("fly gave no login token: %v.", err), ctx.Err()
	}
	client, err := flylogs.New(token, c.deps.logs)
	if err != nil {
		return "fly gave no usable login token.", nil
	}
	r := flylogs.Request{App: c.app, Now: c.deps.now(), MaxLines: c.deps.maxLines}
	if c.s.interactive {
		r.Progress = func(res flylogs.Result) {
			fmt.Fprintf(c.out, "\r%s of logs, %s ", lengthText(res.To.Sub(res.From)), countOf(res.Lines, "line"))
		}
	}
	c.fetched, err = client.Fetch(ctx, path, r)
	if c.s.interactive {
		fmt.Fprint(c.out, "\r\x1b[K")
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if errors.Is(err, flylogs.ErrDisk) {
		return "", err
	}
	res := c.fetched
	if err != nil && res.Lines == 0 {
		return fmt.Sprintf("Fly's log API did not give the logs: %v.", err), nil
	}
	if res.Lines == 0 {
		return fmt.Sprintf("Fly stores no log line of %s from the last 7 days.", c.app), nil
	}
	c.say("Fetched %s, from %s to %s.", countOf(res.Lines, "line"), clockText(res.First), clockText(res.Last))
	switch {
	case err != nil:
		c.say("Fly then stopped answering, so the older logs are missing: %v.", err)
	case res.Limit == flylogs.LimitTime:
		c.say("The fetch took more than %s, so it stopped. Nightwatch gets only the newest %s.", profile.Duration(flylogs.DefaultMaxTime),
			lengthText(res.To.Sub(res.From)))
	case res.Limit != "":
		c.say("%s logs a lot, so the command took only the newest %s.", c.app, lengthText(res.To.Sub(res.From)))
	}
	return "", nil
}

// approve gets the mapping and the routes that a person accepts. It returns
// no routes when the feed takes those of its mapping.
func (c *connection) approve(ctx context.Context) ([]string, error) {
	if !c.known {
		if err := c.askMapping(ctx); err != nil {
			return nil, err
		}
	}
	if c.sameMapping() && !c.wantRoutes {
		return c.old.AllowedRoutes, nil
	}
	if len(c.mapping.AllowedRoutes) > 0 || c.logs == "" {
		return nil, nil
	}
	imp, err := c.readExport(ctx)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, o := range imp.Observations {
		_, route, _ := strings.Cut(o.Operation, " ")
		counts[route]++
	}
	var accepted []string
	if c.sameMapping() {
		accepted = slices.Clone(c.old.AllowedRoutes)
	}
	added := false
	ask := func(question string) (bool, error) {
		yes, err := c.s.confirm(question, false)
		added = added || yes
		return yes, err
	}
	var fresh, words, doubtful, values []string
	for route := range counts {
		// Beside /v1/orders/:id, /v1/orders/acme is an order of a customer, and
		// /v1/orders/export can be one or a route of its own.
		others := observe.NewApprovedRoutes(slices.DeleteFunc(slices.Collect(maps.Keys(counts)), func(r string) bool { return r == route }))
		switch {
		case slices.Contains(accepted, route):
		case others.OnlyRouteWords(route):
			words = append(words, route)
		case others.CarriesValue(route) && !sameShape(route, counts):
			values = append(values, route)
		case mayHoldValue(route, counts) || sameShape(route, counts):
			doubtful = append(doubtful, route)
		default:
			fresh = append(fresh, route)
		}
	}
	slices.Sort(fresh)
	slices.Sort(words)
	for _, list := range [][]string{doubtful, values} {
		slices.SortFunc(list, func(a, b string) int { return cmp.Or(counts[b]-counts[a], strings.Compare(a, b)) })
	}
	if !c.wantRoutes {
		accepted = append(accepted, fresh...)
	} else if len(fresh) > 0 {
		c.say("These routes are in the logs and not in the feed:\n  %s", strings.Join(fresh, "\n  "))
		if yes, err := ask("Add them?"); err != nil {
			return nil, err
		} else if yes {
			accepted = append(accepted, fresh...)
		}
	}
	const after = " After a no, Nightwatch does not watch "
	if len(words) > 0 && c.s.interactive {
		question := "Is " + words[0] + " a fixed route of your app, without a customer's name?" + after + "it."
		if len(words) > 1 {
			c.say("In these routes, a common word stands where a customer's name could stand:\n  %s", strings.Join(words, "\n  "))
			question = "Are they all fixed routes of your app, without a customer's name?" + after + "them."
		}
		if yes, err := ask(question); err != nil {
			return nil, err
		} else if yes {
			accepted = append(accepted, words...)
		}
	}
	unasked := slices.Concat(words, doubtful, values)
	if c.s.interactive {
		n := min(maxRouteQuestions, len(doubtful))
		doubtful, unasked = doubtful[:n], slices.Concat(doubtful[n:], values)
	} else {
		doubtful = nil
	}
	for _, route := range doubtful {
		if yes, err := ask("Is " + route + " a fixed route of your app, without a customer's name?" + after + "it."); err != nil {
			return nil, err
		} else if yes {
			accepted = append(accepted, route)
		}
	}
	c.sayUnasked(unasked)
	slices.Sort(accepted)
	switch {
	case c.wantRoutes && !added:
		return nil, nil
	case len(accepted) == 0:
		return nil, errors.New("the logs hold no request on a route that you accepted")
	}
	return accepted, nil
}

// mayHoldValue says that only a person knows whether route is fixed.
func mayHoldValue(route string, counts map[string]int) bool {
	if observe.MayHoldValue(route) {
		return true
	}
	for like := range counts {
		if like != route && observe.MayHoldValueNear(route, like) {
			return true
		}
	}
	return false
}

// sameShape says that another route differs only in the names of its
// placeholders, such as /v1/orders/:number beside /v1/orders/:id. Each can be
// fixed, or one can hold a customer's name, such as /v1/:acme/guests.
func sameShape(route string, counts map[string]int) bool {
	for like := range counts {
		if like != route && observe.SameRoute(route, like) {
			return true
		}
	}
	return false
}

// sayUnasked names the routes that the feed leaves out without a question.
// Only a person at the terminal sees them, because they can hold names.
func (c *connection) sayUnasked(routes []string) {
	if len(routes) == 0 {
		return
	}
	const shown = 5
	c.say("The feed leaves out %s that may hold a customer's name.", countOf(len(routes), "route"))
	if c.s.interactive {
		c.say("  %s", strings.Join(routes[:min(shown, len(routes))], "\n  "))
		if more := len(routes) - shown; more > 0 {
			c.say("  and %d more", more)
		}
	}
	c.say("To watch one that is fixed after all, a person lists every route in allowed_routes of the mapping.")
}

// askMapping proposes a mapping from the newest lines and asks about each
// field that only the owner knows.
func (c *connection) askMapping(ctx context.Context) error {
	lines, err := lastRecords(c.logs, connectSample)
	if err != nil {
		return err
	}
	sample := bestSample(lines)
	c.say("\nNightwatch keeps only the log fields that you approve.")
	m, pending, err := proposeMapping(c.logs, sample, investigateFlags{source: c.app}, c.s)
	if errors.Is(err, errInputClosed) || ctx.Err() != nil {
		return err
	}
	if err != nil {
		return fmt.Errorf("%w\ndocs/agent-setup.md shows the log line that Nightwatch needs", err)
	}
	if len(m.AllowedRoutes) > 0 {
		imp, err := observe.ReadFile(ctx, c.logs, m, observe.ReadOptions{})
		if err != nil {
			return err
		}
		if m, _, err = recoverRoutes(ctx, c.logs, m, imp, c.s); err != nil {
			return err
		}
	}
	for _, q := range pending {
		yes, err := c.s.confirm(followUp(q), false)
		if err != nil {
			return err
		}
		if yes {
			if m, err = q.Accept(m); err != nil {
				return err
			}
		}
	}
	if err := m.Save(c.draftPath()); err != nil {
		return fmt.Errorf("save the mapping: %w", err)
	}
	c.say("Saved your answers as deploy/%s. The file holds field names, no log data.", filepath.Base(c.draftPath()))
	c.mapping = m
	c.mappingData, err = os.ReadFile(c.draftPath())
	return err
}

func (c *connection) readExport(ctx context.Context) (observe.Import, error) {
	m := c.mapping
	if m.FlyApp == "" {
		m.FlyApp = c.app
	}
	imp, err := observe.ReadFile(ctx, c.logs, m, observe.ReadOptions{})
	if err == nil && len(imp.Observations) == 0 {
		err = errors.New("the logs hold no completed request that the mapping accepts; nightwatch investigate on a log export shows why")
	}
	return imp, err
}

// pair prepares everything that the deployment needs and shows it. It
// returns nil when the operator says no.
func (c *connection) pair(ctx context.Context, routes []string) (*setup.Feed, error) {
	mappingFile := c.draftPath()
	if c.mappingPath != "" {
		mappingFile = c.mappingPath
	}
	det := c.deployed.Detector()
	f := pairFeedFlags{mappingPath: mappingFile, exportPath: c.logs, flyApp: c.app, environment: c.environment, org: c.opts.Org,
		tokenEnv: defaultFeedTokenEnv, routes: strings.Join(routes, ","), configPath: setup.OperatorConfigPath(c.repo, "detector"),
		config: c.config, copies: true}
	there := false
	if o := c.old; o != nil {
		f.name, f.tokenEnv, f.server, f.detectNewRoutes, f.signIn = o.Name, o.TokenEnv, o.ServerURL, o.DetectNewRoutes, o.SignIn
		if data, err := setup.ReadRemote(ctx, c.deps.fly, det, o.MappingPath); err == nil && bytes.Equal(data, c.mappingData) {
			f.mappingAt, there = o.MappingPath, true
		}
	}
	if !there {
		var err error
		if f.mappingAt, there, err = setup.FindMapping(ctx, c.deps.fly, det, c.app, c.mappingData); err != nil {
			return nil, err
		}
	}
	f.mapping = c.mappingData
	var err error
	if c.pairing, err = preparePairing(ctx, f); err != nil {
		return nil, err
	}
	entry := c.pairing.entry
	c.say("\n%s", strings.TrimRight(c.pairing.text(), "\n"))

	binding, err := feed.BindingDigest(c.mapping, observe.Binding{FlyApp: c.app, Environment: c.environment, Routes: entry.AllowedRoutes})
	if err != nil {
		return nil, err
	}
	if c.old != nil {
		if ok, err := c.pairAgain(entry); !ok || err != nil {
			return nil, err
		}
	}
	if err := c.prepareHistory(ctx, entry); err != nil {
		return nil, err
	}
	if ok, err := c.askToken(entry.TokenEnv); !ok || err != nil {
		return nil, err
	}

	out := &setup.Feed{App: c.app, Mapping: c.mappingData, MappingPath: entry.MappingPath, MappingThere: there, TokenEnv: entry.TokenEnv,
		Digest: entryDigest(entry), Binding: binding, Added: c.added}
	if !c.noLogs && len(c.added) == 0 {
		none := c.logs == ""
		out.NoHistory = &none
	}
	if !c.newConfig {
		out.OldConfig = c.config
	}
	if out.DetectorConfig, err = withFeedEntry(c.config, entry); err != nil {
		return nil, err
	}
	if c.old != nil && entryDigest(*c.old) == out.Digest {
		// The file may have another format than this command writes.
		out.DetectorConfig = c.config
	}
	if len(c.history) > 0 {
		out.History = func(ctx context.Context) error { return c.sendHistory(ctx, entry.Name) }
		out.HistoryText = fmt.Sprintf("send %s to %s, so that it knows the earlier days", countOf(len(c.requests), "request"), det)
	}
	return out, nil
}

// pairAgain says what the new entry does to what the detector learned from
// the old one, and asks before it starts again.
func (c *connection) pairAgain(entry config.Feed) (ok bool, err error) {
	without := func(all, some []string) []string {
		return slices.DeleteFunc(slices.Clone(all), func(r string) bool { return slices.Contains(some, r) })
	}
	if !c.changed() && len(without(c.old.AllowedRoutes, entry.AllowedRoutes)) == 0 {
		// Without a list in the old entry, the mapping lists the routes.
		if added := without(entry.AllowedRoutes, c.old.AllowedRoutes); len(added) > 0 {
			c.added = added
			c.say("\nThe new pairing only adds routes, so Nightwatch keeps what it learned about the others.")
		}
		return true, nil
	}
	c.say("\n%s is paired already, with another mapping, environment or list of routes. A new pairing starts the learning again:\n"+
		"Nightwatch then knows only the earlier requests that this command sends.", c.app)
	if c.yes || !c.s.interactive {
		return true, nil
	}
	if ok, err = c.s.confirm("Pair it again?", false); err == nil && !ok {
		c.say("Nothing changed.")
	}
	return ok, err
}

// prepareHistory reads the requests to send. The detector refuses history
// for a time that it already holds, so added routes get none.
func (c *connection) prepareHistory(ctx context.Context, entry config.Feed) error {
	if c.logs == "" || len(c.added) > 0 {
		return nil
	}
	p, err := readHistory(ctx, c.logs, entry, c.mappingData)
	if err != nil {
		return err
	}
	c.requests, c.history = p.observations, historyParts(p.upload)
	if len(c.requests) == 0 {
		c.say("\nThe stored logs hold no request on the routes that you accepted.")
	}
	return nil
}

// historyParts cuts an upload into small ones. The detector refuses two
// imports that share a time, and names the time that it holds in whole
// seconds. So a cut never falls inside a second, and a run after a stop
// leaves out no request.
func historyParts(up detector.HistoryUpload) []detector.HistoryUpload {
	var out []detector.HistoryUpload
	obs, start, size := up.Observations, 0, 0
	for i, o := range obs {
		// Ten record refs take about as much space as a request.
		size += 1 + len(o.RecordRefs)/10
		if last := i == len(obs)-1; last || size >= historyPart && o.Time.Unix() != obs[i+1].Time.Unix() {
			part := obs[start : i+1]
			out = append(out, detector.HistoryUpload{Binding: up.Binding, Lines: len(part), Observations: part})
			start, size = i+1, 0
		}
	}
	return out
}

// askToken asks before the command creates a token that reads the whole
// organization.
func (c *connection) askToken(name string) (bool, error) {
	if slices.Contains(c.secrets, name) {
		return true, nil
	}
	c.say("\nNightwatch needs a Fly token for the live logs. It is read-only and ends after one year, but it can read the logs of every app in %s.", c.opts.Org)
	if c.yes || !c.s.interactive {
		return true, nil
	}
	ok, err := c.s.confirm("Create it and store it as a secret of "+c.deployed.Detector()+"?", false)
	if err == nil && !ok {
		c.say("Nothing changed. Without the token, Nightwatch cannot read live logs.")
	}
	return ok, err
}

// reach calls f with the detector's operator API, through a proxy of its
// own.
func (c *connection) reach(ctx context.Context, f func(context.Context, *detector.OperatorClient) error) error {
	for try := 1; ; try++ {
		// Setup can have made a new token.
		d, err := setup.SavedDeployment(c.deps.setup.Getenv, c.repo)
		if err != nil {
			return err
		}
		pctx, api, err := proxied(ctx, d, io.Discard)
		if err == nil {
			defer api.close()
			client, err := detector.NewOperatorClient(api.base, api.token)
			if err != nil {
				return err
			}
			return f(pctx, client)
		}
		if ctx.Err() != nil || try == detectorTries {
			return err
		}
		if try == 1 {
			c.say("%s does not answer yet. The command tries again for %d seconds.", d.Detector(), (detectorTries-1)*int(detectorPoll/time.Second))
		}
		if err := c.deps.sleep(ctx, detectorPoll); err != nil {
			return err
		}
	}
}

func (c *connection) coverage(ctx context.Context) (fc detector.FeedCoverage, found bool, err error) {
	err = c.reach(ctx, func(ctx context.Context, client *detector.OperatorClient) error {
		fc, found, err = c.askCoverage(ctx, client)
		return err
	})
	return fc, found, err
}

func (c *connection) askCoverage(ctx context.Context, client *detector.OperatorClient) (detector.FeedCoverage, bool, error) {
	resp, err := client.Coverage(ctx)
	if err != nil {
		return detector.FeedCoverage{}, false, err
	}
	i := slices.IndexFunc(resp.Feeds, func(f detector.FeedCoverage) bool { return f.FlyApp == c.app && f.Environment == c.environment })
	if i < 0 {
		return detector.FeedCoverage{}, false, nil
	}
	return resp.Feeds[i], true, nil
}

// sendHistory imports the history in parts. An earlier run may have sent
// some of it, and the detector refuses a second copy, so the parts go around
// what it has.
func (c *connection) sendHistory(ctx context.Context, name string) error {
	clearLine := func() {
		if c.s.interactive {
			fmt.Fprint(c.out, "\r\x1b[K")
		}
	}
	return c.reach(ctx, func(ctx context.Context, client *detector.OperatorClient) error {
		stored, earlier, skipped, done := 0, 0, 0, 0
		for queue := slices.Clone(c.history); len(queue) > 0; {
			part := queue[0]
			res, err := client.ImportHistory(ctx, name, "", part)
			if from, to, ok := heldHistory(err); ok {
				before, after := around(part.Observations, from, to)
				earlier += len(part.Observations) - len(before) - len(after)
				done += len(part.Observations) - len(before) - len(after)
				queue = queue[1:]
				for _, rest := range [][]detector.HistoryObservation{after, before} {
					if len(rest) > 0 {
						part.Lines, part.Observations = len(rest), rest
						queue = slices.Insert(queue, 0, part)
					}
				}
				continue
			}
			if err != nil {
				clearLine()
				return err
			}
			queue = queue[1:]
			if c.cutoff.IsZero() || res.Cutoff.Before(c.cutoff) {
				c.cutoff = res.Cutoff
			}
			stored, skipped, done = stored+res.Stored, skipped+res.Skipped, done+len(part.Observations)
			if c.s.interactive {
				fmt.Fprintf(c.out, "\rsent %s of %s", cases.Thousands(int64(done)), countOf(len(c.requests), "request"))
			}
		}
		clearLine()
		c.say("the detector stored %s as history", countOf(stored, "request"))
		if earlier > 0 {
			c.say("%s lie in a time for which the detector has history already", countOf(earlier, "request"))
		}
		if skipped > 0 {
			c.say("%s came after the first live request, which the live feed covers", countOf(skipped, "request"))
		}
		if rest := len(c.requests) - stored - earlier - skipped; rest > 0 {
			c.missing = fmt.Sprintf("The detector stored %s of %s. It has the other %s from an earlier pairing, and cannot count them again.",
				cases.Thousands(int64(stored+earlier+skipped)), countOf(len(c.requests), "request"), cases.Thousands(int64(rest)))
			c.say("%s", c.missing)
		}
		return nil
	})
}

var heldPattern = regexp.MustCompile(`already holds, from (\S+Z) to (\S+Z);`)

// heldHistory reads from the detector's refusal which time it already
// holds. Its text has whole seconds.
func heldHistory(err error) (from, to time.Time, ok bool) {
	if err == nil {
		return from, to, false
	}
	m := heldPattern.FindStringSubmatch(err.Error())
	if m == nil {
		return from, to, false
	}
	from, err1 := time.Parse(time.RFC3339, m[1])
	to, err2 := time.Parse(time.RFC3339, m[2])
	return from, to.Add(time.Second), err1 == nil && err2 == nil
}

// around returns the observations, which are in order, before from and from
// to on.
func around(obs []detector.HistoryObservation, from, to time.Time) (before, after []detector.HistoryObservation) {
	first := func(t time.Time) int {
		i := slices.IndexFunc(obs, func(o detector.HistoryObservation) bool { return !o.Time.Before(t) })
		if i < 0 {
			return len(obs)
		}
		return i
	}
	return obs[:first(from)], obs[first(to):]
}

// firstRequest waits a short while until the detector stored a live request
// and read it back. again says that the same feed worked before this deploy.
// Its first verified request then proves nothing about a new log token, so
// the detector must get a newer request while the command waits.
func (c *connection) firstRequest(ctx context.Context, again bool) string {
	c.say("\nWaiting up to a minute for a live request of %s. Nightwatch never sends one itself.", c.app)
	later := "Check later with: nightwatch coverage"
	var fc detector.FeedCoverage
	// Only the detector's own times are compared.
	var before *time.Time
	works := func() bool {
		return fc.State == string(feed.StateReceiving) && fc.FirstVerifiedRequest != nil &&
			(!again || fc.LastValidObservation != nil && before != nil && fc.LastValidObservation.After(*before))
	}
	err := c.reach(ctx, func(ctx context.Context, client *detector.OperatorClient) error {
		for waited := time.Duration(0); ; waited += detectorPoll {
			var err error
			if fc, _, err = c.askCoverage(ctx, client); err != nil {
				return err
			}
			if waited == 0 {
				before = cmp.Or(fc.LastValidObservation, &time.Time{})
			}
			if works() || waited >= firstRequestWait {
				return nil
			}
			if err := c.deps.sleep(ctx, detectorPoll); err != nil {
				return err
			}
		}
	})
	switch {
	case ctx.Err() != nil:
		return "Live logs: pending, because you stopped the wait. " + later
	case err != nil:
		return fmt.Sprintf("Live logs: unknown, because the detector did not answer: %v. %s", err, later)
	case works():
		return fmt.Sprintf("Live logs: working. Nightwatch stored a request of %s and read it back.", c.app)
	case notWorking(fc):
		return fmt.Sprintf("Live logs: not working yet. The feed says: %s. %s", stateText(fc), later)
	}
	return fmt.Sprintf("Live logs: pending. No request of %s came in yet. %s", c.app, later)
}

// report shows what Nightwatch knows now, and one next step.
func (c *connection) report(live string) {
	c.say("\n%s is connected.\n%s", c.app, live)
	rules := profile.Rules{Window: time.Duration(c.baseline.Window), Period: time.Duration(c.baseline.Period), MaxRows: c.baseline.MaxRows,
		SurgeFloor: c.baseline.SurgeFloor}
	// The live feed covers the time from the cutoff on, and its first
	// requests are in no import.
	earlier := slices.DeleteFunc(slices.Clone(c.requests), func(o observe.Observation) bool {
		return !c.cutoff.IsZero() && !o.Time.Before(c.cutoff)
	})
	switch {
	case len(c.added) > 0:
		c.say("\nAdded: %s.\nNightwatch learns what is usual there from now on.", strings.Join(c.added, ", "))
	case c.noLogs:
	case len(earlier) == 0:
		c.say("\nNightwatch knows no earlier days of %s.\nCatches now: %s.\nAfter %s of steady traffic: new callers and new operations.",
			c.app, rules.Surge(), profile.Duration(3*rules.Period))
	default:
		c.say("\n%s", strings.TrimRight(profile.New(earlier, rules).Summary(c.deps.now(), c.missing == ""), "\n"))
		if c.missing != "" {
			c.say("\n%s", c.missing)
		}
	}
	if left := c.leftOut(); left != "" {
		c.say("\n%s", left)
	}
	c.nextStep()
}

// leftOut counts the requests in the logs that the feed does not store.
func (c *connection) leftOut() string {
	var out, why []string
	routes, n := 0, 0
	if !c.pairing.entry.DetectNewRoutes {
		for _, x := range c.pairing.excluded {
			routes, n = routes+1, n+x.completions
		}
	}
	if n > 0 {
		why = append(why, countOf(n, "request")+" on "+countOf(routes, "route")+" that you did not accept")
	}
	if n := c.pairing.valueLines; n > 0 {
		why = append(why, countOf(n, "request")+" with another word where an accepted route has a placeholder")
	}
	if len(why) > 0 {
		out = append(out, "Left out: "+strings.Join(why, ", and ")+".")
	}
	if st := c.pairing.stats; st != nil && st.Rejected > 0 {
		out = append(out, "Rejected: "+countOf(st.Rejected, "line")+" with a missing or broken field. nightwatch investigate on a log export names the field.")
	}
	return strings.Join(out, "\n")
}

func (c *connection) nextStep() {
	c.say("\nNext: write a watch for the request that worries you most. %s", watchGuide)
}

// bestSample returns the stretch of proposalLines lines that fills the most
// fields of a mapping, and the newest one of equal ones. One odd value rules
// a field out for its whole sample, and a stretch can hold no request at all.
func bestSample(lines [][]byte) [][]byte {
	best, most := lines, 0
	for end := len(lines); end > 0; end -= proposalLines {
		sample := lines[max(0, end-proposalLines):end]
		m, _ := observe.Propose(sample)
		f, n := m.Fields, 0
		for _, path := range []string{f.Time, f.Method, f.Status, f.RouteTemplate + f.RawURL, f.RequestID, f.CredentialRef, f.IntegrationRef,
			f.TenantRef, f.CallerRegion, f.Rows, f.RecordRefs} {
			if path != "" {
				n++
			}
		}
		if n > most {
			best, most = sample, n
		}
	}
	return best
}

// lastRecords returns the last n records of a log file.
func lastRecords(path string, n int) ([][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out [][]byte
	sc := observe.NewRecordScanner(f, 0)
	for sc.Scan() {
		if len(out) == 2*n {
			out = slices.Delete(out, 0, n)
		}
		out = append(out, bytes.Clone(sc.Bytes()))
	}
	return out[max(0, len(out)-n):], sc.Err()
}

func hexSum(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func entryDigest(e config.Feed) string {
	b, _ := json.Marshal(e)
	return hexSum(b)
}

// countOf writes a number with its noun, such as "1,204 requests".
func countOf[T int | int64](n T, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return cases.Thousands(int64(n)) + " " + noun
}

// lengthText writes the length of a stretch of logs, in hours when it has
// any.
func lengthText(d time.Duration) string {
	if d >= time.Hour {
		d = d.Round(time.Hour)
	}
	return profile.Duration(d)
}
