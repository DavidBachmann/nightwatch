package main

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
	"github.com/DavidBachmann/nightwatch/internal/setup"
)

const watchUsage = `usage: nightwatch watch <command> [flags]

commands:
  add FILE        bind a watch file to the live app, preview it
                  and add it in observe-only mode: add FILE -app NAME -environment NAME.
                  The file may also hold name, investigate (a question) and notify (a route)
  check FILE      say what a watch file does, with no detector and no token; with
                  -notifier-config FILE, also check that notify names a route of that config;
                  with -log FILE, also try the rule on a log export, on this computer only.
                  -mapping FILE says which fields of the export to read
  question W-3 "TEXT"
                  set or replace the question that the investigator answers when the watch
                  opens a case; -remove takes it away
  list            show the watches, the other alert rules that are on, and the evaluation
  test W-3        send one test page for the watch, and wait for the receipt; -route resend
                  tests the email recipients of case files, and -route NAME tests a channel
  enable W-3      page once per case and approval; needs an accepted test page. With held
                  pages, case files or evidence notices, it shows where they would go and
                  asks whether they go to the new recipients too (-release or -keep-private)
  case-files W-3  let the watch's case files go by email to the recipients of its latest
                  test page on route resend; it asks about held case files only
  release W-3     send held pages (-pages), case files (-case-files), evidence notices
                  (-notices) or a mix to the watch's current recipients, after it shows
                  where each kind goes
  observe W-3     record matches in a case and page nobody
  pause W-3       stop matching, and print what stopped and what stays
  disconnect W-3  stop the watch for good, and print what stopped and what stays
`

const watchIDExample = "a watch ID such as W-3"

func runWatch(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, watchUsage)
		return errors.New("watch: a command is required")
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, watchUsage)
		return nil
	case "add":
		return runWatchAdd(args[1:], stdout, stderr)
	case "check":
		return watchCheck(args[1:], stdout, stderr)
	case "question":
		return runWatchQuestion(args[1:], stdout, stderr)
	case "list":
		return runWatchList(args[1:], stdout, stderr)
	case "test":
		return runWatchTest(args[1:], stdout, stderr)
	case "enable":
		return runWatchApprove("enable", args[1:], stdout, stderr)
	case "case-files":
		return runWatchApprove("case-files", args[1:], stdout, stderr)
	case "release":
		return runWatchRelease(args[1:], stdout, stderr)
	case "observe":
		return runWatchMode("observe", "observe_only", args[1:], stdout, stderr)
	case "pause":
		return runWatchMode("pause", "paused", args[1:], stdout, stderr)
	case "disconnect":
		return runWatchDisconnect(args[1:], stdout, stderr)
	}
	fmt.Fprint(stderr, watchUsage)
	return fmt.Errorf("watch: unknown command %q", args[0])
}

// labelLine prints text in the column after an 11-wide label, as the case
// view does.
func labelLine(w io.Writer, label, text string) {
	fmt.Fprintf(w, "%-11s%s\n", label, text)
}

func runWatchAdd(args []string, stdout, stderr io.Writer) error {
	s := session{interactive: isTerminal(os.Stdin), in: bufio.NewReader(os.Stdin), out: stderr}
	return watchAdd(args, s, stdout, stderr)
}

// watchAdd binds the rule of a watch file to the app and environment that
// the live feed names, previews the binding with the operation, and adds
// the watch once the operator confirms. The credential and the operation
// come from the file unchanged.
func watchAdd(args []string, s session, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch add", stderr)
	file := newWatchFile(fs)
	yes := fs.Bool("yes", false, "add the watch without a question; needed when stdin is not a terminal")
	by := fs.String("by", "", "your name in the audit log (default operator)")
	if err := file.read(args); err != nil {
		return err
	}
	req := file.req
	req.Actor = *by
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	s.stop = ctx.Done()
	p, err := c.PreviewWatch(ctx, req)
	if err != nil {
		return err
	}
	printWatchPreview(stdout, file.path, req.MappingVersion, file.rule, req, p)
	if p.Existing != "" {
		return errors.New("watch add: " + cases.WatchExistsText(p.Existing, p.ExistingCounts))
	}
	switch {
	case *yes:
	case !s.interactive:
		return errors.New("watch add: nothing added; confirm the binding with -yes, or run the command in a terminal")
	default:
		ok, err := s.confirm("Add this watch in observe-only mode?", false)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(stdout, "No watch added.")
			return nil
		}
	}
	v, err := c.AddWatch(ctx, req)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Added %s in observe-only mode, by %s at %s.\n", v.WatchID, v.AddedBy, clockText(v.AddedAt))
	labelLine(stdout, "Next", fmt.Sprintf("nightwatch watch test %s, then nightwatch watch enable %s", v.WatchID, v.WatchID))
	return nil
}

// watchFile is a watch file, bound to the app and environment of the flags.
type watchFile struct {
	fs       *flag.FlagSet
	app, env *string
	path     string
	// rule is the rule as the file names it, and req the bound one.
	rule inquiry.Rule
	req  detector.AddWatchRequest
}

func newWatchFile(fs *flag.FlagSet) *watchFile {
	return &watchFile{fs: fs,
		app: fs.String("app", "", "the app as the live feed names it, such as fictionalco-api (default: the app in the file)"),
		env: fs.String("environment", "", "the environment as the live feed names it, such as production (default: the one in the file)")}
}

// read parses args, reads the file that they name and checks the rule as
// the detector does.
func (f *watchFile) read(args []string) error {
	var err error
	if f.path, err = parseOneArg(f.fs, args, "a watch file"); err != nil {
		return err
	}
	w, mappingVersion, err := inquiry.LoadWatch(f.path)
	if err != nil {
		return err
	}
	file := w.Rule
	req := detector.AddWatchRequest{
		Source: file.Source, Service: file.Service, Environment: file.Environment, Operation: file.Operation,
		CredentialRef: file.Credential, RouteOnly: file.RouteOnly(), MappingVersion: mappingVersion,
		Name: w.Name, Question: w.Investigate, Notify: w.Notify,
	}
	req.Outcome, req.Count, req.Within = w.Trigger.Fields()
	switch {
	case *f.app != "":
		req.Source, req.Service = *f.app, *f.app
	case strings.HasPrefix(file.Source, "local-") || strings.HasPrefix(file.Service, "local-"):
		// investigate labels an export from an unknown app local-..., and
		// no live feed uses that label. A real app may start with local-,
		// so only the command refuses it, not the server.
		return fmt.Errorf("%s: the file names %s, the label of an offline investigation; "+
			"pass the app as the live feed names it, such as -app fictionalco-api", f.fs.Name(), file.Service)
	}
	if *f.env != "" {
		req.Environment = *f.env
	}
	if req.Source != req.Service {
		return fmt.Errorf("%s: scope.source is %q and scope.service is %q, so the watch would never match; "+
			"write the name of the Fly app in scope.source and leave scope.service out, or pass it as -app", f.fs.Name(), req.Source, req.Service)
	}
	if req.Environment == "" {
		return fmt.Errorf("%s: the watch file names no environment; pass the one the live feed names, such as -environment production", f.fs.Name())
	}
	if msg := req.Problem(); msg != "" {
		return fmt.Errorf("%s: %s", f.fs.Name(), msg)
	}
	f.rule, f.req = file, req
	return nil
}

// watchCheck says what the watch of a file would do. It asks no detector
// and sends nothing.
func watchCheck(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch check", stderr)
	file := newWatchFile(fs)
	configPath := fs.String("notifier-config", "", "also check that notify names a route of this notifier config")
	logPath := fs.String("log", "", "also try the rule on this log export, and say when it would have opened a case")
	mappingPath := fs.String("mapping", "", "the mapping of the log export, as investigate -save-mapping writes it (default: one that Nightwatch proposes, when it needs no approval)")
	if err := file.read(args); err != nil {
		return err
	}
	req := file.req
	var trial *watchTrial
	switch {
	case *logPath != "":
		var err error
		if trial, err = tryWatch(context.Background(), req, *logPath, *mappingPath); err != nil {
			return fmt.Errorf("watch check: %w", err)
		}
	case *mappingPath != "":
		return errors.New("watch check: -mapping needs a log export; pass it with -log")
	}
	unchecked := "The approved routes of the paired feed, and past matches: nightwatch watch add shows both."
	var target []string
	if *configPath == "" {
		unchecked += " The routes of the notifier: pass -notifier-config, or run nightwatch watch test."
	} else {
		cfg, err := notifier.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		if target = cfg.Target(cmp.Or(req.Notify, cfg.Primary)); len(target) == 0 {
			return fmt.Errorf("watch check: notify names the route %s, and %s has no such route", req.Notify, *configPath)
		}
	}
	fmt.Fprintf(stdout, "%-55s%s\n", "Watch check", "The file is valid. Nothing was added or sent")
	labelLine(stdout, "App", scopeText(req.Service, req.Environment))
	rule := printWatchRule(stdout, req)
	if strings.Contains(req.Operation, "*") {
		labelLine(stdout, "Warning", "The * is no wildcard. Only a request whose logged route template holds the same * matches.")
	}
	printWatchWords(stdout, req, cases.MaxWatchInvestigations, cases.MaxDailyInvestigations, target...)
	labelLine(stdout, "Mode", observeOnlyText(rule))
	labelLine(stdout, "Unchecked", unchecked)
	if trial != nil {
		trial.print(stdout)
	}
	return nil
}

// printWatchRule says in one sentence what the rule matches.
func printWatchRule(w io.Writer, req detector.AddWatchRequest) requestset.Trigger {
	caller := "credential " + req.CredentialRef
	if req.RouteOnly {
		caller = "any caller (route only)"
	}
	// watchFile.read checked the rule.
	rule, _ := requestset.NewTrigger(req.Outcome, req.Count, req.Within)
	labelLine(w, "When", rule.Sentence(caller, req.Operation))
	if req.RouteOnly {
		scope := "Route only. The rule matches every caller, also one that the logs do not name."
		if rule.Several() {
			scope += " Requests of all callers count together."
		}
		labelLine(w, "Scope", scope)
	}
	return rule
}

// printWatchWords shows the route of the test page with its target, when it
// is known, the name and the question with its limits.
func printWatchWords(w io.Writer, req detector.AddWatchRequest, limit, all int, target ...string) {
	route := "the notifier's primary route"
	if req.Notify != "" {
		route = "route " + req.Notify
	}
	labelLine(w, "Test page", "Goes to "+route+", unless watch test names another one with -route.")
	for _, line := range target {
		labelLine(w, "", line)
	}
	if req.Name != "" {
		labelLine(w, "Name", req.Name)
	}
	if req.Question != "" {
		printQuestionPreview(w, req.Question, limit, all)
	}
}

// observeOnlyText says what opens a case of a new watch.
func observeOnlyText(rule requestset.Trigger) string {
	opens := "The first match opens"
	if rule.Several() {
		opens = "The match that reaches the count opens"
	}
	return "Observe only. " + opens + " a case, later matches update it, and nothing pages until a test page succeeds and you enable the watch."
}

// printWatchPreview shows the binding and the rule together before the
// operator confirms: what the watch matches, what it leaves out and what
// the feed delivered so far.
func printWatchPreview(w io.Writer, path string, mappingVersion int, file inquiry.Rule, req detector.AddWatchRequest, p detector.WatchPreviewResponse) {
	bound := scopeText(req.Service, req.Environment)
	fmt.Fprintf(w, "%-55s%s\n", "Watch preview", "Not added yet")
	fileText := fmt.Sprintf("%s, mapping version %d", filepath.Base(path), mappingVersion)
	if file.Source != req.Source || file.Service != req.Service || file.Environment != req.Environment {
		fileText += ". It names " + scopeText(file.Service, file.Environment)
	}
	labelLine(w, "File", fileText)
	labelLine(w, "Binding", bound+", as the live feed names it")
	rule := printWatchRule(w, req)

	var others []string
	for _, sc := range p.Scopes {
		if sc.Source == req.Source && sc.Service == req.Service && sc.Environment == req.Environment {
			continue
		}
		if len(others) < 3 {
			others = append(others, fmt.Sprintf("%s (%d)", scopeText(sc.Service, sc.Environment), sc.Observations))
		}
	}
	excluded := "failed requests"
	if rule.Filter() != "success" {
		excluded = "requests that the rule does not count"
	}
	if !req.RouteOnly {
		excluded = "other credentials, " + excluded
	}
	excluded = capitalize(excluded) + ", and every other app and environment"
	if len(others) > 0 {
		excluded += ", such as " + strings.Join(others, ", ")
	}
	labelLine(w, "Excluded", excluded+".")
	if p.ExcludedTotal > 0 {
		var ops []string
		for _, o := range p.Excluded[:min(len(p.Excluded), 5)] {
			ops = append(ops, fmt.Sprintf("%s (%d)", o.Operation, o.Observations))
		}
		text := fmt.Sprintf("%s of %s: %s", plural(p.ExcludedTotal, "other operation", "other operations"), bound, strings.Join(ops, ", "))
		if more := p.ExcludedTotal - len(ops); more > 0 {
			text += fmt.Sprintf(", and %d more", more)
		}
		labelLine(w, "", text+".")
	}

	switch {
	case p.InScope > 0:
		labelLine(w, "Feed", fmt.Sprintf("%s of %s so far, %d for the watched operation. The watch starts after them, so none of them page.",
			plural(p.InScope, "observation", "observations"), bound, p.WatchedSeen))
	case len(p.Scopes) > 0:
		labelLine(w, "Feed", fmt.Sprintf("No observation of %s yet. Check the binding: the feeds delivered %s.", bound, strings.Join(others, ", ")))
	default:
		labelLine(w, "Feed", "No observation yet. The watch matches once the feed delivers one.")
	}
	labelLine(w, "Past", pastMatchesText(p.Past, rule))
	if p.CallerWarning != "" {
		labelLine(w, "Warning", p.CallerWarning)
	}
	printWatchWords(w, req, p.DailyLimit, p.DailyLimitAll)
	if req.Notify != "" {
		labelLine(w, "Unchecked", "The detector does not know which routes the notifier has. nightwatch watch test shows whether it has "+req.Notify+".")
	}
	labelLine(w, "Mode", observeOnlyText(rule))
}

// pastMatchesText says how often the rule would have matched before.
func pastMatchesText(p detector.PastMatchesView, rule requestset.Trigger) string {
	if p.Matches == 0 || p.FirstAt == nil || p.LastAt == nil {
		return "The rule would have matched nothing that the feed delivered so far."
	}
	text := fmt.Sprintf("The rule would have matched %s on %s, from %s to %s.", plural(p.Matches, "request", "requests"),
		plural(p.Days, "day", "days"), clockText(*p.FirstAt), clockText(*p.LastAt))
	if rule.Several() {
		text += fmt.Sprintf(" They reached %s %s, when each request counts once.", rule.Reach(), plural(p.Reached, "time", "times"))
	}
	return text
}

// printQuestionPreview says what a question starts, what it may cost and
// where it goes. A limit of 0 means rules-only mode. The cost cap is in
// the investigator's own config, so only its default is known here.
func printQuestionPreview(w io.Writer, question string, limit, all int) {
	labelLine(w, "Question", question)
	if limit == 0 {
		labelLine(w, "", "The detector runs in rules-only mode, so no investigation answers it.")
		return
	}
	labelLine(w, "", "A match that opens a case starts one investigation. The page does not wait for it.")
	labelLine(w, "", "The question goes to the model provider with bounded facts from the request logs. Put no secret in it.")
	labelLine(w, "Limits", fmt.Sprintf("At most %d investigations per watch and %d for all watches together in one UTC day. One run spends at most cost_cap_usd of "+
		"the investigator's config, which is $%.2f unless you set it. A lost or failed run can start again, up to %d runs. "+
		"So the worst case with the default is $%.2f per watch and $%.2f for all watches in one day.", limit, all,
		investigator.DefaultCostCapUSD, detector.MaxJobAttempts, float64(limit*detector.MaxJobAttempts)*investigator.DefaultCostCapUSD,
		float64(all*detector.MaxJobAttempts)*investigator.DefaultCostCapUSD))
}

func runWatchQuestion(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch question", stderr)
	remove := fs.Bool("remove", false, "take the question away, so a match starts no investigation")
	by := fs.String("by", "", "your name in the audit log (default operator)")
	// Flags may stand before, between or after the ID and the question.
	var rest []string
	for left := args; ; {
		if err := fs.Parse(left); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		rest, left = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	question := ""
	switch {
	case *remove && len(rest) == 1:
	case !*remove && len(rest) == 2:
		question = rest[1]
		if err := requestset.CheckQuestion(question); err != nil {
			return fmt.Errorf("watch question: %w", err)
		}
	default:
		fs.Usage()
		return errors.New(`watch question: pass a watch ID such as W-3 and the question in quotes, or the watch ID and -remove`)
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	v, err := c.SetWatchQuestion(ctx, rest[0], question, *by)
	if err != nil {
		return err
	}
	if v.Question == "" {
		fmt.Fprintf(stdout, "%s has no question. A match opens a case without an investigation.\n", v.WatchID)
		return nil
	}
	fmt.Fprintf(stdout, "%s asks: %s\n", v.WatchID, v.Question)
	labelLine(stdout, "From", "The next case of the watch. A case that is open keeps the question that it opened with.")
	labelLine(stdout, "Privacy", "The question goes to the model provider with bounded facts from the request logs.")
	return nil
}

// scopeText names an app and environment as the views do.
func scopeText(service, environment string) string {
	if environment == "" {
		return service + ", with no environment"
	}
	return service + " in " + environment
}

func runWatchList(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch list", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("watch list: unexpected argument %q", fs.Arg(0))
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	list, err := c.Watches(ctx)
	if err != nil {
		return err
	}
	if len(list.Watches) == 0 {
		fmt.Fprintln(stdout, "No watches. Add one with nightwatch watch add FILE.")
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "WATCH\tSTATUS\tWHEN\tOPEN CASE\tCONFLICTS\tLAST REQUEST IN SCOPE\tADDED")
		for _, v := range list.Watches {
			open := "none"
			if oc := v.OpenCase; oc != nil {
				open = oc.CaseID + ", " + matchesText(oc.Matches, oc.Conflicted)
			}
			last := "none yet"
			if v.LastInScopeAt != nil {
				last = v.LastInScopeAt.UTC().Format("2006-01-02 15:04 UTC")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s by %s\n", v.WatchID, detector.WatchStatusText(v.Status), v.RuleText(),
				open, v.Conflicts, last, v.AddedAt.UTC().Format("2006-01-02 15:04 UTC"), v.AddedBy)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		for _, v := range list.Watches {
			if v.Name == "" && v.Question == "" {
				continue
			}
			label := v.WatchID
			if v.Name != "" {
				label += " (" + v.Name + ")"
			}
			if v.Question == "" {
				fmt.Fprintf(stdout, "\n%s has no question.\n", label)
				continue
			}
			fmt.Fprintf(stdout, "\n%s asks: %s\n", label, v.Question)
		}
		for _, v := range list.Watches {
			if dw := v.DeliveryWarning; dw != nil {
				fmt.Fprintf(stdout, "\nDelivery warning for %s: %s\n", v.WatchID, dw.Text)
			}
		}
	}
	fmt.Fprintln(stdout, "\nOther alert rules that are on:")
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, r := range list.Rules {
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", r.Signal, r.Paging, r.When)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "\nEvaluation: the watches have read %d of %d stored observations.\n",
		list.EvaluatedThrough, list.LatestObservation)
	fmt.Fprintln(stdout, "Coverage: see nightwatch coverage.")
	return nil
}

// matchesText counts a case's matches and the ones that later conflicted.
func matchesText(matches, conflicted int) string {
	text := plural(matches, "match", "matches")
	if conflicted > 0 {
		text += fmt.Sprintf(", %d later conflicted", conflicted)
	}
	return text
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func runWatchTest(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch test", stderr)
	wait := fs.Duration("wait", 3*time.Minute, "how long to wait for the delivery receipt")
	configPath := fs.String("notifier-config", "", "notifier config that names the sender and recipients (default: deploy/generated/notifier.json in this checkout)")
	route := fs.String("route", "", "the notifier route to test: resend, slack or the name of a channel (default: notify in the watch file, or else the primary route)")
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	if *route != "" && !notify.ValidRoute(*route) {
		return fmt.Errorf("watch test: -route must be resend, slack or the name of a channel, not %q", *route)
	}
	defaultNotifierConfig(configPath)
	ctx, stop := signalContext()
	defer stop()
	ctx, api, err := connectOperator(ctx, stderr)
	if err != nil {
		return fmt.Errorf("watch test: %w", err)
	}
	defer api.close()
	c, err := detector.NewOperatorClient(api.base, api.token)
	if err != nil {
		return err
	}
	if *route == "" {
		v, err := watchOf(ctx, c, id)
		if err != nil {
			return fmt.Errorf("watch test: %w", err)
		}
		*route = v.Notify
	}
	if *route == "" {
		fmt.Fprintf(stdout, "Asking the detector to send one test page for %s through the notifier's primary route:\n", id)
	} else {
		fmt.Fprintf(stdout, "Asking the detector to send one test page for %s through the notifier's %s route:\n", id, *route)
	}
	for _, line := range describeNamedRoute(*configPath, *route) {
		fmt.Fprintln(stdout, line)
	}
	tp, err := c.WatchTestPage(ctx, id, *route, *by)
	if err != nil {
		return fmt.Errorf("watch test: %w", err)
	}
	fmt.Fprintf(stdout, "The detector queued test page %d for %s; waiting for the delivery receipt\n", tp.DeliveryID, tp.WatchID)
	waiter := &setup.TestPageClient{HTTP: noRedirectClient(), Base: api.base, Token: api.token}
	got, err := waiter.Wait(ctx, tp.DeliveryID, *wait)
	if err != nil {
		return fmt.Errorf("watch test: %w", err)
	}
	fmt.Fprintln(stdout, got.Receipt())
	fmt.Fprintf(stdout, "Enable the watch with nightwatch watch enable %s.\n", tp.WatchID)
	if *route == notifier.ProviderResend {
		fmt.Fprintf(stdout, "To let its case files go by email to these recipients, run nightwatch watch case-files %s.\n", tp.WatchID)
	}
	return nil
}

// describeNamedRoute lists the recipients of route in the notifier config,
// or of the primary route when route is "".
func describeNamedRoute(path, route string) []string {
	cfg, err := notifier.LoadConfig(path)
	if path == "" || err != nil {
		return []string{"  The sender and recipients are unknown here, because no notifier config was found.",
			"  The notifier sends to the recipients in its own config. Pass -notifier-config to show them."}
	}
	target := cfg.Target(cmp.Or(route, cfg.Primary))
	if len(target) == 0 {
		missing := "channel " + route
		if route == notifier.ProviderSlack || route == notifier.ProviderResend {
			missing = route + " section"
		}
		return []string{"  The notifier config has no " + missing + ", so the notifier refuses what goes to this route."}
	}
	for i := range target {
		target[i] = "  " + target[i]
	}
	return target
}

func runWatchMode(name, mode string, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch "+name, stderr)
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	r, err := c.SetWatchMode(ctx, id, mode, false, *by)
	if err != nil {
		return err
	}
	printWatchReceipt(stdout, r)
	return nil
}

func runWatchApprove(name string, args []string, stdout, stderr io.Writer) error {
	s := session{interactive: isTerminal(os.Stdin), in: bufio.NewReader(os.Stdin), out: stderr}
	return watchApprove(name, args, s, stdout, stderr)
}

// watchApprove enables a watch, or approves its case files, with its latest
// test page. When pages or case files of the watch wait, private, it shows
// each kind with its count and where a release would send it. When the new
// approval covers some of them, it asks whether they go to the newly
// approved recipients too, or keeps them private. It asks only then.
func watchApprove(name string, args []string, s session, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch "+name, stderr)
	release := fs.Bool("release", false, "also send the held pages, case files or evidence notices that the new approval covers to its recipients")
	keep := fs.Bool("keep-private", false, "approve future pages, case files and evidence notices only, and keep the held ones private")
	configPath := fs.String("notifier-config", "", "notifier config that names the recipients (default: deploy/generated/notifier.json in this checkout)")
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	if *release && *keep {
		return fmt.Errorf("watch %s: pass -release or -keep-private, not both", name)
	}
	defaultNotifierConfig(configPath)
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	s.stop = ctx.Done()
	v, err := watchOf(ctx, c, id)
	if err != nil {
		return err
	}
	kinds := approvalKinds(name, v)
	if covered := printHeld(stdout, id, kinds, *configPath); covered > 0 && !*release && !*keep {
		if !s.interactive {
			return fmt.Errorf("watch %s: pass -release to send %s to the newly approved recipients too, "+
				"or -keep-private to approve future ones only", name, coveredText(kinds))
		}
		if *release, err = s.confirm(fmt.Sprintf("Send %s to the newly approved recipients too?", coveredText(kinds)), false); err != nil {
			return err
		}
	}
	var r detector.WatchReceipt
	if name == "case-files" {
		r, err = c.ApproveCaseFiles(ctx, id, *release, *by)
	} else {
		r, err = c.SetWatchMode(ctx, id, detector.WatchStatusEnabled, *release, *by)
	}
	if err != nil {
		if strings.Contains(err.Error(), "test page") {
			command := "nightwatch watch test " + id
			if name == "case-files" {
				command += " -route resend"
			}
			if strings.Contains(err.Error(), "send a new test page") {
				return fmt.Errorf("watch %s: %w (commands: %s, then nightwatch watch %s %s)", name, err, command, name, id)
			}
			return fmt.Errorf("watch %s: %w; send one with %s and wait for the receipt", name, err, command)
		}
		return err
	}
	printWatchReceipt(stdout, r)
	return nil
}

// watchOf returns the watch with id from the detector's list. A watch that is
// not in the list returns a zero view, and the action itself then fails.
func watchOf(ctx context.Context, c *detector.OperatorClient, id string) (detector.WatchView, error) {
	list, err := c.Watches(ctx)
	if err != nil {
		return detector.WatchView{}, err
	}
	for _, v := range list.Watches {
		if v.WatchID == id {
			return v, nil
		}
	}
	return detector.WatchView{}, nil
}

// heldKind is one kind of the watch's held deliveries and where an action
// would send it. A nil target means that the action leaves them held, for
// the reason in stays. note says more about the kind.
type heldKind struct {
	one, many string
	count     int
	target    *detector.ReleaseTarget
	stays     string
	note      string
}

func (k heldKind) text() string { return plural(k.count, k.one, k.many) }

// The kinds of held deliveries, as heldKind.one names them.
const (
	heldPage     = "page"
	heldCaseFile = "case file"
	heldNotice   = "evidence notice"
)

// heldTargets says where an action sends each kind of held delivery, or
// why it keeps a kind private.
type heldTargets struct {
	pages, caseFiles, notices             *detector.ReleaseTarget
	pagesStay, caseFilesStay, noticesStay string
	noticeNote                            string
}

// noticeContent says what a held evidence notice reveals.
const noticeContent = "Each one names the operation and counts of requests without caller identity from before the current approval."

// heldKinds lists the kinds of v's held deliveries with their targets, or
// nil when nothing is held.
func heldKinds(v detector.WatchView, t heldTargets) []heldKind {
	dw := v.DeliveryWarning
	if dw == nil {
		return nil
	}
	var out []heldKind
	if dw.HeldPages > 0 {
		out = append(out, heldKind{one: heldPage, many: "pages", count: dw.HeldPages, target: t.pages, stays: t.pagesStay})
	}
	if dw.HeldCaseFiles > 0 {
		out = append(out, heldKind{one: heldCaseFile, many: "case files", count: dw.HeldCaseFiles, target: t.caseFiles,
			stays: t.caseFilesStay})
	}
	if dw.HeldNotices > 0 {
		note := noticeContent
		if t.noticeNote != "" {
			note += " " + t.noticeNote
		}
		out = append(out, heldKind{one: heldNotice, many: "evidence notices", count: dw.HeldNotices, target: t.notices,
			stays: t.noticesStay, note: note})
	}
	return out
}

// approvalKinds lists what an enabling or a case-file approval with the
// watch's latest test page could release. An enabling covers the held
// pages and evidence notices, and the held case files when its test page
// went to route resend. A case-file approval covers only the case files.
func approvalKinds(name string, v detector.WatchView) []heldKind {
	var tested *detector.ReleaseTarget
	if v.TestPageRoute != "" {
		tested = &detector.ReleaseTarget{Route: v.TestPageRoute, TestPage: v.TestPage}
	}
	resend := tested
	if v.TestPageRoute != notifier.ProviderResend {
		resend = nil
	}
	noEmail := fmt.Sprintf("test page %d did not go to route resend, and only an email test page approves case files", v.TestPage)
	if name == "case-files" {
		return heldKinds(v, heldTargets{caseFiles: resend, pagesStay: "a case-file approval never sends pages",
			caseFilesStay: noEmail, noticesStay: "a case-file approval never sends evidence notices"})
	}
	return heldKinds(v, heldTargets{pages: tested, caseFiles: resend, notices: tested, caseFilesStay: noEmail,
		noticeNote: "-keep-private keeps each one private. If the watch is still degraded, the new recipients get one current notice instead."})
}

// printHeld shows each kind of held delivery with its count and where the
// action would send it, with the recipients that the notifier config here
// names for that route. It returns how many the action would send.
func printHeld(w io.Writer, id string, kinds []heldKind, configPath string) int {
	covered := 0
	for _, k := range kinds {
		verb, pronoun := "wait", "them"
		if k.count == 1 {
			verb, pronoun = "waits", "it"
		}
		fmt.Fprintf(w, "%s of %s %s, private, in the outbox.\n", capitalize(k.text()), id, verb)
		switch {
		case k.target != nil:
			covered += k.count
			fmt.Fprintf(w, "  A release sends %s through route %s, to the recipients that test page %d reached. "+
				"The notifier config here names:\n", pronoun, k.target.Route, k.target.TestPage)
			for _, line := range describeNamedRoute(configPath, k.target.Route) {
				fmt.Fprintln(w, "  "+line)
			}
		case k.stays != "":
			fmt.Fprintf(w, "  This action keeps %s private: %s.\n", pronoun, k.stays)
		default:
			fmt.Fprintf(w, "  This action keeps %s private: no current approval covers %s.\n", pronoun, pronoun)
		}
		if k.note != "" {
			fmt.Fprintln(w, "  "+k.note)
		}
	}
	return covered
}

// coveredText names what of kinds the action would send, such as "the 1
// page and the 2 case files".
func coveredText(kinds []heldKind) string {
	var parts []string
	for _, k := range kinds {
		if k.target != nil {
			parts = append(parts, "the "+k.text())
		}
	}
	return strings.Join(parts, " and ")
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func runWatchRelease(args []string, stdout, stderr io.Writer) error {
	s := session{interactive: isTerminal(os.Stdin), in: bufio.NewReader(os.Stdin), out: stderr}
	return watchRelease(args, s, stdout, stderr)
}

// watchRelease sends held pages, case files, evidence notices or a mix on
// under the watch's current approvals. It first shows each kind with its
// count and where the release sends it. Without -pages, -case-files or
// -notices it asks for each kind that a release can send.
func watchRelease(args []string, s session, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch release", stderr)
	pages := fs.Bool("pages", false, "release the held pages")
	caseFiles := fs.Bool("case-files", false, "release the held case files")
	notices := fs.Bool("notices", false, "release the held evidence notices")
	configPath := fs.String("notifier-config", "", "notifier config that names the recipients (default: deploy/generated/notifier.json in this checkout)")
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	defaultNotifierConfig(configPath)
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	s.stop = ctx.Done()
	v, err := watchOf(ctx, c, id)
	if err != nil {
		return err
	}
	var targets heldTargets
	if dw := v.DeliveryWarning; dw != nil {
		targets.pages, targets.caseFiles, targets.notices = dw.PageRelease, dw.CaseFileRelease, dw.NoticeRelease
	}
	kinds := heldKinds(v, targets)
	if len(kinds) == 0 {
		fmt.Fprintf(stdout, "Nothing of %s waits, private, in the outbox.\n", id)
		return nil
	}
	covered := printHeld(stdout, id, kinds, *configPath)
	if !*pages && !*caseFiles && !*notices {
		if covered == 0 {
			fmt.Fprintln(stdout, "Nothing released. A new test page and approval come first; the warning of nightwatch watch list names them.")
			return nil
		}
		if !s.interactive {
			return fmt.Errorf("watch release: pass -pages, -case-files, -notices or a mix to say what goes to the current recipients")
		}
		answers := map[string]*bool{heldPage: pages, heldCaseFile: caseFiles, heldNotice: notices}
		for _, k := range kinds {
			if k.target == nil {
				continue
			}
			if *answers[k.one], err = s.confirm(fmt.Sprintf("Release the %s?", k.text()), false); err != nil {
				return err
			}
		}
		if !*pages && !*caseFiles && !*notices {
			fmt.Fprintln(stdout, "Nothing released. What waits stays private.")
			return nil
		}
	}
	r, err := c.ReleaseHeld(ctx, id, cases.ReleaseKinds{Pages: *pages, CaseFiles: *caseFiles, Notices: *notices}, *by)
	if err != nil {
		return err
	}
	printWatchReceipt(stdout, r)
	if r.Released == 0 {
		labelLine(stdout, "Released", "Nothing. No held delivery of the asked kinds has a current approval to go out under.")
	}
	return nil
}

func runWatchDisconnect(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch disconnect", stderr)
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	r, err := c.DisconnectWatch(ctx, id, *by)
	if err != nil {
		return err
	}
	printWatchReceipt(stdout, r)
	return nil
}

// printWatchReceipt says what a watch action stopped or started, and what
// data stays.
func printWatchReceipt(w io.Writer, r detector.WatchReceipt) {
	v := r.Watch
	status := detector.WatchStatusText(v.Status)
	if !r.Changed {
		fmt.Fprintf(w, "%s was already %s. Nothing changed.\n", v.WatchID, status)
	} else {
		fmt.Fprintf(w, "%s is %s, by %s at %s.\n", v.WatchID, status, r.By, clockText(r.At))
	}
	labelLine(w, "When", v.RuleText())
	if dw := v.DeliveryWarning; dw != nil {
		labelLine(w, "Warning", dw.Text)
	}
	if r.LateMatches > 0 {
		labelLine(w, "Late", fmt.Sprintf("%s stored before this change, recorded first in %s mode.",
			plural(r.LateMatches, "match", "matches"), detector.WatchStatusText(r.PreviousMode)))
	}

	if tp := r.TestPage; tp != nil {
		by := tp.Provider
		if tp.Route != "" && tp.Route != tp.Provider {
			by = "the service of route " + tp.Route
		}
		labelLine(w, "Test page", fmt.Sprintf("%d, accepted by %s (receipt %s)", tp.DeliveryID, by, tp.ProviderRef))
		labelLine(w, "Recipients", fmt.Sprintf("The ones that test page %d reached on route %s. "+
			"After a change of recipients, send a new test page and approve again.", tp.DeliveryID, tp.Route))
	}
	switch {
	case r.Released == 1:
		labelLine(w, "Released", "1 held page, case file or evidence notice now goes to the current recipients.")
	case r.Released > 1:
		labelLine(w, "Released", fmt.Sprintf("%d held pages, case files and evidence notices now go to the current recipients.", r.Released))
	}
	if rc := r.Recovery; rc != nil {
		steps := plural(rc.TestPages, "test page", "test pages")
		switch rc.BacklogChoice {
		case "release":
			steps += ", this enabling, and the choice to send the held ones too"
		case "keep_private":
			steps += ", this enabling, and the choice to keep the held ones private"
		default:
			steps += " and this enabling"
		}
		labelLine(w, "Recovery", fmt.Sprintf("Paging was off for %s, since %s. Recovery took %s: %s.",
			durationText(rc.UnpagedSeconds), clockText(rc.HeldSince), plural(rc.RecoveryActions, "action", "actions"), steps))
	}

	wasPaging := r.PreviousMode == detector.WatchStatusEnabled
	switch v.Status {
	case detector.WatchStatusEnabled:
		first, then := "The first match of a case", "the next match pages them once, about the matches since then."
		if v.Count != nil {
			first, then = "The match that reaches the count", "they get one page once the matches since then reach the count."
		}
		labelLine(w, "Paging", "On. "+first+" pages the approved recipients once. Later matches update the case. "+
			"After an approval of new recipients, "+then)
		if a := r.Alerting; a != nil {
			labelLine(w, "Wakes you", strings.Join(a.Wakes, " "))
			if a.Check != "" {
				labelLine(w, "Check", a.Check)
			}
		}
	case detector.WatchStatusObserveOnly:
		labelLine(w, "Paging", "Off. Matches open and update a case, and nothing pages.")
	case detector.WatchStatusPaused:
		if r.Changed {
			labelLine(w, "Stopped", stoppedText(wasPaging, ""))
		}
		labelLine(w, "Not seen", "Matches that arrive while the watch is paused. Matches stored before the pause still count, "+
			"and resuming does not look back.")
	case detector.WatchStatusDisconnected:
		if r.Changed {
			labelLine(w, "Stopped", stoppedText(wasPaging, " for good"))
		}
	}
	if v.Status == detector.WatchStatusPaused || v.Status == detector.WatchStatusDisconnected {
		for i, text := range staysText(r) {
			label := ""
			if i == 0 {
				label = "Stays"
			}
			labelLine(w, label, text)
		}
		held := 0
		if dw := v.DeliveryWarning; dw != nil {
			held = min(dw.HeldPages, r.PendingPages)
		}
		if sending := r.PendingPages - held; sending > 0 {
			labelLine(w, "Pending", "The outbox still sends "+plural(sending, "page", "pages")+" of this watch.")
		}
		if held > 0 {
			labelLine(w, "Held", "The outbox holds "+plural(held, "page", "pages")+" of this watch privately. "+
				"The warning above names the next step.")
		}
		if r.Cancelled > 0 {
			labelLine(w, "Cancelled", plural(r.Cancelled, "page or case file", "pages and case files")+
				" that waited for a new test page. A disconnected watch cannot get one.")
		}
	}
	switch v.Status {
	case detector.WatchStatusPaused:
		labelLine(w, "Resume", fmt.Sprintf("nightwatch watch observe %s, or nightwatch watch enable %s to page", v.WatchID, v.WatchID))
	case detector.WatchStatusDisconnected:
		labelLine(w, "Again", "To watch this rule again, add its file again: nightwatch watch add FILE")
	}
}

// durationText writes a span of seconds as hours and minutes, such as
// "2h 13m", or as seconds under a minute.
func durationText(seconds int64) string {
	d := time.Duration(seconds) * time.Second
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", seconds)
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh %dm", int(d.Hours()), int(d.Minutes())%60)
}

func stoppedText(wasPaging bool, forGood string) string {
	if wasPaging {
		return "Matching and paging for this watch" + forGood + "."
	}
	return "Matching for this watch" + forGood + ". It was not paging."
}

// staysText lists the data that a pause or a disconnect keeps.
func staysText(r detector.WatchReceipt) []string {
	out := []string{"The watch record, so its cases keep their scope."}
	for _, c := range r.Cases {
		out = append(out, fmt.Sprintf("Case %s: %s, %s.", c.CaseID, c.State, matchesText(c.Matches, c.Conflicted)))
	}
	return append(out,
		"The log feed and its observations. The feed keeps running; see nightwatch coverage.",
		"The other alert rules, which stay on.",
		"The audit log.")
}
