package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/setup"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

const watchUsage = `usage: nightwatch watch <command> [flags]

commands:
  add FILE        bind the rule that investigate -save-watch wrote to the live app, preview it
                  and add it in observe-only mode: add FILE -app NAME -environment NAME
  list            show the watches, the other alert rules that are on, and the evaluation
  test W-3        send one test page for the watch, and wait for the receipt
  enable W-3      page once per case; needs an accepted test page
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
	case "list":
		return runWatchList(args[1:], stdout, stderr)
	case "test":
		return runWatchTest(args[1:], stdout, stderr)
	case "enable":
		return runWatchMode("enable", "enabled", args[1:], stdout, stderr)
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
	app := fs.String("app", "", "the app as the live feed names it, such as fictionalco-api (default: the app in the file)")
	env := fs.String("environment", "", "the environment as the live feed names it, such as production (default: the one in the file)")
	yes := fs.Bool("yes", false, "add the watch without a question; needed when stdin is not a terminal")
	by := fs.String("by", "", "your name in the audit log (default operator)")
	path, err := parseOneArg(fs, args, "the file that investigate -save-watch wrote")
	if err != nil {
		return err
	}
	w, mappingVersion, err := inquiry.LoadWatch(path)
	if err != nil {
		return err
	}
	file := w.Rule
	req := watchman.AddWatchRequest{
		Actor: *by, Source: file.Source, Service: file.Service, Environment: file.Environment, Operation: file.Operation,
		CredentialRef: file.Credential, RouteOnly: file.RouteOnly(), Outcome: string(file.Outcome), MappingVersion: mappingVersion,
	}
	switch {
	case *app != "":
		req.Source, req.Service = *app, *app
	case strings.HasPrefix(file.Source, "local-") || strings.HasPrefix(file.Service, "local-"):
		// investigate labels an export from an unknown app local-..., and
		// no live feed uses that label. A real app may start with local-,
		// so only this command refuses it, not the server.
		return fmt.Errorf("watch add: the file names %s, the label of an offline investigation; "+
			"pass the app as the live feed names it, such as -app fictionalco-api", file.Service)
	}
	if *env != "" {
		req.Environment = *env
	}
	if req.Environment == "" {
		return errors.New("watch add: the watch file names no environment; pass the one the live feed names, such as -environment production")
	}
	c, err := operatorClient()
	if err != nil {
		return err
	}
	ctx := context.Background()
	p, err := c.PreviewWatch(ctx, req)
	if err != nil {
		return err
	}
	printWatchPreview(stdout, path, mappingVersion, file, req, p)
	if p.Existing != "" {
		return fmt.Errorf("watch add: watch %s already holds this rule", p.Existing)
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

// printWatchPreview shows the binding and the rule together before the
// operator confirms: what the watch matches, what it leaves out and what
// the feed delivered so far.
func printWatchPreview(w io.Writer, path string, mappingVersion int, file inquiry.Rule, req watchman.AddWatchRequest, p watchman.WatchPreviewResponse) {
	bound := scopeText(req.Service, req.Environment)
	fmt.Fprintf(w, "%-55s%s\n", "Watch preview", "Not added yet")
	fileText := fmt.Sprintf("%s, mapping version %d", filepath.Base(path), mappingVersion)
	if file.Source != req.Source || file.Service != req.Service || file.Environment != req.Environment {
		fileText += ". It names " + scopeText(file.Service, file.Environment) + ", from the investigation"
	}
	labelLine(w, "File", fileText)
	labelLine(w, "Binding", bound+", as the live feed names it")
	caller := "credential " + req.CredentialRef
	if req.RouteOnly {
		caller = "any caller (route only)"
	}
	labelLine(w, "When", caller+" successfully calls "+req.Operation)
	if req.RouteOnly {
		labelLine(w, "Scope", "Route only. The rule matches every caller, also one that the logs do not name.")
	}

	var others []string
	for _, sc := range p.Scopes {
		if sc.Source == req.Source && sc.Service == req.Service && sc.Environment == req.Environment {
			continue
		}
		if len(others) < 3 {
			others = append(others, fmt.Sprintf("%s (%d)", scopeText(sc.Service, sc.Environment), sc.Observations))
		}
	}
	excluded := "Failed requests, and every other app and environment"
	if !req.RouteOnly {
		excluded = "Other credentials, failed requests, and every other app and environment"
	}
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
	labelLine(w, "Mode", "Observe only. The first match opens a case, later matches update it, and nothing pages until a test page succeeds and you enable the watch.")
}

// scopeText names an app and environment as the views do.
func scopeText(service, environment string) string {
	if environment == "" {
		return service + ", with no environment"
	}
	return service + " · " + environment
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
	c, err := operatorClient()
	if err != nil {
		return err
	}
	list, err := c.Watches(context.Background())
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
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s by %s\n", v.WatchID, watchman.WatchStatusText(v.Status), v.RuleText(),
				open, v.Conflicts, last, v.AddedAt.UTC().Format("2006-01-02 15:04 UTC"), v.AddedBy)
		}
		if err := tw.Flush(); err != nil {
			return err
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
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	defaultNotifierConfig(configPath)
	base, token, err := operatorEnv()
	if err != nil {
		return fmt.Errorf("watch test: %w", err)
	}
	c, err := watchman.NewOperatorClient(base, token)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	fmt.Fprintf(stdout, "Asking Watchman to send one test page for %s through the notifier's primary route:\n", id)
	for _, line := range describeRoute(*configPath) {
		fmt.Fprintln(stdout, line)
	}
	tp, err := c.WatchTestPage(ctx, id, *by)
	if err != nil {
		return fmt.Errorf("watch test: %w", err)
	}
	fmt.Fprintf(stdout, "Watchman queued test page %d for %s; waiting for the delivery receipt\n", tp.DeliveryID, tp.WatchID)
	waiter := &setup.TestPageClient{HTTP: noRedirectClient(), Base: base, Token: token}
	got, err := waiter.Wait(ctx, tp.DeliveryID, *wait)
	if err != nil {
		return fmt.Errorf("watch test: %w", err)
	}
	fmt.Fprintln(stdout, got.Receipt())
	fmt.Fprintf(stdout, "Enable the watch with nightwatch watch enable %s.\n", tp.WatchID)
	return nil
}

func runWatchMode(name, mode string, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch "+name, stderr)
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	c, err := operatorClient()
	if err != nil {
		return err
	}
	r, err := c.SetWatchMode(context.Background(), id, mode, *by)
	if err != nil {
		if mode == watchman.WatchStatusEnabled && strings.Contains(err.Error(), "test page") {
			if strings.Contains(err.Error(), "send a new test page") {
				return fmt.Errorf("watch enable: %w (commands: nightwatch watch test %s, then nightwatch watch enable %s)", err, id, id)
			}
			return fmt.Errorf("watch enable: %w; send one with nightwatch watch test %s and wait for the receipt", err, id)
		}
		return err
	}
	printWatchReceipt(stdout, r)
	return nil
}

func runWatchDisconnect(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("watch disconnect", stderr)
	by := fs.String("by", "", "your name in the audit log (default operator)")
	id, err := parseOneArg(fs, args, watchIDExample)
	if err != nil {
		return err
	}
	c, err := operatorClient()
	if err != nil {
		return err
	}
	r, err := c.DisconnectWatch(context.Background(), id, *by)
	if err != nil {
		return err
	}
	printWatchReceipt(stdout, r)
	return nil
}

// printWatchReceipt says what a watch action stopped or started, and what
// data stays.
func printWatchReceipt(w io.Writer, r watchman.WatchReceipt) {
	v := r.Watch
	status := watchman.WatchStatusText(v.Status)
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
			plural(r.LateMatches, "match", "matches"), watchman.WatchStatusText(r.PreviousMode)))
	}

	wasPaging := r.PreviousMode == watchman.WatchStatusEnabled
	switch v.Status {
	case watchman.WatchStatusEnabled:
		if tp := r.TestPage; tp != nil {
			labelLine(w, "Test page", fmt.Sprintf("%d, accepted by %s (receipt %s)", tp.DeliveryID, tp.Provider, tp.ProviderRef))
			labelLine(w, "Recipients", fmt.Sprintf("The ones that test page %d reached on route %s. "+
				"After a change of recipients, send a new test page and enable again.", tp.DeliveryID, tp.Route))
		}
		switch {
		case r.Released == 1:
			labelLine(w, "Released", "1 waiting page or case file now goes to these recipients.")
		case r.Released > 1:
			labelLine(w, "Released", fmt.Sprintf("%d waiting pages and case files now go to these recipients.", r.Released))
		}
		labelLine(w, "Paging", "On. The first match of a case pages once. Later matches update the case and never page again.")
	case watchman.WatchStatusObserveOnly:
		labelLine(w, "Paging", "Off. Matches open and update a case, and nothing pages.")
	case watchman.WatchStatusPaused:
		if r.Changed {
			labelLine(w, "Stopped", stoppedText(wasPaging, ""))
		}
		labelLine(w, "Not seen", "Matches that arrive while the watch is paused. Matches stored before the pause still count, "+
			"and resuming does not look back.")
	case watchman.WatchStatusDisconnected:
		if r.Changed {
			labelLine(w, "Stopped", stoppedText(wasPaging, " for good"))
		}
	}
	if v.Status == watchman.WatchStatusPaused || v.Status == watchman.WatchStatusDisconnected {
		for i, text := range staysText(r) {
			label := ""
			if i == 0 {
				label = "Stays"
			}
			labelLine(w, label, text)
		}
		switch {
		case r.PendingPages > 0 && v.DeliveryWarning != nil && v.Status == watchman.WatchStatusPaused:
			labelLine(w, "Pending", "The outbox holds "+plural(r.PendingPages, "page", "pages")+
				" of this watch until a new test page and enabling.")
		case r.PendingPages > 0:
			labelLine(w, "Pending", "The outbox still sends "+plural(r.PendingPages, "page", "pages")+" of this watch.")
		}
		if r.Cancelled > 0 {
			labelLine(w, "Cancelled", plural(r.Cancelled, "page or case file", "pages and case files")+
				" that waited for a new test page. A disconnected watch cannot get one.")
		}
	}
	switch v.Status {
	case watchman.WatchStatusPaused:
		labelLine(w, "Resume", fmt.Sprintf("nightwatch watch observe %s, or nightwatch watch enable %s to page", v.WatchID, v.WatchID))
	case watchman.WatchStatusDisconnected:
		labelLine(w, "Again", "To watch this rule again, add its file again: nightwatch watch add FILE")
	}
}

func stoppedText(wasPaging bool, forGood string) string {
	if wasPaging {
		return "Matching and paging for this watch" + forGood + "."
	}
	return "Matching for this watch" + forGood + ". It was not paging."
}

// staysText lists the data that a pause or a disconnect keeps.
func staysText(r watchman.WatchReceipt) []string {
	out := []string{"The watch record, so its cases keep their scope."}
	for _, c := range r.Cases {
		out = append(out, fmt.Sprintf("Case %s: %s, %s.", c.CaseID, c.State, matchesText(c.Matches, c.Conflicted)))
	}
	return append(out,
		"The log feed and its observations. The feed keeps running; see nightwatch coverage.",
		"The other alert rules, which stay on.",
		"The audit log.")
}
