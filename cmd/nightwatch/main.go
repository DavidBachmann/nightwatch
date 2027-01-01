package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/responder"
)

const usage = `usage: nightwatch <command> [flags]

commands:
  investigate   investigate a window of a log export on this computer, offline
  pair-feed     pair a saved mapping with a Fly app's live log stream, after one preview
  setup         set up Nightwatch in a Fly organization, from this checkout
  connect       connect your Fly app to it, and learn from its last days: connect my-api
  channel       send alerts to your phone: channel add telegram
  archive       keep a PDF of each case in a document storage: archive add box -folder ID
  detector      run the always-on rule engine
  evidence      run the private evidence service
  notifier      run the notifier service on its Sprite
  investigator  run the investigator service on its Sprite
  responder     run the responder service on its Sprite
  demo-app      run the demo analytics API
  demo          run a demo job: sync, crawl, backfill-plan, backfill-receipt, advisory, and for the
                public replay capture, publish, render, pack, serve, verify-site and check-sprite
  simulate      run the whole system on this machine, with no Fly account
  keys          print fresh secrets for every app: keys generate
  doctor        check that a role reaches only what it should: doctor -role NAME
  version       print the version

operator commands. They start fly proxy and use the token that setup saved:
  open          open the case page in your browser, until Ctrl-C: open [NW-42]
  incidents     list the incidents
  coverage      show what the detector sees of each paired live feed, its gaps and its baseline
  history       send the approved completions of a log export as a feed's history: history import FILE -feed NAME -config FILE
  inspect       show one case: inspect NW-42 [-json|-markdown]
  acknowledge   record that you have seen a case: acknowledge NW-42
  resolve       close a case: resolve NW-42 -reason "..."
  test-page     send one test page with a fixed text, and wait for the receipt
  watch         check, add, list, test, enable, observe, pause or disconnect a watch: watch add FILE

NIGHTWATCH_APP_PREFIX chooses one of several deployments. NIGHTWATCH_TOKEN and NIGHTWATCH_URL
(default http://localhost:18081) replace the saved token and the proxy.
`

func main() {
	err := run(os.Args[1:], os.Stdout, os.Stderr)
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(os.Stderr, "nightwatch: stopped")
		os.Exit(130)
	default:
		fmt.Fprintln(os.Stderr, "nightwatch:", err)
		if hint := operatorHint(err); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return errors.New("no command given")
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return nil
	case "investigate":
		return runInvestigate(args[1:], stdout, stderr)
	case "pair-feed":
		return runPairFeed(args[1:], stdout, stderr)
	case "setup":
		return runSetup(args[1:], stdout, stderr)
	case "connect":
		return runConnect(args[1:], stdout, stderr)
	case "channel":
		return runChannel(args[1:], stdout, stderr)
	case "archive":
		return runArchive(args[1:], stdout, stderr)
	case "detector":
		return runDetector(args[1:], stdout, stderr)
	case "evidence":
		return runEvidence(args[1:], stdout, stderr)
	case "notifier":
		return runNotifier(args[1:], stdout, stderr)
	case "investigator":
		return runInvestigator(args[1:], stdout, stderr)
	case "responder":
		return runResponder(args[1:], stdout, stderr)
	case "demo-app":
		return runDemoApp(args[1:], stdout, stderr)
	case "demo":
		return runDemo(args[1:], stdout, stderr)
	case "simulate":
		return runSimulate(args[1:], stdout, stderr)
	case "keys":
		return runKeys(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "open":
		return runOpen(args[1:], stdout, stderr)
	case "incidents":
		return runIncidents(args[1:], stdout, stderr)
	case "coverage":
		return runCoverage(args[1:], stdout, stderr)
	case "history":
		return runHistory(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdout, stderr)
	case "acknowledge":
		return runAcknowledge(args[1:], stdout, stderr)
	case "resolve":
		return runResolve(args[1:], stdout, stderr)
	case "test-page":
		return runTestPage(args[1:], stdout, stderr)
	case "watch":
		return runWatch(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runDetector(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("detector", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the JSON config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		fs.Usage()
		return errors.New("detector: -config is required")
	}

	cfg, err := config.Load(*configPath, os.Getenv)
	if err != nil {
		return err
	}

	log := slog.New(slog.NewJSONHandler(stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		// Restore the default signal behaviour, so a second Ctrl-C ends
		// the process at once.
		stop()
	}()
	// A build without -ldflags keeps "dev". The detector then shows the VCS
	// revision that Go recorded, which names the build more precisely.
	v := version
	if v == "dev" {
		v = ""
	}
	return detector.Serve(ctx, cfg, log, v)
}

func runNotifier(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("notifier", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the JSON config file")
	check := fs.Bool("check", false, "validate the config file and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		fs.Usage()
		return errors.New("notifier: -config is required")
	}

	cfg, err := notifier.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	if *check {
		fmt.Fprintf(stdout, "notifier: config %s is valid\n", *configPath)
		return nil
	}

	log := slog.New(slog.NewJSONHandler(stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		// A second Ctrl-C ends the process at once.
		stop()
	}()
	return notifier.Run(ctx, cfg, log)
}

func runResponder(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("responder", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the JSON config file")
	check := fs.Bool("check", false, "validate the config file and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		fs.Usage()
		return errors.New("responder: -config is required")
	}
	cfg, err := responder.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	if *check {
		fmt.Fprintf(stdout, "responder: config %s is valid\n", *configPath)
		return nil
	}
	log := slog.New(slog.NewJSONHandler(stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
	}()
	return responder.Run(ctx, cfg, log)
}

func runInvestigator(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("investigator", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to the JSON config file")
	check := fs.Bool("check", false, "load and validate the config, then exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		fs.Usage()
		return errors.New("investigator: -config is required")
	}

	cfg, err := investigator.LoadConfig(*configPath)
	if err != nil {
		return err
	}
	if *check {
		fmt.Fprintln(stdout, "investigator config is valid")
		return nil
	}

	log := slog.New(slog.NewJSONHandler(stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		// A second Ctrl-C ends the process at once.
		stop()
	}()
	return investigator.Run(ctx, cfg, log)
}
