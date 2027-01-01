package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/setup"
)

const modulePath = "github.com/DavidBachmann/nightwatch"

func runSetup(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("setup", stderr)
	var o setup.Options
	fs.StringVar(&o.Org, "org", "", "Fly organization (default: your only one, or personal)")
	fs.StringVar(&o.Prefix, "prefix", "", "prefix of every Fly app name (default: $NIGHTWATCH_APP_PREFIX, or "+setup.DefaultPrefix+")")
	fs.StringVar(&o.Email, "email", "", "address that receives the pages")
	fs.StringVar(&o.From, "from", "", "sender of the pages, on a domain you own (default: "+setup.DefaultFrom+")")
	demo := fs.Bool("demo", false, "deploy the demo app to try Nightwatch (default: the choice of the last run, or no)")
	jobReceipts := fs.Bool("job-receipts", false, "connect the evidence service to a scheduler that signs job receipts; "+
		"-job-receipts=false deploys without them (default: the choice of the last run, else yes with the demo and no without it)")
	containment := fs.Bool("containment", false, "turn on assisted containment for the demo app: a person approves a revoke from a case, and the responder Sprite carries it out (default: the choice of the last run, or no)")
	fs.StringVar(&o.ResponderSprite, "responder-sprite", "", "responder Sprite, with containment (default: <prefix>-responder)")
	fs.StringVar(&o.InvestigatorSprite, "investigator-sprite", "", "investigator Sprite (default: <prefix>-investigator)")
	fs.StringVar(&o.NotifierSprite, "notifier-sprite", "", "notifier Sprite (default: <prefix>-notifier)")
	fs.StringVar(&o.ExpertModel, "expert-model", "", "OpenRouter model of the investigator (default: the model of the last run, else from deploy/investigator.json or its example)")
	fs.StringVar(&o.GuardModel, "guard-model", "", "another OpenRouter model for the triage (default: the -expert-model, unless the last run used another one)")
	fs.BoolVar(&o.RotateKeys, "rotate-keys", false, "replace every generated secret, then deploy and install again")
	fs.BoolVar(&o.RotateSpritesToken, "rotate-sprites-token", false, "mint a new Sprites token for the detector")
	fs.BoolVar(&o.Reinstall, "reinstall", false, "install the current release on both Sprites again, also when nothing changed")
	actions := fs.String("sprites-token-actions", setup.DefaultTokenActions, "actions of the detector's Sprites token: proxy, or proxy,start")
	fs.BoolVar(&o.Yes, "yes", false, "ask no questions: take every answer from a flag, the last run or a default")
	fs.BoolVar(&o.TestEmail, "test-email", false, "send a test email at the end; with -yes, the only way to send one")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("setup: unexpected argument %q", fs.Arg(0))
	}
	var err error
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "demo":
			o.Demo = demo
		case "job-receipts":
			o.JobReceipts = jobReceipts
		case "containment":
			o.Containment = containment
		case "sprites-token-actions":
			o.TokenActions, err = setup.ParseTokenActions(*actions)
		}
	})
	if err != nil {
		return fmt.Errorf("setup: -sprites-token-actions: %w", err)
	}
	if o.Repo, err = findRepo(); err != nil {
		return err
	}
	o.SourceVersion = gitVersion(o.Repo)

	var prompter setup.Prompter = &setup.Terminal{In: os.Stdin, Out: stdout}
	if o.Yes {
		prompter = setup.Auto{}
	}
	ctx, stop := signalContext()
	defer stop()
	return setup.Run(ctx, o, setupDeps(prompter, stdout), stdout)
}

// flyPath returns "fly" when it is not installed. Running that fails with
// exec.ErrNotFound, which becomes an install hint.
func flyPath() string {
	path, err := exec.LookPath("fly")
	if err != nil {
		return "fly"
	}
	return path
}

func setupDeps(p setup.Prompter, stdout io.Writer) setup.Deps {
	return setup.Deps{
		Fly:      &setup.CLI{Path: flyPath(), Out: stdout},
		Prompter: p,
		Builder:  setup.GoBuilder{},
		HTTP:     noRedirectClient(),
		Getenv:   os.Getenv,
	}
}

func runChannel(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("channel add telegram", stderr)
	group := fs.Bool("group", false, "send the alerts to a group instead of your private chat with the bot")
	if len(args) < 2 || args[0] != "add" || args[1] != "telegram" {
		fmt.Fprintln(stderr, "usage: nightwatch channel add telegram [-group]")
		return errors.New("channel: the only channel with a guide is telegram; docs/connectors.md shows how to describe any other one")
	}
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("channel: unexpected argument %q", fs.Arg(0))
	}
	repo, err := findRepo()
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	o := setup.Options{Repo: repo, SourceVersion: gitVersion(repo)}
	return setup.AddTelegram(ctx, o, *group, setupDeps(&setup.Terminal{In: os.Stdin, Out: stdout}, stdout), stdout)
}

func runArchive(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("archive add box", stderr)
	folder := fs.String("folder", "", "the number at the end of the folder's address in Box")
	if len(args) < 2 || args[0] != "add" || args[1] != "box" {
		fmt.Fprintln(stderr, "usage: nightwatch archive add box -folder ID")
		return errors.New("archive: the only storage with a command is box; any other one needs its own archive section in deploy/notifier.json")
	}
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("archive: unexpected argument %q", fs.Arg(0))
	}
	repo, err := findRepo()
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	o := setup.Options{Repo: repo, SourceVersion: gitVersion(repo)}
	return setup.AddBox(ctx, o, *folder, setupDeps(&setup.Terminal{In: os.Stdin, Out: stdout}, stdout), stdout)
}

// noRedirectClient never follows a redirect, which could carry a token to
// another host.
func noRedirectClient() *http.Client {
	return &http.Client{
		Timeout:       2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// findRepo returns the Nightwatch checkout that holds the working
// directory.
func findRepo() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if f, err := os.Open(filepath.Join(dir, "go.mod")); err == nil {
			line, _ := bufio.NewReader(f).ReadString('\n')
			f.Close()
			if strings.TrimSpace(line) == "module "+modulePath {
				return dir, nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("setup: run nightwatch setup inside a Nightwatch checkout, because it renders the configs and deploys from there")
		}
		dir = parent
	}
}

// gitVersion names the source for nightwatch version on the deployed
// hosts.
func gitVersion(repo string) string {
	cmd := exec.Command("git", "-C", repo, "describe", "--always", "--dirty")
	var out bytes.Buffer
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return "dev"
	}
	if v := strings.TrimSpace(out.String()); v != "" {
		return v
	}
	return "dev"
}

func runTestPage(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("test-page", stderr)
	wait := fs.Duration("wait", 3*time.Minute, "how long to wait for the delivery receipt")
	configPath := fs.String("notifier-config", "", "notifier config that names the sender and recipients (default: deploy/generated/notifier.json in this checkout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("test-page: unexpected argument %q", fs.Arg(0))
	}
	defaultNotifierConfig(configPath)
	ctx, stop := signalContext()
	defer stop()
	ctx, api, err := connectOperator(ctx, stderr)
	if err != nil {
		return fmt.Errorf("test-page: %w", err)
	}
	defer api.close()
	fmt.Fprintln(stdout, "Asking the detector to send one test page through the notifier's primary route:")
	for _, line := range describeNamedRoute(*configPath, "") {
		fmt.Fprintln(stdout, line)
	}
	return sendTestPage(ctx, &setup.TestPageClient{HTTP: noRedirectClient(), Base: api.base, Token: api.token}, *wait, stdout)
}

// defaultNotifierConfig points an empty path at the notifier config that
// setup renders in this checkout.
func defaultNotifierConfig(path *string) {
	if *path != "" {
		return
	}
	if repo, err := findRepo(); err == nil {
		*path = filepath.Join(repo, "deploy", "generated", "notifier.json")
	}
}

func sendTestPage(ctx context.Context, c *setup.TestPageClient, wait time.Duration, stdout io.Writer) error {
	tp, err := c.Send(ctx)
	if err != nil {
		return fmt.Errorf("test-page: %w", err)
	}
	fmt.Fprintf(stdout, "The detector queued test page %d; waiting for the delivery receipt\n", tp.DeliveryID)
	if tp, err = c.Wait(ctx, tp.DeliveryID, wait); err != nil {
		return fmt.Errorf("test-page: %w", err)
	}
	fmt.Fprintln(stdout, tp.Receipt())
	return nil
}
