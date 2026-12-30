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

	"github.com/DavidBachmann/nightwatch/internal/notifier"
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
	fs.StringVar(&o.ExpertModel, "expert-model", "", "OpenRouter model of the Expert (default: from deploy/investigator.example.json)")
	fs.StringVar(&o.GuardModel, "guard-model", "", "OpenRouter model of the Guard (default: from deploy/investigator.example.json)")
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

	flyPath, err := exec.LookPath("fly")
	if err != nil {
		// Running "fly" then fails with exec.ErrNotFound, which setup
		// turns into an install hint.
		flyPath = "fly"
	}
	var prompter setup.Prompter = &setup.Terminal{In: os.Stdin, Out: stdout}
	if o.Yes {
		prompter = setup.Auto{}
	}
	ctx, stop := signalContext()
	defer stop()
	return setup.Run(ctx, o, setup.Deps{
		Fly:      &setup.CLI{Path: flyPath, Out: stdout},
		Prompter: prompter,
		Builder:  setup.GoBuilder{},
		HTTP:     noRedirectClient(),
		Getenv:   os.Getenv,
	}, stdout)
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
	base, token, err := operatorEnv()
	if err != nil {
		return fmt.Errorf("test-page: %w", err)
	}
	ctx, stop := signalContext()
	defer stop()
	fmt.Fprintln(stdout, "Asking the detector to send one test page through the notifier's primary route:")
	for _, line := range describeRoute(*configPath) {
		fmt.Fprintln(stdout, line)
	}
	return sendTestPage(ctx, &setup.TestPageClient{HTTP: noRedirectClient(), Base: base, Token: token}, *wait, stdout)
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

// describeRoute says who receives the test page, from the notifier config
// that setup rendered and installed, so the operator sees it before the
// page goes out.
func describeRoute(path string) []string {
	cfg, err := notifier.LoadConfig(path)
	switch {
	case path == "" || err != nil:
		return []string{"  The sender and recipients are unknown here, because no notifier config was found.",
			"  The notifier sends to the recipients in its own config. Pass -notifier-config to show them."}
	case cfg.Primary == notifier.ProviderSlack && cfg.Slack != nil:
		return []string{"  Slack channel: " + cfg.Slack.ChannelID}
	case cfg.Resend != nil:
		return []string{"  From: " + cfg.Resend.From, "  To:   " + strings.Join(cfg.Resend.To, ", ")}
	}
	return []string{"  The notifier config names no primary route."}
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
