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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/capture"
	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/demo"
)

const demoUsage = `usage: nightwatch demo <job> [flags]

jobs:
  sync              run the approved sync job
  crawl             crawl the analytics API, as the attacker or as the backfill
  backfill-plan     print a fresh backfill job ID and run key
  backfill-receipt  sign and post the scheduler receipt for a backfill crawl
  advisory          post the fictional provider advisory to the evidence service
  capture           save what the operator pages show during one case, for a replay (private)
  publish           convert a capture into public frames for a read-only replay, to review before publishing
  render            turn public frames into a static replay site with a player
  pack              build the upload archive of a public replay site from its manifest alone
  serve             serve a public replay site from its manifest, on the public Sprite
  verify-site       check from outside that a public replay site serves exactly its manifest
  check-sprite      check through the Sprites API that the public replay Sprite stands alone
`

const captureUsage = `usage: nightwatch demo capture -out DIR [-case NW-12] [flags]

capture saves what the detector's operator pages show during one case, for a
later replay. It polls /live.json and /cases/ID/live.json, and saves each
changed answer as a frame with the detector's own time. It saves the HTML of
the live view and the case page at the start and at the end. It saves them
again when the case state or the page state changes. With each case page,
it saves the case view of the operator API, /v1/incidents/ID. It saves the
other pages at the start and at the end.

Without -case, capture follows the next case that opens. It stops when the
case reaches a final state and -tail has passed, at -max, or on Ctrl-C. It
then writes manifest.json, which lists every saved file in order. When
the case view of the end got no answer or an answer other than 200,
manifest.json says so in fixed words. nightwatch demo publish needs a
capture that stopped at a final state with a good end, unless it labels
the replay incomplete.

capture reaches the detector like the operator commands. It sends only GET
requests and follows no redirect. Plain http goes only to a loopback
address, such as the local end of fly proxy. A failed request shows as a
fixed category, such as a malformed response, and never with the text of
the answer.

The capture holds private case data. Keep it on this computer. It is not
for publishing: nightwatch demo publish converts it into public frames.

flags:
`

const keysUsage = `usage: nightwatch keys generate [-app NAME]
`

const minuteExample = "an RFC 3339 minute such as 2026-12-27T03:41:00Z"

// signalContext returns a context that ends on Ctrl-C or SIGTERM. A second
// signal ends the process at once.
func signalContext() (context.Context, context.CancelFunc) {
	stopSignals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	// A closed terminal window sends SIGHUP. nohup asks to ignore it.
	if !signal.Ignored(syscall.SIGHUP) {
		stopSignals = append(stopSignals, syscall.SIGHUP)
	}
	signaled, stop := signal.NotifyContext(context.Background(), stopSignals...)
	// The cause of signaled is the signal. An HTTP error would hold that
	// cause, and not context.Canceled.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-signaled.Done()
		stop()
		cancel()
	}()
	return ctx, stop
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func runDemoApp(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo-app", stderr)
	configPath := fs.String("config", "", "path to the JSON config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		fs.Usage()
		return errors.New("demo-app: -config is required")
	}
	cfg, err := demo.LoadAppConfig(*configPath)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	return demo.RunApp(ctx, cfg, slog.New(slog.NewJSONHandler(stdout, nil)))
}

func runDemo(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, demoUsage)
		return errors.New("demo: no job given")
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, demoUsage)
		return nil
	case "sync":
		return runDemoSync(args[1:], stdout, stderr)
	case "crawl":
		return runDemoCrawl(args[1:], stdout, stderr)
	case "backfill-plan":
		return runDemoBackfillPlan(args[1:], stdout, stderr)
	case "backfill-receipt":
		return runDemoBackfillReceipt(args[1:], stdout, stderr)
	case "advisory":
		return runDemoAdvisory(args[1:], stdout, stderr)
	case "capture":
		return runDemoCapture(args[1:], stdout, stderr)
	case "publish":
		return runDemoPublish(args[1:], stdout, stderr)
	case "render":
		return runDemoRender(args[1:], stdout, stderr)
	case "pack":
		return runDemoPack(args[1:], stdout, stderr)
	case "serve":
		return runDemoServe(args[1:], stdout, stderr)
	case "verify-site":
		return runDemoVerifySite(args[1:], stdout, stderr)
	case "check-sprite":
		return runDemoCheckSprite(args[1:], stdout, stderr)
	default:
		fmt.Fprint(stderr, demoUsage)
		return fmt.Errorf("demo: unknown job %q", args[0])
	}
}

func runDemoSync(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo sync", stderr)
	configPath := fs.String("config", "", "path to the JSON sync config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" {
		fs.Usage()
		return errors.New("demo sync: -config is required")
	}
	cfg, err := demo.LoadSyncConfig(*configPath)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	return demo.RunSync(ctx, cfg, slog.New(slog.NewJSONHandler(stdout, nil)))
}

func runDemoCrawl(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo crawl", stderr)
	target := fs.String("target", "", "base URL of the analytics API")
	tokenEnv := fs.String("token-env", "NIGHTWATCH_DEMO_INTEGRATION_TOKEN", "environment variable that holds the integration credential")
	shard := fs.String("shard", "1/1", "this shard and the shard count, as i/n")
	pages := fs.Int("pages", demo.PageCount(demo.MaxPageLimit), "pages to crawl, 100 records each")
	retries := fs.Int("retries", 0, "pages that all shards together request a second time, at the end")
	start := fs.String("start", "now", "now, next-minute, or "+minuteExample+"; a crawl for a minute starts 2 seconds into it")
	workers := fs.Int("workers", 8, "concurrent requests")
	deadline := fs.Duration("deadline", 45*time.Second, "time limit for the crawl after it starts")
	jobID := fs.String("job-id", "", "backfill job ID from backfill-plan; needs an RFC 3339 -start and the run key")
	runKeyEnv := fs.String("run-key-env", demo.RunKeyEnv, "environment variable that holds the backfill run key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		fs.Usage()
		return errors.New("demo crawl: -target is required")
	}
	i, n, err := parseShard(*shard)
	if err != nil {
		return err
	}
	token := os.Getenv(*tokenEnv)
	if token == "" {
		return fmt.Errorf("demo crawl: environment variable %s is unset or empty", *tokenEnv)
	}
	opts := demo.CrawlOptions{
		Target: *target, Token: token, Shard: i, Shards: n, Pages: *pages, Retries: *retries,
		Workers: *workers, Deadline: *deadline, JobID: *jobID,
	}
	if *jobID != "" {
		// Every shard and the receipt must name the same minute, so a
		// backfill takes no relative start.
		if *start == "now" || *start == "next-minute" {
			return fmt.Errorf("demo crawl: -job-id needs -start as %s", minuteExample)
		}
		if opts.RunKey, err = readRunKey(*runKeyEnv); err != nil {
			return fmt.Errorf("demo crawl: %w", err)
		}
	}
	if *start != "now" {
		if opts.Minute, err = demo.ParseMinute(*start, clock.System{}.Now()); err != nil {
			return fmt.Errorf("demo crawl: -start: %w", err)
		}
	}

	ctx, stop := signalContext()
	defer stop()
	sum, err := demo.Crawl(ctx, opts)
	if err != nil {
		return fmt.Errorf("demo crawl: %w", err)
	}
	fmt.Fprintf(stdout, "crawl shard %d/%d: %s", i, n, sum)
	if sum.Succeeded() != sum.Planned {
		return fmt.Errorf("demo crawl: %d of %d requests did not succeed", sum.Planned-sum.Succeeded(), sum.Planned)
	}
	return nil
}

func parseShard(s string) (shard, shards int, err error) {
	a, b, ok := strings.Cut(s, "/")
	shard, err1 := strconv.Atoi(a)
	shards, err2 := strconv.Atoi(b)
	if !ok || err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("-shard %q: want i/n, such as 2/3", s)
	}
	return shard, shards, nil
}

// readRunKey reads the backfill run key from an environment variable. A run
// key never comes from a flag, because flags show up in process lists and
// Machine configs.
func readRunKey(env string) ([]byte, error) {
	value := os.Getenv(env)
	if value == "" {
		return nil, fmt.Errorf("environment variable %s is unset or empty; run nightwatch demo backfill-plan", env)
	}
	key, err := demo.ParseRunKey(value)
	if err != nil {
		return nil, fmt.Errorf("environment variable %s: %w", env, err)
	}
	return key, nil
}

func runDemoBackfillPlan(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo backfill-plan", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	return demo.WriteBackfillPlan(stdout)
}

func runDemoBackfillReceipt(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo backfill-receipt", stderr)
	configPath := fs.String("config", "", "path to the JSON sync config file, for the evidence service and the scheduler key")
	jobID := fs.String("job-id", "", "backfill job ID, the same as the crawl's -job-id")
	minute := fs.String("minute", "", "the minute the crawl runs in, as "+minuteExample+"; post before that minute ends")
	pages := fs.Int("pages", demo.PageCount(demo.MaxPageLimit), "the crawl's -pages")
	retries := fs.Int("retries", 0, "the crawl's -retries")
	approvedBy := fs.String("approved-by", "data-team-lead", "who approved the backfill")
	runKeyEnv := fs.String("run-key-env", demo.RunKeyEnv, "environment variable that holds the backfill run key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *configPath == "" || *jobID == "" || *minute == "" {
		fs.Usage()
		return errors.New("demo backfill-receipt: -config, -job-id and -minute are required")
	}
	if *minute == "next-minute" {
		return fmt.Errorf("demo backfill-receipt: -minute must be %s, the same as the crawl's -start", minuteExample)
	}
	start, err := demo.ParseMinute(*minute, clock.System{}.Now())
	if err != nil {
		return fmt.Errorf("demo backfill-receipt: -minute: %w", err)
	}
	runKey, err := readRunKey(*runKeyEnv)
	if err != nil {
		return fmt.Errorf("demo backfill-receipt: %w", err)
	}
	cfg, err := demo.LoadSignerConfig(*configPath)
	if err != nil {
		return err
	}

	ctx, stop := signalContext()
	defer stop()
	r, status, err := demo.PostBackfillReceipt(ctx, cfg, demo.BackfillOptions{
		JobID: *jobID, RunKey: runKey, Minute: start, Pages: *pages, Retries: *retries, ApprovedBy: *approvedBy,
	})
	if err != nil {
		return fmt.Errorf("demo backfill-receipt: %w", err)
	}
	fmt.Fprintf(stdout, "backfill receipt %s: %d request IDs for %s to %s, evidence status %s\n",
		r.JobID, len(r.RequestRefs), r.WindowStart.Format(time.RFC3339), r.WindowEnd.Format(time.RFC3339), status)
	return nil
}

func runDemoAdvisory(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo advisory", stderr)
	evidenceURL := fs.String("evidence", "http://nightwatch-evidence.flycast:8080", "base URL of the evidence service")
	tokenEnv := fs.String("token-env", "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN", "environment variable that holds the detector's evidence token")
	from := fs.String("from", "", "start of the incident window, RFC 3339 (default 30 minutes ago)")
	to := fs.String("to", "", "end of the incident window, RFC 3339 (default 30 minutes from now)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	token := os.Getenv(*tokenEnv)
	if token == "" {
		return fmt.Errorf("demo advisory: environment variable %s is unset or empty", *tokenEnv)
	}
	opts := demo.AdvisoryOptions{EvidenceURL: *evidenceURL, Token: token}
	var err error
	if opts.From, err = parseOptionalTime("-from", *from); err != nil {
		return err
	}
	if opts.To, err = parseOptionalTime("-to", *to); err != nil {
		return err
	}

	ctx, stop := signalContext()
	defer stop()
	status, err := demo.PostAdvisory(ctx, opts)
	if err != nil {
		return fmt.Errorf("demo advisory: %w", err)
	}
	fmt.Fprintf(stdout, "advisory %s\n", status)
	return nil
}

func parseOptionalTime(flagName, value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("demo advisory: %s %q is not an RFC 3339 time", flagName, value)
	}
	return t, nil
}

// captureStops says why a capture stopped.
var captureStops = map[string]string{
	capture.StopFinal:        "the case reached a final state and the tail passed",
	capture.StopMax:          "it reached -max",
	capture.StopInterrupted:  "a signal such as Ctrl-C ended it",
	capture.StopUnauthorized: "the detector answered 401",
	capture.StopError:        "of an error",
}

func runDemoCapture(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("demo capture", stderr)
	out := fs.String("out", "", "new or empty directory for the capture, created with mode 0700 (required)")
	force := fs.Bool("force", false, "write into a directory that is not empty")
	caseID := fs.String("case", "", "capture this case, such as NW-12 (default: the next case that opens)")
	interval := fs.Duration("interval", time.Second, "time between polls")
	tail := fs.Duration("tail", 30*time.Second, "how long to go on capturing after the case reaches a final state")
	longest := fs.Duration("max", 20*time.Minute, "longest capture")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), captureUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("demo capture: unexpected argument %q", fs.Arg(0))
	}
	if *out == "" {
		fs.Usage()
		return errors.New("demo capture: -out is required")
	}
	ctx, stop := signalContext()
	defer stop()
	ctx, api, err := connectOperator(ctx, stderr)
	if err != nil {
		return fmt.Errorf("demo capture: %w", err)
	}
	defer api.close()
	m, err := capture.Run(ctx, capture.Options{BaseURL: api.base, Token: api.token, Dir: *out, Force: *force, CaseID: *caseID,
		Interval: *interval, Tail: *tail, Max: *longest, Log: stderr})
	if m.StopReason != "" {
		subject := m.CaseID
		if subject == "" {
			subject = "no case"
		}
		fmt.Fprintf(stdout, "Captured %s: %s, %s and %s in %s. It stopped because %s. Do not publish the capture.\n",
			subject, plural(m.FrameCount, "frame", "frames"), plural(m.PageCount, "page", "pages"),
			plural(m.ViewCount, "case view", "case views"), *out, captureStops[m.StopReason])
	}
	if m.EndError != "" {
		fmt.Fprintf(stdout, "The end of the capture is not complete: %s. nightwatch demo publish converts it only with "+
			"-allow-incomplete, labelled incomplete.\n", m.EndError)
	}
	switch {
	case errors.Is(context.Cause(ctx), errProxyStopped):
		return fmt.Errorf("demo capture: the capture is incomplete: %w", errProxyStopped)
	case err == nil:
		return nil
	case m.StopReason == capture.StopUnauthorized:
		return fmt.Errorf("demo capture: %w; check the operator token", err)
	}
	return fmt.Errorf("demo capture: %w", err)
}

func runKeys(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "generate" {
		fmt.Fprint(stderr, keysUsage)
		return errors.New("keys: want the generate subcommand")
	}
	fs := newFlagSet("keys generate", stderr)
	app := fs.String("app", "", "print only this Fly app's block")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("keys generate: unexpected argument %q", fs.Arg(0))
	}
	if err := demo.GenerateKeys(stdout, *app); err != nil {
		return fmt.Errorf("keys generate: %w", err)
	}
	return nil
}
