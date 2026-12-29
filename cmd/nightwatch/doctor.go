package main

import (
	"fmt"
	"io"
	"runtime"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func runVersion(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("version", stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "nightwatch %s %s %s/%s\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return nil
}

func runDoctor(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("doctor", stderr)
	role := fs.String("role", "", "investigator, notifier, responder, watchman or org")
	configPath := fs.String("config", "", "path to the role's JSON config file (default: where the role's host keeps it)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	notifierSprite := fs.String("notifier-sprite", doctor.DefaultNotifierSprite, "watchman and org roles: the notifier Sprite's name")
	investigatorSprite := fs.String("investigator-sprite", doctor.DefaultInvestigatorSprite, "watchman and org roles: the investigator Sprite's name")
	evidenceAddr := fs.String("evidence-addr", doctor.DefaultEvidenceAddr, "notifier role: the evidence host:port that must not answer; org role: the host that the investigator's egress policy allows")
	afterSleep := fs.Bool("after-sleep", false, "watchman role: the Sprites had no traffic for 45 seconds, so the wake checks meet cold Sprites")
	responderSprite := fs.String("responder-sprite", "", "watchman and org roles: the responder Sprite's name, when containment is on")
	adminAddr := fs.String("admin-addr", "", "investigator role: the admin host:port that must refuse an unsigned action; notifier role: the admin host:port that must not answer; org role: the host that the responder's egress policy allows")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("doctor: unexpected argument %q", fs.Arg(0))
	}
	r, err := doctor.ParseRole(*role)
	if err != nil {
		fs.Usage()
		return fmt.Errorf("doctor: -role: %w", err)
	}

	ctx, stop := signalContext()
	defer stop()
	report := doctor.Run(ctx, doctor.Options{
		Role:               r,
		ConfigPath:         *configPath,
		NotifierSprite:     *notifierSprite,
		InvestigatorSprite: *investigatorSprite,
		EvidenceAddr:       *evidenceAddr,
		AfterSleep:         *afterSleep,
		ResponderSprite:    *responderSprite,
		AdminAddr:          *adminAddr,
	}, doctor.SystemDeps())

	write := report.WriteText
	if *asJSON {
		write = report.WriteJSON
	}
	if err := write(stdout); err != nil {
		return fmt.Errorf("doctor: write report: %w", err)
	}
	if report.Failed() {
		return fmt.Errorf("doctor: %d of %d checks failed", report.Count(doctor.Fail), len(report.Checks))
	}
	return nil
}
