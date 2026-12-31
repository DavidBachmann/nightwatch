package main

import (
	"fmt"
	"io"
	"runtime"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
	"github.com/DavidBachmann/nightwatch/internal/setup"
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
	role := fs.String("role", "", "investigator, notifier, responder, detector or org")
	configPath := fs.String("config", "", "path to the role's JSON config file (default: where the role's host keeps it)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	notifierSprite := fs.String("notifier-sprite", doctor.DefaultNotifierSprite, "detector and org roles: the notifier Sprite's name")
	investigatorSprite := fs.String("investigator-sprite", doctor.DefaultInvestigatorSprite, "detector and org roles: the investigator Sprite's name")
	evidenceAddr := fs.String("evidence-addr", doctor.DefaultEvidenceAddr, "notifier role: the evidence host:port that must not answer; org role: the host that the investigator's egress policy allows")
	afterSleep := fs.Bool("after-sleep", false, "detector role: the Sprites had no traffic for 45 seconds, so the wake checks meet cold Sprites")
	responderSprite := fs.String("responder-sprite", "", "detector and org roles: the responder Sprite's name, when containment is on")
	adminAddr := fs.String("admin-addr", "", "investigator role: the admin host:port that must refuse an unsigned action; notifier role: the admin host:port that must not answer; org role: the host that the responder's egress policy allows")
	evidenceApp := fs.String("evidence-app", "", "org role: the evidence service's Fly app, which must have a Flycast address and no public IP address; empty skips the check")
	demoApp := fs.String("demo-app", "", "org role: the demo's Fly app, which must have a Flycast address and no public IP address; empty skips the check")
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
	deps := doctor.SystemDeps()
	// Only the org role lists IP addresses, on the operator's computer,
	// where fly is installed.
	deps.IPs = &setup.CLI{Path: "fly"}
	report := doctor.Run(ctx, doctor.Options{
		Role:               r,
		ConfigPath:         *configPath,
		NotifierSprite:     *notifierSprite,
		InvestigatorSprite: *investigatorSprite,
		EvidenceAddr:       *evidenceAddr,
		AfterSleep:         *afterSleep,
		ResponderSprite:    *responderSprite,
		AdminAddr:          *adminAddr,
		EvidenceApp:        *evidenceApp,
		DemoApp:            *demoApp,
	}, deps)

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
