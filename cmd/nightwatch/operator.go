package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// parseCaseArgs parses flags that may come before or after the case ID, as
// in inspect NW-42 -json.
func parseCaseArgs(fs *flag.FlagSet, args []string) (string, error) {
	return parseOneArg(fs, args, "a case ID such as NW-42")
}

// parseOneArg parses flags that may come before or after the one
// argument, which what describes.
func parseOneArg(fs *flag.FlagSet, args []string, what string) (string, error) {
	if err := fs.Parse(args); err != nil {
		return "", err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return "", fmt.Errorf("%s: %s is required", fs.Name(), what)
	}
	arg := fs.Arg(0)
	if err := fs.Parse(fs.Args()[1:]); err != nil {
		return "", err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return "", fmt.Errorf("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
	}
	return arg, nil
}

func runIncidents(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("incidents", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	list, err := c.Incidents(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "No incidents. This is not proof of safety: nightwatch coverage shows what the detector can see.")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 3, ' ', 0)
	fmt.Fprintln(tw, "CASE\tSTATUS\tSEVERITY\tFINDING\tINTEGRATION\tOPENED")
	for _, inc := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", inc.CaseID, inc.StatusLabel, inc.Severity, inc.Title,
			inc.IntegrationRef, inc.OpenedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	return writeBaselineCases(stdout, list)
}

// writeBaselineCases lists the break of each baseline case: what broke, its
// latest window, the comparison period and how many members it holds.
func writeBaselineCases(w io.Writer, list []detector.IncidentSummary) error {
	tw := tabwriter.NewWriter(w, 0, 4, 3, ' ', 0)
	header := false
	for _, inc := range list {
		b := inc.Baseline
		if b == nil {
			continue
		}
		if !header {
			fmt.Fprintln(tw, "\nBASELINE CASE\tFEED\tBREAK\tLATEST WINDOW\tPERIOD\tWINDOWS\tMEMBERS")
			header = true
		}
		caller := "any credential"
		switch {
		case b.CredentialRef != "":
			caller = "credential " + b.CredentialRef
		case b.NoCredential:
			caller = "completions without a credential"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s of %s on %s\t%s to %s UTC\t%s\t%d\t%d\n", inc.CaseID, b.Feed, b.Kind, caller, b.Operation,
			b.WindowStart.UTC().Format("2006-01-02 15:04"), b.WindowEnd.UTC().Format("15:04"), b.Period, b.Windows, b.Members)
	}
	if header {
		fmt.Fprintln(tw, "\nnightwatch inspect CASE shows the checked facts of a baseline case.")
	}
	return tw.Flush()
}

func runInspect(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print the case as JSON")
	asMarkdown := fs.Bool("markdown", false, "print the case file in Markdown")
	caseID, err := parseCaseArgs(fs, args)
	if err != nil {
		return err
	}
	if *asJSON && *asMarkdown {
		return errors.New("inspect: choose one of -json and -markdown")
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	v, raw, err := c.Incident(ctx, caseID)
	if err != nil {
		return err
	}
	switch {
	case *asJSON:
		var b bytes.Buffer
		if err := json.Indent(&b, raw, "", "  "); err != nil {
			return fmt.Errorf("format JSON: %w", err)
		}
		b.WriteByte('\n')
		_, err = stdout.Write(b.Bytes())
		return err
	case *asMarkdown:
		detector.RenderMarkdown(stdout, v)
	default:
		detector.RenderTerminal(stdout, v)
	}
	return nil
}

func runAcknowledge(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("acknowledge", flag.ContinueOnError)
	fs.SetOutput(stderr)
	by := fs.String("by", "", "your name in the audit log (default operator)")
	caseID, err := parseCaseArgs(fs, args)
	if err != nil {
		return err
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	res, err := c.Acknowledge(ctx, caseID, *by)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s is acknowledged by %s at %s.%s\n", res.CaseID, res.By, clockText(res.At), stateNote(res.State))
	return nil
}

// stateNote tells what an acknowledgement leaves running.
func stateNote(state string) string {
	switch state {
	case "investigating", "triaging":
		return " The investigation continues."
	case "resolved":
		return " The case is resolved."
	}
	return ""
}

func runResolve(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reason := fs.String("reason", "", "why the case is closed, at most 500 characters (required)")
	by := fs.String("by", "", "your name in the audit log (default operator)")
	caseID, err := parseCaseArgs(fs, args)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*reason) == "" {
		fs.Usage()
		return errors.New("resolve: -reason is required")
	}
	ctx, c, done, err := operatorClient(stderr)
	if err != nil {
		return err
	}
	defer done()
	res, err := c.Resolve(ctx, caseID, *by, *reason)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s resolved by %s at %s. The next spike opens a new case.\n", res.CaseID, res.By, clockText(res.At))
	if res.ExportQueued {
		fmt.Fprintln(stdout, "The case file goes to the owner by email.")
	}
	return nil
}

func clockText(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") }
