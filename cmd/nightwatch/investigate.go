package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const investigateUsage = `usage: nightwatch investigate FILE [flags]

Investigates a JSON-lines log export on this computer. Nothing leaves the
computer, and nothing pages. Without -date, -from and -to, it offers the
dates that the file holds.

flags:
`

// proposalLines is how many lines the mapping proposal reads from the start
// of the file.
const proposalLines = 200

type investigateFlags struct {
	mappingPath, date, from, to, focus     string
	local, asJSON, yes                     bool
	markdownPath, reconcilePath, watchPath string
	saveMapping, source, ids, trust        string
	routes                                 string
}

// session talks to the operator. It asks nothing when stdin is not a
// terminal or the output is JSON; then every question takes its default.
type session struct {
	interactive bool
	in          *bufio.Reader
	out         io.Writer
	// stop ends a question before its answer. Without it, a question waits
	// for ever, and Ctrl-C ends the process.
	stop <-chan struct{}
}

// errInputClosed stops the run when input ends before an answer. A closed
// input is never consent: no default stands in for it, and nothing more is
// trusted or written.
var errInputClosed = errors.New("input closed before an answer, so Nightwatch stopped and wrote nothing more")

// errFileChanged stops the run when the export changes between the first
// answer and an identity approval.
var errFileChanged = errors.New("investigate: the file changed during the session; run the command again to investigate the new file")

// line asks one question. Enter takes the fallback. A partial answer
// without a newline counts as closed input.
func (s session) line(question, fallback string) (string, error) {
	if !s.interactive {
		return fallback, nil
	}
	fmt.Fprintf(s.out, "%s ", question)
	var text string
	var err error
	read := make(chan struct{})
	go func() {
		text, err = s.in.ReadString('\n')
		close(read)
	}()
	select {
	case <-read:
	case <-s.stop:
		fmt.Fprintln(s.out)
		return "", context.Canceled
	}
	if err != nil {
		fmt.Fprintln(s.out)
		return "", errInputClosed
	}
	if text = strings.TrimSpace(text); text != "" {
		return text, nil
	}
	return fallback, nil
}

func (s session) confirm(question string, fallback bool) (bool, error) {
	hint := "[y/N]"
	if fallback {
		hint = "[Y/n]"
	}
	answer, err := s.line(question+" "+hint, "")
	if err != nil {
		return false, err
	}
	switch strings.ToLower(answer) {
	case "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	}
	return fallback, nil
}

func runInvestigate(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("investigate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, investigateUsage)
		fs.PrintDefaults()
	}
	var f investigateFlags
	fs.StringVar(&f.mappingPath, "mapping", "", "an approved mapping for this source; without it, Nightwatch proposes one")
	fs.StringVar(&f.date, "date", "", "the date of the window, YYYY-MM-DD")
	fs.StringVar(&f.from, "from", "", "the start of the window, HH:MM")
	fs.StringVar(&f.to, "to", "", "the end of the window, HH:MM; 24:00 or an end before the start means the next day")
	fs.Bool("utc", true, "read -date, -from and -to as UTC")
	fs.BoolVar(&f.local, "local", false, "read -date, -from and -to in this computer's time zone")
	fs.StringVar(&f.focus, "focus", "", `an operation to lead the case, such as "GET /api/v1/items"`)
	fs.BoolVar(&f.asJSON, "json", false, "print the case as JSON and ask nothing")
	fs.StringVar(&f.markdownPath, "markdown", "", "also write the case as Markdown to this file")
	fs.StringVar(&f.reconcilePath, "reconcile", "", "write the private reconciliation list for the headline requests to this file")
	fs.StringVar(&f.watchPath, "save-watch", "", "save the proposed watch rule, in observe-only mode, to this file")
	fs.StringVar(&f.saveMapping, "save-mapping", "", "save the approved mapping to this file")
	fs.StringVar(&f.source, "source", "", "the app that wrote the logs, when the lines do not name it; without it, a temporary label")
	fs.StringVar(&f.ids, "ids", "", "are the request IDs unique across restarts and workers: yes, no or unsure (the default)")
	fs.StringVar(&f.trust, "trust", "", "comma-separated input paths that the application sets after authentication")
	fs.StringVar(&f.routes, "routes", "", "comma-separated route templates that the app serves, for logs with raw URLs, such as /v1/items/:id")
	fs.BoolVar(&f.yes, "yes", false, "do not ask before comparing")

	files, err := parseInterleaved(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(files) != 1 {
		fs.Usage()
		return errors.New("investigate: name exactly one log file")
	}
	s := session{interactive: isTerminal(os.Stdin) && !f.asJSON, in: bufio.NewReader(os.Stdin), out: stderr}
	return investigate(context.Background(), files[0], f, s, stdout, stderr)
}

func investigate(ctx context.Context, path string, f investigateFlags, s session, stdout, stderr io.Writer) error {
	m, pending, err := investigationMapping(path, f, s)
	if err != nil {
		return fmt.Errorf("investigate: %w", err)
	}

	imp, err := observe.ReadFile(ctx, path, m, observe.ReadOptions{})
	if err != nil {
		return fmt.Errorf("investigate: %w", err)
	}
	if len(m.AllowedRoutes) > 0 && s.interactive {
		if m, imp, err = recoverRoutes(ctx, path, m, imp, s); err != nil {
			return fmt.Errorf("investigate: %w", err)
		}
	}
	preview := observe.NewPreview(imp, m)
	if !f.asJSON {
		fmt.Fprintln(stdout, preview.Text())
	}
	if len(imp.Observations) == 0 {
		return errors.New("investigate: the file holds no completed requests that the mapping accepts; the preview names what is missing")
	}

	window, err := chooseWindow(f, imp.Dates, s)
	if err != nil {
		return fmt.Errorf("investigate: %w", err)
	}
	if !f.yes {
		ok, err := s.confirm(fmt.Sprintf("Compare routes locally for %s?", windowLabel(window)), true)
		if err != nil {
			return fmt.Errorf("investigate: %w", err)
		}
		if !ok {
			return errors.New("investigate: stopped before the comparison")
		}
	}

	run, err := investigateOnce(ctx, imp, m.RequestIDsUnique, window, f.focus)
	if err != nil {
		return err
	}
	defer func() { run.store.Close() }()
	if err := writeCase(stdout, run.c, preview, f.asJSON); err != nil {
		return fmt.Errorf("investigate: %w", err)
	}

	// The operation choice comes first, because a rare operation is often
	// why the operator runs the command. A reread for an identity field
	// keeps the chosen focus.
	focus := f.focus
	if s.interactive {
		if run, err = chooseFocus(ctx, run, window, s, stdout); err != nil {
			return fmt.Errorf("investigate: %w", err)
		}
		focus = run.c.Focus
	}

	// Identity fields answer later questions. Each needs its own yes, and
	// the file is read again with the approved field. Closed input here
	// keeps the case on screen and writes nothing.
	if s.interactive && len(pending) > 0 {
		changed := false
		for _, q := range pending {
			yes, err := s.confirm(followUp(q), false)
			if err != nil {
				return fmt.Errorf("investigate: %w", err)
			}
			if !yes {
				continue
			}
			if m, err = q.Accept(m); err != nil {
				return fmt.Errorf("investigate: %w", err)
			}
			changed = true
		}
		if changed {
			again, err := observe.ReadFile(ctx, path, m, observe.ReadOptions{})
			if err != nil {
				return fmt.Errorf("investigate: %w", err)
			}
			// The approval covers the file behind the first answer. A
			// different file needs its own preview and its own answers.
			if again.ImportID != imp.ImportID {
				fmt.Fprintf(stdout, "\nThe file changed after the first answer. The case above describes the earlier file. Nothing was saved.\nThis is the new file:\n%s\n", observe.NewPreview(again, m).Text())
				return errFileChanged
			}
			imp = again
			next, err := investigateOnce(ctx, imp, m.RequestIDsUnique, window, focus)
			if err != nil {
				return err
			}
			run.store.Close()
			run = next
			fmt.Fprintln(stdout, "\nThe case again, with the fields you approved:")
			if err := writeCase(stdout, run.c, observe.NewPreview(imp, m), false); err != nil {
				return fmt.Errorf("investigate: %w", err)
			}
		}
	}

	if s.interactive {
		if run, err = offerActions(ctx, run, m, s, stdout); err != nil {
			return fmt.Errorf("investigate: %w", err)
		}
	}
	return saveArtifacts(ctx, f, m, imp, run, stderr)
}

type investigation struct {
	store *inquiry.Store
	c     *inquiry.Case
}

// investigateBreadth is the breadth rule of a local investigation: the
// defaults of the detector's baseline, so a file and a feed compare alike.
var investigateBreadth = inquiry.BreadthRule{Factor: config.DefaultBreadthFactor, Floor: config.DefaultBreadthFloor}

// investigateOnce loads the observations into a fresh temporary store and
// builds a case. ownerConfirmedUnique is the owner's answer about request
// IDs; the store decides per scope whether every member names a request.
// Nothing renders until every number matches the store.
func investigateOnce(ctx context.Context, imp observe.Import, ownerConfirmedUnique bool, window inquiry.Interval, focus string) (investigation, error) {
	st, err := inquiry.OpenTemp(ctx, "", clock.System{})
	if err != nil {
		return investigation{}, fmt.Errorf("investigate: %w", err)
	}
	fail := func(err error) (investigation, error) {
		st.Close()
		return investigation{}, fmt.Errorf("investigate: %w", err)
	}
	snapshot, err := st.Import(ctx, imp.Observations, inquiry.ImportInfo{
		OwnerConfirmedUnique: ownerConfirmedUnique,
		Lines:                imp.Stats.Lines,
		Completions:          imp.Stats.Completions,
		Accepted:             imp.Stats.Accepted,
		Ignored:              imp.Stats.Ignored,
		Rejected:             imp.Stats.Rejected,
		Duplicates:           imp.Stats.Duplicates,
		Conflicts:            imp.Stats.Conflicts,
		PossibleOverlaps:     imp.Stats.PossibleOverlaps,
	})
	if err != nil {
		return fail(err)
	}
	c, err := st.Investigate(ctx, snapshot, inquiry.Question{Window: window, Focus: focus, Breadth: investigateBreadth})
	if err != nil {
		return fail(err)
	}
	if err := st.Verify(ctx, c); err != nil {
		return fail(fmt.Errorf("the case failed its own check: %w", err))
	}
	return investigation{store: st, c: c}, nil
}

func saveArtifacts(ctx context.Context, f investigateFlags, m observe.Mapping, imp observe.Import, run investigation, stderr io.Writer) error {
	if f.saveMapping != "" {
		if err := m.Save(f.saveMapping); err != nil {
			return fmt.Errorf("investigate: save the mapping: %w", err)
		}
		fmt.Fprintf(stderr, "Saved the mapping to %s. It holds field paths and rules, not values.\n", f.saveMapping)
	}
	if f.markdownPath != "" {
		md, err := run.c.Markdown()
		if err != nil {
			return fmt.Errorf("investigate: %w", err)
		}
		if err := os.WriteFile(f.markdownPath, []byte(md), 0o600); err != nil {
			return fmt.Errorf("investigate: write the Markdown case: %w", err)
		}
		fmt.Fprintf(stderr, "Wrote the case to %s.\n", f.markdownPath)
	}
	if f.reconcilePath != "" {
		if err := writeRequestList(ctx, run, f.reconcilePath, stderr); err != nil {
			return err
		}
	}
	if f.watchPath != "" {
		if err := saveWatch(run, m, f.watchPath, stderr); err != nil {
			return err
		}
	}
	return nil
}

func writeRequestList(ctx context.Context, run investigation, path string, w io.Writer) error {
	rec, err := run.store.Reconcile(ctx, run.c)
	switch {
	case errors.Is(err, inquiry.ErrNoHeadlineSubset):
		fmt.Fprintf(w, "No request list was written: %v.\n", err)
		return nil
	case err != nil:
		return fmt.Errorf("investigate: %w", err)
	}
	if err := rec.WriteFile(path); err != nil {
		return fmt.Errorf("investigate: %w", err)
	}
	fmt.Fprintf(w, "Wrote the private request list to %s. You decide whom to share it with. First rows:\n%s\n", path, rec.Preview(5))
	return nil
}

func saveWatch(run investigation, m observe.Mapping, path string, w io.Writer) error {
	if run.c.Watch == nil {
		fmt.Fprintln(w, "This case proposes no watch, so nothing was saved.")
		return nil
	}
	if err := inquiry.SaveWatch(path, *run.c.Watch, m.Version); err != nil {
		return fmt.Errorf("investigate: %w", err)
	}
	fmt.Fprintf(w, "Saved the proposed watch, in observe-only mode, to %s. It pages nobody until you enable it.\n", path)
	return nil
}

// choicePage is how many operations the choice lists at a time.
const choicePage = 10

// chooseFocus lists the window's operations with their counts, most first
// and a page at a time, so the operator can lead the case with any of them
// without typing it. A number keeps its operation on every page, and m
// lists the next page. A single operation is offered too when no successful
// completion leads the case, such as a case led by the whole window or by a
// misspelled focus, because only a case led by an operation has a request
// list and a watch. The same checked snapshot is investigated again:
// nothing is read, imported or approved again, and the case still makes no
// claim the evidence does not support.
func chooseFocus(ctx context.Context, run investigation, window inquiry.Interval, s session, stdout io.Writer) (investigation, error) {
	ops, err := run.store.Operations(ctx, run.c.Snapshot, run.c.Scope, window)
	if err != nil {
		return run, err
	}
	sum, err := run.c.Summary()
	if err != nil {
		return run, err
	}
	led := sum.FocusReads != nil && *sum.FocusReads > 0
	if len(ops) == 0 || (len(ops) == 1 && led) {
		return run, nil
	}
	shown := 0
	page := func() {
		end := min(shown+choicePage, len(ops))
		switch {
		case shown > 0:
			fmt.Fprintf(s.out, "Operations %d to %d of %d:\n", shown+1, end, len(ops))
		case end < len(ops):
			fmt.Fprintf(s.out, "\nOperations in the window, with successful counts, 1 to %d of %d:\n", end, len(ops))
		default:
			fmt.Fprintln(s.out, "\nOperations in the window, with successful counts:")
		}
		for i := shown; i < end; i++ {
			fmt.Fprintf(s.out, "  %d. %s  %d\n", i+1, ops[i].Operation, ops[i].Successful)
		}
		shown = end
	}
	page()
	var n int
	for {
		question := "Type a number to lead the case with that operation, or press Enter to keep this case:"
		if shown < len(ops) {
			question = fmt.Sprintf("Type a number to lead the case with that operation, m for %d more, or press Enter to keep this case:",
				min(choicePage, len(ops)-shown))
		}
		answer, err := s.line(question, "")
		if err != nil || answer == "" {
			return run, err
		}
		if strings.EqualFold(answer, "m") {
			if shown == len(ops) {
				fmt.Fprintln(s.out, "The list above holds every operation in the window.")
			} else {
				page()
			}
			continue
		}
		var convErr error
		if n, convErr = strconv.Atoi(answer); convErr == nil && n >= 1 && n <= shown {
			break
		}
		fmt.Fprintf(s.out, "Type a number from 1 to %d, not %q.\n", shown, answer)
	}
	c, err := run.store.Investigate(ctx, run.c.Snapshot, inquiry.Question{Window: window, Focus: ops[n-1].Operation, Service: run.c.Scope.Service, Environment: run.c.Scope.Environment})
	if err != nil {
		return run, fmt.Errorf("investigate: %w", err)
	}
	if err := run.store.Verify(ctx, c); err != nil {
		return run, fmt.Errorf("investigate: the case failed its own check: %w", err)
	}
	next := investigation{store: run.store, c: c}
	fmt.Fprintln(stdout, "\nThe case, led by the operation you chose:")
	return next, writeCase(stdout, c, observe.Preview{}, false)
}

// offerActions offers the request list and the watch at the end of the
// case, so the operator needs no flags he did not know about in advance.
// The watch and its mapping save together, so pairing needs no second run.
// When a case led by a whole operation found a credential on it that the
// earlier days do not show, b leads the case with that credential in place.
// It returns the case that the actions ended with.
func offerActions(ctx context.Context, run investigation, m observe.Mapping, s session, stdout io.Writer) (investigation, error) {
	announced := false
	for {
		lead, text, narrower := run.c.CallerLead()
		question := "Next: [s] save the request list, [w] preview the watch, or press Enter to finish:"
		if narrower {
			if !announced {
				fmt.Fprintln(s.out, text+" Type b to lead the case with them.")
				announced = true
			}
			question = "Next: [s] save the request list, [w] preview the watch, [b] lead with that credential, or press Enter to finish:"
		}
		answer, err := s.line(question, "")
		if err != nil {
			return run, err
		}
		switch strings.ToLower(answer) {
		case "":
			return run, nil
		case "b":
			if !narrower {
				fmt.Fprintf(s.out, "Type s, w or press Enter, not %q.\n", answer)
				continue
			}
			c, err := run.store.Investigate(ctx, run.c.Snapshot, inquiry.Question{Window: run.c.Window, Focus: lead.Operation,
				FocusCredential: lead.Credential, Service: run.c.Scope.Service, Environment: run.c.Scope.Environment})
			if err != nil {
				return run, fmt.Errorf("investigate: %w", err)
			}
			if err := run.store.Verify(ctx, c); err != nil {
				return run, fmt.Errorf("investigate: the case failed its own check: %w", err)
			}
			run = investigation{store: run.store, c: c}
			fmt.Fprintln(stdout, "\nThe case, led by that credential on the operation:")
			if err := writeCase(stdout, c, observe.Preview{}, false); err != nil {
				return run, err
			}
		case "s":
			path, err := s.line("Save the private request list to [nightwatch-requests.csv]:", "nightwatch-requests.csv")
			if err != nil {
				return run, err
			}
			if err := writeRequestList(ctx, run, path, s.out); err != nil {
				return run, err
			}
		case "w":
			fmt.Fprintln(s.out, run.c.WatchText())
			if run.c.Watch == nil {
				continue
			}
			save, err := s.confirm("Save this watch and its mapping together, in observe-only mode?", false)
			if err != nil {
				return run, err
			}
			if !save {
				continue
			}
			if err := saveWatch(run, m, "nightwatch-watch.json", s.out); err != nil {
				return run, err
			}
			if err := m.Save("nightwatch-mapping.json"); err != nil {
				return run, fmt.Errorf("investigate: save the mapping: %w", err)
			}
			fmt.Fprintln(s.out, "Saved the mapping to nightwatch-mapping.json. Keep both files together for pairing with the detector.")
		default:
			fmt.Fprintf(s.out, "Type s, w or press Enter, not %q.\n", answer)
		}
	}
}

// writeCase prints the case as JSON, with the import preview under
// "import", or as text with the briefing at the end.
func writeCase(w io.Writer, c *inquiry.Case, preview observe.Preview, asJSON bool) error {
	if asJSON {
		raw, err := c.JSON()
		if err != nil {
			return err
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(raw, &out); err != nil {
			return err
		}
		if out["import"], err = json.Marshal(preview); err != nil {
			return err
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	text, err := c.Text()
	if err != nil {
		return err
	}
	brief, err := c.Briefing()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\nFor the rest of the team, in three sentences:\n%s\n", text, brief)
	return err
}

// investigationMapping loads the approved mapping, or proposes one. It
// returns the identity questions to ask after the first answer: no field is
// trusted without its own yes.
func investigationMapping(path string, f investigateFlags, s session) (observe.Mapping, []observe.Question, error) {
	if f.mappingPath != "" {
		m, err := observe.LoadMapping(f.mappingPath)
		return m, nil, err
	}
	sample, err := readSample(path, proposalLines)
	if err != nil {
		return observe.Mapping{}, nil, err
	}
	return proposeMapping(path, sample, f, s)
}

// proposeMapping proposes a mapping for the file at path from a sample of
// its lines, and asks what only the owner knows.
func proposeMapping(path string, sample [][]byte, f investigateFlags, s session) (observe.Mapping, []observe.Question, error) {
	var err error
	m, questions := observe.Propose(sample)
	switch {
	case f.source != "":
		m.Source = f.source
	case m.Source == "":
		m.Source = importLabel(path)
	}
	trusted := map[string]bool{}
	for p := range strings.SplitSeq(f.trust, ",") {
		if p = strings.TrimSpace(p); p != "" {
			trusted[p] = true
		}
	}
	var pending []observe.Question
	for _, q := range questions {
		switch q.Kind {
		case observe.QuestionUnsupported:
			return observe.Mapping{}, nil, fmt.Errorf("cannot map these logs: %s", q.Text)
		case observe.QuestionRoutes:
			suggestions, err := suggestFromFile(path, m)
			if err != nil {
				return observe.Mapping{}, nil, err
			}
			if m, err = approveRoutes(m, suggestions, f.routes, s); err != nil {
				return observe.Mapping{}, nil, err
			}
		case observe.QuestionUniqueIDs:
			answer := f.ids
			if answer == "" {
				if answer, err = s.line(q.Text+" [yes/no/unsure, default unsure]", observe.AnswerUnsure); err != nil {
					return observe.Mapping{}, nil, err
				}
			}
			answer = strings.ToLower(answer)
			switch answer {
			case observe.AnswerYes, "y":
				if m, err = q.Accept(m); err != nil {
					return observe.Mapping{}, nil, err
				}
			case observe.AnswerNo, "n", observe.AnswerUnsure:
			default:
				return observe.Mapping{}, nil, fmt.Errorf("answer yes, no or unsure about request IDs, not %q", answer)
			}
		case observe.QuestionTrust:
			if trusted[q.Path] {
				if m, err = q.Accept(m); err != nil {
					return observe.Mapping{}, nil, err
				}
				continue
			}
			pending = append(pending, q)
		}
	}
	if err := m.Validate(); err != nil {
		return observe.Mapping{}, nil, fmt.Errorf("the proposed mapping is incomplete: %w", err)
	}
	return m, pending, nil
}

// maxRouteEntries bounds how often the operator may retype the templates.
const maxRouteEntries = 3

// approveRoutes asks the owner to approve the route templates for logs with
// raw URLs. The suggestions hold placeholders, never values. Enter approves
// them; typed templates replace them. -routes approves a list in scripts.
func approveRoutes(m observe.Mapping, suggestions []observe.Suggestion, routes string, s session) (observe.Mapping, error) {
	try := func(list []string) error {
		m.AllowedRoutes = list
		return m.Validate()
	}
	if routes != "" {
		if err := try(splitList(routes)); err != nil {
			return observe.Mapping{}, fmt.Errorf("the -routes templates: %w", err)
		}
		return m, nil
	}
	if !s.interactive {
		// Unreviewed suggestions can still hold a customer value, so a
		// diagnostic never prints them.
		return observe.Mapping{}, fmt.Errorf("these logs hold raw URLs; run the command in a terminal to review %d suggested route templates, or pass the templates that the app serves with -routes, such as -routes /v1/items/:id", len(suggestions))
	}
	var (
		plain  []string
		marked []observe.Suggestion
	)
	for _, sg := range suggestions {
		if sg.Review {
			marked = append(marked, sg)
		} else {
			plain = append(plain, sg.Template)
		}
	}
	fmt.Fprintln(s.out, "These logs hold raw URLs. Nightwatch keeps only an approved route template for each path, never the path itself.")
	if len(suggestions) > 0 {
		fmt.Fprintln(s.out, "These templates fit the file. Placeholders replace every part that looks like a value:")
		for i, t := range plain {
			fmt.Fprintf(s.out, "  %d. %s\n", i+1, t)
		}
		if len(marked) > 0 {
			fmt.Fprintf(s.out, "%d more keep a part that may be a customer value. Each needs its own yes. "+
				"After a no, Nightwatch offers the template with a placeholder instead.\n", len(marked))
		}
	}
	for entry := 1; entry <= maxRouteEntries; entry++ {
		question := "Type the route templates, separated by commas:"
		if len(plain) > 0 {
			question = "Press Enter to approve the templates above, or type your own, separated by commas:"
		}
		answer, err := s.line(question, "")
		if err != nil {
			return observe.Mapping{}, err
		}
		list := splitList(answer)
		if answer == "" {
			list = slices.Clone(plain)
			if list, err = reviewMarked(list, marked, s); err != nil {
				return observe.Mapping{}, err
			}
		}
		if err := try(list); err != nil {
			fmt.Fprintf(s.out, "Entry %d of %d was not accepted: %v\n", entry, maxRouteEntries, err)
			continue
		}
		fmt.Fprintf(s.out, "Approved %d route templates after %d entries. Paths that match none are counted, not kept.\n", len(list), entry)
		return m, nil
	}
	return observe.Mapping{}, fmt.Errorf("no route templates were approved after %d entries", maxRouteEntries)
}

// reviewMarked asks about each template that may keep a customer value. A
// possible customer value is saved only after its own yes, and no is the
// default. A declined template comes back with a placeholder at each marked
// part, so its lines still match, unless an approved template already
// matches the same paths.
func reviewMarked(list []string, marked []observe.Suggestion, s session) ([]string, error) {
	for _, sg := range marked {
		keep, err := s.confirm(fmt.Sprintf("Approve %s? A part of it may be a customer value, which would be saved.", sg.Template), false)
		if err != nil {
			return nil, err
		}
		if keep {
			list = append(list, sg.Template)
			continue
		}
		general := sg.WithPlaceholders()
		if slices.ContainsFunc(list, func(t string) bool { return observe.SameRoute(t, general) }) {
			fmt.Fprintf(s.out, "The approved template %s already matches these paths.\n", general)
			continue
		}
		keep, err = s.confirm(fmt.Sprintf("Approve %s instead? A placeholder replaces each part that may be a customer value.", general), true)
		if err != nil {
			return nil, err
		}
		if keep {
			list = append(list, general)
		}
	}
	return list, nil
}

// suggestFromFile suggests route templates from the whole file in one
// streaming pass, because an incident route often first appears near the
// end, and a slug becomes a placeholder only when its values are seen
// together.
func suggestFromFile(path string, m observe.Mapping) ([]observe.Suggestion, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sug := observe.NewSuggester(m)
	sc := observe.NewRecordScanner(f, 0)
	for sc.Scan() {
		sug.Add(sc.Bytes())
	}
	return sug.Suggestions(), sc.Err()
}

// recoverRoutes lets the owner add templates for completion lines that
// match none, and reads the file again after each addition. For a route
// template field it proposes templates that hold only the words and
// placeholders of the approved templates, and placeholders such as :param1,
// so it never shows a segment of those lines that no approved template
// holds.
func recoverRoutes(ctx context.Context, path string, m observe.Mapping, imp observe.Import, s session) (observe.Mapping, observe.Import, error) {
	if n := imp.Stats.RouteValues; n > 0 {
		fmt.Fprintf(s.out, "%d completion lines fit an approved template but carry a value where it has a placeholder, so Nightwatch never keeps them. The app should log the template there.\n", n)
	}
	for entry := 1; entry <= maxRouteEntries && imp.Stats.OutsideRoutes > imp.Stats.RouteValues; entry++ {
		unmatched := imp.Stats.OutsideRoutes - imp.Stats.RouteValues
		question := fmt.Sprintf("%d completion lines match no approved template. Type a template to add, or press Enter to go on:", unmatched)
		if len(imp.Proposals) > 0 {
			fmt.Fprintf(s.out, "%d completion lines match no approved template. These templates fit them, with a placeholder for each part that no approved template holds:\n", unmatched)
			for i, p := range imp.Proposals {
				note := "as the app logs it"
				if !p.Logged {
					note = "the app logs other words in its placeholders, so its lines carry a value after the approval"
				}
				fmt.Fprintf(s.out, "  %d. %s  %d lines, %s\n", i+1, p.Template, p.Completions, note)
			}
			question = "Type a number to approve that template, type your own templates, or press Enter to go on:"
		}
		answer, err := s.line(question, "")
		if err != nil {
			return m, imp, err
		}
		if answer == "" {
			break
		}
		add := splitList(answer)
		if n, err := strconv.Atoi(answer); err == nil && n >= 1 && n <= len(imp.Proposals) {
			add = []string{imp.Proposals[n-1].Template}
		}
		next := m
		next.AllowedRoutes = append(slices.Clone(m.AllowedRoutes), add...)
		if err := next.Validate(); err != nil {
			fmt.Fprintf(s.out, "Entry %d of %d was not accepted: %v\n", entry, maxRouteEntries, err)
			continue
		}
		again, err := observe.ReadFile(ctx, path, next, observe.ReadOptions{})
		if err != nil {
			return m, imp, err
		}
		m, imp = next, again
		if imp.Stats.RouteValues > 0 {
			fmt.Fprintf(s.out, "Entry %d added. %d completion lines are accepted now, and %d carry a value in the route field.\n",
				entry, imp.Stats.Accepted, imp.Stats.RouteValues)
			continue
		}
		fmt.Fprintf(s.out, "Entry %d added. %d completion lines are accepted now.\n", entry, imp.Stats.Accepted)
	}
	return m, imp, nil
}

func splitList(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// followUp phrases an identity question as the answer it unlocks.
func followUp(q observe.Question) string {
	lead := map[string]string{
		"tenant_ref":      "Which customers appear?",
		"credential_ref":  "Which credential made the requests?",
		"integration_ref": "Which integration made the requests?",
	}[q.Field]
	if lead == "" {
		return q.Text
	}
	return lead + " " + q.Text
}

var labelUnsafe = regexp.MustCompile(`[^A-Za-z0-9.:_-]+`)

// importLabel names an unknown app after its file, for this computer only.
// Pairing with Fly later binds the real app.
func importLabel(path string) string {
	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	base = strings.Trim(labelUnsafe.ReplaceAllString(base, "-"), "-")
	if base == "" {
		base = "file"
	}
	return "local-" + base[:min(len(base), 100)]
}

// chooseWindow takes the window from the flags, or offers the dates that
// the file holds. It never falls back to this computer's date.
func chooseWindow(f investigateFlags, dates []time.Time, s session) (inquiry.Interval, error) {
	loc := time.UTC
	if f.local {
		loc = time.Local
	}
	if f.date != "" || f.from != "" || f.to != "" {
		return investigationWindow(f.date, f.from, f.to, loc)
	}
	if len(dates) == 0 {
		return inquiry.Interval{}, errors.New("the file holds no dates")
	}
	latest := dates[len(dates)-1].UTC().Format("2006-01-02")
	var listed []string
	for _, d := range dates {
		listed = append(listed, d.UTC().Format("2006-01-02"))
	}
	if !s.interactive {
		return inquiry.Interval{}, fmt.Errorf("choose a window with -date, -from and -to (UTC); the file holds %s", strings.Join(listed, ", "))
	}
	fmt.Fprintf(s.out, "The file holds these UTC dates: %s.\n", strings.Join(listed, ", "))
	entry, err := s.line(fmt.Sprintf("Window in UTC: Enter for %s 00:00 to 24:00, the latest observed day, or type DATE HH:MM-HH:MM:", latest), latest)
	if err != nil {
		return inquiry.Interval{}, err
	}
	date, from, to, err := parseWindowEntry(entry, latest)
	if err != nil {
		return inquiry.Interval{}, err
	}
	if !slices.Contains(listed, date) {
		fmt.Fprintf(s.out, "The file holds no lines on %s. The case will say so.\n", date)
	}
	return investigationWindow(date, from, to, time.UTC)
}

// parseWindowEntry reads one typed window: "DATE", "DATE HH:MM-HH:MM",
// "DATE HH:MM HH:MM" or "HH:MM-HH:MM" on the latest observed date.
func parseWindowEntry(entry, latest string) (date, from, to string, err error) {
	parts := strings.Fields(entry)
	if len(parts) > 0 && strings.Contains(parts[0], ":") {
		parts = append([]string{latest}, parts...)
	}
	switch len(parts) {
	case 1:
		date, from, to = parts[0], "00:00", "24:00"
	case 2:
		var ok bool
		if from, to, ok = strings.Cut(parts[1], "-"); ok {
			date = parts[0]
		}
	case 3:
		date, from, to = parts[0], parts[1], parts[2]
	}
	_, dateErr := time.Parse("2006-01-02", date)
	if dateErr != nil || !clockTime.MatchString(from) || !clockTime.MatchString(to) {
		return "", "", "", fmt.Errorf("read the window %q: type DATE HH:MM-HH:MM, such as %s 03:30-04:00", entry, latest)
	}
	return date, from, to, nil
}

var clockTime = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$|^24:00$`)

// investigationWindow turns a date and two clock times into a half-open UTC
// interval. 24:00, or an end at or before the start, falls on the next day.
func investigationWindow(date, from, to string, loc *time.Location) (inquiry.Interval, error) {
	if date == "" || from == "" || to == "" {
		return inquiry.Interval{}, errors.New("-date, -from and -to go together")
	}
	start, err := time.ParseInLocation("2006-01-02 15:04", date+" "+from, loc)
	if err != nil {
		return inquiry.Interval{}, fmt.Errorf("read -date and -from: %w", err)
	}
	var end time.Time
	if to == "24:00" {
		day, err := time.ParseInLocation("2006-01-02", date, loc)
		if err != nil {
			return inquiry.Interval{}, fmt.Errorf("read -date: %w", err)
		}
		end = day.AddDate(0, 0, 1)
	} else if end, err = time.ParseInLocation("2006-01-02 15:04", date+" "+to, loc); err != nil {
		return inquiry.Interval{}, fmt.Errorf("read -to: %w", err)
	}
	if !end.After(start) {
		end = end.AddDate(0, 0, 1)
	}
	return inquiry.Interval{From: start.UTC(), To: end.UTC()}, nil
}

func windowLabel(w inquiry.Interval) string {
	end := w.To.Format("15:04")
	if w.To.Sub(w.From) == 24*time.Hour && w.From.Hour() == 0 && w.From.Minute() == 0 {
		end = "24:00"
	}
	return fmt.Sprintf("%s %s to %s UTC", w.From.Format("2006-01-02"), w.From.Format("15:04"), end)
}

func readSample(path string, lines int) ([][]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := observe.NewRecordScanner(f, 0)
	var out [][]byte
	for len(out) < lines && sc.Scan() {
		out = append(out, append([]byte(nil), sc.Bytes()...))
	}
	return out, sc.Err()
}

// parseInterleaved parses flags that may come before or after the
// positional arguments, and returns the positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// isTerminal reports whether f looks like a terminal. /dev/null is also a
// character device, and a script that redirects stdin from it must never
// get questions.
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(info, null)
}
