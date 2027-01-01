package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

const historyUsage = `usage: nightwatch history import FILE -feed NAME -config FILE [-mapping FILE] [flags]

Store a log export as the history of a paired feed, so that its baseline has
earlier windows to compare with. The export stays on this computer: the
command reads it with the feed's approved mapping and routes, shows what it
will send, and after you confirm it sends only the approved observations.

The detector keeps only the time before the feed's first live observation, and
refuses an export that overlaps history that the feed already holds. History
counts for the baseline only: it never opens a case, matches a watch or
verifies the feed.

flags:
`

type historyFlags struct {
	feed, configPath, mappingPath, by string
	yes                               bool
}

func runHistory(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("history import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, historyUsage)
		fs.PrintDefaults()
	}
	var f historyFlags
	fs.StringVar(&f.feed, "feed", "", "the name of the paired feed (required)")
	fs.StringVar(&f.configPath, "config", "", "the detector config that pairs the feed (required)")
	fs.StringVar(&f.mappingPath, "mapping", "", "the feed's approved mapping on this computer (default the feed's mapping_path)")
	fs.StringVar(&f.by, "by", "", "your name in the audit log (default operator)")
	fs.BoolVar(&f.yes, "yes", false, "send without asking, after the preview")
	if len(args) == 0 || args[0] != "import" {
		fs.Usage()
		return errors.New("history: the command is history import FILE -feed NAME -config FILE")
	}
	path, err := parseOneArg(fs, args[1:], "an export file")
	if err != nil {
		return err
	}
	if f.feed == "" || f.configPath == "" {
		fs.Usage()
		return errors.New("history import: -feed and -config are required")
	}
	s := session{interactive: isTerminal(os.Stdin), in: bufio.NewReader(os.Stdin), out: stderr}
	ctx, stop := signalContext()
	defer stop()
	s.stop = ctx.Done()
	return importHistory(ctx, path, f, s, stdout, stderr)
}

// historyPlan is what the preview shows and what confirmation sends.
type historyPlan struct {
	entry       config.Feed
	destination string
	stats       observe.Stats
	first, last time.Time
	upload      detector.HistoryUpload
	// observations are the ones of the upload, as the reader gave them.
	observations []observe.Observation
	unapproved   int
}

func importHistory(ctx context.Context, path string, f historyFlags, s session, stdout, stderr io.Writer) error {
	p, err := prepareHistory(ctx, path, f)
	if err != nil {
		return fmt.Errorf("history import: %w", err)
	}
	ctx, api, err := connectOperator(ctx, stderr)
	if err != nil {
		return fmt.Errorf("history import: %w", err)
	}
	defer api.close()
	p.destination = api.name
	fmt.Fprint(stderr, p.text())
	switch {
	case f.yes:
	case !s.interactive:
		return errors.New("history import: read the preview, then run again with -yes to send")
	default:
		ok, err := s.confirm("Send these completions?", false)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(stderr, "Nothing was sent.")
			return nil
		}
	}
	c, err := detector.NewOperatorClient(api.base, api.token)
	if err != nil {
		return err
	}
	res, err := c.ImportHistory(ctx, f.feed, f.by, p.upload)
	if err != nil {
		return fmt.Errorf("history import: %w", err)
	}
	if res.Stored == 0 {
		fmt.Fprintf(stdout, "Stored nothing as the history of %s: %d sent, %d duplicates, %d skipped.\n",
			res.Feed, res.Accepted, res.Duplicates, res.Skipped)
	} else {
		fmt.Fprintf(stdout, "Stored %d completions from %s to %s as the history of %s.\n", res.Stored, clockText(*res.First),
			clockText(*res.Last), res.Feed)
		fmt.Fprintf(stdout, "%d sent, %d duplicates, %d conflicts.\n", res.Accepted, res.Duplicates, res.Conflicts)
	}
	if res.Skipped > 0 {
		fmt.Fprintf(stdout, "%d completions at or after %s were skipped: the live feed covers that time.\n", res.Skipped,
			clockText(res.Cutoff))
	}
	if res.Spans > 1 {
		fmt.Fprintf(stdout, "The export has %d stretches. The baseline counts the holes between them as not observed.\n", res.Spans)
	}
	fmt.Fprintln(stdout, "History counts for the baseline only. It never opens a case, matches a watch or verifies the feed.")
	return nil
}

// prepareHistory reads the export with the feed's approved mapping, bound
// as the detector binds it, and keeps only the approved fields.
func prepareHistory(ctx context.Context, path string, f historyFlags) (historyPlan, error) {
	data, err := os.ReadFile(f.configPath)
	if err != nil {
		return historyPlan{}, err
	}
	_, _, feeds, err := feedsValue(data)
	if err != nil {
		return historyPlan{}, fmt.Errorf("%s: %w", f.configPath, err)
	}
	var p historyPlan
	found := false
	for i, raw := range feeds {
		var e config.Feed
		if err := json.Unmarshal(raw, &e); err != nil {
			return historyPlan{}, fmt.Errorf("%s: feeds[%d]: %w", f.configPath, i, err)
		}
		if e.Name == f.feed {
			p.entry, found = e, true
		}
	}
	if !found {
		return historyPlan{}, fmt.Errorf("%s pairs no feed named %s", f.configPath, f.feed)
	}
	mappingPath := f.mappingPath
	if mappingPath == "" {
		mappingPath = p.entry.MappingPath
	}
	mdata, err := os.ReadFile(mappingPath)
	if err != nil {
		return historyPlan{}, fmt.Errorf("the feed's mapping: %w; give it with -mapping", err)
	}
	if sum := sha256.Sum256(mdata); p.entry.MappingSHA256 != "" && hex.EncodeToString(sum[:]) != strings.ToLower(p.entry.MappingSHA256) {
		return historyPlan{}, fmt.Errorf("%s is not the mapping that the feed %s approved", mappingPath, f.feed)
	}
	if p, err = readHistory(ctx, path, p.entry, mdata); err != nil {
		return historyPlan{}, err
	}
	switch n := len(p.upload.Observations); {
	case n == 0:
		return historyPlan{}, errors.New("the export holds no completion that the feed accepts, so there is nothing to send")
	case n > detector.MaxHistoryObservations:
		return historyPlan{}, fmt.Errorf("the export holds %d completions, more than the %d of one import; split it by date",
			n, detector.MaxHistoryObservations)
	}
	return p, nil
}

// readHistory reads the requests that the feed e accepts from an export.
func readHistory(ctx context.Context, path string, e config.Feed, mapping []byte) (historyPlan, error) {
	p := historyPlan{entry: e}
	m, err := observe.ParseMapping(mapping)
	if err != nil {
		return historyPlan{}, err
	}
	b := observe.Binding{FlyApp: p.entry.FlyApp, Environment: p.entry.Environment, Routes: p.entry.AllowedRoutes}
	bound, err := observe.Bind(m, b)
	if err != nil {
		return historyPlan{}, err
	}
	if p.upload.Binding, err = feed.BindingDigest(m, b); err != nil {
		return historyPlan{}, err
	}
	imp, err := observe.ReadFile(ctx, path, bound, observe.ReadOptions{KeepUnapprovedRoutes: p.entry.DetectNewRoutes})
	if err != nil {
		return historyPlan{}, err
	}
	p.stats, p.first, p.last = imp.Stats, imp.First, imp.Last
	p.upload.Lines = imp.Stats.Lines
	p.observations = imp.Observations
	p.upload.Observations = make([]detector.HistoryObservation, 0, len(imp.Observations))
	for _, o := range imp.Observations {
		p.upload.Observations = append(p.upload.Observations, detector.NewHistoryObservation(o))
		if o.UnapprovedRoute {
			p.unapproved++
		}
	}
	return p, nil
}

// text is the preview: where the observations go, the period they cover,
// what leaves this computer and what stays.
func (p historyPlan) text() string {
	e, st := p.entry, p.stats
	obs := p.upload.Observations
	var b bytes.Buffer
	tw := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "%s in %s\tImport history: preview\n\n", e.FlyApp, e.Environment)
	fmt.Fprintf(tw, "To\tthe feed %s at %s\n", e.Name, p.destination)
	fmt.Fprintf(tw, "Period\t%s to %s\n", clockText(p.first), clockText(p.last))
	fmt.Fprintf(tw, "Send\t%d completions on the approved routes\n", len(obs)-p.unapproved)
	if p.unapproved > 0 {
		fmt.Fprintf(tw, "\t%d completions on new routes, stored as unapproved. Watches ignore them.\n", p.unapproved)
		fmt.Fprintf(tw, "\tTheir routes keep only the words and placeholders of the approved templates. %s stands for every other part.\n", observe.UnknownSegment)
	}
	fmt.Fprintf(tw, "Fields\tthe time, operation and status, and the IDs and refs that the mapping names.\n")
	fmt.Fprintf(tw, "\tNo raw line, path, header or other field leaves this computer.\n")
	excluded := []struct {
		n    int
		text string
	}{
		{st.OutsideRoutes - st.RouteValues + st.AmbiguousRoutes, "on other routes: counted, never sent"},
		{st.RouteValues, "with a value in the route field: counted, never sent"},
		{st.Rejected, "rejected for a missing or invalid field: never sent"},
		{st.UnsupportedMethod + st.UnsupportedStatus, "with an unsupported method or status: never sent"},
		{st.OtherApps, "from other apps: never sent"},
		{st.Conflicts, "that share a request ID with other values: never sent"},
	}
	label := "Exclude"
	for _, x := range excluded {
		if x.n > 0 {
			fmt.Fprintf(tw, "%s\t%d lines %s\n", label, x.n, x.text)
			label = ""
		}
	}
	if label != "" {
		fmt.Fprintf(tw, "Exclude\tno line\n")
	}
	fmt.Fprintf(tw, "History\tThe detector keeps only the completions before the feed's first live observation.\n")
	fmt.Fprintf(tw, "\tIt counts for the baseline only and never opens a case, matches a watch or verifies the feed.\n")
	fmt.Fprintln(tw)
	tw.Flush()
	return b.String()
}
