package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/inquiry"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const (
	// busyWithin is the time for the highest number when the count is 1. Such
	// a rule has no time of its own.
	busyWithin = requestset.Minutes(10)
	// trialRoutes bounds the routes that a trial lists.
	trialRoutes = 3
)

var errEmptyExport = errors.New("the log export is empty")

// watchTrial is what the rule of a watch file finds in a log export. The
// rule of the detector decides what matches and what reaches the count.
type watchTrial struct {
	path    string
	rule    detect.Watch
	mapping observe.Mapping
	format  string
	stats   observe.Stats

	// requests counts the requests of the rule's app and environment.
	requests    int
	first, last time.Time
	days        map[string]bool
	operations  map[string]int
	// callers counts the requests for the operation that name a caller, and
	// outcomes those of the rule's caller.
	callers  int
	outcomes map[observe.Outcome]int
	// elsewhere counts the other requests of the rule's caller.
	elsewhere int

	matches   []time.Time
	highest   int
	highestAt time.Time
	// reached is the first match of each UTC day that reaches the count, if
	// every match may count again. The number of cases depends on who resolves
	// them, because later matches join an open case. The first case does not,
	// and no case can open on any other day.
	reached []time.Time
}

// tryWatch runs the rule of req over the log export at path. It reads files
// only.
func tryWatch(ctx context.Context, req detector.AddWatchRequest, path, mappingPath string) (*watchTrial, error) {
	m, err := trialMapping(ctx, req, path, mappingPath)
	if err != nil {
		return nil, err
	}
	// watchFile.read checked the rule.
	trigger, _ := requestset.NewTrigger(req.Outcome, req.Count, req.Within)
	t := &watchTrial{path: path, mapping: m, days: map[string]bool{}, operations: map[string]int{}, outcomes: map[observe.Outcome]int{},
		rule: detect.Watch{Source: req.Source, Service: req.Service, Environment: req.Environment, Operation: req.Operation,
			CredentialRef: req.CredentialRef, Trigger: trigger}}
	imp, err := observe.ReadFile(ctx, path, m, observe.ReadOptions{Each: t.add})
	if err != nil {
		return nil, err
	}
	s := imp.Stats
	switch {
	case s.RejectedBy[observe.ReasonRawRoutes] > 0:
		return nil, fmt.Errorf("%s of %s holds raw paths and not route templates; list the templates of the app in allowed_routes of a mapping",
			m.Fields.RouteTemplate, path)
	case s.Lines == 0:
		return nil, errEmptyExport
	case s.Completions == 0 && s.Ignored > 0 && s.OtherApps == 0:
		return nil, fmt.Errorf("no line of %s is a completed request: none has %q in %s", path, m.Completed.Equals, m.Completed.Field)
	case s.Rejected+s.Ignored == s.Lines:
		return nil, fmt.Errorf("no request of %s is readable with this mapping; the first problem is %s", path, imp.Problems[0])
	}
	t.stats, t.format = s, imp.Format
	t.count()
	return t, nil
}

// trialMapping loads the mapping, or proposes one when the proposal needs no
// decision of the owner. A watch for one caller needs a trusted caller field.
func trialMapping(ctx context.Context, req detector.AddWatchRequest, path, mappingPath string) (observe.Mapping, error) {
	if mappingPath != "" {
		m, err := observe.LoadMapping(mappingPath)
		if err != nil {
			return m, err
		}
		app := cmp.Or(m.FlyApp, m.Source)
		if strings.HasPrefix(app, "local-") {
			// investigate gives this label to an export of an unknown app.
			app = req.Source
		}
		m.Source, m.FlyApp, m.Environment = app, app, cmp.Or(m.Environment, req.Environment)
		if !req.RouteOnly && !slices.Contains(m.TrustedFields, m.Fields.CredentialRef) {
			return m, errors.New("the mapping names no trusted caller field, so this watch can match nothing. " +
				"Name the field in credential_ref and trusted_fields of the mapping")
		}
		return m, nil
	}
	if info, err := os.Stat(path); err == nil && !info.Mode().IsRegular() {
		return observe.Mapping{}, fmt.Errorf("%s is not a regular file, and a trial without -mapping reads it twice. Save the export to a file first", path)
	}
	sample, err := readSample(path, proposalLines)
	if err != nil {
		return observe.Mapping{}, err
	}
	m, questions := observe.Propose(sample)
	m.Source, m.Environment = req.Source, req.Environment
	flags, why := "", ""
	for _, q := range questions {
		switch {
		case q.Kind == observe.QuestionUnsupported && len(sample) == 0:
			return m, errEmptyExport
		case q.Kind == observe.QuestionUnsupported:
			return m, fmt.Errorf("cannot map these logs: %s", q.Text)
		case q.Kind == observe.QuestionRoutes:
			_, route, _ := strings.Cut(req.Operation, " ")
			m.AllowedRoutes = []string{route}
			flags += " -routes " + shellQuote(route)
			why += fmt.Sprintf(" %s holds raw URLs, so list every route template of the app after -routes, with commas.", q.Path)
		case q.Kind == observe.QuestionTrust && q.Field == "credential_ref" && !req.RouteOnly:
			flags += " -trust " + q.Path
			why += fmt.Sprintf(" The command trusts %s as the caller, so first check that the app sets it after it authenticates the request.", q.Path)
		}
	}
	if !req.RouteOnly && m.Fields.CredentialRef == "" {
		return m, fmt.Errorf("%s: Nightwatch found no caller field in the first %d lines. "+
			"Name it in credential_ref and trusted_fields of a mapping, and pass it with -mapping", path, proposalLines)
	}
	if flags == "" {
		return m, nil
	}
	// investigate needs a window, and asks for none when the command names it.
	imp, err := observe.Read(ctx, bytes.NewReader(bytes.Join(sample, []byte("\n"))), m, observe.ReadOptions{})
	if err == nil && len(imp.Dates) > 0 {
		flags += " -date " + imp.Dates[0].Format(time.DateOnly) + " -from 00:00 -to 24:00 -yes"
	}
	return m, fmt.Errorf("this trial needs a mapping that you approve.%s Make it with:\n\n  nightwatch investigate %s -source %s%s -save-mapping mapping.json\n\n"+
		"Then add -mapping mapping.json to this command", why, shellQuote(path), req.Source, flags)
}

// add takes one request, in file order.
func (t *watchTrial) add(o observe.Observation) {
	if !t.rule.InScope(o) {
		return
	}
	t.requests++
	if t.first.IsZero() || o.Time.Before(t.first) {
		t.first = o.Time
	}
	if o.Time.After(t.last) {
		t.last = o.Time
	}
	t.days[o.Time.Format(time.DateOnly)] = true
	t.operations[o.Operation]++

	anyOutcome := t.rule
	anyOutcome.Trigger = requestset.Trigger{Outcome: requestset.Any, Count: 1}
	switch {
	case anyOutcome.Matches(o):
		t.outcomes[o.Outcome]++
	case o.CredentialRef == t.rule.CredentialRef:
		t.elsewhere++
	}
	if o.Operation == t.rule.Operation && o.CredentialRef != "" {
		t.callers++
	}
	if t.rule.Matches(o) {
		t.matches = append(t.matches, o.Time)
	}
}

// count applies the count of the rule to the matches.
func (t *watchTrial) count() {
	slices.SortFunc(t.matches, time.Time.Compare)
	reach, high := detect.Counter{Watch: t.rule}, detect.Counter{Watch: t.rule}
	// high asks for one match more each time that the matches reach its count.
	high.Watch.Count = 1
	if !t.rule.Several() {
		high.Watch.Within = busyWithin
	}
	for _, at := range t.matches {
		if high.Add(at) {
			t.highest, t.highestAt = high.Watch.Count, at
			high.Watch.Count++
		}
		if n := len(t.reached); reach.Add(at) && (n == 0 || t.reached[n-1].Format(time.DateOnly) != at.Format(time.DateOnly)) {
			t.reached = append(t.reached, at)
		}
	}
}

func (t *watchTrial) print(w io.Writer) {
	fmt.Fprintf(w, "\n%-55s%s\n", "Trial on "+filepath.Base(t.path), "Nothing left this computer")
	days := plural(len(t.days), "day", "days")
	export := "No request of " + scopeText(t.rule.Service, t.rule.Environment) + "."
	if t.requests > 0 {
		export = fmt.Sprintf("%s on %s, %s to %s.", plural(t.requests, "request", "requests"), days, clockText(t.first), clockText(t.last))
	}
	labelLine(w, "Export", export)
	if t.format == observe.FormatFlyCLI {
		labelLine(w, "", "fly logs returns only recent lines, 100 by default. So this trial covers little time.")
	}
	if t.leftOut() {
		labelLine(w, "Left out", "Lines of the export: "+t.stats.NotCounted()+".")
	}
	if n := t.stats.PossibleOverlaps; n > 0 {
		labelLine(w, "Warning", plural(n, "line repeats", "lines repeat")+" the request ID of an earlier line. Each counts as a request of its own.")
	}
	if n := t.stats.Conflicts; n > 0 {
		labelLine(w, "Warning", plural(n, "line has", "lines have")+" the request ID of an earlier line, but other values. Only the first line counts. "+
			"The detector may count none of them, so the real result can differ.")
	}
	if len(t.matches) == 0 {
		labelLine(w, "Matches", "None. "+t.whyNone())
		return
	}
	within := t.rule.Within
	if !t.rule.Several() {
		within = busyWithin
	}
	span := plural(int(within), "minute", "minutes")
	labelLine(w, "Matches", t.rule.Requests(len(t.matches))+".")
	labelLine(w, "Busiest", fmt.Sprintf("%d within %s, at %s. Your count is %d.", t.highest, span, clockText(t.highestAt), max(t.rule.Count, 1)))
	if len(t.reached) == 0 {
		labelLine(w, "Case", fmt.Sprintf("None. The matches never reach %d within %s.", t.rule.Count, span))
		return
	}
	labelLine(w, "Case", "The first would open at "+clockText(t.reached[0])+". Later matches join it until you resolve it.")
	labelLine(w, "Days", fmt.Sprintf("A case could open on %d of the %s.", len(t.reached), days))
}

func (t *watchTrial) leftOut() bool { return t.stats.NotCounted() != "none" }

// whyNone says why no request matches, as far as the export shows it. It
// names no caller, and no route that MayHoldValueNear refuses.
func (t *watchTrial) whyNone() string {
	r, m := t.rule, t.mapping
	_, route, _ := strings.Cut(r.Operation, " ")
	text := ""
	switch {
	case m.Source != r.Source || m.Environment != r.Environment:
		return fmt.Sprintf("The mapping is for %s. The scope of the file names %s.", scopeText(m.Source, m.Environment), scopeText(r.Source, r.Environment))
	case len(m.AllowedRoutes) > 0 && !slices.Contains(m.AllowedRoutes, route):
		return fmt.Sprintf("The mapping does not approve the route %s. Nearest in the mapping: %s.", route,
			strings.Join(nearestTo(route, m.AllowedRoutes), ", "))
	case t.requests == 0 && t.stats.OtherApps > 0:
		return fmt.Sprintf("%s another Fly app than %s.", plural(t.stats.OtherApps, "line names", "lines name"), r.Source)
	case t.operations[r.Operation] == 0:
		text = "No counted request is for this operation." + t.nearest(route)
	case len(t.outcomes) == 0:
		text = t.whyNoCaller()
	default:
		var found []string
		for _, o := range requestset.Outcomes {
			if n := t.outcomes[observe.Outcome(o)]; n > 0 {
				found = append(found, requestset.Trigger{Outcome: o}.Requests(n))
			}
		}
		caller := ""
		if !r.RouteOnly() {
			caller = " by this caller"
		}
		text = fmt.Sprintf("No counted request%s has the outcome of the file. Counted for this operation: %s.", caller, strings.Join(found, ", "))
	}
	if t.leftOut() {
		text += " The lines under Left out may hold some."
	}
	return text
}

// nearest lists the operations of the export that are most like the one of
// the rule.
func (t *watchTrial) nearest(route string) string {
	text := ""
	var shown []string
	for op := range t.operations {
		// Nobody approved the routes of a mapping without a list.
		if _, logged, _ := strings.Cut(op, " "); len(t.mapping.AllowedRoutes) > 0 || !observe.MayHoldValueNear(logged, route) {
			shown = append(shown, op)
		}
	}
	if hidden := len(t.operations) - len(shown); hidden > 0 {
		text = fmt.Sprintf(" %s not shown here, because the route may hold a customer value.", plural(hidden, "operation is", "operations are"))
	}
	if len(shown) == 0 {
		return text
	}
	near := nearestTo(t.rule.Operation, shown)
	for i, op := range near {
		near[i] = fmt.Sprintf("%s (%s)", op, plural(t.operations[op], "request", "requests"))
	}
	return text + " Nearest in the export: " + strings.Join(near, ", ") + "."
}

func (t *watchTrial) whyNoCaller() string {
	called := plural(t.operations[t.rule.Operation], "counted request", "counted requests")
	switch {
	case t.callers == 0:
		return fmt.Sprintf("The operation has %s, and none names a caller.", called)
	case t.elsewhere > 0:
		return fmt.Sprintf("No counted request for this operation names this caller. The operation has %s. The caller makes %s for other operations.",
			called, plural(t.elsewhere, "request", "requests"))
	}
	return fmt.Sprintf("No counted request names this caller. The operation has %s.", called)
}

// nearestTo returns the options that are most like word, the nearest first.
func nearestTo(word string, options []string) []string {
	sorted := slices.SortedFunc(slices.Values(options), func(a, b string) int {
		return cmp.Or(cmp.Compare(inquiry.Edits(word, a), inquiry.Edits(word, b)), strings.Compare(a, b))
	})
	return sorted[:min(len(sorted), trialRoutes)]
}

// shellQuote quotes a path for a POSIX shell when it needs quotes.
func shellQuote(s string) string {
	if strings.IndexFunc(s, func(r rune) bool {
		return !(r == '/' || r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
