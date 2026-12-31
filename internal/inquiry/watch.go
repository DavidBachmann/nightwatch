package inquiry

import (
	"bytes"
	"cmp"
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

// Rule is an exact-operation watch: a request of one operation in one app
// and environment, by one credential when the logs name it. A proposed rule
// is about successful requests.
type Rule struct {
	Source      string
	Service     string
	Environment string
	Operation   string
	// Credential is empty for a route-only rule, which matches any caller.
	Credential string
	Outcome    observe.Outcome
}

// RouteOnly reports whether the rule matches the operation from any caller.
func (r Rule) RouteOnly() bool { return r.Credential == "" }

func (r Rule) scope() Scope {
	return Scope{Source: r.Source, Service: r.Service, Environment: r.Environment}
}

func (r Rule) selector(w Interval) Selector {
	return Selector{Window: w, Operation: r.Operation, Credential: r.Credential}
}

// WatchMode is what a saved watch does when it matches.
type WatchMode string

// WatchObserveOnly records matches and pages nobody. It is the default, and
// the only mode on day one.
const WatchObserveOnly WatchMode = "observe_only"

// WatchPreview is the proposed rule and how often it would have matched in
// the supplied history. The history counts are facts of Subset.
type WatchPreview struct {
	Rule   Rule
	Subset string
	Mode   WatchMode
	// Name, Investigate and Notify are the operator's words in a watch file.
	// Each is optional, and only LoadWatch sets them. Investigate is the
	// question that a match asks the investigator, and Notify the notifier
	// route of the watch's test page.
	Name        string
	Investigate string
	Notify      string
	// Trigger is what opens a case, which only LoadWatch reads. A proposed
	// rule has the default, so no stored case holds the field.
	Trigger requestset.Trigger `json:"-"`
}

// WatchText renders the preview of the proposed watch, or says why the case
// proposes none.
func (c *Case) WatchText() string {
	var b strings.Builder
	c.writeWatch(&b, newReader(c))
	return b.String()
}

func (c *Case) writeWatch(b *strings.Builder, r *reader) {
	if c.Watch == nil {
		b.WriteString("No watch proposed. " + noWatchReason(r, c) + "\n")
		return
	}
	w := c.Watch
	head := w.Rule.Source
	if w.Rule.Environment != "" {
		head += " in " + w.Rule.Environment
	}
	fmt.Fprintf(b, "%-44s Preview only\n", head)
	if w.Rule.RouteOnly() {
		fmt.Fprintf(b, "When        any caller successfully calls %s\n", w.Rule.Operation)
		b.WriteString("Scope       Route only. " + routeOnlyReason(r, w.Subset) + "\n")
	} else {
		fmt.Fprintf(b, "When        credential %s successfully calls %s\n", w.Rule.Credential, w.Rule.Operation)
	}
	periods := r.fact(w.Subset, MetricPeriodsObserved)
	matched := r.fact(w.Subset, MetricPeriodsWithMatch)
	matching := r.fact(w.Subset, MetricMatching)
	fmt.Fprintf(b, "History     %d of %s had a match, %s\n", matched.int(),
		plural(periods.int(), "observed period", "observed periods"), count(matching.int(), matching.Unit, "matching"))
	b.WriteString("Alert       The first match opens a case. Later matches update it.\n")
	b.WriteString("Paging      Off. A test page must succeed before this rule can page.\n")
	b.WriteString("Options     Observe only (default)    Dismiss\n")
}

// routeOnlyReason says why a rule matches every caller.
func routeOnlyReason(r *reader, ref string) string {
	k := r.fact(ref, MetricDistinctCredentials)
	switch {
	case k.known():
		return plural(k.int(), "credential appears", "credentials appear") + " in these completions, so this rule matches every caller."
	case k.Coverage == CoverageIncomplete:
		return "Some of these completions have no credential ID, so this rule matches every caller."
	}
	return "These logs cannot identify the credential, so this rule matches every caller. " +
		"A rule for one credential needs a credential field that the app sets after authentication."
}

// noWatchReason says why a case proposes no watch.
func noWatchReason(r *reader, c *Case) string {
	head := c.Headline.Subset
	n := r.fact(head, MetricSuccessful)
	switch {
	case !n.known():
		return "The source has no observations in the window."
	case c.Unapproved:
		return "The operation is on a route that the owner has not approved, so no watch can match it. " +
			"Approve the route with nightwatch pair-feed first."
	case head == windowSubset && r.fullyObserved() >= MinPriorWindows:
		return "No operation in the window is new, so no single operation leads this case."
	case head == windowSubset:
		return "Too few prior windows are fully observed to find a new operation. Run the investigation with a focus to watch one operation."
	case r.focusAbsent():
		return "No date in this export has " + manyOf(n.Unit) + " for " + r.selector(head).Operation + "."
	}
	return "The window holds no successful " + manyOf(n.Unit) + " for " + r.selector(head).Operation + "."
}

// savedWatch is the file SaveWatch writes: the rule's scope, the mapping
// version and the rule. It holds no history and no customer IDs. An
// operator may add name, investigate and notify, and to the rule count and
// within.
type savedWatch struct {
	Version        int            `json:"version"`
	Name           string         `json:"name,omitempty"`
	Investigate    string         `json:"investigate,omitempty"`
	Notify         string         `json:"notify,omitempty"`
	MappingVersion int            `json:"mapping_version"`
	Scope          savedScope     `json:"scope"`
	Rule           savedWatchRule `json:"rule"`
}

type savedScope struct {
	Source      string `json:"source"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
}

type savedWatchRule struct {
	Match         string `json:"match"`
	Operation     string `json:"operation"`
	CredentialRef string `json:"credential_ref,omitempty"`
	RouteOnly     bool   `json:"route_only"`
	Outcome       string `json:"outcome"`
	// Count and Within open a case only at that many requests within that
	// time, such as 5 and 10m.
	Count  *int               `json:"count,omitempty"`
	Within requestset.Minutes `json:"within,omitzero"`
	Mode   WatchMode          `json:"mode"`
}

// SaveWatch writes the proposed rule to path as private JSON. It writes
// only the rule's scope, the mapping version and the rule.
func SaveWatch(path string, w WatchPreview, mappingVersion int) error {
	if w.Rule.Operation == "" || w.Rule.Source == "" {
		return errors.New("save watch: the rule needs a source and an operation")
	}
	if w.Rule.Outcome != observe.OutcomeSuccess {
		return errors.New("save watch: the rule must match successful completions")
	}
	if mappingVersion < 1 {
		return errors.New("save watch: the mapping version must be 1 or more")
	}
	mode := w.Mode
	if mode == "" {
		mode = WatchObserveOnly
	}
	if mode != WatchObserveOnly {
		return fmt.Errorf("save watch: mode %q is not available", mode)
	}
	data, err := json.MarshalIndent(savedWatch{
		Version:        1,
		MappingVersion: mappingVersion,
		Scope:          savedScope{Source: w.Rule.Source, Service: w.Rule.Service, Environment: w.Rule.Environment},
		Rule: savedWatchRule{Match: "exact_operation", Operation: w.Rule.Operation, CredentialRef: w.Rule.Credential,
			RouteOnly: w.Rule.RouteOnly(), Outcome: string(w.Rule.Outcome), Mode: mode},
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("save watch: %w", err)
	}
	if err := writePrivateFile(path, append(data, '\n')); err != nil {
		return fmt.Errorf("save watch: %w", err)
	}
	return nil
}

// maxWatchFile bounds the watch file that LoadWatch reads.
const maxWatchFile = 64 << 10

// LoadWatch reads a watch file that SaveWatch wrote and returns the rule
// with its mapping version. It refuses a file of another version, a rule
// that pages, and a rule whose route-only flag disagrees with its
// credential, so a lost credential never widens a rule.
func LoadWatch(path string) (WatchPreview, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return WatchPreview{}, 0, fmt.Errorf("load watch: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxWatchFile+1))
	if err != nil {
		return WatchPreview{}, 0, fmt.Errorf("load watch: %w", err)
	}
	if len(data) > maxWatchFile {
		return WatchPreview{}, 0, fmt.Errorf("load watch: %s is larger than %d bytes", path, maxWatchFile)
	}
	w, version, err := parseWatch(data)
	if err != nil {
		return WatchPreview{}, 0, fmt.Errorf("load watch %s: %w", path, err)
	}
	return w, version, nil
}

func parseWatch(data []byte) (WatchPreview, int, error) {
	var s savedWatch
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return WatchPreview{}, 0, watchFileError(data, err)
	}
	if dec.More() {
		return WatchPreview{}, 0, errors.New("not a watch file: data after the JSON object")
	}
	r := s.Rule
	switch {
	case s.Version == 0:
		return WatchPreview{}, 0, errors.New("version is missing; set it to 1")
	case s.Version != 1:
		return WatchPreview{}, 0, fmt.Errorf("version %d is not 1; a newer Nightwatch wrote this file", s.Version)
	case s.MappingVersion < 1:
		return WatchPreview{}, 0, errors.New("mapping_version must be 1 or more; set it to 1")
	case r.Match != "exact_operation":
		return WatchPreview{}, 0, fmt.Errorf("rule.match must be \"exact_operation\", not %q", r.Match)
	case r.Mode != WatchObserveOnly:
		return WatchPreview{}, 0, fmt.Errorf("rule.mode must be \"observe_only\", not %q; you enable paging later", r.Mode)
	case r.RouteOnly != (r.CredentialRef == ""):
		return WatchPreview{}, 0, errors.New("set rule.route_only to true for every caller, or set it to false and name one caller in rule.credential_ref")
	case !observe.ValidRef(s.Scope.Source):
		return WatchPreview{}, 0, errors.New("scope.source must be the name of the Fly app, such as my-api")
	case s.Scope.Service != "" && !observe.ValidRef(s.Scope.Service):
		return WatchPreview{}, 0, errors.New("scope.service must be the name of the Fly app, such as my-api")
	case s.Scope.Environment != "" && !observe.ValidRef(s.Scope.Environment):
		return WatchPreview{}, 0, errors.New("scope.environment must be a name without spaces, such as production")
	case !observe.ValidOperation(r.Operation):
		return WatchPreview{}, 0, errors.New("rule.operation must look like GET /v1/items/:id: the method in capitals, one space and the route template, with no query and no real ID")
	case r.CredentialRef != "" && !observe.ValidRef(r.CredentialRef):
		return WatchPreview{}, 0, errors.New("rule.credential_ref must be the credential ID as the app logs it, with no spaces, such as key_reports")
	}
	trigger, err := requestset.NewTrigger(r.Outcome, r.Count, r.Within)
	if err != nil {
		return WatchPreview{}, 0, fmt.Errorf("rule.%w", err)
	}
	if s.Investigate != "" {
		if err := requestset.CheckQuestion(s.Investigate); err != nil {
			return WatchPreview{}, 0, fmt.Errorf("investigate: %w", err)
		}
	}
	return WatchPreview{
		Name: s.Name, Investigate: s.Investigate, Notify: s.Notify, Trigger: trigger,
		Rule: Rule{Source: s.Scope.Source, Service: s.Scope.Service, Environment: s.Scope.Environment,
			Operation: r.Operation, Credential: r.CredentialRef, Outcome: observe.Outcome(trigger.Filter())},
		Mode: r.Mode,
	}, s.MappingVersion, nil
}

// watchFields are the fields of a watch file, for a reader who mistyped one.
const watchFields = "version, name, investigate, notify, mapping_version, scope (source, service, environment) and " +
	"rule (match, operation, credential_ref, route_only, outcome, count, within, mode)"

// watchFileError says in the words of the file why data does not decode.
func watchFileError(data []byte, err error) error {
	var syntax *json.SyntaxError
	var wrong *json.UnmarshalTypeError
	switch {
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("the file ends before its JSON object is complete")
	case errors.As(err, &syntax):
		// The offset includes the character that is wrong, which may be a
		// line break.
		line := 1 + bytes.Count(data[:max(syntax.Offset-1, 0)], []byte("\n"))
		return fmt.Errorf("line %d is not valid JSON, or the line before it: %w", line, err)
	case errors.As(err, &wrong):
		want := "text in quotes"
		switch kind := wrong.Type.Kind(); {
		case reflect.PointerTo(wrong.Type).Implements(reflect.TypeFor[encoding.TextUnmarshaler]()):
			want = `a time in quotes, such as "15m"`
		case kind == reflect.Int:
			want = "a whole number without quotes"
		case kind == reflect.Bool:
			want = "true or false without quotes"
		case kind == reflect.Struct:
			want = "a JSON object in braces"
		}
		return fmt.Errorf("%s must be %s", cmp.Or(wrong.Field, "the file"), want)
	}
	if name, ok := strings.CutPrefix(err.Error(), "json: unknown field "); ok {
		return fmt.Errorf("there is no field %s here; the fields are %s", name, watchFields)
	}
	return err
}

// writePrivateFile replaces path with data, readable only by its owner.
// A new file and a rename leave no partial file and drop any wider mode of
// an earlier file.
func writePrivateFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	ok = true
	return nil
}
