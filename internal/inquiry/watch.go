package inquiry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// Rule is an exact-operation watch: a successful request of one operation
// in one app and environment, by one credential when the logs name it.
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
		head += " · " + w.Rule.Environment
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
// version and the rule. It holds no history and no customer IDs.
type savedWatch struct {
	Version        int            `json:"version"`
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
	Match         string    `json:"match"`
	Operation     string    `json:"operation"`
	CredentialRef string    `json:"credential_ref,omitempty"`
	RouteOnly     bool      `json:"route_only"`
	Outcome       string    `json:"outcome"`
	Mode          WatchMode `json:"mode"`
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
