package observe

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Preview describes an import before anything uses it: what history is
// available, which fields the mapping recognized, which are missing, what
// the reader excluded, and the counts. It holds no value from a log line.
type Preview struct {
	Source      string    `json:"source"`
	Environment string    `json:"environment,omitempty"`
	Format      string    `json:"format,omitempty"`
	First       time.Time `json:"first,omitzero"`
	Last        time.Time `json:"last,omitzero"`
	// Dates counts the UTC dates that hold at least one observation, and
	// ObservedDates lists them as YYYY-MM-DD.
	Dates         int      `json:"dates"`
	ObservedDates []string `json:"observed_dates"`
	// Operations counts the distinct operations among the observations.
	Operations int `json:"operations"`
	// Recognized lists fields present on every observation, Partial those
	// present on some, and Missing the optional fields present on none.
	// The environment comes from the mapping, so none of them lists it.
	Recognized []string `json:"recognized"`
	Partial    []string `json:"partial"`
	Missing    []string `json:"missing"`
	// Untrusted lists ref fields that the mapping names but the owner has
	// not trusted, so the reader never read them.
	Untrusted        []string  `json:"untrusted"`
	Stats            Stats     `json:"stats"`
	RequestIDsUnique bool      `json:"request_ids_unique"`
	RequestIDs       string    `json:"request_ids"`
	Problems         []Problem `json:"problems"`

	rawURL      bool
	untrustedAt map[string]string
}

// requiredFields are on every accepted observation.
var requiredFields = []string{"time", "method", "route", "status"}

var fieldLabels = map[string]string{
	"time": "time", "method": "method", "route": "route template", "status": "status",
	"request_id": "request ID", "region": "region",
	"instance": "instance", "arrived": "arrival time", "credential_ref": "credential",
	"integration_ref": "integration", "tenant_ref": "tenant", "rows": "rows",
	"record_refs": "record refs",
}

// maxDatesShown bounds the dates that Text lists. JSON lists every date.
const maxDatesShown = 14

// NewPreview describes imp, which the reader produced with m.
func NewPreview(imp Import, m Mapping) Preview {
	p := Preview{
		Source:           m.Source,
		Environment:      m.Environment,
		Format:           imp.Format,
		First:            imp.First,
		Last:             imp.Last,
		Dates:            len(imp.Dates),
		ObservedDates:    []string{},
		Recognized:       []string{},
		Partial:          []string{},
		Missing:          []string{},
		Untrusted:        []string{},
		Stats:            imp.Stats,
		RequestIDsUnique: imp.RequestIDsUnique,
		RequestIDs:       requestIDNote(imp, m),
		Problems:         imp.Problems,
		rawURL:           m.Fields.RawURL != "",
		untrustedAt:      map[string]string{},
	}
	for _, d := range imp.Dates {
		p.ObservedDates = append(p.ObservedDates, d.Format(time.DateOnly))
	}
	operations := map[string]bool{}
	for _, o := range imp.Observations {
		operations[o.Operation] = true
	}
	p.Operations = len(operations)
	for _, ref := range []struct{ field, path string }{
		{"credential_ref", m.Fields.CredentialRef},
		{"integration_ref", m.Fields.IntegrationRef},
		{"tenant_ref", m.Fields.TenantRef},
	} {
		if ref.path != "" && !m.trusted(ref.path) {
			p.Untrusted = append(p.Untrusted, ref.field)
			p.untrustedAt[ref.field] = ref.path
		}
	}
	if imp.Stats.Accepted > 0 {
		p.Recognized = append(p.Recognized, requiredFields...)
	}
	for _, c := range imp.Coverage {
		switch {
		case c.Field == "environment":
		case c.Presence == PresentAll:
			p.Recognized = append(p.Recognized, c.Field)
		case c.Presence == PresentSome:
			p.Partial = append(p.Partial, c.Field)
		case p.untrustedAt[c.Field] == "":
			p.Missing = append(p.Missing, c.Field)
		}
	}
	return p
}

func requestIDNote(imp Import, m Mapping) string {
	switch {
	case m.Fields.RequestID == "":
		return "none mapped: each line counts as one completion"
	case imp.Stats.Accepted == 0:
		return "no observations"
	case !m.RequestIDsUnique:
		note := "not confirmed unique: each line counts as one completion"
		if n := imp.Stats.PossibleOverlaps; n > 0 {
			note += "; " + plural(n, "line repeats", "lines repeat") + " an earlier request ID, so some may be duplicates"
		}
		return note
	case imp.Presence("request_id") != PresentAll:
		return "not unique: some observations have no request ID"
	case imp.Stats.Conflicts > 0:
		return "not unique: " + count(imp.Stats.Conflicts) + " lines reuse an ID with different values"
	}
	return "unique, as the mapping states"
}

// Text renders the preview for a terminal.
func (p Preview) Text() string {
	var b strings.Builder
	title := p.Source
	if p.Environment != "" {
		title += " in " + p.Environment
	}
	fmt.Fprintf(&b, "%-48s Import preview\n\n", title)
	row := func(label, value string) {
		fmt.Fprintf(&b, "%-16s%s\n", label, value)
	}

	if p.Format == FormatFlyCLI {
		row("Format", "Fly CLI output (fly logs --json)")
		history := "fly logs returns only recent lines, 100 by default."
		if p.Dates == 1 {
			history += " This file holds no earlier days, so the case makes no novelty claim."
		}
		row("History", history)
	}

	if p.Stats.Accepted == 0 {
		row("Available", "no observations")
	} else {
		row("Available", fmt.Sprintf("%s on %s, %s to %s UTC",
			plural(p.Stats.Accepted, "observation", "observations"), plural(p.Dates, "UTC date", "UTC dates"),
			p.First.Format("2006-01-02 15:04"), p.Last.Format("2006-01-02 15:04")))
		dates := p.ObservedDates
		if len(dates) > maxDatesShown {
			dates = append(dates[:maxDatesShown:maxDatesShown], "and "+count(len(p.ObservedDates)-maxDatesShown)+" more")
		}
		row("Dates", strings.Join(dates, ", "))
		row("Operations", plural(p.Operations, "distinct operation", "distinct operations"))
	}
	recognized := p.labels(p.Recognized)
	for _, f := range p.Partial {
		recognized = append(recognized, fieldLabels[f]+" (some)")
	}
	if p.Environment != "" && p.Stats.Accepted > 0 {
		recognized = append(recognized, "environment (from the mapping)")
	}
	row("Recognized", listOrNone(recognized))
	row("Missing", listOrNone(p.labels(p.Missing)))
	excluded := []string{"headers, bodies and every unmapped field"}
	if p.rawURL {
		excluded = append(excluded, "raw URLs and path parameters")
	}
	for _, f := range p.Untrusted {
		excluded = append(excluded, fieldLabels[f]+" field "+p.untrustedAt[f]+", not trusted")
	}
	row("Excluded", strings.Join(excluded, "; "))

	s := p.Stats
	row("Lines", fmt.Sprintf("%s read, %s completions, %s accepted",
		count(s.Lines), count(s.Completions), count(s.Accepted)))
	row("Outcomes", fmt.Sprintf("%s success, %s denied, %s client error, %s server error",
		count(s.Success), count(s.Denied), count(s.ClientError), count(s.ServerError)))
	row("Not counted", s.NotCounted())
	row("Request IDs", p.RequestIDs)

	const shown = 5
	for i, problem := range p.Problems {
		if i == shown {
			row("", "and more")
			break
		}
		label := ""
		if i == 0 {
			label = "Problems"
		}
		row(label, problem.String())
	}
	return b.String()
}

// NotCounted lists how many lines are no observation, and why, or returns
// "none".
func (s Stats) NotCounted() string {
	var skipped []string
	for _, item := range []struct {
		n         int
		one, many string
	}{
		{s.Duplicates, "duplicate", "duplicates"},
		{s.Conflicts, "conflict", "conflicts"},
		{s.Ignored, "ignored", "ignored"},
		{s.Rejected, "rejected", "rejected"},
		{s.UnsupportedMethod, "unsupported method", "unsupported methods"},
		{s.UnsupportedStatus, "unsupported status", "unsupported status"},
		{s.OutsideRoutes - s.RouteValues, "outside the allowed routes", "outside the allowed routes"},
		{s.RouteValues, "with a value in the route field", "with a value in the route field"},
		{s.AmbiguousRoutes, "ambiguous route", "ambiguous routes"},
		{s.OtherApps, "from another Fly app", "from other Fly apps"},
	} {
		if item.n > 0 {
			skipped = append(skipped, plural(item.n, item.one, item.many))
		}
	}
	return listOrNone(skipped)
}

func (p Preview) labels(fields []string) []string {
	out := make([]string, len(fields))
	for i, f := range fields {
		out[i] = fieldLabels[f]
	}
	return out
}

func listOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return count(n) + " " + many
}

// count writes n with thousands separators.
func count(n int) string {
	s := strconv.Itoa(n)
	if n < 0 {
		return s
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
