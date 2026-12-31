package observe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
)

// MappingVersion is the only mapping format this package reads.
const MappingVersion = 1

// TimeUnit says how the time field encodes the completion time.
type TimeUnit string

const (
	TimeUnixMillis  TimeUnit = "unix_ms"
	TimeUnixSeconds TimeUnit = "unix_s"
	TimeRFC3339     TimeUnit = "rfc3339"
)

// Mapping tells the reader which input fields fill an observation. It holds
// field paths and rules only, never values copied from a log.
type Mapping struct {
	Version     int    `json:"version"`
	Source      string `json:"source"`
	Environment string `json:"environment,omitempty"`
	// FlyApp is the Fly app whose envelope lines belong to this source. It
	// defaults to Source. The reader counts lines from any other app apart
	// and never accepts them.
	FlyApp string `json:"fly_app,omitempty"`
	// Completed selects the lines that are completed requests.
	Completed Completion `json:"completed"`
	Fields    Fields     `json:"fields"`
	TimeUnit  TimeUnit   `json:"time_unit"`
	// TrustedFields lists the paths that the owner confirmed the application
	// sets after authentication. The reader reads CredentialRef,
	// IntegrationRef and TenantRef only from these paths.
	TrustedFields []string `json:"trusted_fields"`
	// AllowedRoutes, when set, lists every route template to accept. With
	// RawURL it is required, because it is the only source of templates.
	AllowedRoutes []string `json:"allowed_routes"`
	// RequestIDsUnique says that the producer guarantees a request ID is
	// unique across processes, restarts and instances. Stock framework IDs
	// are per-process counters, so the default is false.
	RequestIDsUnique bool `json:"request_ids_unique"`
}

// Completion matches lines whose Field holds exactly the string Equals.
type Completion struct {
	Field  string `json:"field"`
	Equals string `json:"equals"`
}

// Fields maps observation fields to input paths. A path names nested keys
// joined by dots, such as "res.statusCode".
type Fields struct {
	Time      string `json:"time"`
	RequestID string `json:"request_id,omitempty"`
	Method    string `json:"method"`
	// RouteTemplate names a field that holds the matched route template.
	RouteTemplate string `json:"route_template,omitempty"`
	// RawURL names a field that holds the raw request URL. The reader
	// matches its path to AllowedRoutes in memory and keeps only the
	// template.
	RawURL         string `json:"raw_url,omitempty"`
	Status         string `json:"status"`
	CredentialRef  string `json:"credential_ref,omitempty"`
	IntegrationRef string `json:"integration_ref,omitempty"`
	TenantRef      string `json:"tenant_ref,omitempty"`
	// CallerRegion names a field with the region where the request came in,
	// such as the value of the Fly-Region header.
	CallerRegion string `json:"caller_region,omitempty"`
	Rows         string `json:"rows,omitempty"`
	RecordRefs   string `json:"record_refs,omitempty"`
}

// fieldKeys lists the keys of the fields object in the order of Fields.
var fieldKeys = []string{"time", "request_id", "method", "route_template", "raw_url", "status",
	"credential_ref", "integration_ref", "tenant_ref", "caller_region", "rows", "record_refs"}

func (f *Fields) slot(key string) *string {
	switch key {
	case "time":
		return &f.Time
	case "request_id":
		return &f.RequestID
	case "method":
		return &f.Method
	case "route_template":
		return &f.RouteTemplate
	case "raw_url":
		return &f.RawURL
	case "status":
		return &f.Status
	case "credential_ref":
		return &f.CredentialRef
	case "integration_ref":
		return &f.IntegrationRef
	case "tenant_ref":
		return &f.TenantRef
	case "caller_region":
		return &f.CallerRegion
	case "rows":
		return &f.Rows
	case "record_refs":
		return &f.RecordRefs
	}
	return nil
}

// UnmarshalJSON accepts only the exact field keys, so a misspelled key
// fails instead of leaving a field unmapped.
func (f *Fields) UnmarshalJSON(data []byte) error {
	var raw map[string]string
	if err := json.Unmarshal(data, &raw); err != nil {
		return errors.New("fields must be an object of path strings")
	}
	var out Fields
	for key, path := range raw {
		slot := out.slot(key)
		if slot == nil {
			return fmt.Errorf("fields has an unknown key %q", clip(key))
		}
		*slot = path
	}
	*f = out
	return nil
}

// ParseMapping decodes and validates a mapping.
func ParseMapping(data []byte) (Mapping, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Mapping
	if err := dec.Decode(&m); err != nil {
		return Mapping{}, fmt.Errorf("mapping: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Mapping{}, errors.New("mapping: data after the JSON object")
	}
	if err := m.Validate(); err != nil {
		return Mapping{}, err
	}
	return m, nil
}

// LoadMapping reads and validates the mapping file at path.
func LoadMapping(path string) (Mapping, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Mapping{}, err
	}
	return ParseMapping(data)
}

// Save validates m and writes it to path, replacing any file there.
func (m Mapping) Save(path string) error {
	if err := m.Validate(); err != nil {
		return err
	}
	if m.TrustedFields == nil {
		m.TrustedFields = []string{}
	}
	if m.AllowedRoutes == nil {
		m.AllowedRoutes = []string{}
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

const pathSegment = `[A-Za-z0-9_@$-]{1,64}`

var (
	// refPattern is the identifier rule that the investigator applies to
	// signal refs, so every kept ref is safe to show and to store.
	refPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	// pathPattern keeps mapping paths to plain keys joined by single dots.
	// segmentPattern is one such key. A log key that fails it is never named
	// in any output.
	pathPattern    = regexp.MustCompile(`^` + pathSegment + `(\.` + pathSegment + `){0,7}$`)
	segmentPattern = regexp.MustCompile(`^` + pathSegment + `$`)
	markerPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,63}$`)
)

// ValidRef reports whether s is a ref that an observation may hold, such as
// a source, an environment or a credential ref.
func ValidRef(s string) bool { return refPattern.MatchString(s) }

// Validate reports every problem with m at once.
func (m Mapping) Validate() error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf("mapping: "+format, args...))
	}

	if m.Version != MappingVersion {
		add("version must be %d", MappingVersion)
	}
	if !refPattern.MatchString(m.Source) {
		add("source must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'")
	}
	if m.Environment != "" && !refPattern.MatchString(m.Environment) {
		add("environment must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'")
	}
	if m.FlyApp != "" && !refPattern.MatchString(m.FlyApp) {
		add("fly_app must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'")
	}
	if !pathPattern.MatchString(m.Completed.Field) {
		add("completed.field must be a field path such as \"event\" or \"res.statusCode\"")
	}
	if !markerPattern.MatchString(m.Completed.Equals) {
		add("completed.equals must be 1 to 64 letters, digits, spaces or '.', ':', '/', '-', '_'")
	}

	f := m.Fields
	for _, key := range fieldKeys {
		path := *f.slot(key)
		if path != "" && !pathPattern.MatchString(path) {
			add("fields.%s must be a field path such as \"res.statusCode\"", key)
		}
	}
	for _, req := range []struct{ key, path string }{
		{"time", f.Time}, {"method", f.Method}, {"status", f.Status},
	} {
		if req.path == "" {
			add("fields.%s is required", req.key)
		}
	}
	switch {
	case f.RouteTemplate == "" && f.RawURL == "":
		add("fields.route_template is required, or fields.raw_url with allowed_routes")
	case f.RouteTemplate != "" && f.RawURL != "":
		add("fields.route_template and fields.raw_url exclude each other")
	case f.RawURL != "" && len(m.AllowedRoutes) == 0:
		add("fields.raw_url needs allowed_routes: a raw URL never becomes a route template")
	}

	switch m.TimeUnit {
	case TimeUnixMillis, TimeUnixSeconds, TimeRFC3339:
	default:
		add("time_unit must be %q, %q or %q", TimeUnixMillis, TimeUnixSeconds, TimeRFC3339)
	}

	refPaths := []string{f.CredentialRef, f.IntegrationRef, f.TenantRef}
	for i, path := range m.TrustedFields {
		if path == "" || !slices.Contains(refPaths, path) {
			add("trusted_fields[%d] must be the path of credential_ref, integration_ref or tenant_ref", i)
		}
		if slices.Index(m.TrustedFields, path) != i {
			add("trusted_fields[%d] repeats an earlier path", i)
		}
	}

	for i, route := range m.AllowedRoutes {
		if f.RawURL != "" {
			if _, ok := parsePattern(route); !ok {
				add("allowed_routes[%d] must be a route template whose segments are literals or \":name\" parameters", i)
			}
		} else if !isRouteTemplate(route) {
			add("allowed_routes[%d] must be a route template such as \"/items/:id\", without a query", i)
		}
		if slices.Index(m.AllowedRoutes, route) != i {
			add("allowed_routes[%d] repeats an earlier route", i)
		}
	}
	if f.RawURL != "" {
		if i, j, ok := samePaths(m.AllowedRoutes); ok {
			add("allowed_routes[%d] and allowed_routes[%d] match the same paths", i, j)
		}
	}

	if m.RequestIDsUnique && f.RequestID == "" {
		add("request_ids_unique needs fields.request_id")
	}
	return errors.Join(errs...)
}

// flyApp returns the Fly app that envelope lines must name.
func (m Mapping) flyApp() string {
	if m.FlyApp != "" {
		return m.FlyApp
	}
	return m.Source
}

// trusted reports whether the reader may read a ref from path.
func (m Mapping) trusted(path string) bool {
	return path != "" && slices.Contains(m.TrustedFields, path)
}

// maxNameBytes bounds an unknown key that an error repeats.
const maxNameBytes = 64

func clip(name string) string {
	if len(name) > maxNameBytes {
		return name[:maxNameBytes]
	}
	return name
}
