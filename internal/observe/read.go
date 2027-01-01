package observe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash/maphash"
	"io"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Reasons for a rejected line. They are fixed codes, safe to show and log.
const (
	ReasonInvalidJSON     = "invalid_json"
	ReasonNotObject       = "not_object"
	ReasonLineTooLong     = "line_too_long"
	ReasonMissingField    = "missing_field"
	ReasonInvalidField    = "invalid_field"
	ReasonAmbiguousField  = "ambiguous_field"
	ReasonUnsupportedPath = "unsupported_path"
	// ReasonRawRoutes rejects every completion of an import whose route
	// field holds raw paths rather than templates. See routesLookRaw.
	ReasonRawRoutes = "raw_routes"
	// ReasonConflict marks a completion excluded because another line has
	// the same key and different values. It counts in Stats.Conflicts.
	ReasonConflict = "conflict"
	// ReasonNotEnvelope rejects a live line without Fly's envelope fields.
	ReasonNotEnvelope = "not_envelope"
	// ReasonOtherApp refuses a live line that names another Fly app.
	ReasonOtherApp = "other_app"
)

const (
	// DefaultMaxLineBytes is the longest line the reader decodes. A longer
	// line is rejected, and reading goes on.
	DefaultMaxLineBytes = 1 << 20
	// DefaultMaxProblems bounds Import.Problems. Stats count every line.
	DefaultMaxProblems = 100
	maxRecordRefs      = 10000
)

// ReadOptions tunes a read. The zero value uses the defaults.
type ReadOptions struct {
	MaxLineBytes int
	MaxProblems  int
	// KeepUnapprovedRoutes keeps a completion whose route template is valid
	// but outside allowed_routes, marked as UnapprovedRoute, under the route
	// that ApprovedRoutes.NewRoute returns. It applies to a route template
	// field only; a raw URL never becomes a template.
	KeepUnapprovedRoutes bool
	// Each, when set, receives every accepted observation in file order. The
	// Import then holds only ImportID, Format, Stats, Problems and Proposals,
	// so a large file needs little memory.
	//
	// Of the completions that conflict, Each receives the first one, because
	// nothing can take it back later. Stats.Conflicts then counts only the
	// later ones. The detector counts no observation with a conflict.
	//
	// When Stats.RejectedBy counts ReasonRawRoutes, the caller must drop what
	// Each received.
	Each func(Observation)
}

// Stats accounts for every line. Lines equals the sum of Ignored, Rejected,
// Accepted, Duplicates, Conflicts, UnsupportedMethod, UnsupportedStatus,
// OutsideRoutes, AmbiguousRoutes and OtherApps.
type Stats struct {
	Lines int `json:"lines"`
	// Completions counts the lines that match the completion rule.
	Completions int `json:"completions"`
	// Accepted counts the observations kept. Without request IDs each
	// accepted line is one observed completion.
	Accepted int `json:"accepted"`
	// Ignored counts JSON lines that are not completions, and blank lines.
	Ignored int `json:"ignored"`
	// Rejected counts lines that are not JSON objects, and completions with
	// a missing, invalid or ambiguous field. RejectedBy splits it by reason.
	Rejected   int            `json:"rejected"`
	RejectedBy map[string]int `json:"rejected_by"`
	// Duplicates counts exact repeats of an earlier completion with the
	// same unique request ID. Only unique IDs deduplicate.
	Duplicates int `json:"duplicates"`
	// Conflicts counts completions that share a unique request ID with
	// different values. None of them is accepted.
	Conflicts int `json:"conflicts"`
	// UnsupportedMethod counts methods other than the standard HTTP
	// methods.
	UnsupportedMethod int `json:"unsupported_method"`
	// UnsupportedStatus counts 1xx, 3xx and other statuses outside 2xx,
	// 4xx and 5xx.
	UnsupportedStatus int `json:"unsupported_status"`
	// OutsideRoutes counts completions whose route is not an allowed route.
	OutsideRoutes int `json:"outside_routes"`
	// RouteValues counts the completions of OutsideRoutes whose route field
	// carried a value: the route fits an allowed template with a literal
	// where the template has a placeholder. See ApprovedRoutes.
	RouteValues int `json:"route_values,omitempty"`
	// UnapprovedRoutes counts the accepted completions that keep a route
	// outside allowed_routes, marked as UnapprovedRoute. They are part of
	// Accepted. See ReadOptions.KeepUnapprovedRoutes.
	UnapprovedRoutes int `json:"unapproved_routes,omitempty"`
	// AmbiguousRoutes counts raw URLs that match more than one allowed
	// route.
	AmbiguousRoutes int `json:"ambiguous_routes"`
	// OtherApps counts envelope lines from a Fly app other than the
	// mapping's.
	OtherApps int `json:"other_apps"`

	// PossibleOverlaps counts accepted lines whose request ID an earlier
	// accepted line also holds. It is not a bucket of Lines: when IDs are
	// not confirmed unique, every line stays, and this number warns that
	// some lines may repeat one request.
	PossibleOverlaps int `json:"possible_overlaps"`

	Success     int `json:"success"`
	Denied      int `json:"denied"`
	ClientError int `json:"client_error"`
	ServerError int `json:"server_error"`
}

// Problem names one line and field that the reader excluded. It never
// holds a value from the line.
type Problem struct {
	// Line is 0 for a problem with the whole file. In a stream of indented
	// objects, it counts objects.
	Line int `json:"line"`
	// Field is the observation field, such as "status".
	Field string `json:"field,omitempty"`
	// Path is the input path, such as "res.statusCode".
	Path string `json:"path,omitempty"`
	Code string `json:"code"`
}

func (p Problem) String() string {
	s := ""
	if p.Line > 0 {
		s = "line " + strconv.Itoa(p.Line) + ": "
	}
	switch {
	case p.Field != "" && p.Path != "":
		s += p.Field + " (" + p.Path + "): "
	case p.Field != "":
		s += p.Field + ": "
	case p.Path != "":
		s += p.Path + ": "
	}
	return s + p.Code
}

// Presence says on how many observations an optional field is present.
type Presence string

const (
	PresentAll  Presence = "all"
	PresentSome Presence = "some"
	PresentNone Presence = "none"
)

// FieldCoverage is the presence of one optional observation field.
type FieldCoverage struct {
	Field    string   `json:"field"`
	Present  int      `json:"present"`
	Presence Presence `json:"presence"`
}

// optionalFields lists the optional observation fields in report order.
var optionalFields = []string{"request_id", "environment", "region", "instance", "arrived",
	"credential_ref", "integration_ref", "tenant_ref", "rows", "record_refs"}

func hasField(o Observation, field string) bool {
	switch field {
	case "request_id":
		return o.RequestID != ""
	case "environment":
		return o.Environment != ""
	case "region":
		return o.Region != ""
	case "instance":
		return o.Instance != ""
	case "arrived":
		return !o.Arrived.IsZero()
	case "credential_ref":
		return o.CredentialRef != ""
	case "integration_ref":
		return o.IntegrationRef != ""
	case "tenant_ref":
		return o.TenantRef != ""
	case "rows":
		return o.Rows != nil
	case "record_refs":
		return o.RecordRefs != nil
	}
	return false
}

// FormatFlyCLI is the format of the output of fly logs --json. Every line
// that decodes in such a file is one of its records.
const FormatFlyCLI = "fly_cli"

// Import is the result of reading one file.
type Import struct {
	// ImportID is the SHA-256 of the file, in hex. An observation without a
	// confirmed unique request ID takes its IDScope from it and its line
	// number, so every such line is its own observation. In a stream of
	// indented objects, the line number counts objects.
	ImportID string
	// Format is FormatFlyCLI for the output of fly logs --json, and empty
	// for any other file.
	Format string
	// Observations holds one entry for each accepted line or unique
	// request, in time order.
	Observations []Observation
	Stats        Stats
	// Coverage lists every optional field, in a fixed order.
	Coverage []FieldCoverage
	// First and Last bound the completion times. They are zero when no
	// observation was accepted.
	First, Last time.Time
	// Dates lists the UTC dates that hold an observation, in order, each at
	// midnight UTC.
	Dates []time.Time
	// RequestIDsUnique says whether request IDs can name requests in a
	// list for a vendor. It is false when an observation has no ID, when
	// the mapping does not mark IDs unique, or when IDs conflict.
	RequestIDsUnique bool
	// Conflicts lists the time and operation of every completion excluded
	// as a conflict, in time order, so a case can tell whether they fall in
	// its window or on its route.
	Conflicts []ConflictRef
	// Problems lists the first excluded lines and why.
	Problems []Problem
	// Proposals lists route templates for the completions outside the
	// allowed routes, when a route template field has allowed routes.
	Proposals []RouteProposal
}

// ConflictRef places one excluded conflicting completion. Operation is
// empty when the completion has no route template, such as a raw URL that
// matched no allowed route or a route field that carried a value. Another
// route outside the allowed routes appears as ApprovedRoutes.NewRoute
// returns it.
type ConflictRef struct {
	Time      time.Time `json:"time"`
	Operation string    `json:"operation"`
}

// Presence returns the coverage of an optional field.
func (imp Import) Presence(field string) Presence {
	for _, c := range imp.Coverage {
		if c.Field == field {
			return c.Presence
		}
	}
	return PresentNone
}

// ReadFile reads a log export with m. See Read.
func ReadFile(ctx context.Context, path string, m Mapping, opts ReadOptions) (Import, error) {
	f, err := os.Open(path)
	if err != nil {
		return Import{}, err
	}
	defer f.Close()
	return Read(ctx, f, m, opts)
}

// Read streams the records of src, as RecordScanner splits them, and turns
// the completions that m selects into observations. Each record counts as
// one line. A bad line never stops the read: it is counted, and the first
// ones are listed in Problems. Read fails only when m is invalid, src fails
// or ctx ends.
func Read(ctx context.Context, src io.Reader, m Mapping, opts ReadOptions) (Import, error) {
	if err := m.Validate(); err != nil {
		return Import{}, err
	}
	if opts.MaxLineBytes <= 0 {
		opts.MaxLineBytes = DefaultMaxLineBytes
	}
	if opts.MaxProblems <= 0 {
		opts.MaxProblems = DefaultMaxProblems
	}
	r := newReader(m, opts)
	hash := sha256.New()
	sc := NewRecordScanner(io.TeeReader(src, hash), opts.MaxLineBytes)
	for n := 1; ; n++ {
		// Records can reach 1 MiB, so check the context on every record.
		if err := ctx.Err(); err != nil {
			return Import{}, err
		}
		if !sc.Scan() {
			break
		}
		if code := sc.Reason(); code != "" {
			r.stats.Lines++
			r.reject(n, fault{code: code})
			continue
		}
		r.line(n, sc.Bytes())
	}
	if err := sc.Err(); err != nil {
		return Import{}, err
	}
	return r.finish(hex.EncodeToString(hash.Sum(nil))), nil
}

// fault is why a line was rejected.
type fault struct {
	field, path, code string
}

type reader struct {
	m    Mapping
	opts ReadOptions

	completed                           *fieldPath
	time, method, status, route, rawURL *fieldPath
	requestID, rows, recordRefs         *fieldPath
	callerRegion                        *fieldPath
	credential, integration, tenant     *fieldPath
	routes                              routeMatcher
	allowed                             map[string]bool
	approved                            ApprovedRoutes
	unique                              bool
	flyApp                              string
	stats                               Stats
	problems                            []Problem

	// live makes parse require Fly's envelope and the exact paired app.
	live bool

	// valid counts completions whose fields passed validation.
	valid int
	// cliLines counts the decoded lines that are fly logs --json records,
	// and otherLines every other decoded line, so finish can name the
	// format.
	cliLines, otherLines int
	// templates counts each route template, when no allowed routes bound
	// them, so finish can tell templates from raw paths.
	templates     map[string]int
	tooManyRoutes bool

	// cands holds every line without a unique request ID, and the first
	// line of each unique ID. groups indexes the unique IDs.
	cands  []candidate
	groups map[string]*group
	// outside counts the routes of Stats.OutsideRoutes that may be proposed.
	outside map[string]int

	// requests stands in for cands and groups when opts.Each is set. It maps
	// the hash of a request ID to the hash of its values.
	requests map[uint64]uint64
	seed     maphash.Seed
}

type candidate struct {
	o    Observation
	line int
	disp disposition
}

// group tracks every line that shares one unique request ID.
type group struct {
	index    int
	lines    int
	conflict bool
	// copies places each line after the first, for Import.Conflicts.
	copies []ConflictRef
}

func newReader(m Mapping, opts ReadOptions) *reader {
	f := m.Fields
	trusted := func(path string) *fieldPath {
		if !m.trusted(path) {
			return nil
		}
		return compilePath(path)
	}
	r := &reader{
		m:            m,
		opts:         opts,
		completed:    compilePath(m.Completed.Field),
		time:         compilePath(f.Time),
		method:       compilePath(f.Method),
		status:       compilePath(f.Status),
		route:        compilePath(f.RouteTemplate),
		rawURL:       compilePath(f.RawURL),
		requestID:    compilePath(f.RequestID),
		callerRegion: compilePath(f.CallerRegion),
		rows:         compilePath(f.Rows),
		recordRefs:   compilePath(f.RecordRefs),
		credential:   trusted(f.CredentialRef),
		integration:  trusted(f.IntegrationRef),
		tenant:       trusted(f.TenantRef),
		unique:       m.RequestIDsUnique,
		flyApp:       m.flyApp(),
		groups:       map[string]*group{},
		outside:      map[string]int{},
		requests:     map[uint64]uint64{},
		seed:         maphash.MakeSeed(),
	}
	r.stats.RejectedBy = map[string]int{}
	switch {
	case f.RawURL != "":
		r.routes = newRouteMatcher(m.AllowedRoutes)
	case len(m.AllowedRoutes) > 0:
		r.allowed = map[string]bool{}
		for _, route := range m.AllowedRoutes {
			r.allowed[route] = true
		}
		r.approved = NewApprovedRoutes(m.AllowedRoutes)
	default:
		r.templates = map[string]int{}
	}
	return r
}

func (r *reader) reject(n int, f fault) {
	r.stats.Rejected++
	r.stats.RejectedBy[f.code]++
	r.problem(Problem{Line: n, Field: f.field, Path: f.path, Code: f.code})
}

func (r *reader) problem(p Problem) {
	if len(r.problems) < r.opts.MaxProblems {
		r.problems = append(r.problems, p)
	}
}

// disposition is what happens to a completion that holds valid fields.
type disposition int

const (
	keep disposition = iota
	unsupportedMethod
	unsupportedStatus
	outsideRoute
	ambiguousRoute
	// unapprovedRoute is kept, marked as UnapprovedRoute.
	unapprovedRoute
	// routeValue is outside the allowed routes because the route field
	// carried a value. It counts in OutsideRoutes and RouteValues.
	routeValue
)

func (r *reader) line(n int, data []byte) {
	r.stats.Lines++
	o, disp, kind, sh, f := r.parseShape(data)
	switch sh {
	case shapeCLI:
		r.cliLines++
	case shapeApp, shapeFly:
		r.otherLines++
	}
	switch kind {
	case lineIgnored:
		r.stats.Ignored++
		return
	case lineOtherApp:
		r.stats.OtherApps++
		return
	case lineRejected:
		r.reject(n, *f)
		return
	}
	r.stats.Completions++
	if f != nil {
		r.reject(n, *f)
		return
	}
	r.valid++
	r.countRoute(o)
	r.add(n, o, disp)
}

// lineKind is what parse found in one line.
type lineKind int

const (
	lineIgnored lineKind = iota
	lineRejected
	lineOtherApp
	// lineCompletion is a completed request. Its fault is set when a field
	// is missing, invalid or ambiguous.
	lineCompletion
)

// parse decodes one line and builds the observation of a completion. It
// counts nothing, so the file reader and the live decoder share every rule.
func (r *reader) parse(data []byte) (Observation, disposition, lineKind, *fault) {
	o, disp, kind, _, f := r.parseShape(data)
	return o, disp, kind, f
}

// parseShape is parse, and it also returns the shape that unwrap found.
func (r *reader) parseShape(data []byte) (Observation, disposition, lineKind, shape, *fault) {
	if len(data) > r.opts.MaxLineBytes {
		return Observation{}, keep, lineRejected, shapeNone, &fault{code: ReasonLineTooLong}
	}
	if len(data) == 0 {
		return Observation{}, keep, lineIgnored, shapeNone, nil
	}
	top, code := decodeObject(data)
	if code != "" {
		return Observation{}, keep, lineRejected, shapeNone, &fault{code: code}
	}
	app, env, sh, f := unwrap(top)
	if r.live && sh == shapeCLI {
		// The live stream carries only Fly's NATS envelope.
		return Observation{}, keep, lineRejected, sh, &fault{code: ReasonNotEnvelope}
	}
	if f != nil {
		return Observation{}, keep, lineRejected, sh, f
	}
	if r.live {
		if env == nil {
			return Observation{}, keep, lineRejected, sh, &fault{code: ReasonNotEnvelope}
		}
		// The paired subscription is the app's identity, so a live line
		// must name exactly that app, even when the name is malformed.
		if v, _ := flyAppName.lookup(env); v != r.flyApp {
			return Observation{}, keep, lineOtherApp, sh, nil
		}
	} else if sh == shapeFly && r.otherApp(env) {
		return Observation{}, keep, lineOtherApp, sh, nil
	}
	marker, res := r.completed.lookup(app)
	if res == ambiguous {
		return Observation{}, keep, lineRejected, sh, &fault{field: "completed", path: r.completed.path, code: ReasonAmbiguousField}
	}
	if s, ok := marker.(string); !ok || s != r.m.Completed.Equals {
		return Observation{}, keep, lineIgnored, sh, nil
	}
	o, disp, f := r.observe(app, env, sh)
	return o, disp, lineCompletion, sh, f
}

// otherApp reports whether an envelope names a valid Fly app other than the
// mapping's. An invalid name is left for observe to reject.
func (r *reader) otherApp(env map[string]any) bool {
	v, res := flyAppName.lookup(env)
	name, ok := v.(string)
	return res == found && ok && refPattern.MatchString(name) && name != r.flyApp
}

// countRoute counts route templates when no allowed routes bound them.
func (r *reader) countRoute(o Observation) {
	if r.templates == nil || r.tooManyRoutes {
		return
	}
	_, route, _ := strings.Cut(o.Operation, " ")
	if _, ok := r.templates[route]; !ok && len(r.templates) >= maxRouteTemplates {
		r.tooManyRoutes = true
		return
	}
	r.templates[route]++
}

// add records a validated completion. Only a unique request ID joins lines:
// an exact repeat is a duplicate, and other values make a conflict. Every
// other line stands alone, because a request ID that is not confirmed
// unique can repeat after a restart or on another worker.
func (r *reader) add(n int, o Observation, disp disposition) {
	if r.opts.Each != nil {
		r.stream(n, o, disp)
		return
	}
	if !r.unique || o.RequestID == "" {
		r.cands = append(r.cands, candidate{o: o, line: n, disp: disp})
		return
	}
	key := o.Key()
	g, ok := r.groups[key]
	if !ok {
		r.groups[key] = &group{index: len(r.cands), lines: 1}
		r.cands = append(r.cands, candidate{o: o, line: n, disp: disp})
		return
	}
	g.lines++
	g.copies = append(g.copies, conflictRef(o))
	first := r.cands[g.index]
	if !g.conflict && (first.disp != disp || !sameRequest(first.o, o)) {
		g.conflict = true
		r.problem(Problem{Line: first.line, Field: "request_id", Path: r.requestID.path, Code: ReasonConflict})
	}
	if g.conflict {
		r.problem(Problem{Line: n, Field: "request_id", Path: r.requestID.path, Code: ReasonConflict})
	}
}

// stream is add for a reader that hands each observation on.
func (r *reader) stream(n int, o Observation, disp disposition) {
	if r.tooManyRoutes {
		return
	}
	if o.RequestID == "" {
		if r.accept(&o, disp) {
			r.opts.Each(o)
		}
		return
	}
	id, values := maphash.String(r.seed, o.Key()), r.valuesHash(o, disp)
	first, repeats := r.requests[id]
	if r.unique && repeats {
		if first == values {
			r.stats.Duplicates++
			return
		}
		r.stats.Conflicts++
		r.problem(Problem{Line: n, Field: "request_id", Path: r.requestID.path, Code: ReasonConflict})
		return
	}
	accepted := r.accept(&o, disp)
	if r.unique || accepted {
		r.requests[id] = values
	}
	if !accepted {
		return
	}
	if repeats {
		r.stats.PossibleOverlaps++
	}
	r.opts.Each(o)
}

// valuesHash is equal for two completions that sameRequest finds equal.
func (r *reader) valuesHash(o Observation, disp disposition) uint64 {
	rows := -1
	if o.Rows != nil {
		rows = *o.Rows
	}
	return maphash.Comparable(r.seed, struct {
		at                                               int64
		operation, credential, integration, tenant, refs string
		status, rows                                     int
		noRefs                                           bool
		disp                                             disposition
	}{o.Time.UnixNano(), o.Operation, o.CredentialRef, o.IntegrationRef, o.TenantRef, strings.Join(o.RecordRefs, "\x00"),
		o.Status, rows, o.RecordRefs == nil, disp})
}

// accept counts one completion by its disposition and its outcome. It
// reports whether the completion becomes an observation.
func (r *reader) accept(o *Observation, disp disposition) bool {
	switch disp {
	case unsupportedMethod:
		r.stats.UnsupportedMethod++
		return false
	case unsupportedStatus:
		r.stats.UnsupportedStatus++
		return false
	case outsideRoute:
		r.stats.OutsideRoutes++
		if _, route, _ := strings.Cut(o.Operation, " "); route != "" {
			r.outside[route]++
		}
		return false
	case routeValue:
		r.stats.OutsideRoutes++
		r.stats.RouteValues++
		return false
	case ambiguousRoute:
		r.stats.AmbiguousRoutes++
		return false
	case unapprovedRoute:
		o.UnapprovedRoute = true
		r.stats.UnapprovedRoutes++
	}
	r.stats.Accepted++
	switch o.Outcome {
	case OutcomeSuccess:
		r.stats.Success++
	case OutcomeDenied:
		r.stats.Denied++
	case OutcomeClientError:
		r.stats.ClientError++
	case OutcomeServerError:
		r.stats.ServerError++
	}
	return true
}

func conflictRef(o Observation) ConflictRef {
	op := o.Operation
	if strings.HasSuffix(op, " ") {
		op = ""
	}
	return ConflictRef{Time: o.Time, Operation: op}
}

// sameRequest compares the values that the application wrote. Transport
// values, such as the arrival time, may differ between two deliveries of
// one request.
func sameRequest(a, b Observation) bool {
	return a.RequestID == b.RequestID && a.Time.Equal(b.Time) && a.Operation == b.Operation &&
		a.Status == b.Status && a.CredentialRef == b.CredentialRef &&
		a.IntegrationRef == b.IntegrationRef && a.TenantRef == b.TenantRef &&
		(a.Rows == nil) == (b.Rows == nil) && (a.Rows == nil || *a.Rows == *b.Rows) &&
		(a.RecordRefs == nil) == (b.RecordRefs == nil) && slices.Equal(a.RecordRefs, b.RecordRefs)
}

func (r *reader) finish(importID string) Import {
	if r.tooManyRoutes || (r.templates != nil && routesLookRaw(r.templates)) {
		// Raw paths in a template field would turn IDs and other values into
		// operations, so no completion of this import becomes one.
		r.stats = Stats{Lines: r.stats.Lines, Completions: r.stats.Completions, Ignored: r.stats.Ignored, OtherApps: r.stats.OtherApps,
			Rejected: r.stats.Rejected + r.valid, RejectedBy: r.stats.RejectedBy}
		r.stats.RejectedBy[ReasonRawRoutes] += r.valid
		problems := []Problem{{Field: "route", Path: r.route.path, Code: ReasonRawRoutes}}
		for _, p := range r.problems {
			if p.Code != ReasonConflict && len(problems) < r.opts.MaxProblems {
				problems = append(problems, p)
			}
		}
		r.problems = problems
		r.cands, r.groups = nil, nil
	}
	imp := Import{ImportID: importID, Problems: r.problems, Conflicts: []ConflictRef{}, Dates: []time.Time{}}
	if r.cliLines > 0 && r.otherLines == 0 {
		imp.Format = FormatFlyCLI
	}
	if imp.Problems == nil {
		imp.Problems = []Problem{}
	}
	obs := make([]Observation, 0, len(r.cands))
	idLines := map[string]int{}
	for _, c := range r.cands {
		o := c.o
		if r.unique && o.RequestID != "" {
			g := r.groups[o.Key()]
			if g.conflict {
				r.stats.Conflicts += g.lines
				imp.Conflicts = append(imp.Conflicts, conflictRef(o))
				imp.Conflicts = append(imp.Conflicts, g.copies...)
				continue
			}
			r.stats.Duplicates += g.lines - 1
		} else {
			o.IDScope = importID + ":" + strconv.Itoa(c.line)
		}
		if !r.accept(&o, c.disp) {
			continue
		}
		obs = append(obs, o)
		if o.RequestID != "" {
			if idLines[o.RequestID] > 0 {
				r.stats.PossibleOverlaps++
			}
			idLines[o.RequestID]++
		}
	}
	// The key breaks ties, so a reversed export gives the same order.
	slices.SortFunc(obs, func(a, b Observation) int {
		if c := a.Time.Compare(b.Time); c != 0 {
			return c
		}
		return strings.Compare(a.Key(), b.Key())
	})
	slices.SortFunc(imp.Conflicts, func(a, b ConflictRef) int {
		if c := a.Time.Compare(b.Time); c != 0 {
			return c
		}
		return strings.Compare(a.Operation, b.Operation)
	})
	imp.Observations = obs
	imp.Stats = r.stats
	imp.Proposals = proposeRoutes(r.outside)

	allIDs := len(obs) > 0
	for _, field := range optionalFields {
		c := FieldCoverage{Field: field, Presence: PresentNone}
		for _, o := range obs {
			if hasField(o, field) {
				c.Present++
			}
		}
		switch {
		case c.Present > 0 && c.Present == len(obs):
			c.Presence = PresentAll
		case c.Present > 0:
			c.Presence = PresentSome
		}
		if field == "request_id" && c.Presence != PresentAll {
			allIDs = false
		}
		imp.Coverage = append(imp.Coverage, c)
	}
	for _, o := range obs {
		day := time.Date(o.Time.Year(), o.Time.Month(), o.Time.Day(), 0, 0, 0, 0, time.UTC)
		if len(imp.Dates) == 0 || !imp.Dates[len(imp.Dates)-1].Equal(day) {
			imp.Dates = append(imp.Dates, day)
		}
	}
	if len(obs) > 0 {
		imp.First, imp.Last = obs[0].Time, obs[len(obs)-1].Time
	}
	imp.RequestIDsUnique = r.unique && allIDs && r.stats.Conflicts == 0
	return imp
}

// observe builds an observation from the application's fields and the
// envelope's. It reads only the mapped paths and the Fly fields.
func (r *reader) observe(app, env map[string]any, sh shape) (Observation, disposition, *fault) {
	o := Observation{Source: r.m.Source, Service: r.m.Source, Environment: r.m.Environment}
	invalid := func(field string, p *fieldPath) *fault {
		return &fault{field: field, path: p.path, code: ReasonInvalidField}
	}

	v, f := get(app, "time", r.time, true)
	if f != nil {
		return o, keep, f
	}
	t, ok := parseTime(v, r.m.TimeUnit)
	if !ok {
		return o, keep, invalid("time", r.time)
	}
	o.Time = t

	if v, f = get(app, "method", r.method, true); f != nil {
		return o, keep, f
	}
	method, ok := v.(string)
	if !ok || !methodPattern.MatchString(method) {
		return o, keep, invalid("method", r.method)
	}

	if v, f = get(app, "status", r.status, true); f != nil {
		return o, keep, f
	}
	if o.Status, ok = parseStatus(v); !ok {
		return o, keep, invalid("status", r.status)
	}

	route, disp, f := r.routeOf(app)
	if f != nil {
		return o, keep, f
	}
	o.Operation = strings.ToUpper(method) + " " + route

	if v, f = get(app, "request_id", r.requestID, false); f != nil {
		return o, keep, f
	}
	if v != nil {
		if o.RequestID, ok = parseRef(v); !ok {
			return o, keep, invalid("request_id", r.requestID)
		}
	}

	for _, ref := range []struct {
		field string
		path  *fieldPath
		dst   *string
	}{
		{"credential_ref", r.credential, &o.CredentialRef},
		{"integration_ref", r.integration, &o.IntegrationRef},
		{"tenant_ref", r.tenant, &o.TenantRef},
	} {
		if v, f = get(app, ref.field, ref.path, false); f != nil {
			return o, keep, f
		}
		// Many apps write an empty string for an unset field, such as the
		// credential of a sign-in attempt. It means no value, as an absent
		// field does. Refused, it hid every sign-in from the sign-in rule.
		if s, isString := v.(string); isString && s == "" {
			continue
		}
		if v != nil {
			if *ref.dst, ok = parseRef(v); !ok {
				return o, keep, invalid(ref.field, ref.path)
			}
		}
	}

	if v, f = get(app, "rows", r.rows, false); f != nil {
		return o, keep, f
	}
	if v != nil {
		n, ok := parseCount(v)
		if !ok {
			return o, keep, invalid("rows", r.rows)
		}
		o.Rows = &n
	}

	if v, f = get(app, "record_refs", r.recordRefs, false); f != nil {
		return o, keep, f
	}
	if v != nil {
		if o.RecordRefs, ok = parseRefs(v); !ok {
			return o, keep, invalid("record_refs", r.recordRefs)
		}
	}

	switch sh {
	case shapeFly:
		f = readEnvelope(env, &o)
	case shapeCLI:
		f = readCLIRecord(env, &o)
	}
	if f != nil {
		return o, keep, f
	}

	if r.callerRegion != nil {
		// Without a value it stays unknown. The region of the Machine would
		// look like the caller's.
		o.Region = ""
		if v, f = get(app, "caller_region", r.callerRegion, false); f != nil {
			return o, keep, f
		}
		if s, isString := v.(string); v != nil && (!isString || s != "") {
			if o.Region, ok = parseRef(v); !ok {
				return o, keep, invalid("caller_region", r.callerRegion)
			}
		}
	}

	if !standardMethods[strings.ToUpper(method)] {
		return o, unsupportedMethod, nil
	}
	if o.Outcome, ok = outcomeOf(o.Status); !ok {
		return o, unsupportedStatus, nil
	}
	return o, disp, nil
}

var standardMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "OPTIONS": true, "TRACE": true, "CONNECT": true,
}

// routeOf returns the route template, from the template field or by
// matching the raw URL to the allowed routes.
func (r *reader) routeOf(app map[string]any) (string, disposition, *fault) {
	if r.rawURL != nil {
		v, f := get(app, "route", r.rawURL, true)
		if f != nil {
			return "", keep, f
		}
		raw, ok := v.(string)
		if !ok {
			return "", keep, &fault{field: "route", path: r.rawURL.path, code: ReasonUnsupportedPath}
		}
		template, res := r.routes.match(raw)
		switch res {
		case matchUnsupported:
			return "", keep, &fault{field: "route", path: r.rawURL.path, code: ReasonUnsupportedPath}
		case matchNone:
			return "", outsideRoute, nil
		case matchMany:
			return "", ambiguousRoute, nil
		}
		return template, keep, nil
	}
	v, f := get(app, "route", r.route, true)
	if f != nil {
		return "", keep, f
	}
	route, ok := v.(string)
	if !ok || !isRouteTemplate(route) {
		return "", keep, &fault{field: "route", path: r.route.path, code: ReasonInvalidField}
	}
	if r.allowed != nil && !r.allowed[route] {
		// The route may hold a customer value, so only the route that
		// NewRoute returns, which holds no value, goes on from here.
		if r.approved.CarriesValue(route) {
			return "", routeValue, nil
		}
		stored, ok := r.approved.NewRoute(route)
		if r.opts.KeepUnapprovedRoutes && ok {
			return stored, unapprovedRoute, nil
		}
		return stored, outsideRoute, nil
	}
	return route, keep, nil
}

// readEnvelope copies the Fly app name, instance, region and arrival time.
func readEnvelope(env map[string]any, o *Observation) *fault {
	for _, e := range []struct {
		field    string
		path     *fieldPath
		dst      *string
		required bool
	}{
		{"service", flyAppName, &o.Service, true},
		{"instance", flyAppInstance, &o.Instance, false},
		{"region", flyRegion, &o.Region, false},
	} {
		v, f := get(env, e.field, e.path, e.required)
		if f != nil {
			return f
		}
		if v == nil {
			continue
		}
		s, ok := v.(string)
		if !ok || !refPattern.MatchString(s) {
			return &fault{field: e.field, path: e.path.path, code: ReasonInvalidField}
		}
		*e.dst = s
	}
	o.Arrived = arrival(env)
	return nil
}

// readCLIRecord copies the instance, region and arrival time of a fly logs
// --json record. The record names no app, so the service stays the
// mapping's source. It never reads meta.
func readCLIRecord(rec map[string]any, o *Observation) *fault {
	for _, e := range []struct {
		key string
		dst *string
	}{
		{cliInstance, &o.Instance},
		{cliRegion, &o.Region},
	} {
		s, _ := rec[e.key].(string)
		if !refPattern.MatchString(s) {
			return &fault{field: e.key, path: e.key, code: ReasonInvalidField}
		}
		*e.dst = s
	}
	o.Arrived = arrival(rec)
	return nil
}

// arrival reads the time at which Fly's log pipeline took the line. It only
// describes the transport, so a missing or odd value gives the zero time
// rather than rejecting the request.
func arrival(env map[string]any) time.Time {
	if s, ok := env[envelopeTimestamp].(string); ok && len(s) <= 64 {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// get looks up an optional or required path. It returns nil and no fault
// for an absent optional field or an unmapped path.
func get(obj map[string]any, field string, p *fieldPath, required bool) (any, *fault) {
	if p == nil {
		return nil, nil
	}
	v, res := p.lookup(obj)
	switch res {
	case ambiguous:
		return nil, &fault{field: field, path: p.path, code: ReasonAmbiguousField}
	case absent:
		if required {
			return nil, &fault{field: field, path: p.path, code: ReasonMissingField}
		}
		return nil, nil
	}
	return v, nil
}

var (
	methodPattern  = regexp.MustCompile(`^[A-Za-z]{1,16}$`)
	statusPattern  = regexp.MustCompile(`^[0-9]{1,3}$`)
	integerPattern = regexp.MustCompile(`^[0-9]{1,18}$`)
	decimalPattern = regexp.MustCompile(`^([0-9]{1,18})(?:\.([0-9]{1,18}))?$`)
	minTime        = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	maxTime        = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

// parseTime reads a completion time. A time outside 2000 to 2099 is
// invalid, which also catches a mapping with the wrong time unit.
func parseTime(v any, unit TimeUnit) (time.Time, bool) {
	var t time.Time
	switch unit {
	case TimeRFC3339:
		s, ok := v.(string)
		if !ok || len(s) > 64 {
			return time.Time{}, false
		}
		parsed, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return time.Time{}, false
		}
		t = parsed.UTC()
	case TimeUnixMillis, TimeUnixSeconds:
		ns, ok := epochNanos(numberText(v), unit)
		if !ok {
			return time.Time{}, false
		}
		t = time.Unix(0, ns).UTC()
	}
	if t.Before(minTime) || !t.Before(maxTime) {
		return time.Time{}, false
	}
	return t, true
}

// epochNanos parses a decimal count of milliseconds or seconds. It accepts
// no exponent, so a hostile number cannot cost more than a few digits.
func epochNanos(s string, unit TimeUnit) (int64, bool) {
	m := decimalPattern.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	whole, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, false
	}
	scale, digits := int64(time.Millisecond), 6
	if unit == TimeUnixSeconds {
		scale, digits = int64(time.Second), 9
	}
	if whole > math.MaxInt64/scale-1 {
		return 0, false
	}
	frac := m[2]
	if len(frac) > digits {
		frac = frac[:digits]
	}
	frac += strings.Repeat("0", digits-len(frac))
	part, _ := strconv.ParseInt(frac, 10, 64)
	return whole*scale + part, true
}

// numberText returns the text of a JSON number, or of a string that holds
// one.
func numberText(v any) string {
	switch x := v.(type) {
	case json.Number:
		return string(x)
	case string:
		return x
	}
	return ""
}

func parseStatus(v any) (int, bool) {
	s := numberText(v)
	if !statusPattern.MatchString(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// OutcomeOf classifies an HTTP status as the reader does. ok is false for a
// status that the reader never keeps.
func OutcomeOf(status int) (outcome Outcome, ok bool) { return outcomeOf(status) }

func outcomeOf(status int) (Outcome, bool) {
	switch {
	case status >= 200 && status <= 299:
		return OutcomeSuccess, true
	case status == 401 || status == 403:
		return OutcomeDenied, true
	case status >= 400 && status <= 499:
		return OutcomeClientError, true
	case status >= 500 && status <= 599:
		return OutcomeServerError, true
	}
	return "", false
}

// parseRef accepts a string or an integer that matches the ref rule.
func parseRef(v any) (string, bool) {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		if !integerPattern.MatchString(string(x)) {
			return "", false
		}
		s = string(x)
	default:
		return "", false
	}
	return s, refPattern.MatchString(s)
}

func parseCount(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok || !integerPattern.MatchString(string(n)) {
		return 0, false
	}
	i, err := strconv.Atoi(string(n))
	return i, err == nil
}

func parseRefs(v any) ([]string, bool) {
	list, ok := v.([]any)
	if !ok || len(list) > maxRecordRefs {
		return nil, false
	}
	refs := make([]string, 0, len(list))
	for _, item := range list {
		ref, ok := parseRef(item)
		if !ok {
			return nil, false
		}
		refs = append(refs, ref)
	}
	return refs, true
}
