package observe

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
)

// VerdictKind says whether the live decoder kept a line.
type VerdictKind string

const (
	// VerdictAccepted is a completion that became an observation.
	VerdictAccepted VerdictKind = "accepted"
	// VerdictIgnored is a line that is no completion, or a completion that
	// the mapping leaves out, such as a route outside allowed_routes.
	VerdictIgnored VerdictKind = "ignored"
	// VerdictRejected is a line that breaks a rule: invalid JSON, a missing
	// or invalid field, or a line from another app.
	VerdictRejected VerdictKind = "rejected"
)

// Reasons for an ignored live line.
const (
	ReasonNotCompletion     = "not_completion"
	ReasonUnsupportedMethod = "unsupported_method"
	ReasonUnsupportedStatus = "unsupported_status"
	ReasonOutsideRoutes     = "outside_routes"
	ReasonAmbiguousRoute    = "ambiguous_route"
	// ReasonRouteValue is a route outside the bound routes that fits one
	// of them with a literal where it has a placeholder, such as
	// /v1/acme/guests for /v1/:tenant/guests. The route field carried a
	// value, so nothing of the line is kept.
	ReasonRouteValue = "route_value"
)

// Verdict says what the live decoder did with one line and why. It holds
// fixed codes and the names of mapped fields, never a value from the line.
type Verdict struct {
	Kind VerdictKind `json:"kind"`
	// Reason is a fixed code. It is empty for an accepted line.
	Reason string `json:"reason,omitempty"`
	// Field is the observation field, such as "status", and Path the
	// mapped input path, when the reason concerns one field.
	Field string `json:"field,omitempty"`
	Path  string `json:"path,omitempty"`
}

// MissingFields reports whether the line arrived but lacks a field that the
// mapping or the live envelope requires, or holds an invalid one. A run of
// such lines means that the producer's schema no longer fits the mapping.
func (v Verdict) MissingFields() bool {
	return v.Kind == VerdictRejected && (v.Field != "" || v.Reason == ReasonNotEnvelope)
}

// Binding is the real identity of a paired live feed: the Fly app, its
// environment and the route templates to accept. Pairing confirms all three
// in one step, and the saved mapping file stays as the owner approved it.
type Binding struct {
	FlyApp      string
	Environment string
	// Routes are the route templates to accept. When the mapping lists
	// allowed_routes, Routes may only narrow them, and an empty Routes
	// takes them all.
	Routes []string
}

// Bind returns m bound to b. The source becomes the Fly app, which replaces
// a temporary import label such as "local-app", and the environment and the
// routes come from b. The field paths, the trusted fields and the ID rule
// stay as in m.
//
// A live feed needs a finite list of routes: Read checks a whole file
// before it keeps any route, but one line cannot show whether a route field
// holds templates or raw paths.
func Bind(m Mapping, b Binding) (Mapping, error) {
	if err := m.Validate(); err != nil {
		return Mapping{}, err
	}
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	if !refPattern.MatchString(b.FlyApp) {
		add("binding: the Fly app must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'")
	} else if m.FlyApp != "" && m.FlyApp != b.FlyApp {
		add("binding: the mapping belongs to the Fly app %q", m.FlyApp)
	}
	switch {
	case !refPattern.MatchString(b.Environment):
		add("binding: the environment is required, such as \"production\"")
	case m.Environment != "" && m.Environment != b.Environment:
		add("binding: the mapping was approved for the environment %q", m.Environment)
	}
	routes := b.Routes
	if len(routes) == 0 {
		routes = m.AllowedRoutes
	}
	if len(routes) == 0 {
		add("binding: a live feed needs the route templates to accept")
	}
	if len(m.AllowedRoutes) > 0 {
		for _, r := range routes {
			if !slices.Contains(m.AllowedRoutes, r) {
				add("binding: the route %q is not in the mapping's allowed_routes", clip(r))
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return Mapping{}, err
	}
	m.Source, m.FlyApp, m.Environment = b.FlyApp, b.FlyApp, b.Environment
	m.AllowedRoutes = slices.Clone(routes)
	m.TrustedFields = slices.Clone(m.TrustedFields)
	if err := m.Validate(); err != nil {
		return Mapping{}, err
	}
	return m, nil
}

// LineDecoder turns single lines of Fly's live log stream into
// observations. It applies the same unwrapping, field rules and privacy
// rules as Read, and it is safe for concurrent use.
//
// A live line must carry Fly's envelope and name the bound Fly app. Any
// other line is rejected, because the paired subscription is the app's
// identity and a payload cannot change it.
type LineDecoder struct {
	r *reader
	// session stands in for the import ID of a file, and seq for the line
	// position. See Decode.
	session string
	seq     atomic.Uint64
}

// LiveOptions change what a LineDecoder keeps.
type LiveOptions struct {
	// KeepUnapprovedRoutes keeps a completion on a valid route template
	// outside the bound routes, marked as UnapprovedRoute, under the route
	// that ApprovedRoutes.NewRoute returns. See
	// ReadOptions.KeepUnapprovedRoutes. Off, such a line is counted and
	// never kept.
	KeepUnapprovedRoutes bool
}

// NewLineDecoder returns a decoder for m bound to b. See Bind.
func NewLineDecoder(m Mapping, b Binding) (*LineDecoder, error) {
	return NewLineDecoderWith(m, b, LiveOptions{})
}

// NewLineDecoderWith is NewLineDecoder with options.
func NewLineDecoderWith(m Mapping, b Binding, o LiveOptions) (*LineDecoder, error) {
	bound, err := Bind(m, b)
	if err != nil {
		return nil, err
	}
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	r := newReader(bound, ReadOptions{MaxLineBytes: DefaultMaxLineBytes, KeepUnapprovedRoutes: o.KeepUnapprovedRoutes})
	r.live = true
	return &LineDecoder{r: r, session: "live:" + hex.EncodeToString(id[:])}, nil
}

// Decode decodes one line. Only an accepted verdict comes with an
// observation.
//
// The observation's key follows the file rules where it can. With a
// request ID that the mapping confirms unique, the key is the source and
// the ID, as for a file, so a replay after a restart counts once. Without
// that confirmation, IDScope names this decoder's session and the line's
// number in it, the way a file line takes its import ID and position. So
// two identical lines both count, and a retried write of one decoded line
// keeps its key and counts once. A new decoder starts a new session: with
// unconfirmed IDs nothing can tell a replay from a repeat, so a replayed
// line counts again rather than vanish.
func (d *LineDecoder) Decode(line []byte) (Observation, Verdict) {
	n := d.seq.Add(1)
	o, disp, kind, f := d.r.parse(bytes.TrimSpace(line))
	switch kind {
	case lineIgnored:
		return Observation{}, Verdict{Kind: VerdictIgnored, Reason: ReasonNotCompletion}
	case lineOtherApp:
		return Observation{}, Verdict{Kind: VerdictRejected, Reason: ReasonOtherApp}
	}
	if f != nil {
		return Observation{}, Verdict{Kind: VerdictRejected, Reason: f.code, Field: f.field, Path: f.path}
	}
	switch disp {
	case unsupportedMethod:
		return Observation{}, Verdict{Kind: VerdictIgnored, Reason: ReasonUnsupportedMethod}
	case unsupportedStatus:
		return Observation{}, Verdict{Kind: VerdictIgnored, Reason: ReasonUnsupportedStatus}
	case outsideRoute:
		return Observation{}, Verdict{Kind: VerdictIgnored, Reason: ReasonOutsideRoutes}
	case ambiguousRoute:
		return Observation{}, Verdict{Kind: VerdictIgnored, Reason: ReasonAmbiguousRoute}
	case routeValue:
		return Observation{}, Verdict{Kind: VerdictIgnored, Reason: ReasonRouteValue}
	case unapprovedRoute:
		o.UnapprovedRoute = true
	}
	if !d.r.unique || o.RequestID == "" {
		o.IDScope = d.session + ":" + strconv.FormatUint(n, 10)
	}
	return o, Verdict{Kind: VerdictAccepted}
}
