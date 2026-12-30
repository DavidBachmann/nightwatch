package report

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ToolOwnershipHistory lists the signed handovers of the case credential.
const ToolOwnershipHistory = "ownership_history"

// ApprovedLookback is how far the approved interval of an access case
// reaches before the signal window. The detector's grant covers it.
const ApprovedLookback = 60 * time.Minute

// FocusKind says what a person reviews in an access case, and from when.
type FocusKind string

// The focus kinds. Code decides the one that the facts permit.
const (
	// FocusJobScope: the case's request has a verified link, so the review
	// is the linked job's work in the approved interval.
	FocusJobScope FocusKind = "job_scope"
	// FocusHandover: an approved handover of the credential came at or
	// before the region change, so the review starts at the handover.
	FocusHandover FocusKind = "handover"
	// FocusUnexplained: the change source covers the approved interval and
	// lists no handover at or before the region change.
	FocusUnexplained FocusKind = "unexplained"
	// FocusMissingEvidence: the evidence permits no narrower focus.
	FocusMissingEvidence FocusKind = "missing_evidence"
)

// The manual checks that a checked report settles for the person on call.
const (
	CheckLinkLookup     = "link_lookup"
	CheckJobScope       = "job_scope"
	CheckHourTimeline   = "hour_timeline"
	CheckIdentityLookup = "identity_lookup"
)

var (
	handoverRefPattern = regexp.MustCompile(`^H[1-9][0-9]{0,8}$`)
	ownerRefPattern    = regexp.MustCompile(`^P[1-9][0-9]{0,8}$`)
)

// FocusClaim tells the person on call what to review and from when.
// ChangeRef names the handover of a handover focus and is empty otherwise.
// The review runs from ReviewStart to ReviewEnd. OwnerRef is the owner that
// held the credential at the read, when a complete history names one, and
// SkipOwnerRef an owner that the person need not contact: the owner before
// the handover of a handover focus.
type FocusClaim struct {
	Kind         FocusKind `json:"kind"`
	ChangeRef    string    `json:"change_ref"`
	ReviewStart  time.Time `json:"review_start"`
	ReviewEnd    time.Time `json:"review_end"`
	OwnerRef     string    `json:"owner_ref"`
	SkipOwnerRef string    `json:"skip_owner_ref"`
	Evidence     []string  `json:"evidence"`
}

// ReviewMinutes is the length of the review interval in whole minutes,
// rounded up.
func (c FocusClaim) ReviewMinutes() int {
	return int(math.Ceil(c.ReviewEnd.Sub(c.ReviewStart).Minutes()))
}

// Settled lists the manual checks that the focus settles, in a fixed
// order.
func (c FocusClaim) Settled() []string {
	switch c.Kind {
	case FocusJobScope:
		return []string{CheckJobScope}
	case FocusHandover, FocusUnexplained:
		return []string{CheckHourTimeline, CheckIdentityLookup}
	}
	return []string{}
}

// SettledChecks lists the manual checks that the report settles: the link
// lookup when it cites a link_request result, and those of its focus.
func (r AccessReport) SettledChecks() []string {
	out := []string{}
	if len(r.Link.Evidence) > 0 {
		out = append(out, CheckLinkLookup)
	}
	return append(out, r.Focus.Settled()...)
}

// Text describes the focus in one line for a person.
func (c FocusClaim) Text() string {
	from := func() string {
		return fmt.Sprintf("from %s to %s (%d minutes)", c.ReviewStart.UTC().Format("15:04"), c.ReviewEnd.UTC().Format("15:04"), c.ReviewMinutes())
	}
	owners := ""
	if c.OwnerRef != "" {
		owners = " Owner at the read: " + c.OwnerRef + "."
	}
	if c.SkipOwnerRef != "" {
		owners += " Owner " + c.SkipOwnerRef + " need not be contacted."
	}
	switch c.Kind {
	case FocusJobScope:
		return "Focus: review the linked job's work " + from() + "."
	case FocusHandover:
		return fmt.Sprintf("Focus: approved handover %s came at or before the region change; review the credential's use %s.%s", c.ChangeRef, from(), owners)
	case FocusUnexplained:
		return "Focus: no approved handover came at or before the region change; review the credential's use " + from() + "." + owners
	case FocusMissingEvidence:
		return "Focus: the evidence permits no narrower review; review the credential's use " + from() + "."
	}
	return ""
}

// Timeline is a compare_activity result whose window holds the approved
// interval. RegionChangeAt is the first request in the approved interval
// from a region outside the baseline, or nil when no such request exists.
type Timeline struct {
	EvidenceID     string
	RegionChangeAt *time.Time
}

// Ownership is an ownership_history result whose window holds the approved
// interval. Complete means that the change source covers the whole window.
type Ownership struct {
	EvidenceID string
	Complete   bool
	Handovers  []Handover
}

// Handover is one signed handover in an ownership_history result, with its
// owners as refs.
type Handover struct {
	Ref          string
	At           time.Time
	FromOwnerRef string
	ToOwnerRef   string
}

// approvedInterval runs from ApprovedLookback before the signal window to
// its end.
func approvedInterval(s Signal) (start, end time.Time) {
	return s.WindowStart.Add(-ApprovedLookback), s.WindowEnd
}

// holdsApproved reports whether an item's window holds the approved
// interval. A clamped item has no window, so it never holds it.
func holdsApproved(it EvidenceItem, s Signal) bool {
	start, end := approvedInterval(s)
	return !it.WindowStart.IsZero() && !it.WindowStart.After(start) && !it.WindowEnd.Before(end)
}

func parseTimeline(it EvidenceItem, s Signal) (Timeline, bool) {
	var d struct {
		NewRegionRefs    []string   `json:"new_region_refs"`
		FirstNewRegionAt *time.Time `json:"first_new_region_at"`
	}
	if json.Unmarshal(it.Data, &d) != nil || (d.FirstNewRegionAt == nil) != (len(d.NewRegionRefs) == 0) {
		return Timeline{}, false
	}
	t := Timeline{EvidenceID: it.EvidenceID}
	start, end := approvedInterval(s)
	if at := d.FirstNewRegionAt; at != nil && !at.Before(start) && at.Before(end) {
		t.RegionChangeAt = at
	}
	return t, true
}

// parseOwnership reads an ownership_history result. A list that the
// service cut short is never a fact, because the cut may drop the handover
// that matters.
func parseOwnership(it EvidenceItem) (Ownership, bool) {
	var d struct {
		Handovers int `json:"handovers"`
		Entries   []struct {
			HandoverRef  string    `json:"handover_ref"`
			At           time.Time `json:"at"`
			FromOwnerRef string    `json:"from_owner_ref"`
			ToOwnerRef   string    `json:"to_owner_ref"`
		} `json:"entries"`
	}
	if json.Unmarshal(it.Data, &d) != nil || d.Handovers != len(d.Entries) {
		return Ownership{}, false
	}
	o := Ownership{EvidenceID: it.EvidenceID, Complete: it.Coverage == "complete", Handovers: []Handover{}}
	for _, e := range d.Entries {
		if !handoverRefPattern.MatchString(e.HandoverRef) || e.At.IsZero() ||
			!ownerRefPattern.MatchString(e.FromOwnerRef) || !ownerRefPattern.MatchString(e.ToOwnerRef) {
			return Ownership{}, false
		}
		o.Handovers = append(o.Handovers, Handover{Ref: e.HandoverRef, At: e.At, FromOwnerRef: e.FromOwnerRef, ToOwnerRef: e.ToOwnerRef})
	}
	return o, true
}

// Focus returns the one focus that the facts permit:
//   - job_scope when the case's request has a verified link;
//   - handover when a timeline shows a region change at T, and a complete
//     ownership result shows a handover inside the approved interval at or
//     before T. The latest such handover wins, and the review starts at it;
//   - unexplained when both results exist and no handover fits;
//   - missing_evidence otherwise.
//
// A history that is not complete never rules a handover out, because a
// record that it misses may be the handover. With a complete history, the
// focus names the owner at the read, as ownerAtRead finds it. A handover
// focus also names the owner before its handover, whom the person need not
// contact, but only while the owner at the read is known and that earlier
// owner gets the credential back from no later handover in the review. A
// handover never excuses the access: it narrows the review only.
func (f AccessFacts) Focus() FocusClaim {
	start, end := approvedInterval(f.Signal)
	c := FocusClaim{Kind: FocusMissingEvidence, ReviewStart: start, ReviewEnd: end, Evidence: []string{}}
	if f.FullyLinked() {
		c.Kind, c.Evidence = FocusJobScope, []string{f.Link.EvidenceID}
		return c
	}
	t, o := f.Timeline, f.Ownership
	if t == nil || t.RegionChangeAt == nil || o == nil || !o.Complete {
		return c
	}
	c.Kind, c.Evidence = FocusUnexplained, []string{t.EvidenceID, o.EvidenceID}
	c.OwnerRef = f.ownerAtRead()
	var h *Handover
	for i, x := range o.Handovers {
		if !x.At.Before(start) && !x.At.After(*t.RegionChangeAt) && (h == nil || x.At.After(h.At)) {
			h = &o.Handovers[i]
		}
	}
	if h == nil {
		return c
	}
	c.Kind, c.ChangeRef, c.ReviewStart = FocusHandover, h.Ref, h.At
	regains := slices.ContainsFunc(o.Handovers, func(x Handover) bool {
		return x.At.After(h.At) && !x.At.After(end) && x.ToOwnerRef == h.FromOwnerRef
	})
	if c.OwnerRef != "" && h.FromOwnerRef != c.OwnerRef && !regains {
		c.SkipOwnerRef = h.FromOwnerRef
	}
	return c
}

// readTime returns the time of the case's read: the time of its response
// receipt in the link_request result, when that time lies in the signal
// window.
func (f AccessFacts) readTime() (time.Time, bool) {
	if f.Link == nil || len(f.Link.Links) != 1 {
		return time.Time{}, false
	}
	at := f.Link.Links[0].ObservedAt
	if at.IsZero() || at.Before(f.Signal.WindowStart) || !at.Before(f.Signal.WindowEnd) {
		return time.Time{}, false
	}
	return at, true
}

// ownerAtRead returns the owner of the credential at the read, from the
// handovers of a complete history in the approved interval: the new owner
// of the latest handover before the read, or else the earlier owner of the
// first handover after it. It is empty when no handover names the owner,
// and when a handover may have come at the read: at the read's exact time,
// or anywhere in the signal window when the read time is unknown.
func (f AccessFacts) ownerAtRead() string {
	start, end := approvedInterval(f.Signal)
	from, to := f.Signal.WindowStart, f.Signal.WindowEnd
	if at, ok := f.readTime(); ok {
		from, to = at, at
	}
	var before, after *Handover
	for i, h := range f.Ownership.Handovers {
		switch {
		case h.At.Before(start) || h.At.After(end):
		case h.At.Before(from):
			if before == nil || h.At.After(before.At) {
				before = &f.Ownership.Handovers[i]
			}
		case !h.At.After(to):
			return ""
		case after == nil || h.At.Before(after.At):
			after = &f.Ownership.Handovers[i]
		}
	}
	switch {
	case before != nil:
		return before.ToOwnerRef
	case after != nil:
		return after.FromOwnerRef
	}
	return ""
}

// focusReason says in words why the facts permit their focus.
func (f AccessFacts) focusReason() string {
	t, o := f.Timeline, f.Ownership
	switch f.Focus().Kind {
	case FocusJobScope:
		return "the case's request has a verified link"
	case FocusHandover:
		return fmt.Sprintf("%s shows the region change at %s and %s shows the latest handover at or before it inside the approved interval",
			t.EvidenceID, t.RegionChangeAt.UTC().Format(time.RFC3339), o.EvidenceID)
	case FocusUnexplained:
		return fmt.Sprintf("%s shows the region change at %s and %s covers the approved interval with no handover at or before it",
			t.EvidenceID, t.RegionChangeAt.UTC().Format(time.RFC3339), o.EvidenceID)
	}
	switch {
	case t == nil:
		return "no compare_activity result over the approved interval exists"
	case t.RegionChangeAt == nil:
		return t.EvidenceID + " shows no request from a new region in the approved interval"
	case o == nil:
		return "no usable ownership_history result over the approved interval exists"
	}
	return o.EvidenceID + " does not cover the whole approved interval"
}

func (c *checker) focus(got FocusClaim, f AccessFacts) {
	want := f.Focus()
	c.cites("focus.evidence", got.Evidence, 0)
	if got.Kind == want.Kind && got.ChangeRef == want.ChangeRef && got.ReviewStart.Equal(want.ReviewStart) &&
		got.ReviewEnd.Equal(want.ReviewEnd) && got.OwnerRef == want.OwnerRef && got.SkipOwnerRef == want.SkipOwnerRef &&
		sameSet(got.Evidence, want.Evidence) {
		return
	}
	text := func(s string) string {
		if s == "" {
			return "empty"
		}
		return s
	}
	c.add("focus", "must be kind %s, change_ref %s, review_start %s, review_end %s, owner_ref %s, skip_owner_ref %s and evidence [%s], because %s",
		want.Kind, text(want.ChangeRef), want.ReviewStart.UTC().Format(time.RFC3339Nano), want.ReviewEnd.UTC().Format(time.RFC3339Nano),
		text(want.OwnerRef), text(want.SkipOwnerRef), strings.Join(want.Evidence, ", "), f.focusReason())
}

// focusObservations state the timeline and the ownership facts, each with
// its own evidence ID.
func (f AccessFacts) focusObservations() []Observation {
	var out []Observation
	if t := f.Timeline; t != nil {
		text := "In the approved interval, every request on the credential came from its baseline regions."
		if t.RegionChangeAt != nil {
			text = fmt.Sprintf("In the approved interval, the first request from a region outside the credential's baseline came at %s.",
				t.RegionChangeAt.UTC().Format(time.RFC3339))
		}
		out = append(out, Observation{Text: text, Evidence: []string{t.EvidenceID}})
	}
	if o := f.Ownership; o != nil {
		text := "The change source covers only part of the approved interval, so its list of handovers may be incomplete."
		if o.Complete {
			refs := make([]string, len(o.Handovers))
			for i, h := range o.Handovers {
				refs[i] = h.Ref
			}
			slices.Sort(refs)
			text = fmt.Sprintf("The change source covers the approved interval and lists %s.", refList("handover", "handovers", slices.Compact(refs)))
		}
		out = append(out, Observation{Text: text, Evidence: []string{o.EvidenceID}})
	}
	return out
}
