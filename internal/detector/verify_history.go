package detector

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The strict projection of the evidence service lists at most this many
// refs, and so this many handovers.
const maxStrictRefs = 20

// checkHistoryRows checks the compare_activity and ownership_history rows of
// an access case, which decide its focus. items[i] is the item of own[i]. A
// row whose strict projection disagrees with its operator projection, or
// whose operator projection contradicts itself, loses its status, so it is
// never a fact. A clamped row loses its window, so it never holds the
// approved interval.
//
// The detector does not verify the signatures of change records itself: the
// evidence service stores only records that the change source signed.
func checkHistoryRows(own []client.OperatorEvidence, items []report.EvidenceItem, sig client.Signal) {
	for i, r := range own {
		if r.Kind != evidenceKindTool || (r.Tool != report.ToolCompareActivity && r.Tool != report.ToolOwnershipHistory) {
			continue
		}
		w := historyWindow{Start: items[i].WindowStart, End: items[i].WindowEnd}
		if requestClamped(r.Request) {
			items[i].WindowStart, items[i].WindowEnd = time.Time{}, time.Time{}
		}
		if r.Status != "ok" {
			continue
		}
		agree := false
		switch r.Tool {
		case report.ToolCompareActivity:
			agree = activityProjectionsAgree(r.Strict, r.Operator, sig, w)
		case report.ToolOwnershipHistory:
			agree = historyProjectionsAgree(r.Strict, r.Operator, r.Coverage, sig, w)
		}
		if !agree {
			items[i].Status = statusUnchecked
		}
	}
}

// historyWait says whether a repeated ownership_history call waited for
// the change source, and for how long. It decides nothing, but the two
// projections must agree on it.
type historyWait struct {
	Waited   bool  `json:"waited"`
	WaitedMS int64 `json:"waited_ms"`
}

// historyWindow is the window that a row's request says the tool used.
type historyWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

func (w historyWindow) equal(o historyWindow) bool {
	return w.Start.Equal(o.Start) && w.End.Equal(o.End)
}

func (w historyWindow) contains(t time.Time) bool { return !t.Before(w.Start) && t.Before(w.End) }

// requestClamped reads request.effective.clamped.
func requestClamped(request json.RawMessage) bool {
	var r struct {
		Effective struct {
			Clamped bool `json:"clamped"`
		} `json:"effective"`
	}
	return json.Unmarshal(request, &r) == nil && r.Effective.Clamped
}

// sameTime reports whether two times that may be absent are equal.
func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// activityProjectionsAgree checks a compare_activity row. The operator
// projection must be about the case credential and the row's window, and
// agree with itself: each region's expected flag follows the baseline, and
// first_new_region_at is the earliest first_seen of a region outside it.
// The evidence service always lists that region, because it lists new
// regions in order of first appearance. The strict projection must repeat
// the counts, the refs and the time.
func activityProjectionsAgree(strictJSON, operatorJSON json.RawMessage, sig client.Signal, w historyWindow) bool {
	var strict struct {
		ObservedRequests int        `json:"observed_requests"`
		ExpectedRequests int        `json:"expected_requests"`
		RegionsObserved  int        `json:"regions_observed"`
		RegionsExpected  int        `json:"regions_expected"`
		NewRegionRefs    []string   `json:"new_region_refs"`
		FirstNewRegionAt *time.Time `json:"first_new_region_at"`
	}
	var operator struct {
		CredentialRef    string        `json:"credential_ref"`
		Window           historyWindow `json:"window"`
		ObservedRequests int           `json:"observed_requests"`
		ExpectedRequests int           `json:"expected_requests"`
		ExpectedRegions  []string      `json:"expected_regions"`
		RegionsTotal     int           `json:"regions_total"`
		FirstNewRegionAt *time.Time    `json:"first_new_region_at"`
		Regions          []struct {
			Ref       string    `json:"ref"`
			Region    string    `json:"region"`
			Requests  int       `json:"requests"`
			FirstSeen time.Time `json:"first_seen"`
			Expected  bool      `json:"expected"`
		} `json:"regions"`
	}
	if json.Unmarshal(strictJSON, &strict) != nil || json.Unmarshal(operatorJSON, &operator) != nil ||
		operator.CredentialRef != sig.CredentialRef || !operator.Window.equal(w) ||
		strict.ObservedRequests != operator.ObservedRequests || strict.ExpectedRequests != operator.ExpectedRequests ||
		strict.RegionsObserved != operator.RegionsTotal || strict.RegionsExpected != len(operator.ExpectedRegions) ||
		len(operator.Regions) > operator.RegionsTotal || !sameTime(strict.FirstNewRegionAt, operator.FirstNewRegionAt) {
		return false
	}
	var refs []string
	var firstNew *time.Time
	sum := 0
	for i, rg := range operator.Regions {
		sum += rg.Requests
		if rg.Expected != slices.Contains(operator.ExpectedRegions, rg.Region) || !w.contains(rg.FirstSeen) || rg.Requests < 1 {
			return false
		}
		if rg.Ref != "" {
			if rg.Expected {
				return false
			}
			refs = append(refs, rg.Ref)
		}
		if !rg.Expected && (firstNew == nil || rg.FirstSeen.Before(*firstNew)) {
			firstNew = &operator.Regions[i].FirstSeen
		}
	}
	if len(operator.Regions) == operator.RegionsTotal && sum != operator.ObservedRequests {
		return false
	}
	return slices.Equal(refs, strict.NewRegionRefs) && sameTime(firstNew, operator.FirstNewRegionAt)
}

// historyProjectionsAgree checks an ownership_history row. The operator
// projection must be about the case credential and the row's window. Its
// coverage must follow from coverage_through and the window end, and the
// row's coverage must be the same. Each handover lies in the window, in
// time order, and the same owner always has the same ref. Coverage exists
// only when the service holds every record from sequence 1 up to the one
// that vouches for it. The strict
// projection must repeat the count, each listed handover and the wait
// exactly.
func historyProjectionsAgree(strictJSON, operatorJSON json.RawMessage, coverage string, sig client.Signal, w historyWindow) bool {
	var strict struct {
		Handovers int `json:"handovers"`
		Entries   []struct {
			HandoverRef  string    `json:"handover_ref"`
			At           time.Time `json:"at"`
			FromOwnerRef string    `json:"from_owner_ref"`
			ToOwnerRef   string    `json:"to_owner_ref"`
		} `json:"entries"`
		historyWait
	}
	var operator struct {
		CredentialRef   string        `json:"credential_ref"`
		Window          historyWindow `json:"window"`
		Coverage        string        `json:"coverage"`
		CoverageThrough *time.Time    `json:"coverage_through"`
		SequenceThrough int64         `json:"sequence_through"`
		SequenceMax     int64         `json:"sequence_max"`
		Handovers       int           `json:"handovers"`
		Entries         []struct {
			HandoverRef  string    `json:"handover_ref"`
			ChangeRef    string    `json:"change_ref"`
			EffectiveAt  time.Time `json:"effective_at"`
			FromOwner    string    `json:"from_owner"`
			FromOwnerRef string    `json:"from_owner_ref"`
			ToOwner      string    `json:"to_owner"`
			ToOwnerRef   string    `json:"to_owner_ref"`
			SignedAt     time.Time `json:"signed_at"`
		} `json:"entries"`
		historyWait
	}
	if json.Unmarshal(strictJSON, &strict) != nil || json.Unmarshal(operatorJSON, &operator) != nil ||
		operator.CredentialRef != sig.CredentialRef || !operator.Window.equal(w) {
		return false
	}
	derived := "complete"
	switch through := operator.CoverageThrough; {
	case through == nil || !through.After(w.Start):
		derived = "none"
	case through.Before(w.End):
		derived = "partial"
	}
	// Coverage needs every record up to the one that vouches for it.
	if operator.SequenceThrough > operator.SequenceMax || (operator.CoverageThrough != nil) != (operator.SequenceThrough > 0) {
		return false
	}
	if derived != operator.Coverage || derived != coverage || strict.historyWait != operator.historyWait ||
		strict.Handovers != operator.Handovers ||
		len(strict.Entries) != min(operator.Handovers, maxStrictRefs) || len(operator.Entries) < len(strict.Entries) ||
		len(operator.Entries) > operator.Handovers {
		return false
	}
	// One owner has one ref, and one ref names one owner.
	owners, refs := map[string]string{}, map[string]string{}
	for i, o := range operator.Entries {
		if !w.contains(o.EffectiveAt) || o.SignedAt.Before(o.EffectiveAt) || o.ChangeRef == "" || o.FromOwner == "" || o.ToOwner == "" ||
			(i > 0 && o.EffectiveAt.Before(operator.Entries[i-1].EffectiveAt)) {
			return false
		}
		if i >= len(strict.Entries) {
			continue
		}
		s := strict.Entries[i]
		if s.HandoverRef == "" || s.HandoverRef != o.HandoverRef || !s.At.Equal(o.EffectiveAt) ||
			s.FromOwnerRef != o.FromOwnerRef || s.ToOwnerRef != o.ToOwnerRef {
			return false
		}
		for _, p := range [][2]string{{o.FromOwnerRef, o.FromOwner}, {o.ToOwnerRef, o.ToOwner}} {
			ref, owner := p[0], p[1]
			if known, ok := owners[ref]; ref == "" || (ok && known != owner) || (!ok && refs[owner] != "") {
				return false
			}
			owners[ref], refs[owner] = owner, ref
		}
	}
	return true
}
