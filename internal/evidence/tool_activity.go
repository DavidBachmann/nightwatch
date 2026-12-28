package evidence

import (
	"context"
	"database/sql"
	"math"
	"slices"
	"time"
)

type activityArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// activityStrict is the investigator's allowlist for compare_activity.
type activityStrict struct {
	ObservedRequests int      `json:"observed_requests"`
	ExpectedRequests int      `json:"expected_requests"`
	RegionsObserved  int      `json:"regions_observed"`
	RegionsExpected  int      `json:"regions_expected"`
	NewRegionRefs    []string `json:"new_region_refs"`
	// FirstNewRegionAt is the earliest request in the window from a region
	// outside the baseline, or null.
	FirstNewRegionAt *time.Time `json:"first_new_region_at"`
}

type activityOperator struct {
	CredentialRef     string           `json:"credential_ref"`
	Window            window           `json:"window"`
	ObservedRequests  int              `json:"observed_requests"`
	ExpectedRequests  int              `json:"expected_requests"`
	ExpectedPerMinute int              `json:"expected_per_minute"`
	ExpectedRegions   []string         `json:"expected_regions"`
	RegionsTotal      int              `json:"regions_total"`
	FirstNewRegionAt  *time.Time       `json:"first_new_region_at"`
	Regions           []regionActivity `json:"regions"`
}

type regionActivity struct {
	// Ref is set only for regions outside the baseline that the strict
	// projection lists.
	Ref       string    `json:"ref,omitempty"`
	Region    string    `json:"region"`
	Requests  int       `json:"requests"`
	FirstSeen time.Time `json:"first_seen"`
	Expected  bool      `json:"expected"`
}

// runCompareActivity compares the case credential's requests in the window
// with its configured baseline.
func runCompareActivity(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a activityArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	sw, r := c.scopeWindow(a.WindowStart, a.WindowEnd)
	if r != nil {
		return *r
	}
	baseline, found := s.cfg.credential(cs.CredentialRef)
	if !found {
		return missing(codeCredentialNotConfig)
	}
	regions, err := s.regionActivity(ctx, cs.CredentialRef, sw.Window)
	if err != nil {
		return s.unavailable(c, err)
	}

	observed := 0
	var listed []int // indexes of new regions that the strict projection lists
	newRegions := 0
	// It comes from every region, before the lists are cut short.
	var firstNew *time.Time
	for i := range regions {
		observed += regions[i].Requests
		regions[i].Expected = slices.Contains(baseline.ExpectedRegions, regions[i].Region)
		if regions[i].Expected {
			continue
		}
		if firstNew == nil || regions[i].FirstSeen.Before(*firstNew) {
			firstNew = &regions[i].FirstSeen
		}
		newRegions++
		if len(listed) < maxStrictRefs {
			listed = append(listed, i)
		}
	}
	expected := expectedRequests(baseline.ExpectedPerMinute, sw.Window)

	res := answered(coverageComplete, sw.gaps(), sw, nil)
	res.truncated = newRegions > len(listed)
	res.project = func(ctx context.Context, refs *refMinter) (any, any, error) {
		newRefs := make([]string, 0, len(listed))
		for _, i := range listed {
			ref, err := refs.ref(ctx, refRegion, regions[i].Region)
			if err != nil {
				return nil, nil, err
			}
			regions[i].Ref = ref
			newRefs = append(newRefs, ref)
		}
		strict := activityStrict{
			ObservedRequests: observed,
			ExpectedRequests: expected,
			RegionsObserved:  len(regions),
			RegionsExpected:  len(baseline.ExpectedRegions),
			NewRegionRefs:    newRefs,
			FirstNewRegionAt: firstNew,
		}
		operator := activityOperator{
			CredentialRef:     cs.CredentialRef,
			Window:            sw.Window,
			ObservedRequests:  observed,
			ExpectedRequests:  expected,
			ExpectedPerMinute: baseline.ExpectedPerMinute,
			ExpectedRegions:   nonNil(baseline.ExpectedRegions),
			RegionsTotal:      len(regions),
			FirstNewRegionAt:  firstNew,
			Regions:           operatorRegions(regions, listed),
		}
		return strict, operator, nil
	}
	return res
}

// operatorRegions keeps every region that got a ref, then fills up to
// maxOperatorRows with the others in order of first appearance.
func operatorRegions(regions []regionActivity, listed []int) []regionActivity {
	out := make([]regionActivity, 0, min(len(regions), maxOperatorRows))
	for _, i := range listed {
		out = append(out, regions[i])
	}
	for i := 0; i < len(regions) && len(out) < maxOperatorRows; i++ {
		if regions[i].Ref == "" {
			out = append(out, regions[i])
		}
	}
	return out
}

// expectedRequests scales a per-minute baseline to the window length.
func expectedRequests(perMinute int, w window) int {
	return int(math.Round(float64(perMinute) * w.End.Sub(w.Start).Minutes()))
}

// observedReceiptIDs selects one receipt per request_ref for a credential in
// a window, so a request that two sources report counts once. It takes the
// credential, the window start and the window end.
const observedReceiptIDs = `SELECT MIN(id) FROM response_receipts
	WHERE credential_ref = ? AND observed_at >= ? AND observed_at < ?
	GROUP BY request_ref`

// regionActivity counts the credential's requests in the window by region,
// in order of first appearance. Ties break on the first receipt's row id,
// never on the region name.
func (s *service) regionActivity(ctx context.Context, credentialRef string, w window) ([]regionActivity, error) {
	out := []regionActivity{}
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT region_ref, COUNT(*), MIN(observed_at) AS first_seen, MIN(id) AS first_id
			FROM response_receipts
			WHERE id IN (`+observedReceiptIDs+`)
			GROUP BY region_ref
			ORDER BY first_seen, first_id`,
			credentialRef, dbTime(w.Start), dbTime(w.End))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ra regionActivity
			var first string
			var firstID int64
			if err := rows.Scan(&ra.Region, &ra.Requests, &first, &firstID); err != nil {
				return err
			}
			if ra.FirstSeen, err = parseDBTime(first); err != nil {
				return err
			}
			out = append(out, ra)
		}
		return rows.Err()
	})
	return out, err
}
