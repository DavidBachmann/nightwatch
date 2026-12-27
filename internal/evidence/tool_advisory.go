package evidence

import (
	"context"
	"database/sql"
	"time"
)

type advisoryArgs struct {
	// IntegrationRef is optional. When set, it must name the case
	// integration.
	IntegrationRef string    `json:"integration_ref"`
	WindowStart    time.Time `json:"window_start"`
	WindowEnd      time.Time `json:"window_end"`
}

// advisoryStrict is the investigator's allowlist for check_advisory.
type advisoryStrict struct {
	AdvisoryRef        *string `json:"advisory_ref"`
	Applies            bool    `json:"applies"`
	OverlapMinutes     float64 `json:"overlap_minutes"`
	IssuedBeforeWindow *bool   `json:"issued_before_window"`
}

type advisoryOperator struct {
	IntegrationRef     string        `json:"integration_ref"`
	Window             window        `json:"window"`
	Advisory           *advisoryView `json:"advisory"`
	Applies            bool          `json:"applies"`
	OverlapMinutes     float64       `json:"overlap_minutes"`
	IssuedBeforeWindow *bool         `json:"issued_before_window"`
	ApplicableCount    int           `json:"applicable_count"`
}

type advisoryView struct {
	Ref         string    `json:"ref"`
	AdvisoryRef string    `json:"advisory_ref"`
	Provider    string    `json:"provider"`
	Product     string    `json:"product"`
	Window      window    `json:"window"`
	IssuedAt    time.Time `json:"issued_at"`
	Title       string    `json:"title"`
	Body        string    `json:"body"`
}

// runCheckAdvisory finds the curated advisory for the case integration that
// best overlaps the window. When several apply, the status is ambiguous and
// the result describes the one with the largest overlap.
func runCheckAdvisory(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a advisoryArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	if a.IntegrationRef != "" && a.IntegrationRef != cs.IntegrationRef {
		return denied(codeIntegrationNotInCase)
	}
	sw, r := c.scopeWindow(a.WindowStart, a.WindowEnd)
	if r != nil {
		return *r
	}
	candidates, err := s.advisoriesFor(ctx, cs.IntegrationRef)
	if err != nil {
		return s.unavailable(c, err)
	}

	best, applicable := pickAdvisory(candidates, sw.Window)
	gaps := sw.gaps()
	if best == nil {
		gaps = append(gaps, gapFor(codeNoAdvisory))
	}
	var overlap float64
	var issuedBefore *bool
	if best != nil {
		overlap = best.Window.overlap(sw.Window).Minutes()
		b := best.IssuedAt.Before(sw.Window.Start)
		issuedBefore = &b
	}

	res := answered(coverageComplete, gaps, sw, nil)
	if applicable > 1 {
		res.status = statusAmbiguous
		res.gaps = append(res.gaps, gapFor(codeSeveralAdvisories))
	}
	res.project = func(ctx context.Context, refs *refMinter) (any, any, error) {
		strict := advisoryStrict{Applies: overlap > 0, OverlapMinutes: overlap, IssuedBeforeWindow: issuedBefore}
		operator := advisoryOperator{
			IntegrationRef:     cs.IntegrationRef,
			Window:             sw.Window,
			Applies:            overlap > 0,
			OverlapMinutes:     overlap,
			IssuedBeforeWindow: issuedBefore,
			ApplicableCount:    applicable,
		}
		if best != nil {
			ref, err := refs.ref(ctx, refAdvisory, best.AdvisoryRef)
			if err != nil {
				return nil, nil, err
			}
			view := *best
			view.Ref = ref
			operator.Advisory = &view
			strict.AdvisoryRef = &ref
		}
		return strict, operator, nil
	}
	return res
}

// pickAdvisory returns the advisory with the largest overlap with w. Ties go
// to the earliest issued. When none overlaps, it returns the latest issued.
// applicable counts the advisories that overlap w.
func pickAdvisory(candidates []advisoryView, w window) (best *advisoryView, applicable int) {
	var bestOverlap time.Duration
	for i := range candidates {
		a := &candidates[i]
		o := a.Window.overlap(w)
		if o > 0 {
			applicable++
		}
		switch {
		case best == nil:
			best, bestOverlap = a, o
		case o > bestOverlap:
			best, bestOverlap = a, o
		case o == bestOverlap && o > 0 && a.IssuedAt.Before(best.IssuedAt):
			best = a
		case o == 0 && bestOverlap == 0 && a.IssuedAt.After(best.IssuedAt):
			best = a
		}
	}
	return best, applicable
}

func (s *service) advisoriesFor(ctx context.Context, integrationRef string) ([]advisoryView, error) {
	out := []advisoryView{}
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT advisory_ref, provider, product, window_start, window_end, issued_at, title, body
			FROM advisories
			WHERE EXISTS (SELECT 1 FROM json_each(advisories.integration_refs) WHERE json_each.value = ?)
			ORDER BY advisories.rowid`, integrationRef)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a advisoryView
			var ws, we, issued string
			if err := rows.Scan(&a.AdvisoryRef, &a.Provider, &a.Product, &ws, &we, &issued, &a.Title, &a.Body); err != nil {
				return err
			}
			if a.Window.Start, err = parseDBTime(ws); err != nil {
				return err
			}
			if a.Window.End, err = parseDBTime(we); err != nil {
				return err
			}
			if a.IssuedAt, err = parseDBTime(issued); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}
