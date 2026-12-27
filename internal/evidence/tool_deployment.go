package evidence

import (
	"context"
	"time"
)

type deploymentArgs struct {
	At time.Time `json:"at"`
}

// deploymentStrict is the investigator's allowlist for get_deployment.
type deploymentStrict struct {
	ReleasesInWindow      int     `json:"releases_in_window"`
	LastReleaseAgeMinutes *int    `json:"last_release_age_minutes"`
	ReleaseRef            *string `json:"release_ref"`
}

type deploymentOperator struct {
	Service               string        `json:"service"`
	RequestedAt           time.Time     `json:"requested_at"`
	At                    time.Time     `json:"at"`
	Window                window        `json:"window"`
	ReleasesInWindow      []releaseView `json:"releases_in_window"`
	LastRelease           *releaseView  `json:"last_release"`
	LastReleaseAgeMinutes *int          `json:"last_release_age_minutes"`
}

type releaseView struct {
	// Ref is set only for the release the strict projection names.
	Ref         string    `json:"ref,omitempty"`
	ReleaseRef  string    `json:"release_ref"`
	DeployedAt  time.Time `json:"deployed_at"`
	ImageDigest string    `json:"image_digest"`
}

// runGetDeployment reports the case service's releases inside the grant
// window and the release that was live at the requested time.
func runGetDeployment(_ context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a deploymentArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	if a.At.IsZero() {
		return invalid(codeInvalidArgs)
	}
	if !s.fixtures.configured() {
		return missing(codeSourceNotConfigured)
	}
	rels, found := s.fixtures.releases[cs.Service]
	if !found {
		return missing(codeDeploymentNotFound)
	}

	gw := c.grantWindow()
	requested := a.At.UTC()
	at := requested
	var gaps []gap
	// The grant window is half-open, so its end is outside it and clamps to
	// the last instant inside.
	if !gw.contains(at) {
		if at.Before(gw.Start) {
			at = gw.Start
		} else {
			at = gw.End.Add(-time.Nanosecond)
		}
		gaps = append(gaps, gapFor(codeTimeClamped))
	}

	var inWindow []release
	var last *release
	for i := range rels {
		if gw.contains(rels[i].DeployedAt) {
			inWindow = append(inWindow, rels[i])
		}
		if !rels[i].DeployedAt.After(at) {
			last = &rels[i]
		}
	}
	var age *int
	if last == nil {
		gaps = append(gaps, gapFor(codeNoPriorRelease))
	} else {
		minutes := int(at.Sub(last.DeployedAt) / time.Minute)
		age = &minutes
	}

	effective := map[string]any{"requested_at": requested, "at": at, "window": gw}
	res := answered(coverageComplete, gaps, effective, func(ctx context.Context, refs *refMinter) (any, any, error) {
		view := func(r release, withRef bool) (releaseView, error) {
			v := releaseView{ReleaseRef: r.Ref, DeployedAt: r.DeployedAt, ImageDigest: r.ImageDigest}
			if !withRef {
				return v, nil
			}
			var err error
			v.Ref, err = refs.ref(ctx, refRelease, r.Ref)
			return v, err
		}
		strict := deploymentStrict{ReleasesInWindow: len(inWindow), LastReleaseAgeMinutes: age}
		operator := deploymentOperator{
			Service:               cs.Service,
			RequestedAt:           requested,
			At:                    at,
			Window:                gw,
			ReleasesInWindow:      []releaseView{},
			LastReleaseAgeMinutes: age,
		}
		for _, r := range inWindow {
			if len(operator.ReleasesInWindow) == maxOperatorRows {
				break
			}
			v, err := view(r, false)
			if err != nil {
				return nil, nil, err
			}
			operator.ReleasesInWindow = append(operator.ReleasesInWindow, v)
		}
		if last != nil {
			v, err := view(*last, true)
			if err != nil {
				return nil, nil, err
			}
			operator.LastRelease = &v
			strict.ReleaseRef = &v.Ref
		}
		return strict, operator, nil
	})
	return res
}
