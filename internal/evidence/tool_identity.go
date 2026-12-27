package evidence

import (
	"context"
	"time"
)

type identityArgs struct {
	// CredentialRef is optional. When set, it must name the case credential.
	CredentialRef string `json:"credential_ref"`
}

// identityStrict is the investigator's allowlist for get_identity_history.
type identityStrict struct {
	AgeDays              int    `json:"age_days"`
	Status               string `json:"status"`
	ScopeChangesInWindow int    `json:"scope_changes_in_window"`
	LastRotatedDays      *int   `json:"last_rotated_days"`
}

type identityOperator struct {
	CredentialRef        string        `json:"credential_ref"`
	Status               string        `json:"status"`
	CreatedAt            time.Time     `json:"created_at"`
	AgeDays              int           `json:"age_days"`
	Scopes               []string      `json:"scopes"`
	ScopeChanges         []scopeChange `json:"scope_changes"`
	Window               window        `json:"window"`
	ScopeChangesInWindow int           `json:"scope_changes_in_window"`
	LastRotatedAt        *time.Time    `json:"last_rotated_at"`
	LastRotatedDays      *int          `json:"last_rotated_days"`
}

// runIdentityHistory reports the case credential's age, status and scope
// changes inside the grant window.
func runIdentityHistory(_ context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a identityArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	if a.CredentialRef != "" && a.CredentialRef != cs.CredentialRef {
		return denied(codeCredentialNotInCase)
	}
	if !s.fixtures.configured() {
		return missing(codeSourceNotConfigured)
	}
	id, found := s.fixtures.identities[cs.CredentialRef]
	if !found {
		return missing(codeIdentityNotFound)
	}

	gw := c.grantWindow()
	inWindow := 0
	for _, sc := range id.ScopeChanges {
		if gw.contains(sc.At) {
			inWindow++
		}
	}
	age := int(c.now.Sub(id.CreatedAt) / day)
	var rotated *int
	if id.LastRotatedAt != nil {
		d := int(c.now.Sub(*id.LastRotatedAt) / day)
		rotated = &d
	}

	effective := map[string]any{"credential_ref": cs.CredentialRef, "window": gw}
	return answered(coverageComplete, nil, effective, func(context.Context, *refMinter) (any, any, error) {
		strict := identityStrict{
			AgeDays:              age,
			Status:               id.Status,
			ScopeChangesInWindow: inWindow,
			LastRotatedDays:      rotated,
		}
		operator := identityOperator{
			CredentialRef:        id.CredentialRef,
			Status:               id.Status,
			CreatedAt:            id.CreatedAt,
			AgeDays:              age,
			Scopes:               nonNil(id.Scopes),
			ScopeChanges:         nonNil(id.ScopeChanges),
			Window:               gw,
			ScopeChangesInWindow: inWindow,
			LastRotatedAt:        id.LastRotatedAt,
			LastRotatedDays:      rotated,
		}
		return strict, operator, nil
	})
}

// nonNil makes a nil slice encode as [] instead of null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
