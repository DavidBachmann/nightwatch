package connector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Match is how well a connector lookup matched.
type Match string

// The match values that `sprite-env connectors find` reports.
const (
	// MatchConnected means this Sprite may call the connector.
	MatchConnected Match = "connected"
	// MatchRestricted means the connector exists but its access policy denies
	// this Sprite.
	MatchRestricted Match = "restricted"
	// MatchAvailable means a person can set the connector up in the dashboard.
	MatchAvailable Match = "available"
	// MatchNone means no connector matched the query.
	MatchNone Match = "none"
)

// Connector describes one connector in a lookup result.
type Connector struct {
	Provider     string `json:"provider"`
	DisplayName  string `json:"display_name"`
	AuthKind     string `json:"auth_kind"`
	UpstreamHost string `json:"upstream_host"`
	SetupURL     string `json:"setup_url"`
	// GatewayBaseURL is set only when the match is connected.
	GatewayBaseURL string `json:"gateway_base_url"`
	// ManageURL and AccessReason are set only when the match is restricted.
	ManageURL    string `json:"manage_url"`
	AccessReason string `json:"access_reason"`
	// UsageSnippet is kept raw because the platform does not document its shape.
	UsageSnippet json.RawMessage `json:"usage_snippet,omitempty"`
}

// Lookup is the result of one connector lookup.
type Lookup struct {
	Query     string    `json:"query"`
	Match     Match     `json:"match"`
	NextStep  string    `json:"next_step"`
	Connector Connector `json:"connector"`
	// Candidates lists the connections when several accounts match.
	Candidates []Connector `json:"candidates"`
}

// Resolver finds a connector by name, host or URL.
type Resolver interface {
	Find(ctx context.Context, query string) (Lookup, error)
}

// ErrAmbiguous means several connections match a query, so the lookup cannot
// say which account pays for the calls.
var ErrAmbiguous = errors.New("connector lookup is ambiguous")

// NotConnectedError means this Sprite may not call the connector that a query
// names, because it is restricted, not set up or not found.
type NotConnectedError struct {
	Query        string
	Match        Match
	NextStep     string
	SetupURL     string
	ManageURL    string
	AccessReason string
}

func (e *NotConnectedError) Error() string {
	var b strings.Builder
	switch e.Match {
	case MatchRestricted:
		fmt.Fprintf(&b, "connector %s is restricted for this Sprite", e.Query)
		if e.AccessReason != "" {
			fmt.Fprintf(&b, ": %s", e.AccessReason)
		}
		if e.ManageURL != "" {
			fmt.Fprintf(&b, "; change its access policy at %s", e.ManageURL)
		} else {
			b.WriteString("; change its access policy in the Sprites dashboard")
		}
	case MatchAvailable:
		fmt.Fprintf(&b, "connector %s is not set up for this organization", e.Query)
		if e.SetupURL != "" {
			fmt.Fprintf(&b, "; set it up at %s", e.SetupURL)
		}
	case MatchNone:
		fmt.Fprintf(&b, "no connector matches %q; check the connector name in the config", e.Query)
	default:
		fmt.Fprintf(&b, "connector lookup for %s returned unknown match %q", e.Query, e.Match)
	}
	if e.NextStep != "" {
		fmt.Fprintf(&b, " (next step from the platform: %s)", e.NextStep)
	}
	return b.String()
}

// RequireConnected looks up query and returns the connector's gateway base
// URL. It returns a *NotConnectedError when this Sprite may not call the
// connector, and an error that matches ErrAmbiguous when several connections
// match. It does not check the URL; model clients do that for their mode.
func RequireConnected(ctx context.Context, r Resolver, query string) (string, error) {
	if strings.TrimSpace(query) == "" {
		return "", errors.New("connector lookup query is empty; set the connector name in the config")
	}
	l, err := r.Find(ctx, query)
	if err != nil {
		return "", fmt.Errorf("find connector %s: %w", query, err)
	}
	if l.Match != MatchConnected {
		return "", &NotConnectedError{
			Query:        query,
			Match:        l.Match,
			NextStep:     l.NextStep,
			SetupURL:     l.Connector.SetupURL,
			ManageURL:    l.Connector.ManageURL,
			AccessReason: l.Connector.AccessReason,
		}
	}
	if len(l.Candidates) > 1 {
		names := make([]string, 0, len(l.Candidates))
		for _, c := range l.Candidates {
			names = append(names, cmp.Or(c.DisplayName, c.Provider, c.GatewayBaseURL, "unnamed"))
		}
		return "", fmt.Errorf("%w: %d connections match %q (%s); grant this Sprite one of them or use a query that matches one",
			ErrAmbiguous, len(l.Candidates), query, strings.Join(names, ", "))
	}
	if l.Connector.GatewayBaseURL == "" {
		return "", fmt.Errorf("connector %s is connected but has no gateway_base_url; Nightwatch needs an HTTP connector", query)
	}
	return l.Connector.GatewayBaseURL, nil
}
