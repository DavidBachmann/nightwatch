package connector

import "context"

// Static reports one fixed connector as connected for every query. It is for
// tests and local development, where no Sprite runs.
type Static struct {
	Provider       string
	GatewayBaseURL string
}

// Find returns the configured connector.
func (s Static) Find(_ context.Context, query string) (Lookup, error) {
	return Lookup{
		Query: query,
		Match: MatchConnected,
		Connector: Connector{
			Provider:       s.Provider,
			GatewayBaseURL: s.GatewayBaseURL,
		},
	}, nil
}
