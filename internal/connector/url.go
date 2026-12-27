package connector

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// GatewayHost is the host of the connector gateway inside a Sprite.
const GatewayHost = "sprite.internal"

const gatewayPathPrefix = "/v1/gateway/"

// Mode says how a model client may reach its provider.
type Mode int

const (
	// ModeGateway sends every call through the connector gateway, which adds
	// the credential. It is the zero value and the only mode for production.
	ModeGateway Mode = iota
	// ModeDev calls a provider's HTTPS API directly, with an API key that the
	// caller holds. It is for local development only.
	ModeDev
)

func (m Mode) String() string {
	switch m {
	case ModeGateway:
		return "gateway"
	case ModeDev:
		return "dev"
	default:
		return fmt.Sprintf("Mode(%d)", int(m))
	}
}

// ValidateGatewayURL accepts only a connector gateway base URL of the form
// http://sprite.internal/v1/gateway/<provider>/<connection-id>[/<path>].
func ValidateGatewayURL(raw string) error {
	u, err := parseBaseURL(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" || u.Host != GatewayHost {
		return fmt.Errorf("model URL %q is not the connector gateway; it must start with http://%s%s", raw, GatewayHost, gatewayPathPrefix)
	}
	rest, ok := strings.CutPrefix(u.Path, gatewayPathPrefix)
	if !ok {
		return fmt.Errorf("model URL %q is not the connector gateway; its path must start with %s", raw, gatewayPathPrefix)
	}
	segments := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	if len(segments) < 2 {
		return fmt.Errorf("model URL %q must name a provider and a connection after %s", raw, gatewayPathPrefix)
	}
	for _, s := range segments {
		if s == "" || s == "." || s == ".." {
			return fmt.Errorf("model URL %q has an empty or relative path segment", raw)
		}
	}
	return nil
}

// ValidateBaseURL checks a model client's base URL for its mode. ModeGateway
// accepts only the connector gateway. ModeDev accepts only a direct HTTPS
// provider URL, so that a dev API key never goes to the gateway.
func ValidateBaseURL(raw string, mode Mode) error {
	switch mode {
	case ModeGateway:
		return ValidateGatewayURL(raw)
	case ModeDev:
		u, err := parseBaseURL(raw)
		if err != nil {
			return err
		}
		if u.Scheme != "https" {
			return fmt.Errorf("model URL %q must use https in dev mode", raw)
		}
		if strings.EqualFold(u.Hostname(), GatewayHost) {
			return fmt.Errorf("model URL %q is the connector gateway; use gateway mode", raw)
		}
		return nil
	default:
		return fmt.Errorf("unknown model client mode %v", mode)
	}
}

func parseBaseURL(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, errors.New("model URL is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Error quotes the input, which may hold a password.
		return nil, errors.New("model URL does not parse")
	}
	switch {
	case u.User != nil:
		return nil, errors.New("model URL must not hold credentials")
	case u.Opaque != "" || u.Host == "":
		return nil, fmt.Errorf("model URL %q must be an absolute URL with a host", raw)
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return nil, fmt.Errorf("model URL %q must not have a query or fragment", raw)
	}
	return u, nil
}
