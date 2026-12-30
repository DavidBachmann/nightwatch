package setup

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// notifierRoutes is what setup reads from the operator's notifier config:
// the primary route, the connectors of the resend and slack sections, or ""
// for a missing section, and the channels.
type notifierRoutes struct {
	primary  string
	resend   string
	slack    string
	channels map[string]notifier.Channel
}

func readRoutes(repo string) (notifierRoutes, error) {
	doc, path, err := baseConfig(repo, "notifier", exampleOf("notifier"))
	if err != nil {
		return notifierRoutes{}, err
	}
	connector := func(section, def string) string {
		s, ok := doc[section].(map[string]any)
		if !ok {
			return ""
		}
		if name, _ := s["connector"].(string); name != "" {
			return name
		}
		return def
	}
	r := notifierRoutes{resend: connector("resend", "resend"), slack: connector("slack", "slack_bot")}
	r.primary, _ = doc["primary"].(string)
	if raw, ok := doc["channels"]; ok {
		b, err := json.Marshal(raw)
		if err != nil {
			return notifierRoutes{}, err
		}
		if r.channels, err = notifier.ParseChannels(b); err != nil {
			return notifierRoutes{}, fmt.Errorf("%s: %w", path, err)
		}
	}
	_, channel := r.channels[r.primary]
	switch {
	case channel, r.primary == notifier.ProviderSlack && r.slack != "", r.resend != "":
		// The notifier's own check covers the rest.
		return r, nil
	}
	return notifierRoutes{}, fmt.Errorf("%s has no resend section, and no section or channel for its primary route %q either; "+
		"add one of them", path, r.primary)
}

// channelConnectors returns the connector of each channel, sorted.
func (r notifierRoutes) channelConnectors() []string {
	var out []string
	for _, c := range r.channels {
		out = append(out, c.Connector)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
