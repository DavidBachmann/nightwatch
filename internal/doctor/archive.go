package doctor

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// boxSection is the notifier section of an archive in Box, whose connector
// has a provider of its own. The connector of any other archive counts as
// one of a channel, because it matches by its name alone.
func boxSection(cfg notifier.Config) (notifierSection, bool) {
	if cfg.Archive == nil || cfg.Archive.Type != "box" {
		return notifierSection{}, false
	}
	return notifierSection{name: "box", providers: []string{"box"}, query: cfg.Archive.Resolved().Connector}, true
}

// archivePath checks that the archive answers a GET that changes nothing.
// It cannot tell whether an upload would pass.
func (r *run) archivePath(base string, a notifier.Archive) {
	if a.CheckPath == "" {
		return
	}
	const name = "archive folder"
	u := strings.TrimSuffix(base, "/") + a.CheckPath
	rep, err := r.send(gatewayTimeout, http.MethodGet, u, nil, maxBody, withHeaders(map[string]string{"Accept": "application/json"}))
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("GET %s: %v", u, err), "run the doctor again")
	case rep.status == http.StatusUnauthorized:
		r.fail(name, fmt.Sprintf("GET %s answered HTTP 401", u), "connect "+a.Label+" again in the Sprites dashboard")
	case rep.status != http.StatusOK:
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d", u, rep.status),
			"check that the account of the connector can open the archive's folder, and that the archive section names the right one")
	default:
		r.pass(name, "the connector reads "+a.CheckPath)
	}
}
