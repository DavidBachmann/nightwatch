package setup

import (
	"context"
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

// connectorPoll is how often setup reads the connector list while it waits
// for the operator.
const connectorPoll = 5 * time.Second

// connectorRole is a connector that one Sprite needs. A CLI cannot add the
// operator's API key, so the operator adds it in the dashboard.
type connectorRole struct {
	display string
	query   string
	// providers match the connector by its provider. A channel has none: its
	// connector matches by the lookup name alone.
	providers []string
	sprite    spriteRole
	// id is the connection that the lookup inside the Sprite returned.
	id string
}

func (c connectorRole) matches(conn Connection) bool {
	return slices.Contains(c.providers, conn.Provider) || c.id != "" && conn.ID == c.id ||
		slices.ContainsFunc(conn.Names, func(n string) bool { return strings.EqualFold(n, c.query) })
}

func (r *run) connectorRoles() []connectorRole {
	sprites := r.n.sprites()
	inv, ntf := sprites[0], sprites[1]
	model := connectorRole{display: "OpenRouter", query: "openrouter", providers: []string{"openrouter", "custom_api"}, sprite: inv}
	if r.provider != "openrouter" {
		model = connectorRole{display: "Anthropic", query: "anthropic", providers: []string{"anthropic", "custom_api"}, sprite: inv}
	}
	var roles []connectorRole
	if q := r.routes.resend; q != "" {
		roles = append(roles, connectorRole{display: "Resend", query: q, providers: []string{"resend"}, sprite: ntf})
	}
	if q := r.routes.slack; q != "" {
		roles = append(roles, connectorRole{display: "Slack (Bot)", query: q, providers: []string{"slack_bot", "slack"}, sprite: ntf})
	}
	if a := r.routes.archive; isBox(a) {
		roles = append(roles, connectorRole{display: a.Label, query: a.Connector, providers: []string{archiveBox}, sprite: ntf})
	}
	for _, q := range r.routes.channelConnectors() {
		if !slices.ContainsFunc(roles, func(c connectorRole) bool { return strings.EqualFold(c.query, q) }) {
			roles = append(roles, connectorRole{display: q, query: q, sprite: ntf})
		}
	}
	return append(roles, model)
}

// identify asks the Sprite which connection answers to a channel's lookup
// name. It does so only when no connection has that name but a Custom API
// connection admits the Sprite: the API may show another name for it.
func (r *run) identify(ctx context.Context, c *connectorRole) {
	labels := r.labelsOf(c.sprite)
	mine := func(match bool) bool {
		return slices.ContainsFunc(r.conns.Connections, func(conn Connection) bool {
			return conn.AccessPolicy.admits(c.sprite.name, labels) && (match && c.matches(conn) || !match && conn.Provider == "custom_api")
		})
	}
	if _, ok := r.spriteInfo[c.sprite.name]; !ok || len(c.providers) > 0 || mine(true) || !mine(false) {
		return
	}
	l, err := r.spriteEnv(c.sprite).Find(ctx, c.query)
	if err == nil && l.Match == connector.MatchConnected && len(l.Candidates) < 2 {
		// The gateway URL ends in /<provider>/<connection ID>.
		c.id = path.Base(l.Connector.GatewayBaseURL)
	}
}

func (r *run) spriteEnv(sp spriteRole) connector.SpriteEnv {
	return connector.SpriteEnv{
		Timeout: 90 * time.Second,
		Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return r.deps.Fly.SpriteExec(ctx, r.org, sp.name, append([]string{name}, args...)...)
		},
	}
}

type connectorVerdict int

const (
	connectorMissing connectorVerdict = iota
	connectorExact
	// connectorPrefix is a policy whose name prefix is exactly the
	// Sprite's name. The dashboard sets only such policies; setup can
	// narrow it to the label.
	connectorPrefix
	connectorWrong
)

// classifyConnector finds the connection of c among the organization's
// connectors: the one that matches c and whose policy admits c's Sprite,
// which carries spriteLabels. Connections that do not admit the Sprite
// belong to someone else and do not count. prefixWant is how many Sprites
// a name prefix may match: 1 when c's Sprite existed as the list was read,
// else 0. Any other count means another Sprite uses the key, and a switch
// to the label would cut it off.
func classifyConnector(list ConnectionList, c connectorRole, spriteLabels []string, prefixWant int) (connectorVerdict, Connection, string) {
	sp := c.sprite
	var mine []Connection
	for _, conn := range list.Connections {
		if c.matches(conn) && conn.AccessPolicy.admits(sp.name, spriteLabels) {
			mine = append(mine, conn)
		}
	}
	switch {
	case len(mine) == 0:
		return connectorMissing, Connection{}, ""
	case len(mine) > 1:
		var ids []string
		for _, m := range mine {
			ids = append(ids, printable(m.ID, false))
		}
		return connectorWrong, mine[0], fmt.Sprintf("%d %s connections admit %s (%s), so a lookup cannot tell which one to use; change all but one so that they no longer admit it",
			len(mine), c.display, sp.name, strings.Join(ids, ", "))
	}
	conn := mine[0]
	p := conn.AccessPolicy
	switch {
	case p.onlyLabel(sp.label):
		return connectorExact, conn, ""
	case p.AllowAll:
		return connectorWrong, conn, fmt.Sprintf("the %s connection %s allows every Sprite in the organization; give it access for %s only", c.display, printable(conn.ID, false), sp.name)
	case p.NamePrefix == sp.name && len(p.SpriteLabels) == 0 && conn.SpriteCount == nil:
		return connectorWrong, conn, fmt.Sprintf("the Sprites API did not say how many Sprites the %s connection %s admits, so setup cannot tell whether a switch "+
			"to the label %s would cut off another Sprite; check its access in the Sprites dashboard", c.display, printable(conn.ID, false), sp.label)
	case p.NamePrefix == sp.name && len(p.SpriteLabels) == 0 && *conn.SpriteCount != prefixWant:
		return connectorWrong, conn, fmt.Sprintf("the %s connection %s uses the name prefix %s, and %d Sprites match it, not %d. Another Sprite can use the key, "+
			"and a switch to the label %s would cut it off without asking, so setup does not offer one. Rename or delete the other Sprites, "+
			"or set the access in the Sprites dashboard", c.display, printable(conn.ID, false), sp.name, *conn.SpriteCount, prefixWant, sp.label)
	case p.NamePrefix == sp.name && len(p.SpriteLabels) == 0:
		return connectorPrefix, conn, ""
	case p.NamePrefix != "":
		return connectorWrong, conn, fmt.Sprintf("the %s connection %s uses the name prefix %q, which must be exactly %q so that no other Sprite matches it",
			c.display, printable(conn.ID, false), p.NamePrefix, sp.name)
	}
	return connectorWrong, conn, fmt.Sprintf("the %s connection %s names the labels [%s], but it must name exactly [%s]",
		c.display, printable(conn.ID, false), strings.Join(p.SpriteLabels, ", "), sp.label)
}

func (r *run) connectorStep(c connectorRole) *step {
	name := fmt.Sprintf("connector %s for %s", c.display, c.sprite.name)
	planned := false
	return &step{
		name: name,
		check: func(ctx context.Context) (Status, string) {
			r.identify(ctx, &c)
			v, conn, why := classifyConnector(r.conns, c, r.labelsOf(c.sprite), r.prefixWant(c.sprite))
			planned = v == connectorPrefix
			switch v {
			case connectorExact:
				return Exists, fmt.Sprintf("%s, label %s only", printable(conn.ID, false), c.sprite.label)
			case connectorPrefix:
				return Change, fmt.Sprintf("switch %s from the name prefix %s to the label %s", printable(conn.ID, false), c.sprite.name, c.sprite.label)
			case connectorWrong:
				return Manual, "rejected: " + why + "; fix it in the Sprites dashboard while setup waits"
			}
			return Manual, "you add it in the Sprites dashboard; setup shows the link and waits"
		},
		apply: func(ctx context.Context) error {
			switched := map[string]bool{}
			if planned {
				// The plan's list is stale: setup may have created the
				// Sprite since, and the count of matching Sprites now
				// decides whether the switch spares every other Sprite.
				list, err := r.sprites.Connections(ctx)
				if err != nil {
					return err
				}
				r.conns = list
				if v, conn, _ := classifyConnector(list, c, r.labelsOf(c.sprite), r.prefixWant(c.sprite)); v == connectorPrefix {
					// The plan named this change, and the operator said yes.
					if err := r.switchToLabel(ctx, conn, c); err != nil {
						return err
					}
					switched[conn.ID] = true
				}
			}
			return r.waitConnector(ctx, c, switched, planned)
		},
	}
}

// prefixWant is how many Sprites a name prefix equal to sp's name may
// match: sp itself once it exists, and none before.
func (r *run) prefixWant(sp spriteRole) int {
	if _, ok := r.spriteInfo[sp.name]; ok {
		return 1
	}
	return 0
}

// labelsOf returns the Sprite's labels, with the role's label that setup
// gives it.
func (r *run) labelsOf(sp spriteRole) []string {
	ls := slices.Clone(r.spriteInfo[sp.name].Labels)
	if !slices.Contains(ls, sp.label) {
		ls = append(ls, sp.label)
	}
	return ls
}

func (r *run) switchToLabel(ctx context.Context, conn Connection, c connectorRole) error {
	if err := r.sprites.SetConnectionLabels(ctx, conn.ID, []string{c.sprite.label}); err != nil {
		return err
	}
	r.say("switched %s to the label %s", printable(conn.ID, false), c.sprite.label)
	return nil
}

// waitConnector shows where to add the connector, then reads the connector
// list every 5 seconds until the connector has exactly the right policy.
// Ctrl-C ends the wait, and a new run picks up here.
func (r *run) waitConnector(ctx context.Context, c connectorRole, switched map[string]bool, fresh bool) error {
	shown, lastWhy := false, ""
	for first := true; ; first = false {
		// The first round reuses the last list, unless a switch made it
		// stale. fresh says whether the caller read it after the plan.
		list, err := r.conns, error(nil)
		if !first || len(switched) > 0 {
			list, err = r.sprites.Connections(ctx)
			fresh = true
		}
		if err != nil {
			if ctx.Err() != nil {
				return r.stoppedWaiting(c)
			}
			r.say("cannot read the connector list (%v); trying again", err)
		} else {
			r.conns = list
			r.identify(ctx, &c)
			v, conn, why := classifyConnector(list, c, r.labelsOf(c.sprite), r.prefixWant(c.sprite))
			switch v {
			case connectorExact:
				r.say("the %s connection %s admits only Sprites with the label %s", c.display, printable(conn.ID, false), c.sprite.label)
				return nil
			case connectorPrefix:
				if switched[conn.ID] {
					return fmt.Errorf("the Sprites API accepted the switch, but %s still uses the name prefix %s; check its access in the Sprites dashboard", printable(conn.ID, false), c.sprite.name)
				}
				if !fresh {
					// The plan's count of matching Sprites predates the
					// Sprite that setup created, so read the list again.
					continue
				}
				ok, err := r.p.Confirm(ctx, fmt.Sprintf("The %s connection %s uses the name prefix %s, so any later Sprite whose name starts with it gets access.\nSwitch it to the label %s?",
					c.display, printable(conn.ID, false), c.sprite.name, c.sprite.label), true)
				if err != nil {
					if ctx.Err() != nil {
						return r.stoppedWaiting(c)
					}
					return err
				}
				if !ok {
					r.say("setup leaves the name prefix; the doctor warns about it")
					return nil
				}
				if err := r.switchToLabel(ctx, conn, c); err != nil {
					return err
				}
				switched[conn.ID] = true
				continue
			case connectorWrong:
				if why != lastWhy {
					r.say("rejected: %s. Fix it in the Sprites dashboard; setup checks again every %d seconds.", why, int(connectorPoll/time.Second))
					lastWhy = why
				}
			case connectorMissing:
				if !shown {
					r.showConnectorLink(ctx, c)
					shown = true
				}
			}
		}
		if err := r.deps.Sleep(ctx, connectorPoll); err != nil {
			return r.stoppedWaiting(c)
		}
	}
}

// stoppedError is a wait that the operator ended with Ctrl-C.
type stoppedError struct{ msg string }

func (e *stoppedError) Error() string { return e.msg }

func (r *run) stoppedWaiting(c connectorRole) error {
	return &stoppedError{fmt.Sprintf("stopped waiting for the %s connector; run nightwatch setup again to continue from here", c.display)}
}

// showConnectorLink asks sprite-env inside the Sprite, because its answer
// holds the dashboard link that already names the right Sprite.
func (r *run) showConnectorLink(ctx context.Context, c connectorRole) {
	r.say("Add the %s connector in the Sprites dashboard, with access for the Sprite %s.", c.display, c.sprite.name)
	if len(c.providers) == 0 {
		r.say("The notifier config looks it up by the name %s. A Custom API connector needs exactly that name.", c.query)
	}
	l, err := r.spriteEnv(c.sprite).Find(ctx, c.query)
	switch {
	case err != nil:
		r.say("(setup could not look up the link inside %s: %s)", c.sprite.name, printable(err.Error(), false))
	case l.Match == connector.MatchAvailable && safeURL(l.Connector.SetupURL):
		r.say("  %s", l.Connector.SetupURL)
	case l.Match == connector.MatchRestricted && safeURL(l.Connector.ManageURL):
		r.say("  It exists but does not admit %s: %s", c.sprite.name, printable(l.Connector.AccessReason, false))
		r.say("  %s", l.Connector.ManageURL)
	case l.NextStep != "":
		r.say("  The platform says: %s", printable(l.NextStep, false))
	}
	r.say("The dashboard sets the access as a name prefix; setup then offers to switch it to the label %s.", c.sprite.label)
	r.say("Setup checks every %d seconds. Press Ctrl-C to stop; a new run continues here.", int(connectorPoll/time.Second))
}

// safeURL accepts only an https link without control characters, because
// the link comes from the platform and goes to the operator's terminal.
func safeURL(s string) bool {
	if s == "" || printable(s, false) != s || strings.ContainsAny(s, " \t") {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}
