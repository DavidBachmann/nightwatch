package setup

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

func connectionIDPath(repo string) string {
	return filepath.Join(generatedDir(repo), "fly-connection.id")
}

// savedConnection is the Fly connection that setup created. The file
// deploy/generated/fly-connection.id holds its ID on the first line, its
// evidence host on the second and, when the connection also leads to the
// demo app's admin port, that host on the third.
type savedConnection struct{ ID, Host, Admin string }

func readConnection(repo string) (savedConnection, error) {
	b, err := readOptional(connectionIDPath(repo))
	if err != nil {
		return savedConnection{}, err
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var s savedConnection
	for i, dst := range []*string{&s.ID, &s.Host, &s.Admin} {
		if i < len(lines) {
			*dst = strings.TrimSpace(lines[i])
		}
	}
	return s, nil
}

func (s savedConnection) text() string {
	t := s.ID + "\n" + s.Host + "\n"
	if s.Admin != "" {
		t += s.Admin + "\n"
	}
	return t
}

// connectionShape is the Fly connection that setup wants: one label in its
// policy, the evidence host and, with containment, the admin host. A saved
// connection may lead to oldHost instead of host, and setup moves it.
type connectionShape struct {
	label   string
	host    string
	oldHost string
	admin   string
}

// moves reports whether the saved connection still leads to the old host.
func (c connectionShape) moves(saved savedConnection) bool {
	return c.oldHost != "" && saved.Host == c.oldHost
}

func (c connectionShape) destinations() []Destination {
	out := []Destination{{c.host, servicePort}}
	if c.admin != "" {
		out = append(out, Destination{c.admin, adminPort})
	}
	return out
}

func (c connectionShape) text() string {
	if c.admin == "" {
		return fmt.Sprintf("label %s only, destination %s port %d only", c.label, c.host, servicePort)
	}
	return fmt.Sprintf("label %s only, destinations %s port %d and %s port %d only", c.label, c.host, servicePort, c.admin, adminPort)
}

// connectionShape returns the shape for this run. With containment, the
// investigator and the responder share the one connection that Fly allows,
// so its policy names the network label that both carry.
func (r *run) connectionShape() connectionShape {
	c := connectionShape{label: LabelInvestigator, host: r.n.evidenceHost(), oldHost: r.n.directEvidenceHost()}
	if r.containment {
		c.label, c.admin = LabelNetwork, r.n.demoHost()
	}
	return c
}

// movesEvidence reports whether setup's saved connection still leads to the
// old evidence host. An unreadable file says no, and the connection step
// then stops setup.
func (r *run) movesEvidence() bool {
	saved, err := readConnection(r.opts.Repo)
	return err == nil && saved.ID != "" && r.connectionShape().moves(saved)
}

// isFlyProvider matches a provider name that contains "fly" in any case or
// spelling, such as Fly, fly_network or F-L-Y.
func isFlyProvider(p string) bool {
	var b strings.Builder
	for _, r := range strings.ToLower(p) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return strings.Contains(b.String(), "fly")
}

// checkConnectionShape decides about the Fly private network connection.
// Fly allows one per organization, and its destination list applies to
// every Sprite it admits, so setup fails closed: it creates one only when
// it can see that none exists, and it changes one only when setup created
// it, its policy is one of the two that setup writes, and it leads to the
// evidence host or to the old name of the same evidence app.
func checkConnectionShape(list ConnectionList, saved savedConnection, want connectionShape) (Status, string) {
	const keep = "Fly allows one such connection per organization, and its destination list applies to every Sprite it admits,\n" +
		"so setup never changes or deletes an existing one."
	if list.PagingField != "" {
		return Stop, fmt.Sprintf("the connector list from the Sprites API has the paging field %q, so setup cannot be sure that it saw\n"+
			"every connection. %s Setup creates the connection only when it can read the whole list.\n"+
			"Check the connectors in the Sprites dashboard, and report this message to the Nightwatch project.", list.PagingField, keep)
	}
	var fly []Connection
	for _, c := range list.Connections {
		if !c.HasProvider || strings.TrimSpace(c.Provider) == "" {
			return Stop, fmt.Sprintf("the connection %q has no provider, so setup cannot tell whether it is a Fly private network connection.\n"+
				"%s Check that connection in the Sprites dashboard, then run setup again.", printable(c.ID, false), keep)
		}
		if isFlyProvider(c.Provider) {
			fly = append(fly, c)
		}
	}
	switch {
	case len(fly) == 0 && saved.ID != "":
		return Create, want.text() + fmt.Sprintf("; the connection %s that setup created before is gone", printable(saved.ID, false))
	case len(fly) == 0:
		return Create, want.text()
	case len(fly) == 1 && saved.ID != "" && fly[0].ID == saved.ID:
		id := printable(fly[0].ID, false)
		moves := want.moves(saved)
		if saved.Host != want.host && !moves {
			return Stop, fmt.Sprintf("the connection %s, which setup created, leads to %q, not to %s.\n"+
				"A connection has one destination list, and setup never changes it to another evidence host. Run setup with the prefix\n"+
				"of that deployment, or delete the connection in the Sprites dashboard so that setup can create it again.",
				id, printable(saved.Host, false), want.host)
		}
		p := fly[0].AccessPolicy
		move := ""
		if moves {
			move = fmt.Sprintf("\nThe evidence host changes from %s to %s. The connection leads to both until the investigator\n"+
				"has its new config, and a later step removes the old one", want.oldHost, want.host)
		}
		switch {
		case p.onlyLabel(want.label) && saved.Admin == want.admin && moves:
			return Change, fmt.Sprintf("%s, add the destination %s port %d.%s", id, want.host, servicePort, move)
		case p.onlyLabel(want.label) && saved.Admin == want.admin:
			return Exists, fmt.Sprintf("%s, %s", id, want.text())
		case want.admin != "" && (p.onlyLabel(LabelInvestigator) || p.onlyLabel(LabelNetwork)):
			return Change, fmt.Sprintf("add the responder to %s, in this order: the Sprites carry the label %s (the Sprite steps above),\n"+
				"then the destinations become %s port %d and %s port %d, then the policy names the label %s only.\n"+
				"The investigator keeps its route to %s at every step", id, LabelNetwork, want.host, servicePort, want.admin, adminPort,
				LabelNetwork, want.host) + move
		case want.admin == "" && (p.onlyLabel(LabelInvestigator) || p.onlyLabel(LabelNetwork)):
			return Change, fmt.Sprintf("remove the responder from %s, in this order: the policy names the label %s only,\n"+
				"then the destination becomes %s port %d only", id, LabelInvestigator, want.host, servicePort) + move
		}
		return Stop, fmt.Sprintf("the connection %s, which setup created, now has the access policy %s.\n"+
			"It must name only the label %s or %s, with no allow all and no name prefix. Fix it in the Sprites dashboard,\n"+
			"or delete it so that setup can create it again.", id, fly[0].AccessPolicy, LabelInvestigator, LabelNetwork)
	}
	var found []string
	for _, c := range fly {
		found = append(found, fmt.Sprintf("%s (provider %s, access policy %s)", printable(c.ID, false), printable(c.Provider, false), c.AccessPolicy))
	}
	return Stop, fmt.Sprintf("the organization already has a Fly private network connection that setup did not create: %s.\n"+
		"%s If nothing else uses it, delete it in the Sprites dashboard and run setup again.\n"+
		"Otherwise, set up Nightwatch in another Fly organization with -org.", strings.Join(found, "; "), keep)
}

const connectionStepName = "Fly private network connection"

func (r *run) connectionStep() *step {
	want := r.connectionShape()
	return &step{
		name: connectionStepName,
		check: func(context.Context) (Status, string) {
			saved, err := readConnection(r.opts.Repo)
			if err != nil {
				return Stop, err.Error()
			}
			return checkConnectionShape(r.conns, saved, want)
		},
		apply: func(ctx context.Context) error {
			// Minting the token takes seconds, so it comes before the check.
			token, err := r.deps.Fly.CreateOrgToken(ctx, r.org, r.n.prefix+"-private-network")
			if err != nil {
				return err
			}
			// A create replaces any existing Fly connection, with its token,
			// policy and destinations. So the list is read again right
			// before any write, with nothing slow in between.
			list, err := r.sprites.Connections(ctx)
			if err != nil {
				return err
			}
			saved, err := readConnection(r.opts.Repo)
			if err != nil {
				return err
			}
			st, detail := checkConnectionShape(list, saved, want)
			switch st {
			case Create:
				return r.createConnection(ctx, token, want)
			case Change:
				r.flyToken = token
				return r.changeConnection(ctx, token, saved, want, list.policy(saved.ID))
			case Exists:
				return fmt.Errorf("another setup run changed the connection while this one ran (%s); run setup again", detail)
			}
			return fmt.Errorf("%s\nSetup minted a Fly organization token for the connection but never used or stored it; it expires in 24 hours", detail)
		},
	}
}

func (r *run) createConnection(ctx context.Context, token string, want connectionShape) error {
	req := FlyConnectionRequest{Token: token, Labels: []string{want.label}, Host: want.host, Port: servicePort}
	if want.admin != "" {
		req.Admin = &Destination{want.admin, adminPort}
	}
	id, err := r.sprites.CreateFlyConnection(ctx, req)
	if err != nil {
		return err
	}
	id = printable(id, false)
	saved := savedConnection{ID: id, Host: want.host, Admin: want.admin}
	if err := writePublic(connectionIDPath(r.opts.Repo), []byte(saved.text())); err != nil {
		return fmt.Errorf("the connection %s exists, but setup could not save its ID (%w); write these lines into %s:\n%s",
			id, err, connectionIDPath(r.opts.Repo), saved.text())
	}
	r.say("created the connection %s: %s", id, want.text())
	r.say("the 24-hour Fly organization token may expire; the connection stays")
	return nil
}

// changeConnection moves setup's own connection to the shape it wants, in
// an order that never takes the evidence route from the investigator. Each
// failure says what state the connection is in, and a new run continues
// from there. A connection that still leads to the old evidence host gets
// the new one beside it, and the saved file keeps the old host until
// oldRouteStep removes it. So a new run after a failure starts the move
// again.
func (r *run) changeConnection(ctx context.Context, token string, saved savedConnection, want connectionShape, policy *AccessPolicy) error {
	id := saved.ID
	dests, host := want.destinations(), want.host
	if want.moves(saved) {
		dests, host = append(dests, Destination{want.oldHost, servicePort}), saved.Host
		if policy.onlyLabel(want.label) && saved.Admin == want.admin {
			if err := r.sprites.SetFlyDestinations(ctx, id, token, dests); err != nil {
				return fmt.Errorf("%w\nThe connection %s did not change, and the investigator keeps its route. Run nightwatch setup again", err, id)
			}
			r.say("the connection %s now leads to %s", id, destinationText(dests))
			return nil
		}
	}
	if want.admin != "" {
		for _, sp := range []string{r.n.investigator, r.n.responder} {
			if !slices.Contains(r.spriteInfo[sp].Labels, LabelNetwork) {
				return fmt.Errorf("the Sprite %s lacks the label %s, so setup does not change the connection %s yet; nothing changed. Run setup again",
					sp, LabelNetwork, id)
			}
		}
		if err := r.sprites.SetFlyDestinations(ctx, id, token, dests); err != nil {
			return fmt.Errorf("%w\nThe connection %s did not change: its policy and destinations are as before, and the investigator keeps its route.\n"+
				"Run nightwatch setup again", err, id)
		}
		if err := r.saveConnection(savedConnection{ID: id, Host: host, Admin: want.admin}); err != nil {
			return err
		}
		r.say("the connection %s now leads to %s", id, destinationText(dests))
		if err := r.sprites.SetConnectionLabels(ctx, id, []string{LabelNetwork}); err != nil {
			return fmt.Errorf("%w\nThe connection %s leads to %s port %d and %s port %d, and its policy still names the label %s only.\n"+
				"The investigator keeps its route; the responder has none yet. Run nightwatch setup again to finish",
				err, id, want.host, servicePort, want.admin, adminPort, LabelInvestigator)
		}
		r.say("the connection %s now admits the label %s only: %s and %s", id, LabelNetwork, r.n.investigator, r.n.responder)
		return nil
	}
	if err := r.sprites.SetConnectionLabels(ctx, id, []string{LabelInvestigator}); err != nil {
		return fmt.Errorf("%w\nThe connection %s did not change. Run nightwatch setup again", err, id)
	}
	r.say("the connection %s now admits the label %s only", id, LabelInvestigator)
	if err := r.sprites.SetFlyDestinations(ctx, id, token, dests); err != nil {
		return fmt.Errorf("%w\nThe connection %s admits only the label %s and still leads to %s port %d too.\n"+
			"Run nightwatch setup again to remove that destination", err, id, LabelInvestigator, saved.Admin, adminPort)
	}
	if err := r.saveConnection(savedConnection{ID: id, Host: host}); err != nil {
		return err
	}
	r.say("the connection %s now leads to %s only", id, destinationText(dests))
	return nil
}

func (r *run) saveConnection(s savedConnection) error {
	if err := writePublic(connectionIDPath(r.opts.Repo), []byte(s.text())); err != nil {
		return fmt.Errorf("setup could not save the connection (%w); write these lines into %s:\n%s", err, connectionIDPath(r.opts.Repo), s.text())
	}
	return nil
}

func destinationText(dests []Destination) string {
	var out []string
	for _, d := range dests {
		out = append(out, fmt.Sprintf("%s port %d", d.Host, d.Port))
	}
	return strings.Join(out, " and ")
}

// oldRouteStep ends the move to the new evidence host, after the
// investigator has a config that names it: it removes the old host from the
// connection, and then from the investigator's egress policy. When the
// policy write fails, the next run finds a policy of setup's own and
// changes it.
func (r *run) oldRouteStep(investigator spriteRole) *step {
	want := r.connectionShape()
	return &step{
		name: "old evidence route",
		check: func(context.Context) (Status, string) {
			return Change, fmt.Sprintf("remove %s from the connection and from the egress policy of %s, which no longer uses it", want.oldHost, investigator.name)
		},
		apply: func(ctx context.Context) error {
			policy := doctor.EgressRules(want.host)
			if r.statusOf(connectionStepName) == Create {
				// A connection that this run created never led to the old host.
				return r.setEgress(ctx, investigator, policy)
			}
			list, err := r.sprites.Connections(ctx)
			if err != nil {
				return err
			}
			saved, err := readConnection(r.opts.Repo)
			if err != nil {
				return err
			}
			if st, detail := checkConnectionShape(list, saved, want); st != Change || !want.moves(saved) {
				return fmt.Errorf("another setup run or a person changed the connection while this one ran (%s); run setup again", detail)
			}
			if err := r.sprites.SetFlyDestinations(ctx, saved.ID, r.flyToken, want.destinations()); err != nil {
				return fmt.Errorf("%w\nThe connection %s still leads to %s too, and the investigator keeps its route. Run nightwatch setup again to finish",
					err, saved.ID, want.oldHost)
			}
			if err := r.saveConnection(savedConnection{ID: saved.ID, Host: want.host, Admin: want.admin}); err != nil {
				return err
			}
			r.say("the connection %s now leads to %s only", saved.ID, destinationText(want.destinations()))
			return r.setEgress(ctx, investigator, policy)
		},
	}
}
