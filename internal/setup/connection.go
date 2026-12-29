package setup

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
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
// policy, the evidence host and, with containment, the admin host.
type connectionShape struct {
	label string
	host  string
	admin string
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
	if r.containment {
		return connectionShape{label: LabelNetwork, host: r.n.evidenceHost(), admin: r.n.demoHost()}
	}
	return connectionShape{label: LabelInvestigator, host: r.n.evidenceHost()}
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

// checkFlyConnection decides about the connection of an installation
// without containment.
func checkFlyConnection(list ConnectionList, saved savedConnection, host string) (Status, string) {
	return checkConnectionShape(list, saved, connectionShape{label: LabelInvestigator, host: host})
}

// checkConnectionShape decides about the Fly private network connection.
// Fly allows one per organization, and its destination list applies to
// every Sprite it admits, so setup fails closed: it creates one only when
// it can see that none exists, and it changes one only when setup created
// it and its policy is one of the two that setup writes.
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
		if saved.Host != want.host {
			return Stop, fmt.Sprintf("the connection %s, which setup created, leads to %q, not to %s.\n"+
				"A connection has one destination list, and setup never changes it to another evidence host. Run setup with the prefix\n"+
				"of that deployment, or delete the connection in the Sprites dashboard so that setup can create it again.",
				id, printable(saved.Host, false), want.host)
		}
		p := fly[0].AccessPolicy
		switch {
		case p.onlyLabel(want.label) && saved.Admin == want.admin:
			return Exists, fmt.Sprintf("%s, %s", id, want.text())
		case want.admin != "" && (p.onlyLabel(LabelInvestigator) || p.onlyLabel(LabelNetwork)):
			return Change, fmt.Sprintf("add the responder to %s, in this order: the Sprites carry the label %s (the Sprite steps above),\n"+
				"then the destinations become %s port %d and %s port %d, then the policy names the label %s only.\n"+
				"The investigator keeps its route to %s at every step", id, LabelNetwork, want.host, servicePort, want.admin, adminPort,
				LabelNetwork, want.host)
		case want.admin == "" && (p.onlyLabel(LabelInvestigator) || p.onlyLabel(LabelNetwork)):
			return Change, fmt.Sprintf("remove the responder from %s, in this order: the policy names the label %s only,\n"+
				"then the destination becomes %s port %d only", id, LabelInvestigator, want.host, servicePort)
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

func (r *run) connectionStep() *step {
	want := r.connectionShape()
	return &step{
		name: "Fly private network connection",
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
				return r.changeConnection(ctx, token, saved, want)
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
// from there.
func (r *run) changeConnection(ctx context.Context, token string, saved savedConnection, want connectionShape) error {
	id := saved.ID
	save := func(s savedConnection) error {
		if err := writePublic(connectionIDPath(r.opts.Repo), []byte(s.text())); err != nil {
			return fmt.Errorf("setup could not save the connection (%w); write these lines into %s:\n%s", err, connectionIDPath(r.opts.Repo), s.text())
		}
		return nil
	}
	if want.admin != "" {
		for _, sp := range []string{r.n.investigator, r.n.responder} {
			if !slices.Contains(r.spriteInfo[sp].Labels, LabelNetwork) {
				return fmt.Errorf("the Sprite %s lacks the label %s, so setup does not change the connection %s yet; nothing changed. Run setup again",
					sp, LabelNetwork, id)
			}
		}
		if err := r.sprites.SetFlyDestinations(ctx, id, token, want.destinations()); err != nil {
			return fmt.Errorf("%w\nThe connection %s did not change: its policy and destinations are as before, and the investigator keeps its route.\n"+
				"Run nightwatch setup again", err, id)
		}
		if err := save(savedConnection{ID: id, Host: want.host, Admin: want.admin}); err != nil {
			return err
		}
		r.say("the connection %s now leads to %s port %d and %s port %d", id, want.host, servicePort, want.admin, adminPort)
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
	if err := r.sprites.SetFlyDestinations(ctx, id, token, want.destinations()); err != nil {
		return fmt.Errorf("%w\nThe connection %s admits only the label %s and still leads to %s port %d too.\n"+
			"Run nightwatch setup again to remove that destination", err, id, LabelInvestigator, saved.Admin, adminPort)
	}
	if err := save(savedConnection{ID: id, Host: want.host}); err != nil {
		return err
	}
	r.say("the connection %s now leads to %s port %d only", id, want.host, servicePort)
	return nil
}
