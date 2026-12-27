package setup

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"
)

func connectionIDPath(repo string) string {
	return filepath.Join(generatedDir(repo), "fly-connection.id")
}

// savedConnection is the Fly connection that setup created. The file
// deploy/generated/fly-connection.id holds its ID on the first line and its
// destination host on the second.
type savedConnection struct{ ID, Host string }

func readConnection(repo string) (savedConnection, error) {
	b, err := readOptional(connectionIDPath(repo))
	if err != nil {
		return savedConnection{}, err
	}
	id, host, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return savedConnection{ID: strings.TrimSpace(id), Host: strings.TrimSpace(host)}, nil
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

// checkFlyConnection decides about the Fly private network connection. Fly
// allows one per organization, and its destination list applies to every
// Sprite it admits, so setup fails closed: it creates one only when it can
// see that none exists, and it accepts an existing one only when setup
// created it and its policy is exactly the investigator label.
func checkFlyConnection(list ConnectionList, saved savedConnection, host string) (Status, string) {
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
	want := fmt.Sprintf("label %s only, destination %s port %d only", LabelInvestigator, host, servicePort)
	switch {
	case len(fly) == 0 && saved.ID != "":
		return Create, want + fmt.Sprintf("; the connection %s that setup created before is gone", printable(saved.ID, false))
	case len(fly) == 0:
		return Create, want
	case len(fly) == 1 && saved.ID != "" && fly[0].ID == saved.ID:
		if saved.Host != host {
			return Stop, fmt.Sprintf("the connection %s, which setup created, leads to %q, not to %s.\n"+
				"A connection has one destination list, and setup never changes it. Run setup with the prefix of that\n"+
				"deployment, or delete the connection in the Sprites dashboard so that setup can create it again.",
				printable(fly[0].ID, false), printable(saved.Host, false), host)
		}
		if fly[0].AccessPolicy.onlyLabel(LabelInvestigator) {
			return Exists, fmt.Sprintf("%s, label %s only", fly[0].ID, LabelInvestigator)
		}
		return Stop, fmt.Sprintf("the connection %s, which setup created, now has the access policy %s.\n"+
			"It must name only the label %s, with no allow all and no name prefix. Fix it in the Sprites dashboard,\n"+
			"or delete it so that setup can create it again.", printable(fly[0].ID, false), fly[0].AccessPolicy, LabelInvestigator)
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
	host := r.n.evidenceHost()
	return &step{
		name: "Fly private network connection",
		check: func(context.Context) (Status, string) {
			saved, err := readConnection(r.opts.Repo)
			if err != nil {
				return Stop, err.Error()
			}
			return checkFlyConnection(r.conns, saved, host)
		},
		apply: func(ctx context.Context) error {
			// Minting the token takes seconds, so it comes before the check.
			token, err := r.deps.Fly.CreateOrgToken(ctx, r.org, r.n.prefix+"-private-network")
			if err != nil {
				return err
			}
			// The POST below replaces any existing Fly connection, with its
			// token, policy and destinations. So the list is read again
			// right before it, with nothing slow in between.
			list, err := r.sprites.Connections(ctx)
			if err != nil {
				return err
			}
			saved, err := readConnection(r.opts.Repo)
			if err != nil {
				return err
			}
			switch st, detail := checkFlyConnection(list, saved, host); st {
			case Create:
			case Exists:
				return fmt.Errorf("another setup run created the connection while this one ran (%s); run setup again", detail)
			default:
				return fmt.Errorf("%s\nSetup minted a Fly organization token for the connection but never used or stored it; it expires in 24 hours", detail)
			}
			id, err := r.sprites.CreateFlyConnection(ctx, FlyConnectionRequest{
				Token: token, Labels: []string{LabelInvestigator}, Host: host, Port: servicePort,
			})
			if err != nil {
				return err
			}
			id = printable(id, false)
			if err := writePublic(connectionIDPath(r.opts.Repo), []byte(id+"\n"+host+"\n")); err != nil {
				return fmt.Errorf("the connection %s exists, but setup could not save its ID (%w); write the ID and the line %s into %s",
					id, err, host, connectionIDPath(r.opts.Repo))
			}
			r.say("created the connection %s: label %s, destination %s port %d", id, LabelInvestigator, host, servicePort)
			r.say("the 24-hour Fly organization token may expire; the connection stays")
			return nil
		},
	}
}
