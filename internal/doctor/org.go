package doctor

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

// orgConnection is one connector in the Sprites API's connector list.
type orgConnection struct {
	ID           string        `json:"id"`
	Provider     string        `json:"provider"`
	SpriteCount  *int          `json:"sprite_count"`
	AccessPolicy *accessPolicy `json:"access_policy"`
	// ManageURL is not documented for this list, so it may be empty.
	ManageURL string `json:"manage_url"`
	ConnectionNames
}

// customAPI is the provider of a Custom API connector, whose name says
// what it is for.
const customAPI = "custom_api"

// modelConnector is the presence check of the investigator's model.
const modelConnector = "model connector"

// named reports whether a lookup of query finds the connector.
func (c orgConnection) named(query string) bool {
	return query != "" && slices.ContainsFunc(c.List(c.Provider, c.ID), func(n string) bool { return strings.EqualFold(n, query) })
}

// ConnectionNames are the fields of a listed connector that may hold its
// name. The API docs describe provider_account_name as readable text and
// provider_info as free metadata. They do not say which one holds the name
// of a Custom API connector, so Nightwatch reads both.
type ConnectionNames struct {
	AccountName json.RawMessage `json:"provider_account_name"`
	Info        json.RawMessage `json:"provider_info"`
}

// List returns the known names, after the given ones.
func (n ConnectionNames) List(names ...string) []string {
	var account string
	if json.Unmarshal(n.AccountName, &account) == nil && account != "" {
		names = append(names, account)
	}
	var info struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(n.Info, &info) == nil && info.Name != "" {
		names = append(names, info.Name)
	}
	return names
}

type accessPolicy struct {
	AllowAll     bool     `json:"allow_all"`
	NamePrefix   string   `json:"name_prefix"`
	SpriteLabels []string `json:"sprite_labels"`
	// unknown lists the fields that the Sprites API docs do not name. Such
	// a field may change which Sprites the policy admits.
	unknown []string
}

// policyFields are the access policy fields of the Sprites API docs. The
// endpoint lists limit what a connector may call, not which Sprites may
// use it.
var policyFields = []string{"allow_all", "name_prefix", "sprite_labels", "allowed_endpoints", "blocked_endpoints"}

func (p *accessPolicy) UnmarshalJSON(b []byte) error {
	type fields accessPolicy
	var v fields
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	for k := range all {
		if !slices.Contains(policyFields, k) {
			v.unknown = append(v.unknown, k)
		}
	}
	*p = accessPolicy(v)
	return nil
}

// errUnverified marks an answer of the Sprites API that does not prove
// what a check needs: a list that may have more pages, or a body without
// the expected fields.
var errUnverified = errors.New("unverified")

// pagingFields are the keys, without case, dashes or underscores, that
// would mean that a list has more pages. nightwatch setup stops on the
// same keys in the connector list.
var pagingFields = []string{"next", "cursor", "hasmore", "nextpage", "nextcontinuationtoken",
	"nextcursor", "nextpagetoken", "pagetoken", "continuationtoken"}

// pagingField returns the path of the first field in obj that says that
// the answer is not the whole list: a paging field such as "next" or
// "meta.next", or a field whose name ends in "truncated". It looks into
// nested objects up to depth levels. A field whose value is null, false,
// 0, "", [] or {} says that nothing more follows.
func pagingField(obj map[string]json.RawMessage, prefix string, depth int) string {
	keys := slices.Sorted(maps.Keys(obj))
	for _, k := range keys {
		norm := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))
		if (slices.Contains(pagingFields, norm) || strings.HasSuffix(norm, "truncated")) && !noMorePages(obj[k]) {
			return prefix + k
		}
	}
	if depth <= 1 {
		return ""
	}
	for _, k := range keys {
		var nested map[string]json.RawMessage
		if json.Unmarshal(obj[k], &nested) != nil {
			continue
		}
		if f := pagingField(nested, prefix+k+".", depth-1); f != "" {
			return f
		}
	}
	return ""
}

func noMorePages(v json.RawMessage) bool {
	switch strings.Join(strings.Fields(string(v)), "") {
	case "null", "false", "0", `""`, "[]", "{}":
		return true
	}
	return false
}

// nightwatchSprite is a Nightwatch Sprite, its own label and every label
// it carries.
type nightwatchSprite struct {
	name   string
	label  string
	labels []string
}

// nightwatchSprites lists the investigator, the notifier and, with
// containment on, the responder. The investigator and the responder then
// carry the network label too.
func (r *run) nightwatchSprites() []nightwatchSprite {
	inv := nightwatchSprite{r.opts.InvestigatorSprite, LabelInvestigator, []string{LabelInvestigator}}
	out := []nightwatchSprite{inv, {r.opts.NotifierSprite, LabelNotifier, []string{LabelNotifier}}}
	if r.opts.ResponderSprite != "" {
		out[0].labels = append(out[0].labels, LabelNetwork)
		out = append(out, nightwatchSprite{r.opts.ResponderSprite, LabelResponder, []string{LabelResponder, LabelNetwork}})
	}
	return out
}

// reaches returns the Nightwatch Sprites that a policy may admit. Allow
// all admits every one. A label that a Nightwatch Sprite carries counts as
// admitting it, so a policy with an extra label still shows up and fails
// its check. A name prefix admits each Sprite whose name starts with it,
// but only without labels, because a policy needs its labels and its
// prefix to match together.
func reaches(p *accessPolicy, sprites []nightwatchSprite) []nightwatchSprite {
	if p == nil {
		return nil
	}
	var out []nightwatchSprite
	for _, s := range sprites {
		switch {
		case p.AllowAll, slices.ContainsFunc(p.SpriteLabels, func(l string) bool { return slices.Contains(s.labels, l) }):
			out = append(out, s)
		case p.NamePrefix != "" && len(p.SpriteLabels) == 0 && strings.HasPrefix(s.name, p.NamePrefix):
			out = append(out, s)
		}
	}
	return out
}

func spriteNames(sprites []nightwatchSprite) string {
	names := make([]string, len(sprites))
	for i, s := range sprites {
		names[i] = s.name
	}
	return strings.Join(names, " and ")
}

// orgRole is a kind of connector that the design gives to one Sprite.
type orgRole struct {
	// check names the presence check.
	check     string
	sprite    nightwatchSprite
	providers []string
	// query is the lookup name of a delivery connector in the notifier
	// config. A channel's connector matches by this name alone.
	query   string
	missing string
	setUp   string
	// labelOnly is for the Fly private network connector. Setup creates it
	// through the API with a label, so any name prefix on it is wrong.
	labelOnly bool
	// label is the one label that the connector's policy must name, and
	// count how many Sprites it must admit. Empty and 0 mean the Sprite's
	// own label and one Sprite.
	label string
	count int
}

// orgRoles returns the connector kinds that the design needs: the Fly
// private network and a model for the investigator, and each connector that
// the notifier config uses.
func (r *run) orgRoles(cfg notifier.Config) []orgRole {
	sprites := r.nightwatchSprites()
	inv, ntf := sprites[0], sprites[1]
	network := orgRole{check: "fly private network", sprite: inv, providers: []string{"fly"},
		missing: "no Fly private network connector exists", setUp: "run nightwatch setup, which creates it", labelOnly: true}
	if r.opts.ResponderSprite != "" {
		network.label, network.count = LabelNetwork, 2
	}
	roles := []orgRole{
		network,
		{check: modelConnector, sprite: inv, providers: []string{"openrouter", "anthropic", "custom_api"},
			missing: "no OpenRouter, Anthropic or Custom API connector admits " + inv.name,
			setUp:   "connect OpenRouter in the Sprites dashboard with access for the name prefix " + inv.name},
	}
	notifierRole := func(check, display, query string, providers ...string) orgRole {
		return orgRole{check: check, sprite: ntf, query: query, providers: providers,
			missing: fmt.Sprintf("the notifier config uses %s, but no %s connector admits %s", display, display, ntf.name),
			setUp:   fmt.Sprintf("connect %s in the Sprites dashboard with access for the name prefix %s", display, ntf.name)}
	}
	if cfg.Resend != nil {
		roles = append(roles, notifierRole("resend connector", "Resend", cfg.Resend.Connector, "resend"))
	}
	if cfg.Slack != nil {
		roles = append(roles, notifierRole("slack connector", "Slack (Bot)", cfg.Slack.Connector, "slack_bot", "slack"))
	}
	if box, ok := boxSection(cfg); ok {
		roles = append(roles, notifierRole("box connector", "Box", box.query, box.providers...))
	}
	for _, c := range channelConnectors(cfg) {
		user := "a channel"
		if cfg.Archive != nil && cfg.Archive.Connector == c {
			user = "the archive"
		}
		roles = append(roles, orgRole{check: c + " connector", sprite: ntf, query: c,
			missing: fmt.Sprintf("%s of the notifier config uses the connector %s, but no connector with that name admits %s", user, c, ntf.name),
			setUp:   fmt.Sprintf("in the Sprites dashboard, add a connector with the name %s and access for the name prefix %s", c, ntf.name)})
	}
	return roles
}

// channelConnectors lists the connectors of cfg's channels, each one once,
// without the ones that the resend and slack sections name. An archive that
// is not Box counts as a channel here.
func channelConnectors(cfg notifier.Config) []string {
	var seen, out []string
	if cfg.Resend != nil {
		seen = append(seen, cfg.Resend.Connector)
	}
	if cfg.Slack != nil {
		seen = append(seen, cfg.Slack.Connector)
	}
	var names []string
	for _, name := range slices.Sorted(maps.Keys(cfg.Channels)) {
		names = append(names, cfg.Channels[name].Connector)
	}
	if box, ok := boxSection(cfg); ok {
		seen = append(seen, box.query)
	} else if cfg.Archive != nil {
		names = append([]string{cfg.Archive.Connector}, names...)
	}
	for _, c := range names {
		if !slices.ContainsFunc(seen, func(s string) bool { return strings.EqualFold(s, c) }) {
			seen, out = append(seen, c), append(out, c)
		}
	}
	return out
}

// namedRole reports whether a role of the notifier config names c.
func namedRole(roles []orgRole, c orgConnection) bool {
	return slices.ContainsFunc(roles, func(role orgRole) bool { return c.named(role.query) })
}

// roleFor returns the role that c belongs to. A name in the notifier
// config comes first, so a delivery connector that admits the investigator
// never passes as its model connector. Then a role of a Sprite that c
// admits comes before any other role of its provider.
func roleFor(roles []orgRole, c orgConnection, reached []nightwatchSprite) (orgRole, bool) {
	if i := slices.IndexFunc(roles, func(role orgRole) bool { return c.named(role.query) }); i >= 0 {
		return roles[i], true
	}
	provides := func(role orgRole) bool { return slices.Contains(role.providers, c.Provider) }
	i := slices.IndexFunc(roles, func(role orgRole) bool {
		return provides(role) && slices.ContainsFunc(reached, func(s nightwatchSprite) bool { return s.name == role.sprite.name })
	})
	if i < 0 {
		i = slices.IndexFunc(roles, provides)
	}
	if i < 0 {
		return orgRole{}, false
	}
	return roles[i], true
}

// org checks every connector whose policy admits a Nightwatch Sprite. Such
// a connector belongs to the role whose config uses its name or provider.
// One that no role uses widens access. Connectors that admit no Nightwatch
// Sprite belong to someone else and stay out of the report. Then it checks
// the egress policy of each Nightwatch Sprite.
func (r *run) org(cfg notifier.Config) {
	token := r.deps.Getenv("SPRITES_TOKEN")
	if token == "" {
		r.fail("sprites token", "SPRITES_TOKEN is unset or empty", "export SPRITES_TOKEN with an organization token from the Sprites dashboard")
		return
	}
	conns, err := r.listConnections(token)
	if err != nil {
		r.fail("list connectors", err.Error(), listFix(err, "run the doctor again"))
		r.egressPolicies(token)
		return
	}
	r.pass("list connectors", fmt.Sprintf("the organization has %d connectors", len(conns)))

	sprites := r.nightwatchSprites()
	roles := r.orgRoles(cfg)
	found := map[string]int{}
	// groups hold the connectors that one lookup may find: by the lookup
	// name for a channel, else by the provider.
	groups := map[string][]string{}
	groupRole := map[string]orgRole{}
	var order []string
	// open lists the channel connectors that no listed name matches. The API
	// may show another name for them than the lookup name.
	var open []string
	for _, q := range channelConnectors(cfg) {
		if !slices.ContainsFunc(conns, func(c orgConnection) bool { return c.named(q) && len(reaches(c.AccessPolicy, sprites)) > 0 }) {
			open = append(open, q)
		}
	}
	candidate := false
	var models []string
	for _, c := range conns {
		reached := reaches(c.AccessPolicy, sprites)
		if len(reached) == 0 {
			r.prefixNote(c)
			continue
		}
		if c.Provider == customAPI && len(reached) == 1 && reached[0].name == sprites[1].name && !namedRole(roles, c) {
			// Only a delivery can need it, so it never counts as the model
			// connector.
			shown := "no name"
			if names := c.List(); len(names) > 0 {
				shown = "the name " + strings.Join(names, " and ")
			}
			if len(open) == 0 {
				r.fail(connectionName(c), fmt.Sprintf("its access admits %s, but the Sprites API shows %s for it, and nothing in the notifier config uses that",
					reached[0].name, shown), withManage(c, removeAccess("its", reached)))
				continue
			}
			candidate = true
			r.ownPolicy(c, orgRole{sprite: sprites[1]})
			r.warn(connectionName(c)+" name", fmt.Sprintf("the Sprites API shows %s for it, so this check cannot tell whether a channel uses it as %s", shown, strings.Join(open, " or ")),
				"run the doctor inside the notifier Sprite, which looks each connector up by its name")
			continue
		}
		role, ok := roleFor(roles, c, reached)
		if !ok {
			r.fail(connectionName(c), fmt.Sprintf("its access admits %s, but Nightwatch uses no %s connector", spriteNames(reached), c.Provider),
				withManage(c, removeAccess("its", reached)))
			continue
		}
		found[role.check]++
		if role.check == modelConnector {
			models = append(models, connectionName(c))
		}
		group := c.Provider
		if len(role.providers) == 0 {
			group = role.query
		}
		if len(groups[group]) == 0 {
			order, groupRole[group] = append(order, group), role
		}
		groups[group] = append(groups[group], c.ID)
		r.ownPolicy(c, role)
	}
	for _, p := range order {
		if ids := groups[p]; len(ids) > 1 {
			role := groupRole[p]
			r.fail(p+" connectors", fmt.Sprintf("%d %s connectors admit %s (%s), so a lookup cannot tell which one to use", len(ids), p, role.sprite.name, strings.Join(ids, ", ")),
				fmt.Sprintf("change the access of all but one so that they no longer admit %s", role.sprite.name))
		}
	}
	if len(models) > 1 && len(cfg.Channels) > 0 {
		r.warn("model connectors", fmt.Sprintf("%s admit %s, and one of them may belong to a channel", strings.Join(models, " and "), sprites[0].name),
			"keep the one that the investigator config names, and take the access of "+sprites[0].name+" away from the others")
	}
	for _, role := range roles {
		switch {
		case found[role.check] > 0:
		case candidate && len(role.providers) == 0:
			r.warn(role.check, "no connector shows the name "+role.query+", but another one that admits "+role.sprite.name+" may be it",
				"run the doctor inside the notifier Sprite; if its lookup fails, "+role.setUp)
		default:
			r.fail(role.check, role.missing, role.setUp)
		}
	}
	r.egressPolicies(token)
}

// listConnections reads the organization's connectors. The Sprites API
// docs name no paging for this list, so an answer with a paging field may
// leave connectors out, and the list counts as unverified.
func (r *run) listConnections(token string) ([]orgConnection, error) {
	u := spritesAPI + "/oauth/connections"
	body, err := r.apiGet(token, "/oauth/connections", 4<<20)
	if err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	var list struct {
		Connections []orgConnection `json:"connections"`
	}
	if json.Unmarshal(body, &top) != nil || json.Unmarshal(body, &list) != nil || list.Connections == nil {
		return nil, fmt.Errorf("%w: GET %s did not answer with a connections list", errUnverified, u)
	}
	if f := pagingField(top, "", 3); f != "" {
		return nil, fmt.Errorf("%w: GET %s answered with the paging field %q, so the list may leave connectors out", errUnverified, u, f)
	}
	return list.Connections, nil
}

// listFix is the next step after the connector list failed to load.
func listFix(err error, again string) string {
	if errors.Is(err, errUnverified) {
		return "check the connectors in the Sprites dashboard, and report this to the Nightwatch project; the Sprites API may have changed"
	}
	return "check SPRITES_TOKEN and " + again
}

func connectionName(c orgConnection) string {
	return fmt.Sprintf("connector %s %s", c.Provider, c.ID)
}

// accessFix is the next step that gives a connector to one Sprite. The
// Sprites dashboard sets access only as a name prefix; setup can set the
// label through the API.
func accessFix(s nightwatchSprite) string {
	return fmt.Sprintf("set the connector's access to the name prefix %s in the Sprites dashboard, or run nightwatch setup to switch it to the label %s", s.name, s.label)
}

// removeAccess is the next step that takes a connector away from Sprites.
// whose is "its" for one connector, or a phrase such as "each one's".
func removeAccess(whose string, sprites []nightwatchSprite) string {
	var labels []string
	for _, s := range sprites {
		labels = append(labels, s.label)
	}
	names := "that name"
	if len(sprites) > 1 {
		names = "those names"
	}
	return fmt.Sprintf("change %s access so that it no longer admits %s: no allow all, no label %s, and no name prefix that matches %s",
		whose, spriteNames(sprites), strings.Join(labels, " or "), names)
}

func withManage(c orgConnection, next string) string {
	if c.ManageURL != "" {
		return next + "; manage it at " + c.ManageURL
	}
	return next
}

// ownPolicy checks a connector that the design gives to role's Sprite: that
// Sprite and no other may use it.
func (r *run) ownPolicy(c orgConnection, role orgRole) {
	name := connectionName(c)
	s := role.sprite
	if role.label != "" {
		s.label = role.label
	}
	count := max(role.count, 1)
	fix := withManage(c, accessFix(s))
	if role.labelOnly {
		fix = "run nightwatch setup, which gives the Fly private network connection the label " + s.label + " and nothing else"
	}
	p := c.AccessPolicy
	labelsOnly := len(p.SpriteLabels) > 0 && p.NamePrefix == ""
	var warning string
	switch {
	case p.AllowAll:
		r.fail(name, "its access allows every Sprite in the organization", fix)
		return
	case p.NamePrefix != "" && role.labelOnly:
		r.fail(name, fmt.Sprintf("its access uses the name prefix %q, but this connection must use the label %s only", p.NamePrefix, s.label), fix)
		return
	case p.NamePrefix == s.name && len(p.SpriteLabels) == 0:
		warning = fmt.Sprintf("its access uses the name prefix %q, so any later Sprite whose name starts with %q also gets access; nightwatch setup can switch the policy to the label %s",
			p.NamePrefix, p.NamePrefix, s.label)
	case p.NamePrefix != "":
		r.fail(name, fmt.Sprintf("its access uses the name prefix %q, which must be exactly %q, or the policy must use the label %s alone", p.NamePrefix, s.name, s.label), fix)
		return
	case labelsOnly && !sameLabels(p.SpriteLabels, s.label):
		r.fail(name, fmt.Sprintf("its access names the labels [%s], want exactly [%s]", strings.Join(p.SpriteLabels, ", "), s.label), fix)
		return
	}

	who := s.name
	if count == 2 {
		who = s.name + " and " + r.opts.ResponderSprite
	}
	switch {
	case c.SpriteCount == nil:
		r.fail(name, "the Sprites API did not say how many Sprites may use it", "run the doctor again; if this stays, check the connector in the Sprites dashboard")
	case *c.SpriteCount == 0 && count == 1:
		r.fail(name, "0 Sprites may use it, want 1", fmt.Sprintf("check that the Sprite %s exists; nightwatch setup gives it the label %s", s.name, s.label))
	case *c.SpriteCount == 0:
		r.fail(name, fmt.Sprintf("0 Sprites may use it, want %d", count), fmt.Sprintf("check that %s exist; nightwatch setup gives them the label %s", who, s.label))
	case *c.SpriteCount != count:
		r.fail(name, fmt.Sprintf("%d Sprites may use it, want %d", *c.SpriteCount, count),
			fmt.Sprintf("make sure that only %s have the label %s, and that no other Sprite name starts with the connector's name prefix", who, s.label))
	case warning != "":
		r.warn(name, warning, withManage(c, "run nightwatch setup to switch the policy to the label "+s.label))
	default:
		r.pass(name, fmt.Sprintf("only %s may use it", who))
	}
}

// prefixNote warns about a connector that admits no Nightwatch Sprite only
// because of its labels, while its name prefix matches one. The connector
// belongs to someone else, so the note asks for no change.
func (r *run) prefixNote(c orgConnection) {
	p := c.AccessPolicy
	if p == nil || p.NamePrefix == "" || len(p.SpriteLabels) == 0 {
		return
	}
	for _, s := range r.nightwatchSprites() {
		if strings.HasPrefix(s.name, p.NamePrefix) {
			r.warn(connectionName(c)+" prefix", fmt.Sprintf("its name prefix %q matches %s, and only its labels [%s] keep that Sprite out", p.NamePrefix, s.name, strings.Join(p.SpriteLabels, ", ")),
				fmt.Sprintf("never give %s the labels [%s]", s.name, strings.Join(p.SpriteLabels, ", ")))
			return
		}
	}
}

// sameLabels reports whether labels holds want and nothing else.
func sameLabels(labels []string, want string) bool {
	if len(labels) == 0 {
		return false
	}
	for _, l := range labels {
		if l != want {
			return false
		}
	}
	return true
}
