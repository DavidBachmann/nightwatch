package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// RolePublicSprite names the report of nightwatch demo check-sprite, which
// checks the public replay Sprite from the owner's computer. nightwatch
// doctor does not run it, so ParseRole refuses it.
const RolePublicSprite Role = "public-sprite"

// DenyAllEgressRules returns the egress policy of the public replay
// Sprite: one rule that denies every domain.
func DenyAllEgressRules() []EgressRule {
	return []EgressRule{{"domain": "*", "action": "deny"}}
}

// PublicSpriteOptions name the public replay Sprite and the organization
// that must hold it.
type PublicSpriteOptions struct {
	Sprite string
	Org    string
}

var orgNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// maxListed bounds the names that one check line lists.
const maxListed = 5

const apiChanged = "report this to the Nightwatch project; the Sprites API may have changed"

// CheckPublicSprite reads the public replay Sprite and its organization
// from the Sprites API with SPRITES_TOKEN, and checks that the Sprite
// stands alone: it belongs to the organization, carries no label, has a
// spend limit and no service but http, and http sets no environment
// variable. No connector admits it, the Fly private network connector
// neither, no service grant names it except the one that the platform
// makes for a public URL, the platform's discovery lists
// nothing that it may call, and its egress policy denies every domain. It
// also says whether the organization holds any other Sprite.
//
// Each condition needs explicit evidence. A list that may have more
// pages, a policy that the check cannot read, a missing field or an API
// that does not answer leaves the condition unverified, and its check
// fails.
//
// It only reads, and runs nothing inside the Sprite, so a program that
// controls the Sprite cannot change the answers.
func CheckPublicSprite(ctx context.Context, opts PublicSpriteOptions, deps Deps) Report {
	r := &run{ctx: ctx, deps: deps}
	r.publicSprite(opts)
	return Report{Role: RolePublicSprite, Checks: r.checks}
}

func (r *run) publicSprite(o PublicSpriteOptions) {
	token := r.deps.Getenv("SPRITES_TOKEN")
	switch {
	case token == "":
		r.fail("sprites token", "SPRITES_TOKEN is unset or empty",
			"export SPRITES_TOKEN with a token of the organization that holds the public Sprite; never put that token on the Sprite")
		return
	case !spriteNamePattern.MatchString(o.Sprite):
		r.fail("sprite name", fmt.Sprintf("%q is not a Sprite name", o.Sprite), "pass the public Sprite's name with -sprite")
		return
	case !orgNamePattern.MatchString(o.Org):
		r.fail("organization name", fmt.Sprintf("%q is not an organization name", o.Org), "pass the organization that holds the public Sprite with -org")
		return
	}
	labels := r.publicSpriteInfo(token, o)
	alone := r.aloneInOrg(token, o)
	r.publicConnectors(token, nightwatchSprite{name: o.Sprite, labels: labels}, alone)
	r.publicGrants(token, o)
	r.publicDiscovery(token, o.Sprite)
	r.publicEgress(token, o)
}

// apiGet sends one GET to the Sprites API and returns the body of a 200.
func (r *run) apiGet(token, path string, limit int64) ([]byte, error) {
	u := spritesAPI + path
	rep, err := r.send(apiTimeout, http.MethodGet, u, nil, limit, withHeaders(map[string]string{
		"Authorization":       "Bearer " + token,
		"Sprites-Api-Version": spritesAPIVersion,
		"Accept":              "application/json",
	}))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", u, err)
	}
	if rep.status != http.StatusOK {
		return nil, fmt.Errorf("GET %s answered HTTP %d", u, rep.status)
	}
	return rep.body, nil
}

// spriteInfo holds the fields of the Sprites API's Sprite that the check
// reads.
type spriteInfo struct {
	Organization string   `json:"organization"`
	Labels       []string `json:"labels"`
	URLSettings  *struct {
		Auth     string `json:"auth"`
		Services map[string]struct {
			Auth string `json:"auth"`
		} `json:"services"`
	} `json:"url_settings"`
	Services   map[string]spriteService `json:"services"`
	SpendLimit *struct {
		AmountCents     *int64 `json:"amount_cents"`
		MonthSpendCents *int64 `json:"month_spend_cents"`
		Reached         bool   `json:"reached"`
	} `json:"spend_limit"`
}

type spriteService struct {
	Process *struct {
		Argv  []string `json:"argv"`
		Shell string   `json:"shell"`
		// Env stays raw, so that the check can refuse a form it does not
		// know. The API leaves env out when the service sets no variable,
		// and shows it when the service sets one.
		Env json.RawMessage `json:"env"`
	} `json:"process"`
}

// envNames returns the names of the environment variables that the http
// service sets. It also returns a reason when the API does not show the
// whole process: what runs and its environment.
func (svc spriteService) envNames() ([]string, string) {
	p := svc.Process
	if p == nil {
		return nil, "the http service shows no process, so the check cannot see what it runs or which environment variables it sets"
	}
	var env map[string]string
	if len(p.Env) > 0 && json.Unmarshal(p.Env, &env) != nil {
		return nil, "the http service shows its environment in a form that this check does not know"
	}
	names := slices.Sorted(maps.Keys(env))
	if len(p.Argv) == 0 && p.Shell == "" {
		return names, "the http service shows no program to run"
	}
	return names, ""
}

// publicSpriteInfo checks the Sprite's own settings and returns its
// labels, or nil when the API did not show them.
func (r *run) publicSpriteInfo(token string, o PublicSpriteOptions) []string {
	body, err := r.apiGet(token, "/sprites/"+url.PathEscape(o.Sprite), maxBody)
	if err != nil {
		r.fail("sprite", err.Error(), fmt.Sprintf("check that %s exists, and that SPRITES_TOKEN belongs to the organization %s", o.Sprite, o.Org))
		return nil
	}
	var s spriteInfo
	if err := json.Unmarshal(body, &s); err != nil || s.Labels == nil || s.Services == nil {
		r.fail("sprite", "the Sprites API did not answer with a Sprite that has labels and services",
			"report this to the Nightwatch project; the Sprites API may have changed")
		return nil
	}

	if s.Organization == o.Org {
		r.pass("organization", fmt.Sprintf("%s belongs to %s", o.Sprite, o.Org))
	} else {
		r.fail("organization", fmt.Sprintf("%s belongs to %q, not %s", o.Sprite, s.Organization, o.Org),
			"pass the organization that should hold the public Sprite with -org, and a token of that organization")
	}

	if len(s.Labels) == 0 {
		r.pass("labels", fmt.Sprintf("%s carries no label, so no label policy, grant or token selects it", o.Sprite))
	} else {
		r.fail("labels", fmt.Sprintf("%s carries the labels [%s]", o.Sprite, listed(s.Labels)),
			"remove every label from the public Sprite; labels decide which connectors, grants and tokens select a Sprite")
	}

	r.spendLimit(s, o)
	r.publicServices(s, o)

	info := "check it with fly sprites info -o " + o.Org + " " + o.Sprite
	switch {
	case s.URLSettings == nil:
		r.warn("url", "the Sprites API did not show the URL setting", info)
	case s.URLSettings.Auth == "public":
		r.pass("url", "the URL is public")
	case s.URLSettings.Auth == "sprite":
		r.pass("url", "the URL is private: a request needs a Sprites token")
	default:
		r.warn("url", fmt.Sprintf("the URL setting is %q, which this check does not know", s.URLSettings.Auth), info)
	}
	return s.Labels
}

func (r *run) spendLimit(s spriteInfo, o PublicSpriteOptions) {
	set := fmt.Sprintf("set one with fly sprites spend-limit set %s 10; only organization admins and full-access tokens can", o.Sprite)
	switch l := s.SpendLimit; {
	case l == nil || l.AmountCents == nil:
		r.fail("spend limit", o.Sprite+" has no spend limit, so a flood or a compromised Sprite can cost without bound", set)
	case *l.AmountCents <= 0:
		r.fail("spend limit", fmt.Sprintf("%s has a spend limit of %s", o.Sprite, dollars(*l.AmountCents)), set)
	case l.Reached:
		r.warn("spend limit", fmt.Sprintf("%s reached its spend limit of %s, so it is stopped and its URL answers 503", o.Sprite, dollars(*l.AmountCents)),
			"find out why before you raise the limit; a flood or a compromised Sprite can cause it")
	default:
		detail := fmt.Sprintf("%s has a spend limit of %s a month", o.Sprite, dollars(*l.AmountCents))
		if l.MonthSpendCents != nil {
			detail += fmt.Sprintf("; the estimate for this month is %s", dollars(*l.MonthSpendCents))
		}
		r.pass("spend limit", detail)
	}
}

func dollars(cents int64) string { return fmt.Sprintf("$%d.%02d", cents/100, cents%100) }

// publicServices checks that the Sprite runs only the http service, that
// http sets no environment variable, and that no other URL is public.
func (r *run) publicServices(s spriteInfo, o PublicSpriteOptions) {
	var problems []string
	var others []string
	for name := range s.Services {
		if name != "http" {
			others = append(others, name)
		}
	}
	if len(others) > 0 {
		problems = append(problems, fmt.Sprintf("it runs the services [%s] beside http", listed(others)))
	}
	svc, hasHTTP := s.Services["http"]
	var unverified string
	if hasHTTP {
		var names []string
		names, unverified = svc.envNames()
		if len(names) > 0 {
			problems = append(problems, fmt.Sprintf("the http service sets the environment variables [%s], and the server reads none", listed(names)))
		}
	}
	if s.URLSettings != nil {
		var public []string
		for name, u := range s.URLSettings.Services {
			if name != "http" && u.Auth == "public" {
				public = append(public, name)
			}
		}
		if len(public) > 0 {
			problems = append(problems, fmt.Sprintf("the services [%s] have public URLs", listed(public)))
		}
	}
	if unverified != "" {
		unverified = "unverified: " + unverified
	}
	switch {
	case len(problems) > 0:
		if unverified != "" {
			problems = append(problems, unverified)
		}
		r.fail("services", strings.Join(problems, "; "),
			fmt.Sprintf("register only the server as the http service, with no environment variable, as docs/public-replay.md shows; if you did not add the others, destroy %s", o.Sprite))
	case unverified != "":
		r.fail("services", unverified,
			"register the server as the http service again, as docs/public-replay.md shows, and run the check again; if this stays, "+apiChanged)
	case !hasHTTP:
		r.warn("services", o.Sprite+" runs no service yet", "register the server as the http service, as docs/public-replay.md shows")
	default:
		r.pass("services", o.Sprite+" runs only the http service, with no environment variable")
	}
}

// listed joins names in order, at most maxListed of them.
func listed(names []string) string {
	names = slices.Clone(names)
	slices.Sort(names)
	if len(names) > maxListed {
		return strings.Join(names[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(names)-maxListed)
	}
	return strings.Join(names, ", ")
}

// aloneInOrg reports whether the organization holds no Sprite but the
// public one.
func (r *run) aloneInOrg(token string, o PublicSpriteOptions) bool {
	const name = "organization of its own"
	body, err := r.apiGet(token, "/sprites?max_results=2", maxBody)
	if err != nil {
		r.warn(name, err.Error(), "run the check again")
		return false
	}
	var list struct {
		Sprites []struct {
			Name string `json:"name"`
		} `json:"sprites"`
		HasMore *bool `json:"has_more"`
	}
	if err := json.Unmarshal(body, &list); err != nil || list.Sprites == nil || list.HasMore == nil {
		r.warn(name, "unverified: the Sprites API did not answer with a list of Sprites that says whether more follow", apiChanged)
		return false
	}
	if len(list.Sprites) == 1 && list.Sprites[0].Name == o.Sprite && !*list.HasMore {
		r.pass(name, fmt.Sprintf("%s holds no Sprite but %s", o.Org, o.Sprite))
		return true
	}
	r.warn(name, fmt.Sprintf("%s holds other Sprites, so only the checks below keep %s apart from them", o.Org, o.Sprite),
		"where you can, move the public replay to an organization that holds nothing else")
	return false
}

// publicConnectors checks that no connector admits the Sprite. The Fly
// private network connector has its own check, because its connection is
// outside the egress policy.
func (r *run) publicConnectors(token string, s nightwatchSprite, alone bool) {
	conns, err := r.listConnections(token)
	if err != nil {
		r.fail("connectors", err.Error(), listFix(err, "run the check again"))
		r.fail("private network", "unverified: the connector list did not load", "fix the connectors check first")
		return
	}
	// Each connector that admits the Sprite, or may admit it, gets a line.
	var other, otherMaybe, network, networkMaybe []string
	for _, c := range conns {
		verdict, why := admits(c, s, alone)
		line := fmt.Sprintf("%s %s %s", c.Provider, c.ID, why)
		fly := c.Provider == "fly"
		switch {
		case verdict == keepsOut:
		case verdict == letsIn && fly:
			network = append(network, line)
		case verdict == letsIn:
			other = append(other, line)
		case fly:
			networkMaybe = append(networkMaybe, line)
		default:
			otherMaybe = append(otherMaybe, line)
		}
	}
	fix := fmt.Sprintf("change the access of each one so that it no longer admits %s: no allow all, no name prefix that matches its name and no label that it carries; "+
		"a policy that this check cannot read needs a name prefix or labels instead; better, move the public replay to an organization of its own", s.name)
	if d := admitted(s.name, other, otherMaybe, ""); d != "" {
		r.fail("connectors", d, fix)
	} else {
		r.pass("connectors", fmt.Sprintf("none of the organization's %d connectors admits %s", len(conns), s.name))
	}
	after := fmt.Sprintf(", so %s reaches the private network's destinations, which its egress policy does not cover", s.name)
	if d := admitted(s.name, network, networkMaybe, after); d != "" {
		r.fail("private network", d, fix)
	} else {
		r.pass("private network", fmt.Sprintf("no Fly private network connector admits %s", s.name))
	}
}

// admitted words the connectors that admit the Sprite, and the ones that
// may admit it, for one check. It returns empty when there are none.
func admitted(sprite string, in, maybe []string, after string) string {
	var parts []string
	if len(in) > 0 {
		parts = append(parts, fmt.Sprintf("these connectors admit %s: %s%s", sprite, strings.Join(in, "; "), after))
	}
	if len(maybe) > 0 {
		parts = append(parts, fmt.Sprintf("unverified: the check cannot tell whether these connectors admit %s: %s", sprite, strings.Join(maybe, "; ")))
	}
	return strings.Join(parts, "; ")
}

// admission is what the evidence says about one connector and the Sprite.
type admission int

const (
	keepsOut admission = iota
	letsIn
	unverified
)

// admits says whether a connector admits the Sprite, and why. A connector
// whose policy the API does not show counts as admitting it. Only the
// API's count of admitted Sprites settles a policy that this check cannot
// read: one with no name prefix and no label, one with a field that the
// docs do not name, or one with labels while the Sprite's own labels did
// not load. A count of 0 keeps the Sprite out. In an organization that
// holds only this Sprite, a count above 0 lets it in. Anything else is
// unverified.
func admits(c orgConnection, s nightwatchSprite, alone bool) (admission, string) {
	p, count := c.AccessPolicy, c.SpriteCount
	switch {
	case p == nil:
		return letsIn, "shows no access policy, so it may admit every Sprite"
	case p.AllowAll:
		return letsIn, "allows every Sprite in the organization"
	}
	byCount := func() string {
		return fmt.Sprintf("admits %d Sprites by the API's count, and the organization holds no Sprite but %s", *count, s.name)
	}
	var why string
	switch {
	case len(p.unknown) > 0:
		why = fmt.Sprintf("has an access policy with the fields [%s], which this check does not know", listed(p.unknown))
	case p.NamePrefix == "" && len(p.SpriteLabels) == 0:
		why = "has an access policy that names neither a name prefix nor labels"
	case len(p.SpriteLabels) > 0 && s.labels == nil:
		why = fmt.Sprintf("admits the labels [%s], and the Sprite's own labels did not load", listed(p.SpriteLabels))
	case len(reaches(p, []nightwatchSprite{s})) > 0 && len(p.SpriteLabels) > 0:
		return letsIn, fmt.Sprintf("admits the labels [%s]", listed(p.SpriteLabels))
	case len(reaches(p, []nightwatchSprite{s})) > 0:
		return letsIn, fmt.Sprintf("admits each name that starts with %q", p.NamePrefix)
	case alone && count != nil && *count > 0:
		return letsIn, byCount()
	default:
		return keepsOut, ""
	}
	switch {
	case count != nil && *count == 0:
		return keepsOut, ""
	case alone && count != nil && *count > 0:
		return letsIn, byCount()
	case count == nil:
		return unverified, why + ", and the API did not say how many Sprites it admits"
	}
	return unverified, fmt.Sprintf("%s, and it admits %d Sprites by the API's count in an organization that may hold others", why, *count)
}

type serviceGrant struct {
	ID          string `json:"id"`
	ServiceName string `json:"service_name"`
	Source      *struct {
		LabelsAll []string `json:"labels_all"`
	} `json:"source"`
}

// publicURLGrant reports whether g is the grant that the platform makes
// when the Sprite's URL becomes public: its caller is the platform's label
// for the public internet, not another Sprite, and it serves http. The
// URL check reports whether the URL is public.
func publicURLGrant(g serviceGrant) bool {
	return strings.HasPrefix(g.ID, "url-public-") && g.ServiceName == "http" && g.Source != nil &&
		len(g.Source.LabelsAll) == 1 && g.Source.LabelsAll[0] == "sprite_public_internet"
}

func grantNames(gs []serviceGrant) string {
	names := make([]string, len(gs))
	for i, g := range gs {
		names[i] = g.ServiceName + " (" + g.ID + ")"
	}
	return listed(names)
}

// publicGrants checks that no service grant names the Sprite, as a caller
// or as a target. The Sprites API docs name no paging for these lists, so
// a paging or truncation field leaves them unverified.
func (r *run) publicGrants(token string, o PublicSpriteOptions) {
	const name = "service grants"
	body, err := r.apiGet(token, "/sprites/"+url.PathEscape(o.Sprite)+"/service-grants", maxBody)
	if err != nil {
		r.fail(name, err.Error(), "run the check again once the Sprites API answers")
		return
	}
	var top map[string]json.RawMessage
	var list struct {
		Data *struct {
			Source []serviceGrant `json:"source"`
			Target []serviceGrant `json:"target"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &top) != nil || json.Unmarshal(body, &list) != nil || list.Data == nil || list.Data.Source == nil || list.Data.Target == nil {
		r.fail(name, "unverified: the Sprites API did not answer with the grants that name the Sprite", apiChanged)
		return
	}
	var problems []string
	if src := list.Data.Source; len(src) > 0 {
		problems = append(problems, fmt.Sprintf("%s may call the services %s", o.Sprite, grantNames(src)))
	}
	var urls, dst []serviceGrant
	for _, g := range list.Data.Target {
		if publicURLGrant(g) {
			urls = append(urls, g)
		} else {
			dst = append(dst, g)
		}
	}
	if len(dst) > 0 {
		problems = append(problems, fmt.Sprintf("other Sprites may call %s through %s", o.Sprite, grantNames(dst)))
	}
	f := pagingField(top, "", 2)
	switch {
	case len(problems) > 0:
		if f != "" {
			problems = append(problems, fmt.Sprintf("unverified: the answer has the paging field %q, so the lists may leave grants out", f))
		}
		r.fail(name, strings.Join(problems, "; "),
			fmt.Sprintf("delete each grant with fly sprites grants delete -o %s <grant> --service <service>, or change its labels so that it no longer names %s", o.Org, o.Sprite))
	case f != "":
		r.fail(name, fmt.Sprintf("unverified: the answer has the paging field %q, so the lists may leave grants out", f), apiChanged)
	case len(urls) > 0:
		r.pass(name, fmt.Sprintf("only the public URL's own grant names %s: %s, called from the public internet", o.Sprite, grantNames(urls)))
	default:
		r.pass(name, "no service grant names "+o.Sprite)
	}
}

// publicDiscovery reads what the platform says the Sprite may call: the
// same answer that sprite-env discover gives inside it. The docs mark no
// field of the answer as required, so the check requires the grant list
// and its truncation flag itself.
func (r *run) publicDiscovery(token, sprite string) {
	const name = "discovery"
	body, err := r.apiGet(token, "/sprites/"+url.PathEscape(sprite)+"/discovery", maxBody)
	if err != nil {
		r.fail(name, err.Error(), "run the check again once the Sprites API answers")
		return
	}
	var top map[string]json.RawMessage
	var d struct {
		Data *struct {
			ServiceGrants []json.RawMessage `json:"service_grants"`
			Truncated     *bool             `json:"service_grants_truncated"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &top) != nil || json.Unmarshal(body, &d) != nil || d.Data == nil || d.Data.ServiceGrants == nil || d.Data.Truncated == nil {
		r.fail(name, "unverified: the Sprites API did not answer with a discovery that has service_grants and service_grants_truncated", apiChanged)
		return
	}
	fix := "delete the grants that the service grants check lists, then run the check again"
	n := len(d.Data.ServiceGrants)
	switch f := pagingField(top, "", 2); {
	case *d.Data.Truncated:
		r.fail(name, fmt.Sprintf("the platform lists %d service grants that %s may call through, and says that it cut the list", n, sprite), fix)
	case n > 0:
		r.fail(name, fmt.Sprintf("the platform says that %s may call through %d service grants", sprite, n), fix)
	case f != "":
		r.fail(name, fmt.Sprintf("unverified: the discovery has the paging field %q, so it may leave grants out", f), apiChanged)
	default:
		r.pass(name, fmt.Sprintf("the platform lists nothing that %s may call", sprite))
	}
}

func (r *run) publicEgress(token string, o PublicSpriteOptions) {
	const name = "egress policy"
	set := fmt.Sprintf(`set it with echo '{"rules":[{"domain":"*","action":"deny"}]}' | fly sprites network-policy set -o %s -s %s --file -`, o.Org, o.Sprite)
	body, err := r.apiGet(token, "/sprites/"+url.PathEscape(o.Sprite)+"/policy/network", maxBody)
	if err != nil {
		r.fail(name, err.Error(), "run the check again once the Sprites API answers")
		return
	}
	rules, err := ParseEgressPolicy(body)
	switch {
	case err != nil:
		r.fail(name, err.Error(), "report this to the Nightwatch project; the Sprites API may have changed")
	case len(rules) == 0:
		r.fail(name, "it has no rules, so the Sprite may reach any public host", set)
	case SameEgressRules(rules, DenyAllEgressRules()):
		r.pass(name, "it denies every domain and allows nothing")
	default:
		r.fail(name, fmt.Sprintf("it holds %s, want only %s", FormatEgressRules(rules), FormatEgressRules(DenyAllEgressRules())), set)
	}
}
