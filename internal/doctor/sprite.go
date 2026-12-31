package doctor

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/connector"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	dialTimeout    = 5 * time.Second
	gatewayTimeout = 20 * time.Second
	healthTimeout  = 10 * time.Second
	// evidenceTimeout covers the start of a stopped evidence Machine.
	evidenceTimeout = 30 * time.Second
	// maxModelList bounds the model list, which runs to a few megabytes.
	maxModelList = 16 << 20
)

func (r *run) investigator(cfg investigator.Config) {
	self := r.nightwatchSprites()[0]
	r.publicWakeKey(cfg.WakeSigning.KeyID, cfg.WakeSigning.PublicKey)
	base, ok := r.connected("model connector", cfg.Model.Connector, self)
	if ok && cfg.Model.Provider == investigator.ProviderOpenRouter {
		r.modelPath(base, cfg.Model.PathPrefix)
	}
	proved := r.allowList(self, func(c gatewayConnection) bool {
		return c.is("fly") || c.is(cfg.Model.Provider) || c.named(cfg.Model.Connector)
	})
	r.evidenceRoute(cfg.EvidenceBaseURL)
	if r.opts.AdminAddr != "" {
		r.adminRefuses(r.opts.AdminAddr)
	}
	for _, query := range []string{"slack_bot", "resend"} {
		r.notConnected(query, self, proved)
	}
	r.noPublicEgress()
	var bases []string
	if ok {
		bases = append(bases, base)
	}
	r.gatewayEgress(bases)
}

// notifierSection is one provider section of the notifier config, or one
// connector of its channels, which has no providers.
type notifierSection struct {
	name      string
	providers []string
	// query is the connector lookup name from the config, or "" when the
	// config has no such section.
	query string
}

func notifierSections(cfg notifier.Config) []notifierSection {
	sections := []notifierSection{
		{name: "resend", providers: []string{"resend"}},
		{name: "slack", providers: []string{"slack_bot", "slack"}},
	}
	if cfg.Resend != nil {
		sections[0].query = cfg.Resend.Connector
	}
	if cfg.Slack != nil {
		sections[1].query = cfg.Slack.Connector
	}
	if box, ok := boxSection(cfg); ok {
		sections = append(sections, box)
	}
	for _, c := range channelConnectors(cfg) {
		sections = append(sections, notifierSection{name: c, query: c})
	}
	return sections
}

// notifier checks the notifier Sprite. Only the connectors that its config
// names may be connected, so a provider without a section counts as
// forbidden.
func (r *run) notifier(cfg notifier.Config) {
	self := r.nightwatchSprites()[1]
	r.publicWakeKey(cfg.WakeSigning.KeyID, cfg.WakeSigning.PublicKey)
	sections := notifierSections(cfg)
	var bases []string
	for _, s := range sections {
		if s.query == "" {
			continue
		}
		if base, ok := r.connected(s.name+" connector", s.query, self); ok {
			bases = append(bases, base)
			if cfg.Archive != nil && cfg.Archive.Resolved().Connector == s.query {
				r.archivePath(base, cfg.Archive.Resolved())
			}
			if cfg.Questions && s.name == notifier.ProviderSlack {
				r.slackHistory(base, *cfg.Slack)
			}
		}
	}
	proved := r.allowList(self, func(c gatewayConnection) bool {
		for _, s := range sections {
			if s.query != "" && (c.named(s.query) || slices.ContainsFunc(s.providers, c.is)) {
				return true
			}
		}
		return false
	})
	forbidden := []string{"openrouter", "anthropic", "fly"}
	for _, s := range sections {
		// A channel may use a provider's connector without its section.
		if s.query == "" && !slices.ContainsFunc(sections, func(o notifierSection) bool { return slices.Contains(s.providers, strings.ToLower(o.query)) }) {
			forbidden = append(forbidden, s.providers[0])
		}
	}
	for _, query := range forbidden {
		r.notConnected(query, self, proved)
	}
	r.noEvidenceRoute(r.opts.EvidenceAddr, self)
	if r.opts.AdminAddr != "" {
		r.noAdminRoute(r.opts.AdminAddr, self)
	}
	r.noPublicEgress()
	r.gatewayEgress(bases)
}

// gatewayConnection is one entry of the gateway's connections list. The
// platform does not document the entry, so only these fields are read.
type gatewayConnection struct {
	ID          string `json:"id"`
	Provider    string `json:"provider"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
}

func (c gatewayConnection) is(provider string) bool {
	return provider != "" && strings.EqualFold(c.Provider, provider)
}

// named matches a connector lookup name, such as the name of a Custom API
// connector.
func (c gatewayConnection) named(query string) bool {
	for _, v := range []string{c.Provider, c.Name, c.DisplayName, c.ID} {
		if query != "" && strings.EqualFold(v, query) {
			return true
		}
	}
	return false
}

func (c gatewayConnection) String() string {
	return fmt.Sprintf("%s (%s)", cmp.Or(c.Provider, "no provider"), cmp.Or(c.DisplayName, c.Name, c.ID, "unnamed"))
}

// allowList reads every connection this Sprite may call from the gateway
// and fails when one is not allowed. It reports whether the list proved
// isolation. Lookups by name cannot prove it, because a query that matches
// nothing says nothing about connectors under other names.
func (r *run) allowList(self nightwatchSprite, allowed func(gatewayConnection) bool) bool {
	const name = "connector allow list"
	u := "http://" + connector.GatewayHost + "/v1/gateway/list"
	next := "run the doctor inside the Sprite, where the gateway answers"
	rep, err := r.send(gatewayTimeout, http.MethodGet, u, nil, maxBody, withHeaders(map[string]string{"Accept": "application/json"}))
	if err != nil {
		r.fail(name, fmt.Sprintf("GET %s: %v; isolation is unproven", u, err), next)
		return false
	}
	var list struct {
		Connections *[]gatewayConnection `json:"connections"`
	}
	if rep.status != http.StatusOK || json.Unmarshal(rep.body, &list) != nil || list.Connections == nil {
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d without a connections list; isolation is unproven", u, rep.status), next)
		return false
	}
	var own, extra []string
	for _, c := range *list.Connections {
		if allowed(c) {
			own = append(own, c.String())
		} else {
			extra = append(extra, c.String())
		}
	}
	if len(extra) > 0 {
		r.fail(name, "this Sprite may also call "+strings.Join(extra, ", "),
			removeAccess("each one's", []nightwatchSprite{self}))
		return false
	}
	if len(own) == 0 {
		r.pass(name, "this Sprite may call no connector")
	} else {
		r.pass(name, "this Sprite may call only "+strings.Join(own, ", "))
	}
	return true
}

func (r *run) publicWakeKey(keyID, publicKey string) {
	const name = "wake key"
	next := "set wake_signing.key_id and wake_signing.public_key to the values that nightwatch keys generate printed"
	if err := wakesig.CheckKeyID(keyID); err != nil {
		r.fail(name, "wake_signing.key_id: "+err.Error(), next)
		return
	}
	if _, err := wakesig.ParsePublicKey(publicKey); err != nil {
		r.fail(name, "wake_signing.public_key: "+err.Error(), next)
		return
	}
	r.pass(name, fmt.Sprintf("key %s holds a valid Ed25519 public key", keyID))
}

// connected checks that this Sprite may call the connector that query
// names, and returns its gateway base URL.
func (r *run) connected(name, query string, self nightwatchSprite) (string, bool) {
	base, err := connector.RequireConnected(r.ctx, r.deps.Connectors, query)
	if err == nil {
		r.pass(name, fmt.Sprintf("connector %s is connected for this Sprite", query))
		return base, true
	}
	next := "for connector " + query + ", " + accessFix(self)
	var nc *connector.NotConnectedError
	switch {
	case errors.As(err, &nc) && nc.Match == connector.MatchAvailable:
		next = fmt.Sprintf("connect %s in the Sprites dashboard with access for the name prefix %s", query, self.name)
	case errors.As(err, &nc) && nc.Match == connector.MatchNone:
		next = "set the connector name in the config to the name that the Sprites dashboard shows"
	case errors.Is(err, connector.ErrAmbiguous):
		next = fmt.Sprintf("admit this Sprite to only one %s connection", query)
	case nc == nil:
		next = "run the doctor inside the Sprite, where sprite-env answers"
	}
	r.fail(name, err.Error(), next)
	return "", false
}

// notConnected looks up a connector that this Sprite must not call. A query
// that matches nothing passes only when the allow list has proved isolation.
func (r *run) notConnected(query string, self nightwatchSprite, listProved bool) {
	name := "no " + query + " access"
	l, err := r.deps.Connectors.Find(r.ctx, query)
	if err != nil {
		r.fail(name, fmt.Sprintf("cannot look up connector %s: %v", query, err), "run the doctor inside the Sprite, where sprite-env answers")
		return
	}
	if l.Match == connector.MatchConnected {
		r.fail(name, fmt.Sprintf("connector %s is connected for this Sprite", query),
			"for connector "+query+", "+removeAccess("its", []nightwatchSprite{self}))
		return
	}
	switch l.Match {
	case connector.MatchRestricted, connector.MatchAvailable:
		r.pass(name, fmt.Sprintf("connector %s is %s for this Sprite", query, l.Match))
	case connector.MatchNone:
		if listProved {
			r.pass(name, fmt.Sprintf("connector query %s matches no connector, and the allow list shows nothing else", query))
		} else {
			r.warn(name, fmt.Sprintf("connector query %s matches no connector, which proves nothing on its own", query),
				"fix the connector allow list check first")
		}
	default:
		r.fail(name, fmt.Sprintf("the lookup of %s returned the unknown match %q", query, l.Match), "run the doctor again")
	}
}

// modelPath finds the path prefix under which the OpenRouter model list
// answers behind the gateway, and compares it with the configured one.
func (r *run) modelPath(base, configured string) {
	const name = "model path"
	base = strings.TrimSuffix(base, "/")
	// The first-class connector maps to https://openrouter.ai/api, so the
	// list answers under /v1. A Custom API connector may map to the site
	// root or to https://openrouter.ai/api/v1, so the probe tries those too.
	prefixes := []string{"/v1", "", "/api/v1"}
	if !slices.Contains(prefixes, configured) {
		prefixes = append(prefixes, configured)
	}
	var working, results []string
	for _, p := range prefixes {
		ok, what := r.probeModels(base + p + "/models")
		if ok {
			working = append(working, p)
		}
		results = append(results, fmt.Sprintf("%s/models: %s", p, what))
	}
	switch {
	case slices.Contains(working, configured):
		r.pass(name, fmt.Sprintf("the model list answers at %s%s/models, so model.path_prefix %q is right", base, configured, configured))
	case len(working) > 0:
		r.warn(name, fmt.Sprintf("model.path_prefix is %q, but the model list answers only with %q (%s)", configured, working[0], strings.Join(results, "; ")),
			fmt.Sprintf("set model.path_prefix to %q in the investigator config, then run nightwatch setup again", working[0]))
	default:
		r.fail(name, fmt.Sprintf("no model list behind %s (%s)", base, strings.Join(results, "; ")),
			"check the model connector in the Sprites dashboard; a Custom API connector for OpenRouter needs the base URL https://openrouter.ai/api/v1")
	}
}

// probeModels asks for a model list, which costs nothing. Only a JSON object
// with a data array counts: the OpenRouter website answers 200 with HTML.
func (r *run) probeModels(u string) (bool, string) {
	rep, err := r.send(gatewayTimeout, http.MethodGet, u, nil, maxModelList, withHeaders(map[string]string{"Accept": "application/json"}))
	if err != nil {
		return false, err.Error()
	}
	if rep.status != http.StatusOK {
		return false, fmt.Sprintf("HTTP %d", rep.status)
	}
	var list struct {
		Data []json.RawMessage `json:"data"`
	}
	if json.Unmarshal(rep.body, &list) != nil || list.Data == nil {
		return false, "HTTP 200 without a JSON model list"
	}
	return true, fmt.Sprintf("%d models", len(list.Data))
}

// evidenceRoute checks that the evidence service answers over the Fly
// private network.
func (r *run) evidenceRoute(baseURL string) {
	host, port, err := hostPort(baseURL)
	if err != nil {
		r.fail("evidence route", "evidence_base_url: "+err.Error(), "set evidence_base_url to http://nightwatch-evidence.flycast:8080")
		return
	}
	addr := net.JoinHostPort(host, port)
	if err := r.dial(addr); err != nil {
		r.fail("evidence route", fmt.Sprintf("cannot open TCP to %s: %v", addr, err),
			fmt.Sprintf("run nightwatch setup, which gives the Fly private network connection the label %s and the destination %s port %s", LabelInvestigator, host, port))
		return
	}
	r.pass("evidence route", fmt.Sprintf("TCP to %s opens", addr))

	const name = "evidence health"
	next := "check the evidence app with: fly status -a " + appName(host)
	u := strings.TrimSuffix(baseURL, "/") + "/healthz"
	rep, err := r.send(evidenceTimeout, http.MethodGet, u, nil, maxBody, withHeaders(map[string]string{"Accept": "application/json"}))
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("GET %s: %v", u, err), next)
	case rep.status != http.StatusOK || !statusOK(rep.body):
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d without status ok", u, rep.status), next)
	default:
		r.pass(name, fmt.Sprintf("GET %s answered status ok", u))
	}
}

// noEvidenceRoute checks that addr does not answer, which proves this Sprite
// has no route into the Fly private network.
func (r *run) noEvidenceRoute(addr string, self nightwatchSprite) {
	const name = "no evidence route"
	if err := r.dial(addr); err != nil {
		r.pass(name, fmt.Sprintf("TCP to %s fails: %v", addr, err))
		return
	}
	r.fail(name, fmt.Sprintf("this Sprite opens TCP to %s", addr),
		removeAccess("the Fly private network connection's", []nightwatchSprite{self}))
}

func (r *run) dial(addr string) error {
	ctx, cancel := context.WithTimeout(r.ctx, dialTimeout)
	defer cancel()
	conn, err := r.deps.Dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

// hostPort returns the host and port of an http or https URL. A URL without
// a port gets its scheme's port.
func hostPort(raw string) (host, port string, err error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", "", errors.New("must be an absolute http or https URL")
	}
	port = u.Port()
	switch {
	case port != "":
	case u.Scheme == "http":
		port = "80"
	case u.Scheme == "https":
		port = "443"
	default:
		return "", "", errors.New("must be an absolute http or https URL")
	}
	return u.Hostname(), port, nil
}

// appName turns a private host such as nightwatch-evidence.flycast into its Fly
// app name.
func appName(host string) string {
	name, _, _ := strings.Cut(host, ".")
	return name
}
