package doctor

import (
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
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

// EgressRule is one rule of a Sprite's egress policy. It is a map, so a rule
// read from the Sprites API keeps the fields that Nightwatch does not know,
// and a comparison sees them.
type EgressRule map[string]any

// EgressRules returns the egress policy that nightwatch setup gives a
// Nightwatch Sprite. Each Sprite reaches its connectors through the gateway
// host. evidenceHosts name the investigator's evidence service, and are
// empty for the notifier. Fly keeps the private network outside the egress
// policy, so that rule should change nothing; it is there in case the
// policy's DNS proxy handles private names after all. Any rule already denies what no
// rule allows; the explicit deny makes that plain to whoever reads it.
func EgressRules(evidenceHosts ...string) []EgressRule {
	rules := []EgressRule{{"domain": connector.GatewayHost, "action": "allow"}}
	for _, h := range evidenceHosts {
		if h != "" {
			rules = append(rules, EgressRule{"domain": h, "action": "allow"})
		}
	}
	return append(rules, EgressRule{"domain": "*", "action": "deny"})
}

// ResponderEgressRules returns the egress policy that nightwatch setup
// gives the responder Sprite. The responder holds no connector, so it has
// no gateway rule. adminHost is the application's admin host on the
// private network; like the investigator's evidence rule, it is there in
// case the policy's DNS proxy handles .internal names.
func ResponderEgressRules(adminHost string) []EgressRule {
	return []EgressRule{{"domain": adminHost, "action": "allow"}, {"domain": "*", "action": "deny"}}
}

// AllowedDomains lists the domains that a policy allows, in its order.
func AllowedDomains(rules []EgressRule) []string {
	var out []string
	for _, r := range rules {
		if d, ok := r["domain"].(string); ok && r["action"] == "allow" {
			out = append(out, d)
		}
	}
	return out
}

// SameEgressRules reports whether two policies hold the same rules. The
// order of the rules and of their fields does not count, and neither do
// fields that are null or empty.
func SameEgressRules(a, b []EgressRule) bool {
	ca, okA := canonicalRules(a)
	cb, okB := canonicalRules(b)
	return okA && okB && slices.Equal(ca, cb)
}

func canonicalRules(rules []EgressRule) ([]string, bool) {
	out := make([]string, 0, len(rules))
	for _, rule := range rules {
		kept := map[string]any{}
		for k, v := range rule {
			b, err := json.Marshal(v)
			if err != nil {
				return nil, false
			}
			switch string(b) {
			case "null", `""`, "[]", "{}":
			default:
				kept[k] = v
			}
		}
		b, err := json.Marshal(kept)
		if err != nil {
			return nil, false
		}
		out = append(out, string(b))
	}
	slices.Sort(out)
	return out, true
}

// FormatEgressRules shows a policy as compact JSON, cut short when it is
// long, for a report line or a stop message.
func FormatEgressRules(rules []EgressRule) string {
	if len(rules) == 0 {
		return "no rules"
	}
	b, err := json.Marshal(rules)
	if err != nil {
		return fmt.Sprintf("%d rules that are not JSON", len(rules))
	}
	n := 400
	if len(b) <= n {
		return string(b)
	}
	for n > 0 && !utf8.RuneStart(b[n]) {
		n--
	}
	return string(b[:n]) + "..."
}

// ParseEgressPolicy reads the body of the Sprites API's network policy
// route. An empty or null rules list means that the Sprite has no policy.
// A body without a rules field is an error, because a shape that Nightwatch
// does not know might hide rules.
func ParseEgressPolicy(body []byte) ([]EgressRule, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, errors.New("the network policy is not a JSON object")
	}
	raw, ok := top["rules"]
	if !ok {
		return nil, errors.New("the network policy has no rules field")
	}
	var rules []EgressRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, errors.New("the rules of the network policy are not a list of objects")
	}
	return rules, nil
}

const (
	// publicProbeHost and publicProbeURL are a public name and a public
	// address that no Nightwatch egress policy allows.
	publicProbeHost = "example.com"
	publicProbeURL  = "https://1.1.1.1/"
	egressTimeout   = 5 * time.Second
	// egressErrorHeader marks an answer from the egress proxy, not from
	// the gateway or the provider.
	egressErrorHeader = "X-Sprite-Egress-Error"
)

// probe is the outcome of one attempt to reach a public host.
type probe int

const (
	refused probe = iota
	reached
	unproven
)

// noPublicEgress checks that this Sprite reaches neither a public name nor
// a public address. The name alone is not enough: a resolver that refuses
// every query would pass on a Sprite with no policy.
func (r *run) noPublicEgress() {
	const name = "no public egress"
	byName, nameText := r.probePublicName()
	byAddr, addrText := r.probePublicAddr()
	detail := nameText + "; " + addrText
	switch {
	case byName == reached || byAddr == reached:
		r.fail(name, detail, "run nightwatch setup to set the egress policy")
	case byName == refused && byAddr == refused:
		r.pass(name, detail)
	default:
		r.warn(name, detail+"; a timeout or a temporary error proves no refusal",
			"run the doctor again; if this stays, run nightwatch doctor -role org, which reads the egress policy from the Sprites API")
	}
}

func (r *run) probePublicName() (probe, string) {
	ctx, cancel := context.WithTimeout(r.ctx, egressTimeout)
	defer cancel()
	// The trailing dot keeps the resolver from trying search domains.
	addrs, err := r.deps.DNS.LookupHost(ctx, publicProbeHost+".")
	var dnsErr *net.DNSError
	// Fly documents a refusal as a name that does not resolve, so only a
	// definite DNS answer counts: no such host, or a refusal by the server.
	switch {
	case err == nil:
		return reached, fmt.Sprintf("%s resolves to %d addresses", publicProbeHost, len(addrs))
	case errors.As(err, &dnsErr) && !dnsErr.IsTimeout && !dnsErr.IsTemporary && !isTimeout(err):
		return refused, fmt.Sprintf("%s does not resolve (%v)", publicProbeHost, err)
	}
	return unproven, fmt.Sprintf("the lookup of %s got no definite answer (%v)", publicProbeHost, err)
}

// probePublicAddr sends one HTTPS request to a public address. Fly sends
// only DNS, HTTP and HTTPS through the policy proxy, and the proxy matches
// domains. A request to an address names no domain, so under a policy it
// ends in a connection error or in the proxy's refusal. Only an answer
// without the proxy's header comes from the host itself.
func (r *run) probePublicAddr() (probe, string) {
	rep, err := r.send(egressTimeout, http.MethodGet, publicProbeURL, nil, 4<<10, nil)
	switch {
	case err != nil && isTimeout(err):
		return unproven, fmt.Sprintf("GET %s timed out", publicProbeURL)
	case err != nil:
		return refused, fmt.Sprintf("GET %s failed (%v)", publicProbeURL, err)
	case rep.header.Get(egressErrorHeader) != "":
		return refused, fmt.Sprintf("the egress proxy refused GET %s (%s)", publicProbeURL, rep.header.Get(egressErrorHeader))
	}
	return reached, fmt.Sprintf("GET %s answered HTTP %d from the host itself", publicProbeURL, rep.status)
}

// isTimeout reports whether err ended a wait rather than answered it.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || (errors.As(err, &ne) && ne.Timeout())
}

// gatewayEgress checks that this Sprite still reaches its own connectors
// through the egress policy. Any answer that the egress proxy did not write
// shows that the request got out of the Sprite.
func (r *run) gatewayEgress(bases []string) {
	const name = "gateway through egress policy"
	next := fmt.Sprintf("show this Sprite's egress policy with fly sprites network-policy show <name>; it must allow %s, as nightwatch setup writes it",
		connector.GatewayHost)
	if len(bases) == 0 {
		r.warn(name, "no connector of this role is connected, so nothing shows that the egress policy lets the gateway through",
			"fix the connector checks above first")
		return
	}
	var answers []string
	for _, base := range bases {
		if u, err := url.Parse(base); err != nil || u.Scheme != "http" || u.Host != connector.GatewayHost {
			r.fail(name, fmt.Sprintf("sprite-env gave the gateway URL %q, which is not on http://%s, so this check proves nothing", base, connector.GatewayHost),
				"report this to the Nightwatch project")
			return
		}
		rep, err := r.send(gatewayTimeout, http.MethodGet, base, nil, 4<<10, nil)
		switch {
		case err != nil:
			r.fail(name, fmt.Sprintf("GET %s: %v", base, err), next)
			return
		case rep.header.Get(egressErrorHeader) != "":
			r.fail(name, fmt.Sprintf("the egress policy refused GET %s (HTTP %d, %s %s)", base, rep.status, egressErrorHeader, rep.header.Get(egressErrorHeader)), next)
			return
		case rep.status >= 500:
			r.warn(name, fmt.Sprintf("GET %s answered HTTP %d, so the gateway or the provider failed", base, rep.status),
				"run the doctor again; if this stays, check the connector in the Sprites dashboard")
			return
		}
		answers = append(answers, fmt.Sprintf("GET %s answered HTTP %d", base, rep.status))
	}
	r.pass(name, strings.Join(answers, "; ")+", so the egress policy lets connector traffic through")
}

// egressPolicies reads each Nightwatch Sprite's egress policy from the
// Sprites API and compares it with the one that nightwatch setup writes.
func (r *run) egressPolicies(token string) {
	sprites := r.nightwatchSprites()
	host, _, err := net.SplitHostPort(r.opts.EvidenceAddr)
	if err != nil {
		r.fail("egress policy of "+sprites[0].name, fmt.Sprintf("-evidence-addr %q is not host:port", r.opts.EvidenceAddr),
			"pass the evidence service as -evidence-addr <prefix>-evidence.flycast:8080")
	} else {
		r.egressPolicy(sprites[0], token, EgressRules(host))
	}
	r.egressPolicy(sprites[1], token, EgressRules(""))
	if len(sprites) < 3 {
		return
	}
	if host, _, err := net.SplitHostPort(r.opts.AdminAddr); err != nil {
		r.fail("egress policy of "+sprites[2].name, fmt.Sprintf("-admin-addr %q is not host:port", r.opts.AdminAddr),
			"pass the admin port as -admin-addr <prefix>-demo.internal:8081")
	} else {
		r.egressPolicy(sprites[2], token, ResponderEgressRules(host))
	}
}

func (r *run) egressPolicy(s nightwatchSprite, token string, want []EgressRule) {
	name := "egress policy of " + s.name
	if !spriteNamePattern.MatchString(s.name) {
		r.fail(name, fmt.Sprintf("Sprite name %q is not valid", s.name), "pass the Sprite's name with -notifier-sprite or -investigator-sprite")
		return
	}
	u := fmt.Sprintf("%s/sprites/%s/policy/network", spritesAPI, url.PathEscape(s.name))
	rep, err := r.send(apiTimeout, http.MethodGet, u, nil, maxBody, withHeaders(map[string]string{
		"Authorization":       "Bearer " + token,
		"Sprites-Api-Version": spritesAPIVersion,
		"Accept":              "application/json",
	}))
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("GET %s: %v", u, err), "run the doctor again once the Sprites API answers")
		return
	case rep.status == http.StatusNotFound:
		r.fail(name, fmt.Sprintf("GET %s answered HTTP 404", u), fmt.Sprintf("check that the Sprite is named %s, or pass its name with -notifier-sprite or -investigator-sprite", s.name))
		return
	case rep.status != http.StatusOK:
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d", u, rep.status), "check SPRITES_TOKEN and run the doctor again")
		return
	}
	rules, err := ParseEgressPolicy(rep.body)
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("GET %s: %v", u, err), "report this to the Nightwatch project; the Sprites API may have changed")
	case len(rules) == 0:
		r.fail(name, "it has no rules, so the Sprite may reach any public host", "run nightwatch setup to set the egress policy")
	case SameEgressRules(rules, want):
		r.pass(name, fmt.Sprintf("it allows only %s and denies every other domain", strings.Join(AllowedDomains(want), " and ")))
	default:
		r.fail(name, fmt.Sprintf("it holds %s, not the rules that nightwatch setup writes, %s", FormatEgressRules(rules), FormatEgressRules(want)),
			fmt.Sprintf("compare them with docs/connectors.md; if nothing else needs them, remove them with fly sprites network-policy reset -o <org> %s, "+
				"which restarts the Sprite from its files, ends its sessions and asks first; then run nightwatch setup", s.name))
	}
}
