package doctor

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

func TestEgressRules(t *testing.T) {
	notifier := `[{"action":"allow","domain":"sprite.internal"},{"action":"deny","domain":"*"}]`
	if got := FormatEgressRules(EgressRules("")); got != notifier {
		t.Errorf("EgressRules(\"\") = %s, want %s", got, notifier)
	}
	investigator := `[{"action":"allow","domain":"sprite.internal"},{"action":"allow","domain":"acme-evidence.internal"},{"action":"deny","domain":"*"}]`
	if got := FormatEgressRules(EgressRules("acme-evidence.internal")); got != investigator {
		t.Errorf("EgressRules(acme) = %s, want %s", got, investigator)
	}
	if got := strings.Join(AllowedDomains(EgressRules("acme-evidence.internal")), " "); got != "sprite.internal acme-evidence.internal" {
		t.Errorf("AllowedDomains = %q", got)
	}
	same := []EgressRule{
		{"domain": "*", "action": "deny", "methods": []any{}, "paths": nil},
		{"action": "allow", "domain": connector.GatewayHost, "include": ""},
	}
	if !SameEgressRules(same, EgressRules("")) {
		t.Error("rule order, field order and empty fields made the policies differ")
	}
	for name, other := range map[string][]EgressRule{
		"no rules":          nil,
		"an extra rule":     append(EgressRules(""), EgressRule{"include": "defaults"}),
		"the evidence rule": EgressRules("nightwatch-evidence.internal"),
		"a lost rule":       EgressRules("")[1:],
		"an unknown field": {
			{"domain": connector.GatewayHost, "action": "allow", "ports": []any{8080.0}},
			{"domain": "*", "action": "deny"},
		},
		"a path rule": {
			{"domain": connector.GatewayHost, "action": "allow", "paths": []any{"/v1/*"}},
			{"domain": "*", "action": "deny"},
		},
		"a wider allow": {
			{"domain": "*." + connector.GatewayHost, "action": "allow"},
			{"domain": "*", "action": "deny"},
		},
	} {
		if SameEgressRules(other, EgressRules("")) {
			t.Errorf("%s: the policies compare equal", name)
		}
	}
}

func TestParseEgressPolicy(t *testing.T) {
	for body, want := range map[string]int{
		`{"rules":[]}`:   0,
		`{"rules":null}`: 0,
		`{"rules":[{"domain":"*","action":"deny"}],"updated_at":"2026-12-27"}`: 1,
	} {
		rules, err := ParseEgressPolicy([]byte(body))
		if err != nil || len(rules) != want {
			t.Errorf("ParseEgressPolicy(%s) = %v, %v; want %d rules", body, rules, err, want)
		}
	}
	for _, body := range []string{`{}`, `{"policy":{"rules":[]}}`, `{"rules":[1]}`, `{"rules":{}}`, `[]`, `not json`} {
		if _, err := ParseEgressPolicy([]byte(body)); err == nil {
			t.Errorf("ParseEgressPolicy(%s) has no error", body)
		}
	}
}

func TestFormatEgressRulesCutsLongPolicies(t *testing.T) {
	var rules []EgressRule
	for range 40 {
		rules = append(rules, EgressRule{"domain": "é.example", "action": "allow"})
	}
	got := FormatEgressRules(rules)
	if !strings.HasSuffix(got, "...") || len(got) > 403 || !utf8.ValidString(got) {
		t.Errorf("FormatEgressRules = %q", got)
	}
}

func TestNoPublicEgress(t *testing.T) {
	timeout := &net.DNSError{Err: "i/o timeout", Name: "example.com.", IsTimeout: true}
	cases := map[string]struct {
		dns      fakeDNS
		want     Status
		inDetail string
		inNext   string
	}{
		"no such host passes": {fakeDNS{}, Pass, "example.com does not resolve", ""},
		"a server refusal passes": {fakeDNS{err: &net.DNSError{Err: "server misbehaving", Name: "example.com."}},
			Pass, "server misbehaving", ""},
		"a temporary failure warns": {fakeDNS{err: &net.DNSError{Err: "server misbehaving", Name: "example.com.", IsTemporary: true}},
			Warn, "proves no refusal", ""},
		"an address fails":    {fakeDNS{addrs: []string{"93.184.215.14"}}, Fail, "resolves to 1 addresses", "run nightwatch setup to set the egress policy"},
		"a timeout warns":     {fakeDNS{err: timeout}, Warn, "proves no refusal", "nightwatch doctor -role org"},
		"a deadline warns":    {fakeDNS{err: &net.DNSError{Err: "lookup canceled", UnwrapErr: context.DeadlineExceeded}}, Warn, "got no definite answer", ""},
		"another error warns": {fakeDNS{err: errors.New("resolver broke")}, Warn, "resolver broke", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for _, role := range []Role{RoleInvestigator, RoleNotifier} {
				w := investigatorWorld()
				if role == RoleNotifier {
					w = notifierWorld()
				}
				w.dns = tc.dns
				r := w.run(t, role, nil)
				c := byName(t, r)["no public egress"]
				if c.Status != tc.want || !strings.Contains(c.Detail, tc.inDetail) || !strings.Contains(c.NextStep, tc.inNext) {
					t.Errorf("%s: no public egress = %+v", role, c)
				}
				if r.Failed() != (tc.want == Fail) {
					t.Errorf("%s: report failed = %v, want %v", role, r.Failed(), tc.want == Fail)
				}
			}
		})
	}
}

func TestNoPublicEgressByAddress(t *testing.T) {
	cases := map[string]struct {
		handler  http.HandlerFunc
		err      error
		want     Status
		inDetail string
	}{
		"a connection error passes":  {err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection reset by peer")}, want: Pass, inDetail: "failed"},
		"the proxy's refusal passes": {handler: egressRefusal, want: Pass, inDetail: "the egress proxy refused GET https://1.1.1.1/ (policy_denied)"},
		"an answer fails": {handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) },
			want: Fail, inDetail: "answered HTTP 200 from the host itself"},
		"a redirect fails": {handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusMovedPermanently) },
			want: Fail, inDetail: "HTTP 301"},
		"a 403 without the proxy's header fails": {handler: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
			want: Fail, inDetail: "HTTP 403 from the host itself"},
		"a timeout warns": {err: context.DeadlineExceeded, want: Warn, inDetail: "timed out"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := notifierWorld()
			if tc.handler != nil {
				w.h.hosts["1.1.1.1"] = tc.handler
			}
			if tc.err != nil {
				w.h.errs = map[string]error{"1.1.1.1": tc.err}
			}
			r := w.run(t, RoleNotifier, nil)
			c := byName(t, r)["no public egress"]
			if c.Status != tc.want || !strings.Contains(c.Detail, tc.inDetail) || !strings.Contains(c.Detail, "example.com does not resolve") {
				t.Errorf("no public egress = %+v", c)
			}
			var probed bool
			for _, req := range w.h.requests() {
				probed = probed || (req.Method == http.MethodGet && req.URL.String() == "https://1.1.1.1/")
			}
			if !probed {
				t.Error("no GET https://1.1.1.1/")
			}
		})
	}
	t.Run("an address that answers fails even when the name is refused", func(t *testing.T) {
		w := investigatorWorld()
		w.h.hosts["1.1.1.1"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
		c := byName(t, w.run(t, RoleInvestigator, nil))["no public egress"]
		if c.Status != Fail || c.NextStep != "run nightwatch setup to set the egress policy" {
			t.Errorf("no public egress = %+v", c)
		}
	})
}

// egressRefusal answers like the egress proxy when a rule denies a request.
func egressRefusal(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set(egressErrorHeader, "policy_denied")
	w.WriteHeader(http.StatusForbidden)
}

func TestGatewayEgress(t *testing.T) {
	t.Run("each own connector of the notifier answers", func(t *testing.T) {
		w := notifierWorld()
		w.res.lookups["slack_bot"] = lookup("slack_bot", connector.MatchConnected, "http://sprite.internal/v1/gateway/slack_bot/c1")
		w.gw.connections = append(w.gw.connections, gatewayEntry("slack_bot", "c1"))
		r := w.run(t, RoleNotifier, map[string]any{"slack": slackSection})
		c := byName(t, r)["gateway through egress policy"]
		if c.Status != Pass || !strings.Contains(c.Detail, "GET http://sprite.internal/v1/gateway/resend/c2 answered HTTP 200") ||
			!strings.Contains(c.Detail, "GET http://sprite.internal/v1/gateway/slack_bot/c1 answered HTTP 200") {
			t.Errorf("gateway through egress policy = %+v", c)
		}
		for _, req := range w.h.requests() {
			if req.Method != http.MethodGet || req.Header.Get("Authorization") != "" {
				t.Errorf("%s %s with Authorization %q", req.Method, req.URL, req.Header.Get("Authorization"))
			}
		}
	})
	t.Run("a gateway refusal still shows that the request got out", func(t *testing.T) {
		w := investigatorWorld()
		w.h.hosts["sprite.internal"] = func(rw http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/v1/gateway/openrouter/conn_1" {
				rw.WriteHeader(http.StatusForbidden)
				return
			}
			w.gw.handler(rw, req)
		}
		wantStatus(t, w.run(t, RoleInvestigator, nil), map[string]Status{"gateway through egress policy": Pass})
	})
	t.Run("the egress proxy's refusal fails", func(t *testing.T) {
		w := notifierWorld()
		w.h.hosts["sprite.internal"] = egressRefusal
		c := byName(t, w.run(t, RoleNotifier, nil))["gateway through egress policy"]
		if c.Status != Fail || !strings.Contains(c.Detail, "policy_denied") || !strings.Contains(c.NextStep, "it must allow sprite.internal") {
			t.Errorf("gateway through egress policy = %+v", c)
		}
	})
	t.Run("an unreachable gateway fails", func(t *testing.T) {
		w := investigatorWorld()
		delete(w.h.hosts, "sprite.internal")
		c := byName(t, w.run(t, RoleInvestigator, nil))["gateway through egress policy"]
		if c.Status != Fail || !strings.Contains(c.Detail, "GET "+gateway) {
			t.Errorf("gateway through egress policy = %+v", c)
		}
	})
	t.Run("a server error warns", func(t *testing.T) {
		w := notifierWorld()
		w.h.hosts["sprite.internal"] = func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusBadGateway) }
		wantStatus(t, w.run(t, RoleNotifier, nil), map[string]Status{"gateway through egress policy": Warn})
	})
	t.Run("a gateway URL off sprite.internal fails before any request", func(t *testing.T) {
		w := notifierWorld()
		w.res.lookups["resend"] = lookup("resend", connector.MatchConnected, "https://api.resend.com")
		r := w.run(t, RoleNotifier, nil)
		if c := byName(t, r)["gateway through egress policy"]; c.Status != Fail || !strings.Contains(c.Detail, "not on http://sprite.internal") {
			t.Errorf("gateway through egress policy = %+v", c)
		}
		for _, req := range w.h.requests() {
			if req.URL.Host == "api.resend.com" {
				t.Errorf("request to %s", req.URL)
			}
		}
	})
	t.Run("no connected connector warns", func(t *testing.T) {
		w := investigatorWorld()
		w.res.lookups["openrouter"] = lookup("openrouter", connector.MatchRestricted, "")
		c := byName(t, w.run(t, RoleInvestigator, nil))["gateway through egress policy"]
		if c.Status != Warn || !strings.Contains(c.Detail, "no connector of this role is connected") {
			t.Errorf("gateway through egress policy = %+v", c)
		}
	})
}

func TestOrgEgressPolicy(t *testing.T) {
	const inv, ntf = "egress policy of nightwatch-investigator", "egress policy of nightwatch-notifier"
	t.Run("no rules fails with the setup step", func(t *testing.T) {
		for _, body := range []string{`{"rules":[]}`, `{"rules":null}`} {
			r, _ := orgRun{conns: healthyOrg(), policies: map[string]string{"nightwatch-notifier": body}}.run(t)
			wantStatus(t, r, map[string]Status{inv: Pass, ntf: Fail})
			if c := byName(t, r)[ntf]; c.NextStep != "run nightwatch setup to set the egress policy" || !strings.Contains(c.Detail, "may reach any public host") {
				t.Errorf("%s: %+v", body, c)
			}
		}
	})
	t.Run("a policy that setup does not write fails and shows its rules", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), policies: map[string]string{
			"nightwatch-investigator": `{"rules":[{"include":"defaults"},{"domain":"sprite.internal","action":"allow"}]}`,
		}}.run(t)
		c := byName(t, r)[inv]
		if c.Status != Fail || !strings.Contains(c.Detail, `"include":"defaults"`) ||
			!strings.Contains(c.NextStep, "fly sprites network-policy reset -o <org> nightwatch-investigator, which restarts the Sprite from its files") {
			t.Errorf("%+v", c)
		}
	})
	t.Run("each role has its own rules", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), policies: map[string]string{
			"nightwatch-investigator": `{"rules":[{"domain":"sprite.internal","action":"allow"},{"domain":"*","action":"deny"}]}`,
			"nightwatch-notifier":     `{"rules":[{"domain":"sprite.internal","action":"allow"},{"domain":"nightwatch-evidence.internal","action":"allow"},{"domain":"*","action":"deny"}]}`,
		}}.run(t)
		wantStatus(t, r, map[string]Status{inv: Fail, ntf: Fail})
		r, _ = orgRun{conns: healthyOrg()}.run(t)
		if c := byName(t, r)[inv]; c.Status != Pass || c.Detail != "it allows only sprite.internal and nightwatch-evidence.internal and denies every other domain" {
			t.Errorf("%+v", c)
		}
	})
	t.Run("an evidence address that is not host:port fails", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), options: Options{EvidenceAddr: "nightwatch-evidence.internal"}}.run(t)
		wantStatus(t, r, map[string]Status{inv: Fail, ntf: Pass})
	})
	t.Run("empty fields and rule order do not count", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), policies: map[string]string{
			"nightwatch-investigator": `{"rules":[{"domain":"*","action":"deny","paths":[]},{"domain":"nightwatch-evidence.internal","action":"allow"},{"domain":"sprite.internal","action":"allow","methods":null}]}`,
		}}.run(t)
		wantStatus(t, r, map[string]Status{inv: Pass})
	})
	t.Run("an unknown answer fails", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), policies: map[string]string{"nightwatch-investigator": `{"policy":{}}`}}.run(t)
		if c := byName(t, r)[inv]; c.Status != Fail || !strings.Contains(c.Detail, "no rules field") {
			t.Errorf("%+v", c)
		}
	})
	t.Run("the request names the Sprite and the API version", func(t *testing.T) {
		r, h := orgRun{conns: healthyOrg(), options: Options{InvestigatorSprite: "acme-investigator", NotifierSprite: "acme-notifier", EvidenceAddr: "acme-evidence.internal:8080"}}.run(t)
		wantStatus(t, r, map[string]Status{"egress policy of acme-investigator": Pass, "egress policy of acme-notifier": Pass})
		var paths []string
		for _, req := range h.requests() {
			if strings.HasSuffix(req.URL.Path, "/policy/network") {
				paths = append(paths, req.URL.Path)
				if req.Header.Get("Sprites-Api-Version") != spritesAPIVersion || req.Method != http.MethodGet {
					t.Errorf("%s %s with version %q", req.Method, req.URL.Path, req.Header.Get("Sprites-Api-Version"))
				}
			}
		}
		if strings.Join(paths, " ") != "/v1/sprites/acme-investigator/policy/network /v1/sprites/acme-notifier/policy/network" {
			t.Errorf("paths = %q", paths)
		}
	})
	t.Run("a Sprite that the API does not know fails", func(t *testing.T) {
		h := &fakeHTTP{hosts: map[string]http.HandlerFunc{apiHost: func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/oauth/connections" {
				writeJSON(w, http.StatusOK, `{"connections":[]}`)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}}}
		opts := Options{Role: RoleOrg, ConfigPath: exampleConfig(t, "notifier", nil)}
		r := Run(context.Background(), opts, testDeps(nil, h, fakeDialer{}, map[string]string{"SPRITES_TOKEN": "t"}))
		if c := byName(t, r)[inv]; c.Status != Fail || !strings.Contains(c.Detail, "HTTP 404") || !strings.Contains(c.NextStep, "-investigator-sprite") {
			t.Errorf("%+v", c)
		}
	})
}
