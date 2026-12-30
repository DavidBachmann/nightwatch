package doctor

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"
)

func conn(id, provider string, policy any) map[string]any {
	c := map[string]any{"id": id, "provider": provider, "sprite_count": 1, "updated_at": "2026-12-27T03:00:00Z"}
	if policy != nil {
		c["access_policy"] = policy
	}
	return c
}

func labels(l ...string) map[string]any { return map[string]any{"sprite_labels": l} }

func prefix(p string) map[string]any { return map[string]any{"name_prefix": p} }

// healthyOrg matches the design and the example notifier config, which
// uses Resend. Four more connectors belong to another team, one of them a
// second Resend connector.
func healthyOrg() []map[string]any {
	return []map[string]any{
		conn("conn_fly", "fly", labels(LabelInvestigator)),
		conn("conn_or", "openrouter", labels(LabelInvestigator)),
		conn("conn_resend", "resend", labels(LabelNotifier)),
		conn("conn_anthropic", "anthropic", labels("other-team")),
		conn("conn_resend2", "resend", labels("other-team")),
		conn("conn_custom", "custom_api", labels("other-team")),
		conn("conn_gh", "github", labels("other-team")),
	}
}

type orgRun struct {
	conns []map[string]any
	// top adds fields beside connections to the connector list.
	top map[string]any
	// policies maps a Sprite to the body of its network policy route. A
	// Sprite that it does not name has the policy that setup writes.
	policies map[string]string
	vars     map[string]string
	patch    map[string]any
	options  Options
	// ips lists the demo app's addresses when options names a demo app.
	ips IPLister
}

func (o orgRun) run(t *testing.T) (Report, *fakeHTTP) {
	t.Helper()
	list := map[string]any{"connections": o.conns}
	maps.Copy(list, o.top)
	body, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	opts := o.options.withDefaults()
	evidenceHost, _, _ := strings.Cut(opts.EvidenceAddr, ":")
	setupPolicies := map[string]string{}
	for sprite, rules := range map[string][]EgressRule{opts.InvestigatorSprite: EgressRules(evidenceHost), opts.NotifierSprite: EgressRules("")} {
		b, err := json.Marshal(map[string]any{"rules": rules})
		if err != nil {
			t.Fatal(err)
		}
		setupPolicies[sprite] = string(b)
	}
	h := &fakeHTTP{hosts: map[string]http.HandlerFunc{apiHost: func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer org-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if sprite, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/v1/sprites/"), "/policy/network"); ok && r.Method == http.MethodGet {
			if p, ok := o.policies[sprite]; ok {
				writeJSON(w, http.StatusOK, p)
				return
			}
			writeJSON(w, http.StatusOK, setupPolicies[sprite])
			return
		}
		if r.Method != http.MethodGet || r.URL.Path != "/v1/oauth/connections" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, string(body))
	}}}
	vars := o.vars
	if vars == nil {
		vars = map[string]string{"SPRITES_TOKEN": "org-token"}
	}
	opts.Role = RoleOrg
	opts.ConfigPath = exampleConfig(t, "notifier", o.patch)
	deps := testDeps(nil, h, fakeDialer{}, vars)
	deps.IPs = o.ips
	return Run(context.Background(), opts, deps), h
}

// replace swaps the connector with the same ID, or adds c.
func replace(conns []map[string]any, c map[string]any) []map[string]any {
	for i, old := range conns {
		if old["id"] == c["id"] {
			conns[i] = c
			return conns
		}
	}
	return append(conns, c)
}

func TestOrgPass(t *testing.T) {
	r, h := orgRun{conns: healthyOrg()}.run(t)
	wantStatus(t, r, map[string]Status{
		"list connectors":                           Pass,
		"connector fly conn_fly":                    Pass,
		"connector openrouter conn_or":              Pass,
		"connector resend conn_resend":              Pass,
		"connector anthropic conn_anthropic":        "",
		"connector resend conn_resend2":             "",
		"connector custom_api conn_custom":          "",
		"connector github conn_gh":                  "",
		"resend connectors":                         "",
		"fly private network":                       "",
		"model connector":                           "",
		"resend connector":                          "",
		"connector anthropic conn_anthropic prefix": "",
		"egress policy of nightwatch-investigator":  Pass,
		"egress policy of nightwatch-notifier":      Pass,
	})
	if r.Failed() || len(r.Checks) != 6 {
		t.Errorf("report = %+v", r.Checks)
	}
	if req := h.requests()[0]; req.Header.Get("Sprites-Api-Version") != "2026-12-01" {
		t.Errorf("version header = %q", req.Header.Get("Sprites-Api-Version"))
	}
}

// TestOrgLivePrefixPolicies uses the policies that the Sprites dashboard
// sets today: a name prefix equal to the Sprite name.
func TestOrgLivePrefixPolicies(t *testing.T) {
	conns := replace(healthyOrg(), conn("conn_resend", "resend", prefix("nightwatch-notifier")))
	conns = replace(conns, conn("conn_or", "openrouter", prefix("nightwatch-investigator")))
	r, _ := orgRun{conns: conns}.run(t)
	if r.Failed() {
		t.Errorf("an exact prefix failed the report: %+v", r.Checks)
	}
	for name, sprite := range map[string]string{"connector resend conn_resend": "nightwatch-notifier", "connector openrouter conn_or": "nightwatch-investigator"} {
		c := byName(t, r)[name]
		if c.Status != Warn || !strings.Contains(c.Detail, "any later Sprite whose name starts with \""+sprite+"\" also gets access") ||
			!strings.Contains(c.Detail, "nightwatch setup can switch the policy to the label") {
			t.Errorf("%s = %+v", name, c)
		}
	}
}

func withCount(c map[string]any, n any) map[string]any {
	if n == nil {
		delete(c, "sprite_count")
	} else {
		c["sprite_count"] = n
	}
	return c
}

func withManageURL(c map[string]any, url string) map[string]any {
	c["manage_url"] = url
	return c
}

func TestOrgOwnPolicies(t *testing.T) {
	cases := map[string]struct {
		conn       map[string]any
		name       string
		want       Status
		wantDetail string
		wantNext   string
	}{
		"allow all": {
			conn("conn_resend", "resend", map[string]any{"allow_all": true}),
			"connector resend conn_resend", Fail, "every Sprite", "the name prefix nightwatch-notifier in the Sprites dashboard",
		},
		"a shorter prefix": {
			conn("conn_resend", "resend", prefix("nightwatch-")),
			"connector resend conn_resend", Fail, `must be exactly "nightwatch-notifier"`, "or run nightwatch setup to switch it to the label nightwatch-notifier",
		},
		"the other role's Sprite name": {
			conn("conn_resend", "resend", prefix("nightwatch-investigator")),
			"connector resend conn_resend", Fail, `"nightwatch-investigator", which must be exactly "nightwatch-notifier"`, "",
		},
		"a label and an unrelated prefix": {
			conn("conn_resend", "resend", map[string]any{"name_prefix": "zz-", "sprite_labels": []string{LabelNotifier}}),
			"connector resend conn_resend", Fail, `"zz-"`, "",
		},
		"a label and the exact prefix": {
			conn("conn_resend", "resend", map[string]any{"name_prefix": "nightwatch-notifier", "sprite_labels": []string{LabelNotifier}}),
			"connector resend conn_resend", Fail, "must be exactly", "",
		},
		"a manage link": {
			withManageURL(conn("conn_resend", "resend", prefix("nightwatch-")), "https://sprites.dev/connectors/conn_resend"),
			"connector resend conn_resend", Fail, "", "; manage it at https://sprites.dev/connectors/conn_resend",
		},
		"fly with the exact prefix": {
			conn("conn_fly", "fly", prefix("nightwatch-investigator")),
			"connector fly conn_fly", Fail, "must use the label nightwatch-investigator only", "run nightwatch setup",
		},
		"fly with both labels": {
			conn("conn_fly", "fly", labels(LabelInvestigator, LabelNotifier)),
			"connector fly conn_fly", Fail, "want exactly [nightwatch-investigator]", "",
		},
		"label not on the Sprite yet": {
			withCount(conn("conn_or", "openrouter", labels(LabelInvestigator)), 0),
			"connector openrouter conn_or", Fail, "0 Sprites may use it", "nightwatch setup gives it the label",
		},
		"two Sprites": {
			withCount(conn("conn_or", "openrouter", prefix("nightwatch-investigator")), 2),
			"connector openrouter conn_or", Fail, "2 Sprites may use it", "no other Sprite name starts with",
		},
		"no Sprite count": {
			withCount(conn("conn_resend", "resend", labels(LabelNotifier)), nil),
			"connector resend conn_resend", Fail, "did not say how many", "",
		},
		"custom api model": {
			conn("conn_custom", "custom_api", labels(LabelInvestigator)),
			"connector custom_api conn_custom", Pass, "", "",
		},
		"custom api for the notifier": {
			conn("conn_custom", "custom_api", labels(LabelNotifier)),
			"connector custom_api conn_custom", Fail, "nothing in the notifier config uses that", "no longer admits nightwatch-notifier",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, _ := orgRun{conns: replace(healthyOrg(), tc.conn)}.run(t)
			c, ok := byName(t, r)[tc.name]
			if !ok || c.Status != tc.want || !strings.Contains(c.Detail, tc.wantDetail) || !strings.Contains(c.NextStep, tc.wantNext) {
				t.Errorf("%s = %+v, want %s with %q and next step %q", tc.name, c, tc.want, tc.wantDetail, tc.wantNext)
			}
			if strings.Contains(c.NextStep, "add the label") {
				t.Errorf("next step %q asks for a label in the dashboard, which cannot set one", c.NextStep)
			}
		})
	}
}

func TestOrgLongerPrefixIsNotOurs(t *testing.T) {
	r, _ := orgRun{conns: replace(healthyOrg(), conn("conn_resend", "resend", prefix("nightwatch-notifier-2")))}.run(t)
	wantStatus(t, r, map[string]Status{"connector resend conn_resend": "", "resend connector": Fail})
}

func TestOrgUnusedConnectorsThatAdmitUs(t *testing.T) {
	cases := map[string]struct {
		conn  map[string]any
		patch map[string]any
		name  string
	}{
		"allow all":                     {conn("conn_gh", "github", map[string]any{"allow_all": true}), nil, "connector github conn_gh"},
		"a Nightwatch label":            {conn("conn_gh", "github", labels(LabelInvestigator)), nil, "connector github conn_gh"},
		"a prefix of both Sprite names": {conn("conn_gh", "github", prefix("nightwatch-")), nil, "connector github conn_gh"},
		"slack without a slack section": {conn("conn_slack", "slack_bot", prefix("nightwatch-notifier")), nil, "connector slack_bot conn_slack"},
		"resend without a resend section": {conn("conn_resend", "resend", labels(LabelNotifier)),
			map[string]any{"resend": nil, "primary": "slack", "slack": slackSection}, "connector resend conn_resend"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r, _ := orgRun{conns: replace(healthyOrg(), tc.conn), patch: tc.patch}.run(t)
			c := byName(t, r)[tc.name]
			if c.Status != Fail || !strings.Contains(c.Detail, "Nightwatch uses no") || !strings.Contains(c.NextStep, "no longer admits") {
				t.Errorf("%s = %+v", tc.name, c)
			}
		})
	}
}

func TestOrgAmbiguousConnectors(t *testing.T) {
	conns := append(healthyOrg(), conn("conn_resend3", "resend", prefix("nightwatch-notifier")))
	r, _ := orgRun{conns: conns}.run(t)
	c := byName(t, r)["resend connectors"]
	if c.Status != Fail || !strings.Contains(c.Detail, "conn_resend, conn_resend3") || strings.Contains(c.Detail, "conn_resend2") {
		t.Errorf("resend connectors = %+v", c)
	}
}

func TestOrgPrefixNote(t *testing.T) {
	conns := append(healthyOrg(),
		conn("conn_hc", "honeycomb", map[string]any{"name_prefix": "nightwatch-", "sprite_labels": []string{"other-team"}}),
		conn("conn_sn", "sentry", map[string]any{"name_prefix": "zz-", "sprite_labels": []string{"other-team"}}))
	r, _ := orgRun{conns: conns}.run(t)
	c := byName(t, r)["connector honeycomb conn_hc prefix"]
	if c.Status != Warn || !strings.Contains(c.Detail, `"nightwatch-" matches nightwatch-investigator`) || !strings.Contains(c.NextStep, "never give nightwatch-investigator") {
		t.Errorf("prefix note = %+v", c)
	}
	wantStatus(t, r, map[string]Status{"connector sentry conn_sn prefix": "", "connector honeycomb conn_hc": ""})
	if r.Failed() {
		t.Errorf("a prefix note failed the report: %+v", r.Checks)
	}

	r, _ = orgRun{conns: conns, options: Options{InvestigatorSprite: "zz-investigator"}}.run(t)
	wantStatus(t, r, map[string]Status{"connector sentry conn_sn prefix": Warn})
}

func TestOrgFollowsNotifierConfig(t *testing.T) {
	t.Run("slack configured and missing", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), patch: map[string]any{"slack": slackSection}}.run(t)
		c := byName(t, r)["slack connector"]
		if c.Status != Fail || !strings.Contains(c.NextStep, "name prefix nightwatch-notifier") {
			t.Errorf("slack connector = %+v", c)
		}
	})
	t.Run("slack configured and present", func(t *testing.T) {
		conns := append(healthyOrg(), conn("conn_slack", "slack_bot", labels(LabelNotifier)))
		r, _ := orgRun{conns: conns, patch: map[string]any{"slack": slackSection}}.run(t)
		wantStatus(t, r, map[string]Status{"connector slack_bot conn_slack": Pass, "slack connector": ""})
	})
	t.Run("slack of another team", func(t *testing.T) {
		conns := append(healthyOrg(), conn("conn_slack", "slack_bot", labels("other-team")))
		r, _ := orgRun{conns: conns}.run(t)
		wantStatus(t, r, map[string]Status{"connector slack_bot conn_slack": ""})
	})
}

func TestOrgMissingConnectors(t *testing.T) {
	r, _ := orgRun{conns: []map[string]any{conn("conn_gh", "github", labels("other-team"))}}.run(t)
	wantStatus(t, r, map[string]Status{
		"fly private network": Fail,
		"model connector":     Fail,
		"resend connector":    Fail,
		"slack connector":     "",
	})
}

func TestOrgAPIErrors(t *testing.T) {
	t.Run("no token", func(t *testing.T) {
		r, h := orgRun{conns: healthyOrg(), vars: map[string]string{}}.run(t)
		wantStatus(t, r, map[string]Status{"sprites token": Fail, "list connectors": ""})
		if len(h.requests()) != 0 {
			t.Error("the doctor called the API without a token")
		}
	})
	t.Run("refused token", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), vars: map[string]string{"SPRITES_TOKEN": "wrong"}}.run(t)
		c := byName(t, r)["list connectors"]
		if c.Status != Fail || !strings.Contains(c.Detail, "HTTP 401") || len(r.Checks) != 3 {
			t.Errorf("checks = %+v", r.Checks)
		}
		wantStatus(t, r, map[string]Status{"egress policy of nightwatch-investigator": Fail, "egress policy of nightwatch-notifier": Fail})
	})
	t.Run("a paged list", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), top: map[string]any{"has_more": true, "next_continuation_token": "p2"}}.run(t)
		c := byName(t, r)["list connectors"]
		if c.Status != Fail || !strings.HasPrefix(c.Detail, "unverified: ") || !strings.Contains(c.Detail, `paging field "has_more"`) ||
			!strings.Contains(c.NextStep, "Sprites dashboard") || len(r.Checks) != 3 {
			t.Errorf("checks = %+v", r.Checks)
		}
	})
	t.Run("paging fields that say no more", func(t *testing.T) {
		r, _ := orgRun{conns: healthyOrg(), top: map[string]any{"has_more": false, "next_continuation_token": nil}}.run(t)
		if r.Failed() {
			t.Errorf("checks = %+v", r.Checks)
		}
	})
	t.Run("not a list", func(t *testing.T) {
		h := &fakeHTTP{hosts: map[string]http.HandlerFunc{apiHost: func(w http.ResponseWriter, r *http.Request) {
			writeJSON(w, http.StatusOK, `[{"id":"conn_fly"}]`)
		}}}
		opts := Options{Role: RoleOrg, ConfigPath: exampleConfig(t, "notifier", nil)}
		r := Run(context.Background(), opts, testDeps(nil, h, fakeDialer{}, map[string]string{"SPRITES_TOKEN": "t"}))
		wantStatus(t, r, map[string]Status{"list connectors": Fail})
	})
}
