package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"
)

// urlGrant is a service grant in the shape that the live API gave on
// 30 Dec 2026 for the grant that a public URL makes.
func urlGrant(id, service string, callers ...string) string {
	b, _ := json.Marshal(map[string]any{"id": id, "service_name": service, "type": "service_grant",
		"source": map[string]any{"labels_all": callers},
		"target": map[string]any{"labels_all": []string{"sprite.cluster:default", "sprite.sprite:public-replay"}}})
	return string(b)
}

// publicAPI answers the Sprites API routes that CheckPublicSprite reads,
// for the Sprite public-replay in the organization replay-org. Each field
// is a route's body; an empty field answers with the healthy body.
type publicAPI struct {
	sprite, sprites, connections, grants, discovery, policy string
	// connectionsNext answers a connector list request that has a query,
	// as a second page would.
	connectionsNext string
	// status answers every route with this status when it is set.
	status int
}

func healthySprite() map[string]any {
	return map[string]any{
		"id": "sprite-1", "name": "public-replay", "organization": "replay-org", "ref": "default/public-replay",
		"url": "https://public-replay-abcd.sprites.app", "status": "running", "labels": []string{},
		"url_settings": map[string]any{"auth": "public", "services": map[string]any{"http": map[string]any{"auth": "public"}}},
		"services": map[string]any{"http": map[string]any{
			"process": map[string]any{"argv": []string{"/home/sprite/replay/nightwatch", "demo", "serve"}, "env": map[string]string{}},
		}},
		"spend_limit": map[string]any{"amount_cents": 1000, "month_spend_cents": 12, "reached": false},
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// spriteWith returns the healthy Sprite with some fields changed.
func spriteWith(t *testing.T, change map[string]any) string {
	t.Helper()
	s := healthySprite()
	maps.Copy(s, change)
	return mustJSON(t, s)
}

func (a publicAPI) run(t *testing.T, vars map[string]string) (Report, *fakeHTTP) {
	t.Helper()
	or := func(body, healthy string) string {
		if body == "" {
			return healthy
		}
		return body
	}
	routes := map[string]string{
		"/v1/sprites/public-replay":                or(a.sprite, mustJSON(t, healthySprite())),
		"/v1/sprites":                              or(a.sprites, `{"sprites":[{"name":"public-replay"}],"has_more":false,"next_continuation_token":null}`),
		"/v1/oauth/connections":                    or(a.connections, `{"connections":[]}`),
		"/v1/sprites/public-replay/service-grants": or(a.grants, `{"data":{"source":[],"target":[]}}`),
		"/v1/sprites/public-replay/discovery":      or(a.discovery, `{"data":{"service_grants":[],"service_grants_truncated":false,"sprite":{"name":"public-replay"}}}`),
		"/v1/sprites/public-replay/policy/network": or(a.policy, `{"rules":[{"domain":"*","action":"deny"}]}`),
	}
	h := &fakeHTTP{hosts: map[string]http.HandlerFunc{apiHost: func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer replay-token" || r.Header.Get("Sprites-Api-Version") != spritesAPIVersion {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, ok := routes[r.URL.Path]
		switch {
		case r.Method != http.MethodGet || !ok:
			w.WriteHeader(http.StatusNotFound)
		case a.status != 0:
			w.WriteHeader(a.status)
		case r.URL.Path == "/v1/oauth/connections" && r.URL.RawQuery != "" && a.connectionsNext != "":
			writeJSON(w, http.StatusOK, a.connectionsNext)
		default:
			writeJSON(w, http.StatusOK, body)
		}
	}}}
	if vars == nil {
		vars = map[string]string{"SPRITES_TOKEN": "replay-token"}
	}
	deps := testDeps(nil, h, fakeDialer{}, vars)
	return CheckPublicSprite(context.Background(), PublicSpriteOptions{Sprite: "public-replay", Org: "replay-org"}, deps), h
}

var publicChecks = []string{"organization", "labels", "spend limit", "services", "url", "organization of its own",
	"connectors", "private network", "service grants", "discovery", "egress policy"}

// allBut expects every check of a healthy public Sprite to pass, except
// the ones in change.
func allBut(change map[string]Status) map[string]Status {
	want := map[string]Status{}
	for _, c := range publicChecks {
		want[c] = Pass
	}
	maps.Copy(want, change)
	return want
}

func TestPublicSpritePasses(t *testing.T) {
	r, h := publicAPI{}.run(t, nil)
	wantStatus(t, r, allBut(nil))
	if r.Failed() || len(r.Checks) != len(publicChecks) {
		t.Errorf("report: %+v", r.Checks)
	}
	for _, req := range h.requests() {
		if req.Method != http.MethodGet || req.URL.Host != apiHost {
			t.Errorf("the check sent %s %s; it may only read the Sprites API", req.Method, req.URL)
		}
	}
	var buf bytes.Buffer
	if err := r.WriteText(&buf); err != nil || !strings.HasPrefix(buf.String(), "nightwatch demo check-sprite\n") {
		t.Errorf("WriteText = %v:\n%s", err, buf.String())
	}
}

func TestPublicSpriteFailsAConnectorThatAdmitsIt(t *testing.T) {
	conns := func(c ...map[string]any) string { return mustJSON(t, map[string]any{"connections": c}) }
	for _, tt := range []struct {
		name, conns, sprites, check, detail string
	}{
		{"allow all", conns(conn("conn_or", "openrouter", map[string]any{"allow_all": true})), "", "connectors", "allows every Sprite"},
		{"a matching name prefix", conns(conn("conn_gh", "github", prefix("public"))), "", "connectors", `starts with "public"`},
		{"no policy", conns(conn("conn_x", "resend", nil)), "", "connectors", "shows no access policy"},
		{"the private network for every Sprite", conns(conn("conn_fly", "fly", map[string]any{"allow_all": true})), "", "private network", "its egress policy does not cover"},
		{"a policy that the API counts", conns(conn("conn_odd", "slack", map[string]any{"allowed_endpoints": []string{"/x"}})), "", "connectors", "by the API's count"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := publicAPI{connections: tt.conns, sprites: tt.sprites}.run(t, nil)
			wantStatus(t, r, allBut(map[string]Status{tt.check: Fail}))
			if d := byName(t, r)[tt.check].Detail; !strings.Contains(d, tt.detail) {
				t.Errorf("%s: %q, want %q", tt.check, d, tt.detail)
			}
		})
	}
}

func TestPublicSpriteIgnoresConnectorsOfOtherSprites(t *testing.T) {
	conns := mustJSON(t, map[string]any{"connections": []any{
		conn("conn_fly", "fly", labels(LabelInvestigator)),
		conn("conn_or", "openrouter", prefix("nightwatch-investigator")),
	}})
	// With other Sprites in the organization, the count of admitted Sprites
	// says nothing about this one.
	sprites := `{"sprites":[{"name":"nightwatch-investigator"},{"name":"public-replay"}],"has_more":true}`
	r, _ := publicAPI{connections: conns, sprites: sprites}.run(t, nil)
	wantStatus(t, r, allBut(map[string]Status{"organization of its own": Warn}))
}

func TestPublicSpriteFailsItsOwnSettings(t *testing.T) {
	for _, tt := range []struct {
		name   string
		api    publicAPI
		check  string
		status Status
		detail string
	}{
		{"another organization", publicAPI{sprite: spriteWith(t, map[string]any{"organization": "installation-org"})},
			"organization", Fail, `"installation-org"`},
		{"a label", publicAPI{sprite: spriteWith(t, map[string]any{"labels": []string{"nightwatch-network"}})},
			"labels", Fail, "nightwatch-network"},
		{"no spend limit", publicAPI{sprite: spriteWith(t, map[string]any{"spend_limit": map[string]any{"amount_cents": nil}})},
			"spend limit", Fail, "no spend limit"},
		{"a reached spend limit", publicAPI{sprite: spriteWith(t, map[string]any{"spend_limit": map[string]any{"amount_cents": 1000, "reached": true}})},
			"spend limit", Warn, "answers 503"},
		{"a second service", publicAPI{sprite: spriteWith(t, map[string]any{"services": map[string]any{"http": map[string]any{}, "shell": map[string]any{}}})},
			"services", Fail, "[shell]"},
		{"an environment variable", publicAPI{sprite: spriteWith(t, map[string]any{"services": map[string]any{
			"http": map[string]any{"process": map[string]any{"env": map[string]string{"SPRITES_TOKEN": "x"}}}}})},
			"services", Fail, "[SPRITES_TOKEN]"},
		{"another public URL", publicAPI{sprite: spriteWith(t, map[string]any{"url_settings": map[string]any{"auth": "public",
			"services": map[string]any{"admin": map[string]any{"auth": "public"}}}})},
			"services", Fail, "[admin] have public URLs"},
		{"no service yet", publicAPI{sprite: spriteWith(t, map[string]any{"services": map[string]any{}})},
			"services", Warn, "no service"},
		{"a grant to call out", publicAPI{grants: `{"data":{"source":[{"id":"g1","service_name":"sprite.exec"}],"target":[]}}`},
			"service grants", Fail, "may call the services sprite.exec (g1)"},
		{"a grant to call in", publicAPI{grants: `{"data":{"source":[],"target":[{"id":"g2","service_name":"http"}]}}`},
			"service grants", Fail, "other Sprites may call public-replay through http (g2)"},
		{"the public URL's own grant", publicAPI{grants: `{"data":{"source":[],"target":[` + urlGrant("url-public-a1", "http", "sprite_public_internet") + `]}}`},
			"service grants", Pass, "only the public URL's own grant names public-replay: http (url-public-a1), called from the public internet"},
		{"a URL grant name from another caller", publicAPI{grants: `{"data":{"source":[],"target":[` + urlGrant("url-public-a1", "http", "team-a") + `]}}`},
			"service grants", Fail, "other Sprites may call public-replay through http (url-public-a1)"},
		{"a URL grant name on another service", publicAPI{grants: `{"data":{"source":[],"target":[` + urlGrant("url-public-a1", "admin", "sprite_public_internet") + `]}}`},
			"service grants", Fail, "other Sprites may call public-replay through admin (url-public-a1)"},
		{"the public internet beside a Sprite label", publicAPI{grants: `{"data":{"source":[],"target":[` + urlGrant("url-public-a1", "http", "sprite_public_internet", "team-a") + `]}}`},
			"service grants", Fail, "other Sprites may call public-replay through http (url-public-a1)"},
		{"the public internet under another name", publicAPI{grants: `{"data":{"source":[],"target":[` + urlGrant("g3", "http", "sprite_public_internet") + `]}}`},
			"service grants", Fail, "other Sprites may call public-replay through http (g3)"},
		{"a discovery with a grant", publicAPI{discovery: `{"data":{"service_grants":[{"id":"g1"}],"service_grants_truncated":false}}`},
			"discovery", Fail, "1 service grants"},
		{"a cut discovery", publicAPI{discovery: `{"data":{"service_grants":[],"service_grants_truncated":true}}`},
			"discovery", Fail, "0 service grants"},
		{"no egress rules", publicAPI{policy: `{"rules":[]}`}, "egress policy", Fail, "no rules"},
		{"an allowed domain", publicAPI{policy: `{"rules":[{"domain":"example.com","action":"allow"},{"domain":"*","action":"deny"}]}`},
			"egress policy", Fail, "example.com"},
		{"an address rule", publicAPI{policy: `{"rules":[{"domain":"*","action":"deny"},{"address":"10.0.0.0/8","protocol":"tcp","port":443}]}`},
			"egress policy", Fail, "10.0.0.0/8"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := tt.api.run(t, nil)
			wantStatus(t, r, allBut(map[string]Status{tt.check: tt.status}))
			if d := byName(t, r)[tt.check].Detail; !strings.Contains(d, tt.detail) {
				t.Errorf("%s: %q, want %q", tt.check, d, tt.detail)
			}
		})
	}
}

func TestPublicSpriteFailsAPagedConnectorList(t *testing.T) {
	page2 := mustJSON(t, map[string]any{"connections": []any{conn("conn_or", "openrouter", map[string]any{"allow_all": true})}})
	for _, tt := range []struct{ name, page1, field string }{
		{"a continuation token", `{"connections":[],"next_continuation_token":"p2"}`, "next_continuation_token"},
		{"has more", `{"connections":[],"has_more":true}`, "has_more"},
		{"a nested next link", `{"connections":[],"meta":{"next":"/v1/oauth/connections?cursor=p2"}}`, "meta.next"},
		{"a truncation flag", `{"connections":[],"truncated":true}`, "truncated"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := publicAPI{connections: tt.page1, connectionsNext: page2}.run(t, nil)
			wantStatus(t, r, allBut(map[string]Status{"connectors": Fail, "private network": Fail}))
			c := byName(t, r)["connectors"]
			if !strings.HasPrefix(c.Detail, "unverified: ") || !strings.Contains(c.Detail, `paging field "`+tt.field+`"`) || !strings.Contains(c.NextStep, "Sprites dashboard") {
				t.Errorf("connectors = %+v", c)
			}
			if d := byName(t, r)["private network"].Detail; !strings.HasPrefix(d, "unverified: ") {
				t.Errorf("private network: %q", d)
			}
		})
	}
	t.Run("paging fields that say no more", func(t *testing.T) {
		r, _ := publicAPI{connections: `{"connections":[],"next_continuation_token":null,"has_more":false,"meta":{"next":""}}`, connectionsNext: page2}.run(t, nil)
		wantStatus(t, r, allBut(nil))
	})
}

func TestPublicSpriteSettlesAPolicyItCannotReadOnlyByCount(t *testing.T) {
	conns := func(c ...map[string]any) string { return mustJSON(t, map[string]any{"connections": c}) }
	endpointsOnly := map[string]any{"allowed_endpoints": []string{"/x"}}
	unknownField := map[string]any{"name_prefix": "zz-", "sprite_names": []string{"public-replay"}}
	others := `{"sprites":[{"name":"public-replay"},{"name":"other"}],"has_more":false}`
	for _, tt := range []struct {
		name          string
		api           publicAPI
		check, detail string
		status        Status
	}{
		{"no selection, other Sprites", publicAPI{connections: conns(conn("conn_odd", "slack", endpointsOnly)), sprites: others},
			"connectors", "unverified: the check cannot tell whether these connectors admit public-replay: slack conn_odd has an access policy that names neither", Fail},
		{"no selection, no count", publicAPI{connections: conns(withCount(conn("conn_odd", "slack", endpointsOnly), nil))},
			"connectors", "did not say how many Sprites it admits", Fail},
		{"no selection, count 0, other Sprites", publicAPI{connections: conns(withCount(conn("conn_odd", "slack", endpointsOnly), 0)), sprites: others},
			"connectors", "none of the organization's 1 connectors admits", Pass},
		{"an unknown field, alone", publicAPI{connections: conns(conn("conn_new", "github", unknownField))},
			"connectors", "these connectors admit public-replay: github conn_new admits 1 Sprites by the API's count", Fail},
		{"an unknown field, other Sprites", publicAPI{connections: conns(withCount(conn("conn_new", "github", unknownField), 2)), sprites: others},
			"connectors", "the fields [sprite_names], which this check does not know, and it admits 2 Sprites", Fail},
		{"an unknown field, no count", publicAPI{connections: conns(withCount(conn("conn_new", "github", unknownField), nil))},
			"connectors", "[sprite_names]", Fail},
		{"an unknown field, count 0", publicAPI{connections: conns(withCount(conn("conn_new", "github", unknownField), 0))},
			"connectors", "none of the organization's 1 connectors admits", Pass},
		{"the private network with no selection", publicAPI{connections: conns(withCount(conn("conn_fly", "fly", endpointsOnly), nil))},
			"private network", "unverified: the check cannot tell whether these connectors admit public-replay: fly conn_fly", Fail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := tt.api.run(t, nil)
			want := map[string]Status{tt.check: tt.status}
			if tt.api.sprites == others {
				want["organization of its own"] = Warn
			}
			wantStatus(t, r, allBut(want))
			if d := byName(t, r)[tt.check].Detail; !strings.Contains(d, tt.detail) {
				t.Errorf("%s: %q, want %q", tt.check, d, tt.detail)
			}
		})
	}
	t.Run("labels while the Sprite did not load", func(t *testing.T) {
		r, _ := publicAPI{sprite: `{"name":"public-replay"}`, connections: conns(conn("conn_gh", "github", labels("other-team"))), sprites: others}.run(t, nil)
		c := byName(t, r)["connectors"]
		if c.Status != Fail || !strings.Contains(c.Detail, "the Sprite's own labels did not load") {
			t.Errorf("connectors = %+v", c)
		}
	})
}

func TestPublicSpriteNeedsExplicitEvidence(t *testing.T) {
	process := func(p map[string]any) string {
		return spriteWith(t, map[string]any{"services": map[string]any{"http": map[string]any{"process": p}}})
	}
	argv := []string{"/home/sprite/replay/nightwatch", "demo", "serve"}
	for _, tt := range []struct {
		name   string
		api    publicAPI
		check  string
		status Status
		detail string
	}{
		{"an http service without a process", publicAPI{sprite: spriteWith(t, map[string]any{"services": map[string]any{"http": map[string]any{}}})},
			"services", Fail, "unverified: the http service shows no process"},
		{"a null process", publicAPI{sprite: process(nil)}, "services", Fail, "shows no process"},
		// The live API leaves env out when the service sets no variable.
		{"a process without its environment", publicAPI{sprite: process(map[string]any{"argv": argv})},
			"services", Pass, "runs only the http service"},
		{"a process without a program", publicAPI{sprite: process(map[string]any{"env": map[string]string{}})},
			"services", Fail, "unverified: the http service shows no program to run"},
		{"an environment of another form", publicAPI{sprite: process(map[string]any{"argv": argv, "env": []string{"A=1"}})},
			"services", Fail, "in a form that this check does not know"},
		{"a null environment", publicAPI{sprite: process(map[string]any{"argv": argv, "env": nil})},
			"services", Pass, "runs only the http service"},
		{"a shell program", publicAPI{sprite: process(map[string]any{"shell": "exec ./nightwatch demo serve", "env": map[string]string{}})},
			"services", Pass, "runs only the http service"},
		{"a discovery without its truncation flag", publicAPI{discovery: `{"data":{"service_grants":[],"sprite":{"name":"public-replay"}}}`},
			"discovery", Fail, "unverified: the Sprites API did not answer with a discovery that has service_grants and service_grants_truncated"},
		{"a discovery without its grants", publicAPI{discovery: `{"data":{"service_grants_truncated":false}}`},
			"discovery", Fail, "unverified"},
		{"a discovery with a paging field", publicAPI{discovery: `{"data":{"service_grants":[],"service_grants_truncated":false,"next":"p2"}}`},
			"discovery", Fail, `unverified: the discovery has the paging field "data.next"`},
		{"grants with a paging field", publicAPI{grants: `{"data":{"source":[],"target":[]},"next_continuation_token":"p2"}`},
			"service grants", Fail, `unverified: the answer has the paging field "next_continuation_token"`},
		{"grants with a cut list", publicAPI{grants: `{"data":{"source":[],"target":[],"target_truncated":true}}`},
			"service grants", Fail, `"data.target_truncated"`},
		{"a grant and a paging field", publicAPI{grants: `{"data":{"source":[{"id":"g1","service_name":"http"}],"target":[]},"has_more":true}`},
			"service grants", Fail, "may call the services http (g1); unverified"},
		{"a Sprite list without has_more", publicAPI{sprites: `{"sprites":[{"name":"public-replay"}]}`},
			"organization of its own", Warn, "unverified"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r, _ := tt.api.run(t, nil)
			wantStatus(t, r, allBut(map[string]Status{tt.check: tt.status}))
			if d := byName(t, r)[tt.check].Detail; !strings.Contains(d, tt.detail) {
				t.Errorf("%s: %q, want %q", tt.check, d, tt.detail)
			}
		})
	}
}

func TestPublicSpriteStopsWithoutAToken(t *testing.T) {
	r, h := publicAPI{}.run(t, map[string]string{})
	wantStatus(t, r, map[string]Status{"sprites token": Fail})
	if len(r.Checks) != 1 || len(h.requests()) != 0 {
		t.Errorf("checks %+v, %d requests; want one failure and no request", r.Checks, len(h.requests()))
	}
}

func TestPublicSpriteFailsEachCheckWhenTheAPIRefuses(t *testing.T) {
	r, _ := publicAPI{status: http.StatusForbidden}.run(t, nil)
	wantStatus(t, r, map[string]Status{
		"sprite": Fail, "organization of its own": Warn, "connectors": Fail, "private network": Fail,
		"service grants": Fail, "discovery": Fail, "egress policy": Fail,
	})
	if !r.Failed() {
		t.Error("the report passed")
	}
}

func TestPublicSpriteRefusesABadName(t *testing.T) {
	deps := testDeps(nil, &fakeHTTP{}, fakeDialer{}, map[string]string{"SPRITES_TOKEN": "replay-token"})
	for _, o := range []PublicSpriteOptions{{Sprite: "../x", Org: "replay-org"}, {Sprite: "public-replay", Org: ""}} {
		r := CheckPublicSprite(context.Background(), o, deps)
		if !r.Failed() || len(r.Checks) != 1 {
			t.Errorf("%+v: %+v, want one failure", o, r.Checks)
		}
	}
}
