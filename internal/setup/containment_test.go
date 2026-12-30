package setup

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func yesWith(f func(*Options)) Options {
	o := Options{Yes: true, Email: "ops@nightwatch.test"}
	f(&o)
	return o
}

func on() *bool  { b := true; return &b }
func off() *bool { b := false; return &b }

const (
	networkPolicy  = `{"access_policy":{"sprite_labels":["nightwatch-network"]}}`
	bothDests      = `[{"host":"nightwatch-evidence.internal","ports":[8080]},{"host":"nightwatch-demo.internal","ports":[8081]}]`
	responderRules = `[{"action":"allow","domain":"nightwatch-demo.internal"},{"action":"deny","domain":"*"}]`
)

func readRendered(t *testing.T, h *harness, role string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(configPath(h.repo, role))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// A first run with containment creates the responder with its labels, its
// egress policy and its config, one token for three Sprites, and the one
// Fly connection with the network label and both destinations. The plan
// shows each of them before anything changes.
func TestContainmentFirstRun(t *testing.T) {
	h := withConnectors(newHarness(t))
	out, err := h.run(context.Background(), yesWith(func(o *Options) { o.Demo, o.Containment = on(), on() }), Auto{})
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}
	for _, want := range []string{
		"create  sprite nightwatch-investigator: with the labels nightwatch-investigator and nightwatch-network",
		"create  sprite nightwatch-responder: with the labels nightwatch-responder and nightwatch-network",
		"create  egress policy on nightwatch-responder: deny every domain except nightwatch-demo.internal",
		"create  Sprites token for nightwatch-detector: actions [proxy] on nightwatch-investigator and nightwatch-notifier and nightwatch-responder",
		"create  Fly private network connection: label nightwatch-network only, destinations nightwatch-evidence.internal port 8080 and nightwatch-demo.internal port 8081 only",
		"create  install on nightwatch-responder: the nightwatch binary and responder.json",
		"run every role after the changes above: org, a 45-second wait, detector, investigator, notifier, responder",
		"3 Sprites, about",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	assertOrder(t, h.ev.all(), []string{
		"api create sprite nightwatch-investigator [nightwatch-investigator nightwatch-network]",
		"api create sprite nightwatch-responder [nightwatch-responder nightwatch-network]",
		"api set egress policy nightwatch-responder " + responderRules,
		`api create token {"description":"nightwatch-detector","services":{"http":[8080]},"sprites":{"nightwatch-investigator":["proxy"],"nightwatch-notifier":["proxy"],"nightwatch-responder":["proxy"]},"ttl":31536000}`,
		`api create fly connection policy={"sprite_labels":["nightwatch-network"]} destinations=` + bothDests,
		"sprites service nightwatch-responder /home/sprite/nightwatch/current/nightwatch responder -config /home/sprite/nightwatch/current/responder.json",
		"ssh nightwatch-detector /usr/local/bin/nightwatch doctor -role detector -investigator-sprite nightwatch-investigator -notifier-sprite nightwatch-notifier -responder-sprite nightwatch-responder",
		"doctor investigator in nightwatch-investigator",
		"doctor notifier in nightwatch-notifier",
		"doctor responder in nightwatch-responder",
	})
	if saved, _ := readConnection(h.repo); saved != (savedConnection{ID: "conn_fly_1", Host: "nightwatch-evidence.internal", Admin: "nightwatch-demo.internal"}) {
		t.Errorf("saved connection = %+v", saved)
	}

	w := readRendered(t, h, "detector")["containment"].(map[string]any)
	r := w["responder"].(map[string]any)
	app := w["apps"].([]any)[0].(map[string]any)
	if r["url"] != "https://nightwatch-responder-abcd.sprites.app" || r["sprite"] != "nightwatch-responder" || app["app"] != "nightwatch-demo" {
		t.Errorf("detector containment = %v", w)
	}
	if _, ok := app["feed"]; ok {
		t.Errorf("the demo app names a feed that the config does not pair: %v", app)
	}
	admin := readRendered(t, h, "demo-app")["admin"].(map[string]any)
	if admin["app"] != "nightwatch-demo" || admin["wake_signing"].(map[string]any)["key_id"] != h.wakeKeyID() {
		t.Errorf("demo admin = %v", admin)
	}
	resp := readRendered(t, h, "responder")
	if a := resp["apps"].([]any)[0].(map[string]any); a["app"] != "nightwatch-demo" || a["admin_url"] != "http://nightwatch-demo.internal:8081" {
		t.Errorf("responder apps = %v", resp["apps"])
	}
	if st, _ := loadState(h.repo); st.Containment == nil || !*st.Containment || st.ResponderSprite != "nightwatch-responder" ||
		!slices.Equal(st.TokenSprites, []string{"nightwatch-investigator", "nightwatch-notifier", "nightwatch-responder"}) {
		t.Errorf("state = %+v", st)
	}

	// A rerun without the flag keeps containment and changes nothing.
	before := len(h.fly.mutations())
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	if got := h.fly.mutations()[before:]; len(got) != 0 {
		t.Errorf("the rerun changed %q", got)
	}
}

func (h *harness) wakeKeyID() string {
	k, _, _ := readWakeKey(h.repo)
	return k.ID
}

// Turning containment on for an installation without it changes the one
// connection in the safe order: labels on both Sprites, then the
// destinations with the evidence route kept, then the policy last.
func TestContainmentOnAnExistingInstall(t *testing.T) {
	h := withConnectors(newHarness(t))
	if out, err := h.run(context.Background(), yesWith(func(o *Options) { o.Demo = on() }), Auto{}); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	before := len(h.ev.all())
	out, err := h.run(context.Background(), yesWith(func(o *Options) { o.Containment = on() }), Auto{})
	if err != nil {
		t.Fatalf("second run: %v\n%s", err, out)
	}
	for _, want := range []string{
		"change  sprite nightwatch-investigator: add the label nightwatch-network",
		"create  sprite nightwatch-responder",
		"change  Sprites token for nightwatch-detector: mint a new token that also covers the responder nightwatch-responder",
		"change  Fly private network connection: add the responder to conn_fly_1, in this order",
		"The investigator keeps its route to nightwatch-evidence.internal at every step",
		"revoke the old nightwatch-detector token in the Sprites dashboard",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	assertOrder(t, h.ev.all()[before:], []string{
		"api label sprite nightwatch-investigator [nightwatch-network]",
		"api create sprite nightwatch-responder [nightwatch-responder nightwatch-network]",
		"fly tokens create org personal",
		"api set fly destinations conn_fly_1 " + bothDests,
		"api patch connection conn_fly_1 " + networkPolicy,
		"doctor responder in nightwatch-responder",
	})
	if slices.ContainsFunc(h.ev.all()[before:], func(e string) bool { return strings.HasPrefix(e, "api create fly connection") }) {
		t.Error("the change created a second connection, which would replace the first")
	}

	// The change is done, so the next run plans nothing for the connection.
	out, err = h.run(context.Background(), yes, Auto{})
	if err != nil {
		t.Fatalf("third run: %v\n%s", err, out)
	}
	if l := planLine(out, "exists  Fly private network connection"); !strings.Contains(l, "label nightwatch-network only") {
		t.Errorf("connection plan line = %q", l)
	}
}

// A failed write stops setup with the state of the connection, keeps the
// old policy while the destinations did not change, and the next run
// finishes the change.
func TestContainmentConnectionChangeFailures(t *testing.T) {
	h := withConnectors(newHarness(t))
	if out, err := h.run(context.Background(), yesWith(func(o *Options) { o.Demo = on() }), Auto{}); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	policy := func() string {
		h.api.mu.Lock()
		defer h.api.mu.Unlock()
		for _, c := range h.api.conns {
			if c["id"] == "conn_fly_1" {
				b, _ := json.Marshal(c["access_policy"])
				return string(b)
			}
		}
		return ""
	}
	containment := yesWith(func(o *Options) { o.Containment = on() })

	h.api.failPut = true
	out, err := h.run(context.Background(), containment, Auto{})
	if err == nil || !strings.Contains(err.Error(), "The connection conn_fly_1 did not change") || !strings.Contains(err.Error(), "investigator keeps its route") {
		t.Fatalf("run with a failed PUT = %v\n%s", err, out)
	}
	if p := policy(); p != `{"sprite_labels":["nightwatch-investigator"]}` {
		t.Errorf("policy after the failed PUT = %s, want the old one", p)
	}
	if saved, _ := readConnection(h.repo); saved.Admin != "" {
		t.Errorf("saved connection after the failed PUT = %+v", saved)
	}

	h.api.failPut, h.api.failPatch = false, true
	out, err = h.run(context.Background(), containment, Auto{})
	if err == nil || !strings.Contains(err.Error(), "its policy still names the label nightwatch-investigator only") ||
		!strings.Contains(err.Error(), "Run nightwatch setup again to finish") {
		t.Fatalf("run with a failed PATCH = %v\n%s", err, out)
	}
	if p := policy(); p != `{"sprite_labels":["nightwatch-investigator"]}` {
		t.Errorf("policy after the failed PATCH = %s", p)
	}

	h.api.failPatch = false
	out, err = h.run(context.Background(), containment, Auto{})
	if err != nil {
		t.Fatalf("finishing run: %v\n%s", err, out)
	}
	if !strings.Contains(out, "change  Fly private network connection: add the responder") {
		t.Errorf("the finishing run did not plan the change:\n%s", out)
	}
	if p := policy(); p != `{"sprite_labels":["nightwatch-network"]}` {
		t.Errorf("policy after the finishing run = %s", p)
	}
}

func TestContainmentNeedsTheDemo(t *testing.T) {
	h := withConnectors(newHarness(t))
	_, err := h.run(context.Background(), yesWith(func(o *Options) { o.Demo, o.Containment = off(), on() }), Auto{})
	if err == nil || !strings.Contains(err.Error(), "-containment needs the demo app") {
		t.Errorf("err = %v", err)
	}
}

func TestConnectionShapes(t *testing.T) {
	const host, admin = "nightwatch-evidence.internal", "nightwatch-demo.internal"
	network := connectionShape{label: LabelNetwork, host: host, admin: admin}
	plain := connectionShape{label: LabelInvestigator, host: host}
	inv := listFrom(t, `{"connections": [{"id": "conn_1", "provider": "fly", "access_policy": {"sprite_labels": ["nightwatch-investigator"]}}]}`)
	net := listFrom(t, `{"connections": [{"id": "conn_1", "provider": "fly", "access_policy": {"sprite_labels": ["nightwatch-network"]}}]}`)
	other := listFrom(t, `{"connections": [{"id": "conn_1", "provider": "fly", "access_policy": {"sprite_labels": ["nightwatch-responder"]}}]}`)
	for _, tt := range []struct {
		name  string
		list  ConnectionList
		saved savedConnection
		want  connectionShape
		st    Status
	}{
		{"add the responder", inv, savedConnection{ID: "conn_1", Host: host}, network, Change},
		{"destinations done, policy not yet", inv, savedConnection{ID: "conn_1", Host: host, Admin: admin}, network, Change},
		{"shared connection", net, savedConnection{ID: "conn_1", Host: host, Admin: admin}, network, Exists},
		{"remove the responder", net, savedConnection{ID: "conn_1", Host: host, Admin: admin}, plain, Change},
		{"policy changed, destinations not yet", inv, savedConnection{ID: "conn_1", Host: host, Admin: admin}, plain, Change},
		{"responder label alone", other, savedConnection{ID: "conn_1", Host: host}, network, Stop},
		{"not our connection", net, savedConnection{ID: "conn_2", Host: host}, network, Stop},
	} {
		if st, detail := checkConnectionShape(tt.list, tt.saved, tt.want); st != tt.st {
			t.Errorf("%s: status %s, want %s; detail:\n%s", tt.name, st, tt.st, detail)
		}
	}
}

// Without containment, the rendered configs hold no containment section
// and no admin port, so no app listens for actions.
func TestRenderWithoutContainment(t *testing.T) {
	out, err := renderConfigs(testRepo(t), testRenderValues(true))
	if err != nil {
		t.Fatal(err)
	}
	for role, key := range map[string]string{"detector": "containment", "demo-app": "admin"} {
		var doc map[string]any
		json.Unmarshal(out[role], &doc)
		if _, ok := doc[key]; ok {
			t.Errorf("%s.json keeps %s without containment", role, key)
		}
	}
	v := testRenderValues(true)
	v.names.containment, v.names.responder, v.responderURL = true, "acme-responder", "https://acme-responder-x.sprites.app"
	repo := testRepo(t)
	base := readExample(t, repo)
	base["feeds"] = []any{map[string]any{"name": "nw-demo", "fly_app": "acme-demo", "allowed_routes": []any{"/v1/records"}}}
	b, _ := json.Marshal(base)
	writeFile(t, repo+"/deploy/detector.json", b)
	if out, err = renderConfigs(repo, v); err != nil {
		t.Fatal(err)
	}
	var w map[string]any
	json.Unmarshal(out["detector"], &w)
	app := w["containment"].(map[string]any)["apps"].([]any)[0].(map[string]any)
	if app["app"] != "acme-demo" || app["feed"] != "nw-demo" {
		t.Errorf("containment app = %v, want the paired demo feed", app)
	}
}

// With containment, the demo app offers its sessions and its account reset
// when its feed has a sign_in section with a session prefix. Setup adds the
// demo's section to a feed without one, and then sets sessions and
// account_reset. A feed whose sign_in section names no prefix, or a config
// without a demo feed, leaves both out, also when the copy had them.
func TestRenderContainmentSessions(t *testing.T) {
	for _, tt := range []struct {
		name     string
		feed     map[string]any
		sessions bool
	}{
		{"the demo's sign-in section", map[string]any{"name": "nw-demo", "fly_app": "acme-demo", "allowed_routes": []any{"/v1/records"}}, true},
		{"a section without a prefix", map[string]any{"name": "nw-demo", "fly_app": "acme-demo", "allowed_routes": []any{"/v1/records", "/login"},
			"sign_in": map[string]any{"operation": "POST /login"}}, false},
		{"no demo feed", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			repo := testRepo(t)
			base := readExample(t, repo)
			if tt.feed != nil {
				base["feeds"] = []any{tt.feed}
			}
			copied := base["containment"].(map[string]any)["apps"].([]any)[0].(map[string]any)
			copied["sessions"], copied["account_reset"] = true, true
			writeJSON(t, repo+"/deploy/detector.json", base)
			out, err := renderConfigs(repo, containmentValues(true))
			if err != nil {
				t.Fatal(err)
			}
			var w map[string]any
			if err := json.Unmarshal(out["detector"], &w); err != nil {
				t.Fatal(err)
			}
			app := w["containment"].(map[string]any)["apps"].([]any)[0].(map[string]any)
			for _, key := range []string{"sessions", "account_reset"} {
				if got, has := app[key]; has != tt.sessions || has && got != true {
					t.Errorf("containment app = %v, want %s %v", app, key, tt.sessions)
				}
			}
		})
	}
}

func readExample(t *testing.T, repo string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(repo + "/deploy/detector.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}
