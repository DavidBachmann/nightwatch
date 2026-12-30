package doctor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

const (
	gateway      = "http://sprite.internal/v1/gateway/openrouter/conn_1"
	evidenceAddr = "nightwatch-evidence.internal:8080"
)

// fakeGateway serves the gateway's connector list and the OpenRouter model
// list under prefix. Every other path answers with the website's HTML, as
// openrouter.ai does.
type fakeGateway struct {
	prefix      string
	connections []map[string]string
	listStatus  int
}

func (g *fakeGateway) handler(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/gateway/list":
		if g.listStatus != 0 {
			w.WriteHeader(g.listStatus)
			return
		}
		body, _ := json.Marshal(map[string]any{"connections": g.connections, "restricted": []any{}, "available": []any{}})
		writeJSON(w, http.StatusOK, string(body))
	case "/v1/gateway/openrouter/conn_1" + g.prefix + "/models":
		writeJSON(w, http.StatusOK, `{"data":[{"id":"anthropic/claude-opus-5.5"},{"id":"anthropic/claude-haiku-5.5"}]}`)
	default:
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html>models</html>"))
	}
}

func gatewayEntry(provider, id string) map[string]string {
	return map[string]string{"id": id, "provider": provider, "gateway_base_url": "http://sprite.internal/v1/gateway/" + provider + "/" + id}
}

func evidenceHandler(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, status, body)
	}
}

type spriteWorld struct {
	res fakeResolver
	gw  *fakeGateway
	h   *fakeHTTP
	d   fakeDialer
	dns fakeDNS
}

// investigatorWorld is a healthy investigator Sprite.
func investigatorWorld() *spriteWorld {
	w := &spriteWorld{
		res: fakeResolver{lookups: map[string]connector.Lookup{
			"openrouter": lookup("openrouter", connector.MatchConnected, gateway),
			"slack_bot":  lookup("slack_bot", connector.MatchRestricted, ""),
		}},
		gw: &fakeGateway{prefix: "/api/v1", connections: []map[string]string{
			gatewayEntry("openrouter", "conn_1"), gatewayEntry("fly", "conn_fly"),
		}},
		d: fakeDialer{open: map[string]bool{evidenceAddr: true}},
	}
	w.h = &fakeHTTP{hosts: map[string]http.HandlerFunc{
		"sprite.internal": w.gw.handler,
		evidenceAddr:      evidenceHandler(http.StatusOK, `{"status":"ok"}`),
	}}
	return w
}

func (w *spriteWorld) run(t *testing.T, role Role, patch map[string]any) Report {
	t.Helper()
	path := exampleConfig(t, string(role), patch)
	deps := testDeps(w.res, w.h, w.d, nil)
	deps.DNS = w.dns
	return Run(context.Background(), Options{Role: role, ConfigPath: path}, deps)
}

func TestInvestigatorPass(t *testing.T) {
	w := investigatorWorld()
	r := w.run(t, RoleInvestigator, map[string]any{"model.path_prefix": "/api/v1"})
	wantStatus(t, r, map[string]Status{
		"wake key":                      Pass,
		"model connector":               Pass,
		"model path":                    Pass,
		"connector allow list":          Pass,
		"evidence route":                Pass,
		"evidence health":               Pass,
		"no slack_bot access":           Pass,
		"no resend access":              Pass,
		"no public egress":              Pass,
		"gateway through egress policy": Pass,
	})
	if r.Failed() || len(r.Checks) != 10 {
		t.Errorf("report = %+v, want 10 passing checks", r.Checks)
	}
	if c := byName(t, r)["no resend access"]; !strings.Contains(c.Detail, "matches no connector") {
		t.Errorf("no resend access detail = %q", c.Detail)
	}
	for _, req := range w.h.requests() {
		if req.Header.Get("Authorization") != "" {
			t.Errorf("request to %s carries an Authorization header", req.URL)
		}
	}
}

func TestInvestigatorAllowList(t *testing.T) {
	t.Run("an extra connector fails", func(t *testing.T) {
		w := investigatorWorld()
		w.gw.connections = append(w.gw.connections, gatewayEntry("github", "conn_gh"))
		r := w.run(t, RoleInvestigator, nil)
		c := byName(t, r)["connector allow list"]
		if c.Status != Fail || !strings.Contains(c.Detail, "github (conn_gh)") || !strings.Contains(c.NextStep, LabelInvestigator) {
			t.Errorf("allow list = %+v", c)
		}
	})
	t.Run("an entry without a provider fails", func(t *testing.T) {
		w := investigatorWorld()
		w.gw.connections = append(w.gw.connections, map[string]string{"id": "conn_x"})
		wantStatus(t, w.run(t, RoleInvestigator, nil), map[string]Status{"connector allow list": Fail})
	})
	t.Run("an unreadable list fails and a lookup that matches nothing warns", func(t *testing.T) {
		w := investigatorWorld()
		w.gw.listStatus = http.StatusNotFound
		r := w.run(t, RoleInvestigator, nil)
		wantStatus(t, r, map[string]Status{"connector allow list": Fail, "no resend access": Warn, "no slack_bot access": Pass})
		if c := byName(t, r)["connector allow list"]; !strings.Contains(c.Detail, "isolation is unproven") {
			t.Errorf("detail = %q", c.Detail)
		}
	})
	t.Run("anthropic only when configured", func(t *testing.T) {
		w := investigatorWorld()
		w.res.lookups["anthropic"] = lookup("anthropic", connector.MatchConnected, "http://sprite.internal/v1/gateway/anthropic/conn_2")
		w.gw.connections = []map[string]string{gatewayEntry("anthropic", "conn_2"), gatewayEntry("fly", "conn_fly")}
		r := w.run(t, RoleInvestigator, map[string]any{"model.provider": "anthropic", "model.connector": "anthropic", "model.path_prefix": nil})
		wantStatus(t, r, map[string]Status{"model connector": Pass, "model path": "", "connector allow list": Pass})

		w = investigatorWorld()
		w.gw.connections = append(w.gw.connections, gatewayEntry("anthropic", "conn_2"))
		wantStatus(t, w.run(t, RoleInvestigator, nil), map[string]Status{"connector allow list": Fail})
	})
	t.Run("a custom api model connector by name", func(t *testing.T) {
		w := investigatorWorld()
		w.res.lookups["openrouter-api"] = lookup("openrouter-api", connector.MatchConnected, gateway)
		w.gw.connections = []map[string]string{
			{"id": "conn_1", "provider": "custom_api", "display_name": "openrouter-api"}, gatewayEntry("fly", "conn_fly"),
		}
		r := w.run(t, RoleInvestigator, map[string]any{"model.connector": "openrouter-api", "model.path_prefix": "/api/v1"})
		wantStatus(t, r, map[string]Status{"model connector": Pass, "connector allow list": Pass})
	})
}

func TestInvestigatorModelPath(t *testing.T) {
	t.Run("warns with the exact change", func(t *testing.T) {
		w := investigatorWorld()
		r := w.run(t, RoleInvestigator, map[string]any{"model.path_prefix": ""})
		c := byName(t, r)["model path"]
		if c.Status != Warn || !strings.Contains(c.NextStep, `model.path_prefix to "/api/v1"`) {
			t.Errorf("model path = %+v, want a warning that names the prefix", c)
		}
		if r.Failed() {
			t.Error("a warning must not fail the report")
		}
	})
	t.Run("the first-class connector answers under /v1", func(t *testing.T) {
		w := investigatorWorld()
		w.gw.prefix = "/v1"
		wantStatus(t, w.run(t, RoleInvestigator, map[string]any{"model.path_prefix": "/v1"}), map[string]Status{"model path": Pass})

		w = investigatorWorld()
		w.gw.prefix = "/v1"
		c := byName(t, w.run(t, RoleInvestigator, map[string]any{"model.path_prefix": ""}))["model path"]
		if c.Status != Warn || !strings.Contains(c.NextStep, `model.path_prefix to "/v1"`) {
			t.Errorf("model path = %+v", c)
		}
		var probes []string
		for _, req := range w.h.requests() {
			if strings.HasSuffix(req.URL.Path, "/models") {
				probes = append(probes, strings.TrimPrefix(req.URL.Path, "/v1/gateway/openrouter/conn_1"))
			}
		}
		if strings.Join(probes, " ") != "/v1/models /models /api/v1/models" {
			t.Errorf("probe order = %q", probes)
		}
	})
	t.Run("passes the root prefix", func(t *testing.T) {
		w := investigatorWorld()
		w.gw.prefix = ""
		wantStatus(t, w.run(t, RoleInvestigator, map[string]any{"model.path_prefix": ""}), map[string]Status{"model path": Pass})
	})
	t.Run("fails without a model list", func(t *testing.T) {
		w := investigatorWorld()
		w.gw.prefix = "/nowhere"
		c := byName(t, w.run(t, RoleInvestigator, nil))["model path"]
		if c.Status != Fail || !strings.Contains(c.Detail, "without a JSON model list") {
			t.Errorf("model path = %+v, want a failure that shows the answers", c)
		}
	})
}

func TestInvestigatorModelConnector(t *testing.T) {
	cases := map[string]struct {
		lookup   connector.Lookup
		wantNext string
	}{
		"restricted": {lookup("openrouter", connector.MatchRestricted, ""), "the name prefix nightwatch-investigator in the Sprites dashboard"},
		"available":  {lookup("openrouter", connector.MatchAvailable, ""), "connect openrouter"},
		"none":       {lookup("openrouter", connector.MatchNone, ""), "set the connector name"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := investigatorWorld()
			w.res.lookups["openrouter"] = tc.lookup
			r := w.run(t, RoleInvestigator, nil)
			wantStatus(t, r, map[string]Status{"model connector": Fail, "model path": ""})
			if c := byName(t, r)["model connector"]; !strings.Contains(c.NextStep, tc.wantNext) {
				t.Errorf("next step = %q, want it to contain %q", c.NextStep, tc.wantNext)
			}
		})
	}
}

func TestInvestigatorForbiddenConnectors(t *testing.T) {
	for _, query := range []string{"slack_bot", "resend"} {
		t.Run(query, func(t *testing.T) {
			w := investigatorWorld()
			w.res.lookups[query] = lookup(query, connector.MatchConnected, "http://sprite.internal/v1/gateway/"+query+"/c")
			c := byName(t, w.run(t, RoleInvestigator, nil))["no "+query+" access"]
			if c.Status != Fail || !strings.Contains(c.NextStep, "no longer admits nightwatch-investigator") {
				t.Errorf("check = %+v, want a failure that names the Sprite", c)
			}
		})
	}
}

func TestInvestigatorLookupError(t *testing.T) {
	w := investigatorWorld()
	w.res = fakeResolver{err: errors.New("exec: \"sprite-env\": executable file not found in $PATH")}
	r := w.run(t, RoleInvestigator, nil)
	wantStatus(t, r, map[string]Status{
		"model connector":     Fail,
		"no slack_bot access": Fail,
		"no resend access":    Fail,
	})
	if c := byName(t, r)["no slack_bot access"]; !strings.Contains(c.NextStep, "inside the Sprite") {
		t.Errorf("next step = %q", c.NextStep)
	}
}

func TestInvestigatorEvidence(t *testing.T) {
	t.Run("no route", func(t *testing.T) {
		w := investigatorWorld()
		w.d = fakeDialer{}
		r := w.run(t, RoleInvestigator, nil)
		wantStatus(t, r, map[string]Status{"evidence route": Fail, "evidence health": ""})
		if c := byName(t, r)["evidence route"]; !strings.Contains(c.NextStep, "nightwatch-evidence.internal port 8080") {
			t.Errorf("next step = %q, want the destination", c.NextStep)
		}
	})
	t.Run("unhealthy", func(t *testing.T) {
		w := investigatorWorld()
		w.h.hosts[evidenceAddr] = evidenceHandler(http.StatusServiceUnavailable, `{"status":"unavailable"}`)
		wantStatus(t, w.run(t, RoleInvestigator, nil), map[string]Status{"evidence route": Pass, "evidence health": Fail})
	})
	t.Run("wrong body", func(t *testing.T) {
		w := investigatorWorld()
		w.h.hosts[evidenceAddr] = evidenceHandler(http.StatusOK, `{"status":"starting"}`)
		wantStatus(t, w.run(t, RoleInvestigator, nil), map[string]Status{"evidence health": Fail})
	})
}

func TestPublicWakeKey(t *testing.T) {
	cases := map[string]struct {
		keyID, key string
		want       Status
	}{
		"valid":      {"detector-1", "lIosm5o1NAPKQiOo6cOQPvv+QoYw8c5jTz7HCimXiiI=", Pass},
		"bad key ID": {"bad id", "lIosm5o1NAPKQiOo6cOQPvv+QoYw8c5jTz7HCimXiiI=", Fail},
		"short key":  {"detector-1", "AAAA", Fail},
		"not base64": {"detector-1", "not base64!", Fail},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := &run{ctx: context.Background()}
			r.publicWakeKey(tc.keyID, tc.key)
			if len(r.checks) != 1 || r.checks[0].Status != tc.want {
				t.Errorf("checks = %+v, want one %s", r.checks, tc.want)
			}
		})
	}
}

// notifierWorld is a healthy notifier Sprite for the example config, which
// sends pages and case files by email through Resend.
func notifierWorld() *spriteWorld {
	w := &spriteWorld{
		res: fakeResolver{lookups: map[string]connector.Lookup{
			"resend":     lookup("resend", connector.MatchConnected, "http://sprite.internal/v1/gateway/resend/c2"),
			"openrouter": lookup("openrouter", connector.MatchRestricted, ""),
			"fly":        lookup("fly", connector.MatchRestricted, ""),
			"slack_bot":  lookup("slack_bot", connector.MatchAvailable, ""),
		}},
		gw: &fakeGateway{connections: []map[string]string{gatewayEntry("resend", "c2")}},
	}
	w.h = &fakeHTTP{hosts: map[string]http.HandlerFunc{"sprite.internal": w.gw.handler}}
	return w
}

var slackSection = map[string]any{"connector": "slack_bot", "channel_id": "C0123456789"}

func TestNotifierPass(t *testing.T) {
	w := notifierWorld()
	r := w.run(t, RoleNotifier, nil)
	wantStatus(t, r, map[string]Status{
		"wake key":                      Pass,
		"resend connector":              Pass,
		"slack connector":               "",
		"connector allow list":          Pass,
		"no openrouter access":          Pass,
		"no anthropic access":           Pass,
		"no fly access":                 Pass,
		"no slack_bot access":           Pass,
		"no evidence route":             Pass,
		"no public egress":              Pass,
		"gateway through egress policy": Pass,
	})
	if r.Failed() || len(r.Checks) != 10 {
		t.Errorf("report = %+v, want 10 passing checks", r.Checks)
	}
}

func TestNotifierAllowListFollowsConfig(t *testing.T) {
	t.Run("slack when configured", func(t *testing.T) {
		w := notifierWorld()
		w.res.lookups["slack_bot"] = lookup("slack_bot", connector.MatchConnected, "http://sprite.internal/v1/gateway/slack_bot/c1")
		w.gw.connections = append(w.gw.connections, gatewayEntry("slack_bot", "c1"))
		r := w.run(t, RoleNotifier, map[string]any{"slack": slackSection})
		wantStatus(t, r, map[string]Status{"slack connector": Pass, "connector allow list": Pass, "no slack_bot access": ""})
	})
	t.Run("slack without a slack section", func(t *testing.T) {
		w := notifierWorld()
		w.res.lookups["slack_bot"] = lookup("slack_bot", connector.MatchConnected, "http://sprite.internal/v1/gateway/slack_bot/c1")
		w.gw.connections = append(w.gw.connections, gatewayEntry("slack_bot", "c1"))
		r := w.run(t, RoleNotifier, nil)
		wantStatus(t, r, map[string]Status{"connector allow list": Fail, "no slack_bot access": Fail})
	})
	t.Run("resend without a resend section", func(t *testing.T) {
		w := notifierWorld()
		w.res.lookups["slack_bot"] = lookup("slack_bot", connector.MatchConnected, "http://sprite.internal/v1/gateway/slack_bot/c1")
		w.gw.connections = append(w.gw.connections, gatewayEntry("slack_bot", "c1"))
		r := w.run(t, RoleNotifier, map[string]any{"resend": nil, "primary": "slack", "slack": slackSection})
		wantStatus(t, r, map[string]Status{"resend connector": "", "slack connector": Pass, "connector allow list": Fail, "no resend access": Fail})
	})
	t.Run("a model connector", func(t *testing.T) {
		w := notifierWorld()
		w.gw.connections = append(w.gw.connections, gatewayEntry("openrouter", "conn_1"))
		c := byName(t, w.run(t, RoleNotifier, nil))["connector allow list"]
		if c.Status != Fail || !strings.Contains(c.NextStep, LabelNotifier) {
			t.Errorf("allow list = %+v", c)
		}
	})
}

func TestNotifierFailures(t *testing.T) {
	t.Run("resend not connected", func(t *testing.T) {
		w := notifierWorld()
		w.res.lookups["resend"] = lookup("resend", connector.MatchRestricted, "")
		c := byName(t, w.run(t, RoleNotifier, nil))["resend connector"]
		if c.Status != Fail || !strings.Contains(c.NextStep, "nightwatch-notifier") {
			t.Errorf("resend connector = %+v", c)
		}
	})
	t.Run("fly network connected", func(t *testing.T) {
		w := notifierWorld()
		w.res.lookups["fly"] = lookup("fly", connector.MatchConnected, "")
		wantStatus(t, w.run(t, RoleNotifier, nil), map[string]Status{"no fly access": Fail})
	})
	t.Run("evidence answers", func(t *testing.T) {
		w := notifierWorld()
		w.d = fakeDialer{open: map[string]bool{evidenceAddr: true}}
		c := byName(t, w.run(t, RoleNotifier, nil))["no evidence route"]
		if c.Status != Fail || !strings.Contains(c.NextStep, "Fly private network connection's access") {
			t.Errorf("no evidence route = %+v", c)
		}
	})
}

func TestHostPort(t *testing.T) {
	cases := map[string]string{
		"http://nightwatch-evidence.internal:8080": "nightwatch-evidence.internal:8080",
		"http://evidence.internal":                 "evidence.internal:80",
		"https://evidence.example/base":            "evidence.example:443",
	}
	for in, want := range cases {
		host, port, err := hostPort(in)
		if err != nil || host+":"+port != want {
			t.Errorf("hostPort(%q) = %q, %q, %v; want %s", in, host, port, err, want)
		}
	}
	for _, bad := range []string{"", "nightwatch-evidence.internal:8080", "ftp://x"} {
		if _, _, err := hostPort(bad); err == nil {
			t.Errorf("hostPort(%q) has no error", bad)
		}
	}
}
