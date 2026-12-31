package doctor

import (
	"net/http"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

var (
	boxPatch  = map[string]any{"archive": map[string]any{"type": "box", "folder_id": "123456789"}}
	httpPatch = map[string]any{"archive": map[string]any{"type": "http", "connector": "documents", "label": "Documents", "format": "raw",
		"create": map[string]any{"path": "/cases/{file}"}, "link": "https://documents.example/{file}"}}
)

func boxWorld(status int) *spriteWorld {
	w := notifierWorld()
	w.res.lookups["box"] = lookup("box", connector.MatchConnected, "http://sprite.internal/v1/gateway/box/conn_b")
	w.gw.connections = append(w.gw.connections, gatewayEntry("box", "conn_b"))
	rest := w.h.hosts["sprite.internal"]
	w.h.hosts["sprite.internal"] = func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/gateway/box/conn_b/2.0/folders/123456789" {
			rw.WriteHeader(status)
			return
		}
		rest(rw, r)
	}
	return w
}

func TestNotifierSpriteWithAnArchive(t *testing.T) {
	r := boxWorld(200).run(t, RoleNotifier, boxPatch)
	wantStatus(t, r, map[string]Status{"box connector": Pass, "archive folder": Pass, "connector allow list": Pass})
	if r.Failed() {
		t.Errorf("checks = %+v", r.Checks)
	}
	for status, next := range map[int]string{401: "connect Box again", 404: "can open the archive's folder"} {
		c := byName(t, boxWorld(status).run(t, RoleNotifier, boxPatch))["archive folder"]
		if c.Status != Fail || !strings.Contains(c.NextStep, next) {
			t.Errorf("HTTP %d = %+v", status, c)
		}
	}

	w := notifierWorld()
	w.res.lookups["documents"] = lookup("documents", connector.MatchConnected, "http://sprite.internal/v1/gateway/custom_api/conn_d")
	w.gw.connections = append(w.gw.connections, map[string]string{"id": "conn_d", "provider": "custom_api", "display_name": "documents"})
	wantStatus(t, w.run(t, RoleNotifier, httpPatch), map[string]Status{"documents connector": Pass, "connector allow list": Pass, "archive folder": ""})
}

// Without an archive, the doctor speaks of none, and a Sprite that reaches
// Box all the same fails.
func TestNoArchiveInTheReport(t *testing.T) {
	for role, w := range map[Role]*spriteWorld{RoleNotifier: notifierWorld(), RoleInvestigator: investigatorWorld()} {
		for _, c := range w.run(t, role, nil).Checks {
			if text := strings.ToLower(c.Name + c.Detail + c.NextStep); strings.Contains(text, "box") || strings.Contains(text, "archive") {
				t.Errorf("%s: %+v", role, c)
			}
		}
		w.gw.connections = append(w.gw.connections, gatewayEntry("box", "conn_b"))
		c := byName(t, w.run(t, role, nil))["connector allow list"]
		if c.Status != Fail || !strings.Contains(c.Detail, "box (conn_b)") {
			t.Errorf("%s reaches Box: %+v", role, c)
		}
	}
}

func TestOrgArchiveConnector(t *testing.T) {
	for name, tc := range map[string]struct {
		patch map[string]any
		add   []map[string]any
		want  map[string]Status
	}{
		"box":                      {boxPatch, []map[string]any{conn("conn_b", "box", labels(LabelNotifier))}, map[string]Status{"connector box conn_b": Pass, "box connector": ""}},
		"box for every Sprite":     {boxPatch, []map[string]any{conn("conn_b", "box", map[string]any{"allow_all": true})}, map[string]Status{"connector box conn_b": Fail}},
		"box for the investigator": {boxPatch, []map[string]any{conn("conn_b", "box", labels(LabelInvestigator))}, map[string]Status{"connector box conn_b": Fail}},
		"no box":                   {boxPatch, nil, map[string]Status{"box connector": Fail}},
		"box without archive":      {nil, []map[string]any{conn("conn_b", "box", labels(LabelNotifier))}, map[string]Status{"connector box conn_b": Fail}},
		"other":                    {httpPatch, []map[string]any{customConn("conn_d", "documents", labels(LabelNotifier))}, map[string]Status{"connector custom_api conn_d": Pass}},
		"no other":                 {httpPatch, nil, map[string]Status{"documents connector": Fail}},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := orgRun{conns: append(healthyOrg(), tc.add...), patch: tc.patch}.run(t)
			wantStatus(t, r, tc.want)
			if c := byName(t, r)["documents connector"]; c.Status == Fail && !strings.Contains(c.Detail, "the archive of the notifier config") {
				t.Errorf("detail = %q", c.Detail)
			}
		})
	}
}
