package doctor

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/connector"
)

const adminAddr = "nightwatch-demo.internal:8081"

// adminHandler is an admin port that answers status to every action.
func adminHandler(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || (r.URL.Path != actionsig.PathRevoke && r.URL.Path != actionsig.PathState) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, status, `{"error_code":"unauthenticated"}`)
	}
}

// evidenceTools is an evidence service that answers a tool call with
// status.
func evidenceTools(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/tools/identity_history" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, status, `{"status":"denied","error_code":"grant_invalid"}`)
	}
}

// responderWorld is a healthy responder Sprite: only the Fly private
// network, an admin port that refuses unsigned actions, and an evidence
// service that refuses calls without a grant.
func responderWorld() *spriteWorld {
	w := &spriteWorld{
		res: fakeResolver{lookups: map[string]connector.Lookup{}},
		gw:  &fakeGateway{connections: []map[string]string{gatewayEntry("fly", "conn_fly")}},
		d:   fakeDialer{open: map[string]bool{adminAddr: true, evidenceAddr: true}},
	}
	w.h = &fakeHTTP{hosts: map[string]http.HandlerFunc{
		"sprite.internal": w.gw.handler,
		adminAddr:         adminHandler(http.StatusUnauthorized),
		evidenceAddr:      evidenceTools(http.StatusForbidden),
	}}
	return w
}

func (w *spriteWorld) runWith(t *testing.T, opts Options) Report {
	t.Helper()
	opts.ConfigPath = exampleConfig(t, string(opts.Role), nil)
	deps := testDeps(w.res, w.h, w.d, nil)
	deps.DNS = w.dns
	return Run(context.Background(), opts, deps)
}

func responderOptions() Options {
	return Options{Role: RoleResponder, ResponderSprite: "nightwatch-responder", EvidenceAddr: evidenceAddr}
}

func TestResponderPass(t *testing.T) {
	w := responderWorld()
	r := w.runWith(t, responderOptions())
	wantStatus(t, r, map[string]Status{
		"wake key":                       Pass,
		"connector allow list":           Pass,
		"no openrouter access":           Pass,
		"no anthropic access":            Pass,
		"no resend access":               Pass,
		"no slack_bot access":            Pass,
		"admin route to nightwatch-demo": Pass,
		"evidence refuses this Sprite":   Pass,
		"no public egress":               Pass,
	})
	if r.Failed() || len(r.Checks) != 9 {
		t.Errorf("report = %+v, want 9 passing checks", r.Checks)
	}
}

func TestResponderFailures(t *testing.T) {
	t.Run("a model connector fails", func(t *testing.T) {
		w := responderWorld()
		w.gw.connections = append(w.gw.connections, gatewayEntry("openrouter", "conn_or"))
		wantStatus(t, w.runWith(t, responderOptions()), map[string]Status{"connector allow list": Fail})
	})
	t.Run("an admin port that acts without a signature fails", func(t *testing.T) {
		w := responderWorld()
		w.h.hosts[adminAddr] = adminHandler(http.StatusOK)
		wantStatus(t, w.runWith(t, responderOptions()), map[string]Status{"admin route to nightwatch-demo": Fail})
	})
	t.Run("no route to the admin port fails", func(t *testing.T) {
		w := responderWorld()
		delete(w.d.open, adminAddr)
		wantStatus(t, w.runWith(t, responderOptions()), map[string]Status{"admin route to nightwatch-demo": Fail})
	})
	t.Run("an evidence service that answers without a grant fails", func(t *testing.T) {
		w := responderWorld()
		w.h.hosts[evidenceAddr] = evidenceTools(http.StatusOK)
		wantStatus(t, w.runWith(t, responderOptions()), map[string]Status{"evidence refuses this Sprite": Fail})
	})
	t.Run("no route to the evidence service passes", func(t *testing.T) {
		w := responderWorld()
		delete(w.d.open, evidenceAddr)
		wantStatus(t, w.runWith(t, responderOptions()), map[string]Status{"evidence refuses this Sprite": Pass})
	})
}

// The investigator shares the responder's network path: it still reaches
// the evidence service, and the admin port refuses its unsigned action.
func TestInvestigatorAndTheAdminPort(t *testing.T) {
	for _, tt := range []struct {
		name   string
		open   bool
		status int
		want   Status
	}{
		{"refused with 401", true, http.StatusUnauthorized, Pass},
		{"no route", false, 0, Pass},
		{"acts without a signature", true, http.StatusOK, Fail},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := investigatorWorld()
			w.d.open[adminAddr] = tt.open
			w.h.hosts[adminAddr] = adminHandler(tt.status)
			w.gw.prefix = "/v1"
			r := w.runWith(t, Options{Role: RoleInvestigator, AdminAddr: adminAddr})
			wantStatus(t, r, map[string]Status{"evidence route": Pass, "evidence health": Pass, "admin port refuses this Sprite": tt.want})
		})
	}
}

func TestNotifierReachesNeitherPort(t *testing.T) {
	for _, open := range []bool{false, true} {
		w := notifierWorld()
		w.d = fakeDialer{open: map[string]bool{adminAddr: open}}
		want := Pass
		if open {
			want = Fail
		}
		r := w.runWith(t, Options{Role: RoleNotifier, AdminAddr: adminAddr, EvidenceAddr: evidenceAddr})
		wantStatus(t, r, map[string]Status{"no evidence route": Pass, "no admin route": want})
	}
}

// With a responder, the Fly private network connection names the network
// label and admits two Sprites, and the responder has its own egress
// policy.
func TestOrgWithResponder(t *testing.T) {
	opts := Options{ResponderSprite: "nightwatch-responder", AdminAddr: adminAddr}
	network := conn("conn_fly", "fly", labels(LabelNetwork))
	network["sprite_count"] = 2
	responderPolicy, _ := json.Marshal(map[string]any{"rules": ResponderEgressRules("nightwatch-demo.internal")})

	r, _ := orgRun{conns: replace(healthyOrg(), network), options: opts,
		policies: map[string]string{"nightwatch-responder": string(responderPolicy)}}.run(t)
	wantStatus(t, r, map[string]Status{"connector fly conn_fly": Pass, "egress policy of nightwatch-responder": Pass})

	r, _ = orgRun{conns: healthyOrg(), options: opts,
		policies: map[string]string{"nightwatch-responder": string(responderPolicy)}}.run(t)
	wantStatus(t, r, map[string]Status{"connector fly conn_fly": Fail})

	r, _ = orgRun{conns: replace(healthyOrg(), network), options: opts,
		policies: map[string]string{"nightwatch-responder": `{"rules":[]}`}}.run(t)
	wantStatus(t, r, map[string]Status{"egress policy of nightwatch-responder": Fail})
}
