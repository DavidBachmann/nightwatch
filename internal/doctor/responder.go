package doctor

import (
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/responder"
)

// unsignedAction is an envelope without a valid signature. An admin port
// must answer it with 401, which proves that the port checks signatures
// and that this Sprite cannot make it act.
const unsignedAction = `{"key_id":"doctor","payload":"e30","signature":"AAAA"}`

// responder checks the responder Sprite: it holds no connector beyond the
// Fly private network, each admin port in its config answers and refuses
// an unsigned action, the evidence service refuses it without a case
// grant, and it reaches no public host.
func (r *run) responder(cfg responder.Config) {
	self := nightwatchSprite{name: r.opts.ResponderSprite, label: LabelResponder, labels: []string{LabelResponder, LabelNetwork}}
	if self.name == "" {
		self.name = "this Sprite"
	}
	r.publicWakeKey(cfg.WakeSigning.KeyID, cfg.WakeSigning.PublicKey)
	proved := r.allowList(self, func(c gatewayConnection) bool { return c.is("fly") })
	for _, query := range []string{"openrouter", "anthropic", "resend", "slack_bot"} {
		r.notConnected(query, self, proved)
	}
	for _, a := range cfg.Apps {
		r.adminAnswers(a)
	}
	r.evidenceRefuses(r.opts.EvidenceAddr)
	r.noPublicEgress()
}

// adminAnswers checks that the responder reaches one admin port and that
// the port refuses an action without the detector's signature.
func (r *run) adminAnswers(a responder.App) {
	name := "admin route to " + a.App
	host, port, err := hostPort(a.AdminURL)
	if err != nil {
		r.fail(name, "admin_url: "+err.Error(), "set apps[].admin_url to http://<app>.internal:8081")
		return
	}
	addr := net.JoinHostPort(host, port)
	if err := r.dial(addr); err != nil {
		r.fail(name, fmt.Sprintf("cannot open TCP to %s: %v", addr, err),
			fmt.Sprintf("run nightwatch setup, which gives the Fly private network connection the label %s and the destination %s port %s",
				LabelNetwork, host, port))
		return
	}
	status, err := r.postUnsigned(strings.TrimSuffix(a.AdminURL, "/") + actionsig.PathState)
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("TCP to %s opens, but POST %s failed: %v", addr, actionsig.PathState, err),
			"check the app's admin section and that it listens on "+port)
	case status != http.StatusUnauthorized:
		r.fail(name, fmt.Sprintf("the admin port answered an unsigned action with HTTP %d, want 401", status),
			"the admin port must refuse every action that the detector did not sign; check the app's admin section")
	default:
		r.pass(name, fmt.Sprintf("TCP to %s opens, and the admin port refuses an unsigned action with 401", addr))
	}
}

// adminRefuses checks that this Sprite cannot make the admin port act. The
// investigator shares the responder's network path, so the port may
// answer; it must refuse an action without the detector's signature.
func (r *run) adminRefuses(addr string) {
	const name = "admin port refuses this Sprite"
	if err := r.dial(addr); err != nil {
		r.pass(name, fmt.Sprintf("TCP to %s fails: %v", addr, err))
		return
	}
	status, err := r.postUnsigned("http://" + addr + actionsig.PathRevoke)
	switch {
	case err != nil:
		r.warn(name, fmt.Sprintf("TCP to %s opens, but the request failed: %v", addr, err),
			"run the doctor again; the admin port must answer an unsigned action with 401")
	case status != http.StatusUnauthorized:
		r.fail(name, fmt.Sprintf("the admin port at %s answered an unsigned revoke with HTTP %d, want 401", addr, status),
			"the admin port must refuse every action that the detector did not sign; check the app's admin section")
	default:
		r.pass(name, fmt.Sprintf("this Sprite reaches %s over the shared private network path, and the admin port refuses an unsigned revoke with 401", addr))
	}
}

// noAdminRoute checks that this Sprite does not reach the admin port at
// all.
func (r *run) noAdminRoute(addr string, self nightwatchSprite) {
	const name = "no admin route"
	if err := r.dial(addr); err != nil {
		r.pass(name, fmt.Sprintf("TCP to %s fails: %v", addr, err))
		return
	}
	r.fail(name, fmt.Sprintf("this Sprite opens TCP to %s", addr),
		removeAccess("the Fly private network connection's", []nightwatchSprite{self}))
}

// evidenceRefuses checks that the evidence service gives the responder
// nothing: no route, or a refusal of a tool call without a case grant.
func (r *run) evidenceRefuses(addr string) {
	const name = "evidence refuses this Sprite"
	if err := r.dial(addr); err != nil {
		r.pass(name, fmt.Sprintf("TCP to %s fails: %v", addr, err))
		return
	}
	rep, err := r.send(evidenceTimeout, http.MethodPost, "http://"+addr+"/v1/tools/identity_history", []byte(`{}`), maxBody,
		withHeaders(map[string]string{"Content-Type": "application/json"}))
	switch {
	case err != nil:
		r.warn(name, fmt.Sprintf("TCP to %s opens, but the tool call failed: %v", addr, err),
			"run the doctor again; the evidence service must refuse a call without a case grant")
	case rep.status == http.StatusUnauthorized || rep.status == http.StatusForbidden:
		r.pass(name, fmt.Sprintf("this Sprite reaches %s over the shared private network path, and the evidence service refuses a call without a case grant with HTTP %d",
			addr, rep.status))
	default:
		r.fail(name, fmt.Sprintf("the evidence service answered a tool call without a case grant with HTTP %d", rep.status),
			"the evidence service must refuse every tool call without a valid case grant; check its version")
	}
}

func (r *run) postUnsigned(u string) (int, error) {
	rep, err := r.send(healthTimeout, http.MethodPost, u, []byte(unsignedAction), maxBody,
		withHeaders(map[string]string{"Content-Type": "application/json"}))
	if err != nil {
		return 0, err
	}
	return rep.status, nil
}
