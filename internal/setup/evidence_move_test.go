package setup

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

const (
	oldEvidence = "nightwatch-evidence.internal"
	newEvidence = "nightwatch-evidence.flycast"
	evidenceApp = "nightwatch-evidence"
	bothRules   = `[{"action":"allow","domain":"sprite.internal"},{"action":"allow","domain":"nightwatch-evidence.flycast"},` +
		`{"action":"allow","domain":"nightwatch-evidence.internal"},{"action":"deny","domain":"*"}]`
)

func dests(hosts ...string) string {
	var out []map[string]any
	for _, h := range hosts {
		port := servicePort
		if strings.HasPrefix(h, "nightwatch-demo.") {
			port = adminPort
		}
		out = append(out, map[string]any{"host": h, "ports": []int{port}})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// oldInstall is an installation from before the Flycast address of the
// evidence app: every config, the connection and the investigator's egress
// policy name the .internal host, and the app has no IP address.
func oldInstall(t *testing.T, opts Options) *harness {
	t.Helper()
	h := withConnectors(newHarness(t))
	if out, err := h.run(context.Background(), opts, Auto{}); err != nil {
		t.Fatalf("first run: %v\n%s", err, out)
	}
	for _, role := range []string{"detector", "demo-app", "demo-sync", "investigator"} {
		b, err := os.ReadFile(configPath(h.repo, role))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, configPath(h.repo, role), []byte(strings.ReplaceAll(string(b), newEvidence, oldEvidence)))
	}
	saved, err := readConnection(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	saved.Host = oldEvidence
	writeFile(t, connectionIDPath(h.repo), []byte(saved.text()))
	h.api.dests[saved.ID] = strings.ReplaceAll(h.api.dests[saved.ID], newEvidence, oldEvidence)
	rules := doctor.EgressRules(oldEvidence)
	h.api.policies["nightwatch-investigator"] = nil
	for _, r := range rules {
		h.api.policies["nightwatch-investigator"] = append(h.api.policies["nightwatch-investigator"], map[string]any(r))
	}
	delete(h.fly.ips, evidenceApp)
	state, err := loadState(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	state.Egress["nightwatch-investigator"] = [][]doctor.EgressRule{rules}
	for app := range state.Deployed {
		state.Deployed[app] = "old"
	}
	for sp := range state.Installed {
		state.Installed[sp] = "old"
	}
	if err := state.save(h.repo); err != nil {
		t.Fatal(err)
	}
	h.checkRoute(t)
	return h
}

// installedHost is the evidence host in the config that the investigator
// runs. The harness pushes the rendered file, so the last push decides.
func (h *harness) installedHost(t *testing.T) string {
	t.Helper()
	state, err := loadState(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	if state.Installed["nightwatch-investigator"] == "old" {
		return oldEvidence
	}
	return newEvidence
}

// checkRoute checks that the connection and the egress policy allow the
// host that the investigator's installed config names.
func (h *harness) checkRoute(t *testing.T) {
	t.Helper()
	host := h.installedHost(t)
	if d := h.api.dests["conn_fly_1"]; !strings.Contains(d, `"`+host+`"`) {
		t.Errorf("the investigator uses %s, but the connection leads to %s", host, d)
	}
	b, _ := json.Marshal(h.api.policies["nightwatch-investigator"])
	if !strings.Contains(string(b), `"`+host+`"`) {
		t.Errorf("the investigator uses %s, but its egress policy is %s", host, b)
	}
}

// checkMoved checks the end state: every part names the Flycast host and
// nothing allows the old one.
func (h *harness) checkMoved(t *testing.T, want savedConnection) {
	t.Helper()
	h.checkRoute(t)
	if saved, _ := readConnection(h.repo); saved != want {
		t.Errorf("saved connection = %+v, want %+v", saved, want)
	}
	hosts := []string{newEvidence}
	if want.Admin != "" {
		hosts = append(hosts, want.Admin)
	}
	if d := h.api.dests["conn_fly_1"]; d != dests(hosts...) {
		t.Errorf("destinations = %s", d)
	}
	b, _ := json.Marshal(h.api.policies["nightwatch-investigator"])
	if string(b) != investigatorRules {
		t.Errorf("egress policy = %s", b)
	}
	if ips := h.fly.ips[evidenceApp]; len(ips) != 1 || ips[0].Type != "private_v6" {
		t.Errorf("evidence addresses = %v, want one Flycast address", ips)
	}
	// Without the demo, demo-sync.json has no evidence section.
	for role, names := range map[string]bool{"detector": true, "demo-app": true, "demo-sync": false, "investigator": true} {
		b, _ := os.ReadFile(configPath(h.repo, role))
		if strings.Contains(string(b), oldEvidence) || names && !strings.Contains(string(b), newEvidence) {
			t.Errorf("%s.json does not name the Flycast host", role)
		}
	}
	before := len(h.fly.mutations())
	out, err := h.run(context.Background(), yes, Auto{})
	if err != nil || !strings.Contains(out, "Nothing to change.") || strings.Contains(out, "old evidence route") {
		t.Errorf("the next run: err = %v\n%s", err, out)
	}
	if got := h.fly.mutations()[before:]; len(got) != 0 {
		t.Errorf("the next run changed %q", got)
	}
}

func TestUpgradeMovesTheConnectionToFlycast(t *testing.T) {
	const demoHost = "nightwatch-demo.internal"
	for _, tt := range []struct {
		name          string
		before, after Options
		first         []string
		want          savedConnection
	}{
		{"without the demo", yesWith(func(o *Options) {}), yes,
			[]string{"api set fly destinations conn_fly_1 " + dests(newEvidence, oldEvidence)},
			savedConnection{ID: "conn_fly_1", Host: newEvidence}},
		{"with containment", yesWith(func(o *Options) { o.Demo, o.Containment = on(), on() }), yes,
			[]string{"api set fly destinations conn_fly_1 " + dests(newEvidence, demoHost, oldEvidence)},
			savedConnection{ID: "conn_fly_1", Host: newEvidence, Admin: demoHost}},
		{"while containment turns on", yesWith(func(o *Options) { o.Demo = on() }), yesWith(func(o *Options) { o.Containment = on() }),
			[]string{"api set fly destinations conn_fly_1 " + dests(newEvidence, demoHost, oldEvidence), "api patch connection conn_fly_1 " + networkPolicy},
			savedConnection{ID: "conn_fly_1", Host: newEvidence, Admin: demoHost}},
		{"while containment turns off", yesWith(func(o *Options) { o.Demo, o.Containment = on(), on() }), yesWith(func(o *Options) { o.Containment = off() }),
			[]string{`api patch connection conn_fly_1 {"access_policy":{"sprite_labels":["nightwatch-investigator"]}}`,
				"api set fly destinations conn_fly_1 " + dests(newEvidence, oldEvidence)},
			savedConnection{ID: "conn_fly_1", Host: newEvidence}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := oldInstall(t, tt.before)
			start := len(h.ev.all())
			out, err := h.run(context.Background(), tt.after, Auto{})
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			for _, want := range []string{
				"change  Fly private network connection: ",
				"The evidence host changes from " + oldEvidence + " to " + newEvidence,
				"create  flycast address of nightwatch-evidence",
				"change  old evidence route: remove " + oldEvidence,
				"every doctor role passed",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q", want)
				}
			}
			last := []string{newEvidence}
			if tt.want.Admin != "" {
				last = append(last, tt.want.Admin)
			}
			order := append([]string{"api set egress policy nightwatch-investigator " + bothRules}, tt.first...)
			assertOrder(t, h.ev.all()[start:], append(order,
				"fly ips allocate-v6 nightwatch-evidence",
				"fly deploy --app nightwatch-evidence ",
				"sprites service nightwatch-investigator ",
				"api set fly destinations conn_fly_1 "+dests(last...),
				"api set egress policy nightwatch-investigator "+investigatorRules,
				"fly deploy --app nightwatch-detector ",
				"doctor investigator in nightwatch-investigator",
			))
			h.checkMoved(t, tt.want)
		})
	}
}

// Wherever the upgrade fails, the investigator's installed config names a
// host that its connection allows, and the next run finishes the upgrade.
func TestUpgradeFailuresKeepTheRouteAndTheNextRunFinishes(t *testing.T) {
	fly := func(change string) func(h *harness) {
		return func(h *harness) { h.fly.failing = func(c string) bool { return c == change } }
	}
	const warning = "Until setup finishes, pages still go out, but investigations can fail, so run nightwatch setup again."
	// These failures come before setup touches the evidence Machine.
	early := []string{"first destinations", "flycast address"}
	for name, fail := range map[string]func(h *harness){
		"first destinations": func(h *harness) { h.api.failDests = dests(newEvidence, oldEvidence) },
		"flycast address":    fly("allocate " + evidenceApp),
		"evidence deploy":    fly("deploy " + evidenceApp),
		"investigator":       fly("push nightwatch-investigator"),
		"notifier":           fly("push nightwatch-notifier"),
		"last destinations":  func(h *harness) { h.api.failDests = dests(newEvidence) },
		"last egress policy": func(h *harness) {
			// The API stores other rules than setup sent, once.
			n := 0
			h.api.storePolicy = func(rules []any) []any {
				if n++; n == 2 {
					return append(rules[:1:1], append([]any{map[string]any{"domain": oldEvidence, "action": "allow"}}, rules[1:]...)...)
				}
				return rules
			}
		},
		"detector deploy": fly("deploy nightwatch-detector"),
	} {
		t.Run(name, func(t *testing.T) {
			h := oldInstall(t, yesWith(func(o *Options) {}))
			fail(h)
			// The second run fails too: the warning must not depend on where
			// that run starts.
			for range 2 {
				out, err := h.run(context.Background(), yes, Auto{})
				if name == "last egress policy" && err == nil {
					break // its fault happens once
				}
				if err == nil {
					t.Fatalf("the run passed\n%s", out)
				}
				if got, want := strings.Contains(out, warning), !slices.Contains(early, name); got != want {
					t.Errorf("warning = %v, want %v\n%s", got, want, out)
				}
				h.checkRoute(t)
			}
			h.fly.failing, h.api.failDests, h.api.storePolicy = nil, "", nil
			if out, err := h.run(context.Background(), yes, Auto{}); err != nil || strings.Contains(out, warning) {
				t.Fatalf("the next run: %v\n%s", err, out)
			}
			if state, _ := loadState(h.repo); state.DetectorBehind {
				t.Error("the state still says that the detector is behind")
			}
			h.checkMoved(t, savedConnection{ID: "conn_fly_1", Host: newEvidence})
		})
	}
}

// The operator deleted the connection of an old installation. The new one
// leads to the Flycast host alone, and the egress policy ends the same.
func TestUpgradeAfterTheConnectionIsGone(t *testing.T) {
	h := oldInstall(t, yesWith(func(o *Options) {}))
	h.api.conns = slices.DeleteFunc(h.api.conns, func(c map[string]any) bool { return c["id"] == "conn_fly_1" })
	h.api.nextID = 0
	delete(h.api.dests, "conn_fly_1")
	if out, err := h.run(context.Background(), yes, Auto{}); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	h.checkMoved(t, savedConnection{ID: "conn_fly_1", Host: newEvidence})
}

// Only the host may differ. Setup refuses the move when anything else about
// the connection is not its own, and changes nothing.
func TestUpgradeRefusals(t *testing.T) {
	for name, tt := range map[string]struct {
		edit func(h *harness)
		says string
	}{
		"another access policy": {func(h *harness) { h.setPolicy("conn_fly_1", labels("nightwatch-investigator", "other")) }, "now has the access policy"},
		"allow all":             {func(h *harness) { h.setPolicy("conn_fly_1", map[string]any{"allow_all": true}) }, "now has the access policy"},
		"another connection ID": {func(h *harness) {
			writeFile(t, connectionIDPath(h.repo), []byte("conn_other\n"+oldEvidence+"\n"))
		}, "setup did not create"},
		"another prefix": {func(h *harness) {
			writeFile(t, connectionIDPath(h.repo), []byte("conn_fly_1\nacme-evidence.internal\n"))
		}, "leads to"},
		"foreign egress rules": {func(h *harness) {
			h.api.policies["nightwatch-investigator"] = []any{map[string]any{"domain": "example.org", "action": "allow"}}
		}, "already has an egress policy that setup did not write"},
		"public address": {func(h *harness) {
			h.fly.ips[evidenceApp] = []doctor.IPAddress{{Address: "66.241.124.10", Type: "shared_v4"}}
		}, "fly ips release 66.241.124.10 -a nightwatch-evidence"},
	} {
		t.Run(name, func(t *testing.T) {
			h := oldInstall(t, yesWith(func(o *Options) {}))
			tt.edit(h)
			before := len(h.fly.mutations())
			out, err := h.run(context.Background(), yes, Auto{})
			if err == nil || !strings.Contains(out, tt.says) {
				t.Errorf("err = %v, want a stop that says %q\n%s", err, tt.says, out)
			}
			if got := h.fly.mutations()[before:]; len(got) != 0 {
				t.Errorf("setup changed %q", got)
			}
		})
	}
}

// An address that appears after the plan stops the deploy too, on a first
// run and on an upgrade.
func TestPublicAddressBeforeTheEvidenceDeployStops(t *testing.T) {
	for name, h := range map[string]*harness{
		"first run": withConnectors(newHarness(t)),
		"upgrade":   oldInstall(t, yesWith(func(o *Options) {})),
	} {
		t.Run(name, func(t *testing.T) {
			h.fly.onBuild = func() {
				h.fly.mu.Lock()
				defer h.fly.mu.Unlock()
				h.fly.ips[evidenceApp] = append(h.fly.ips[evidenceApp], doctor.IPAddress{Address: "66.241.124.10", Type: "shared_v4"})
			}
			start := len(h.ev.all())
			out, err := h.run(context.Background(), yes, Auto{})
			if err == nil || !strings.Contains(err.Error(), "fly ips release 66.241.124.10 -a nightwatch-evidence") {
				t.Errorf("err = %v\n%s", err, out)
			}
			if countPrefix(h.ev.all()[start:], "fly deploy --app nightwatch-evidence ") != 0 {
				t.Error("setup deployed the evidence app with a public address")
			}
		})
	}
}

func (h *harness) setPolicy(id string, policy map[string]any) {
	for _, c := range h.api.conns {
		if c["id"] == id {
			c["access_policy"] = policy
		}
	}
}

// The evidence Machine stops when it is idle and starts on a request, and
// its service carries plain HTTP on the port that every caller uses.
func TestEvidenceFlyConfigSleeps(t *testing.T) {
	b, err := os.ReadFile("../../deploy/fly/evidence.toml")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for l := range strings.Lines(string(b)) {
		lines = append(lines, strings.TrimSpace(l))
	}
	for _, want := range []string{"[[services]]", "internal_port = 8080", `auto_stop_machines = "stop"`, "auto_start_machines = true",
		"min_machines_running = 0", `type = "requests"`, "port = 8080", `handlers = ["http"]`, "force_https = false", "idle_timeout = 120",
		"[checks.healthz]", "[mounts]"} {
		if !slices.Contains(lines, want) {
			t.Errorf("evidence.toml lacks the line %q", want)
		}
	}
}
