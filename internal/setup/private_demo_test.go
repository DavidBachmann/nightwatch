package setup

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

// An install from before the private demo app: fly gave the demo app a
// shared IPv4 and a dedicated IPv6 address on its first deploy, and the
// sync job calls the public URL. The next run renders the Flycast target
// and redeploys, which allocates no address. Setup's doctor then fails and
// prints the commands, and setup releases nothing: Fly has no method that
// could. After the operator runs the commands, the doctor passes.
func TestAnOlderInstallKeepsItsDemoAddressesUntilTheOperatorReleasesThem(t *testing.T) {
	h := deployed(t)
	h.fly.mu.Lock()
	h.fly.ips["nightwatch-demo"] = []doctor.IPAddress{{Address: "66.241.124.10", Type: "shared_v4"}, {Address: "2a09:8280:1::6:9f2", Type: "v6"}}
	h.fly.mu.Unlock()
	sync := readRendered(t, h, "demo-sync")
	sync["target_url"] = "https://nightwatch-demo.fly.dev"
	writeJSON(t, configPath(h.repo, "demo-sync"), sync)
	state, err := loadState(h.repo)
	if err != nil {
		t.Fatal(err)
	}
	for app := range state.Deployed {
		state.Deployed[app] = "before the private demo app"
	}
	if err := state.save(h.repo); err != nil {
		t.Fatal(err)
	}
	start := len(h.ev.all())

	out, err := h.run(context.Background(), Options{Yes: true}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "the doctor failed for org") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if got := readRendered(t, h, "demo-sync")["target_url"]; got != "http://nightwatch-demo.flycast" {
		t.Errorf("demo-sync target_url = %v", got)
	}
	if countPrefix(h.ev.all()[start:], "fly deploy --app nightwatch-demo ") != 1 {
		t.Errorf("setup did not redeploy the demo app once: %q", h.ev.all()[start:])
	}
	for _, want := range []string{
		"FAIL  demo app flycast address: nightwatch-demo has no Flycast address",
		"      next: allocate one with fly ips allocate-v6 --private -a nightwatch-demo\n",
		"FAIL  demo app public addresses: nightwatch-demo has the public IP addresses 66.241.124.10 (shared_v4), 2a09:8280:1::6:9f2 (v6)",
		"      next: check them with fly ips list -a nightwatch-demo, then release each one: " +
			"fly ips release 66.241.124.10 -a nightwatch-demo; fly ips release 2a09:8280:1::6:9f2 -a nightwatch-demo\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if h.detector.sent != 0 {
		t.Error("setup sent a test email after a failed doctor")
	}

	h.fly.mu.Lock()
	h.fly.ips["nightwatch-demo"] = []doctor.IPAddress{{Address: "fdaa:0:1a2b:0:1::9", Type: "private_v6"}}
	h.fly.mu.Unlock()
	out, err = h.run(context.Background(), Options{Yes: true}, Auto{})
	if err != nil || !strings.Contains(out, "every doctor role passed") {
		t.Errorf("err = %v\n%s", err, out)
	}
}

// Without the demo there is no demo app, so the doctor lists only the
// addresses of the evidence app.
func TestTheDoctorListsOnlyTheEvidenceAddressesWithoutTheDemo(t *testing.T) {
	h := newHarness(t)
	h.api.addConn("conn_resend", "resend", labels(LabelNotifier))
	h.api.addConn("conn_openrouter", "openrouter", labels(LabelInvestigator))
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test", Demo: new(false)}, Auto{})
	if err != nil || !strings.Contains(out, "every doctor role passed") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if slices.Contains(h.fly.args, "ips list nightwatch-demo") || strings.Contains(out, "demo app ") {
		t.Errorf("the doctor checked a demo app that does not exist:\n%s", out)
	}
	for _, want := range []string{
		"PASS  evidence app flycast address: the detector and the investigator reach nightwatch-evidence at http://nightwatch-evidence.flycast:8080",
		"PASS  evidence app public addresses: nightwatch-evidence has no public IP address",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
}
