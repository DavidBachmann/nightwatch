package doctor

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

// fakeIPs answers fly ips list for every app with the same addresses.
type fakeIPs struct {
	ips  []IPAddress
	err  error
	apps []string
}

func (f *fakeIPs) IPs(_ context.Context, app string) ([]IPAddress, error) {
	f.apps = append(f.apps, app)
	return f.ips, f.err
}

var (
	flycastIP  = IPAddress{Address: "fdaa:0:1a2b:0:1::7", Type: "private_v6"}
	sharedV4IP = IPAddress{Address: "66.241.124.10", Type: "shared_v4"}
	publicV6IP = IPAddress{Address: "2a09:8280:1::6:9f2", Type: "v6"}
)

func demoRun(t *testing.T, ips IPLister) Report {
	t.Helper()
	r, _ := orgRun{conns: healthyOrg(), options: Options{DemoApp: "nightwatch-demo"}, ips: ips}.run(t)
	return r
}

func TestOrgDemoAppWithOnlyAFlycastAddressPasses(t *testing.T) {
	ips := &fakeIPs{ips: []IPAddress{flycastIP}}
	r := demoRun(t, ips)
	wantStatus(t, r, map[string]Status{"demo app flycast address": Pass, "demo app public addresses": Pass, "demo app addresses": ""})
	if r.Failed() {
		t.Errorf("report failed: %+v", r.Checks)
	}
	if c := byName(t, r)["demo app flycast address"]; !strings.Contains(c.Detail, "http://nightwatch-demo.flycast (fdaa:0:1a2b:0:1::7)") {
		t.Errorf("flycast check = %+v", c)
	}
	if !slices.Equal(ips.apps, []string{"nightwatch-demo"}) {
		t.Errorf("listed the addresses of %q, want nightwatch-demo once", ips.apps)
	}
}

// The live demo app got a shared IPv4 and a dedicated IPv6 address on its
// first deploy. The doctor names both and prints the commands that release
// them, and it releases nothing itself.
func TestOrgDemoAppWithPublicAddressesFails(t *testing.T) {
	r := demoRun(t, &fakeIPs{ips: []IPAddress{sharedV4IP, flycastIP, publicV6IP}})
	wantStatus(t, r, map[string]Status{"demo app flycast address": Pass, "demo app public addresses": Fail})
	c := byName(t, r)["demo app public addresses"]
	for _, want := range []string{"66.241.124.10 (shared_v4), 2a09:8280:1::6:9f2 (v6)", "anyone on the internet"} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("detail %q lacks %q", c.Detail, want)
		}
	}
	want := "check them with fly ips list -a nightwatch-demo, then release each one: " +
		"fly ips release 66.241.124.10 -a nightwatch-demo; fly ips release 2a09:8280:1::6:9f2 -a nightwatch-demo"
	if c.NextStep != want {
		t.Errorf("next step = %q\nwant %q", c.NextStep, want)
	}
}

func TestOrgDemoAppWithoutAFlycastAddressFails(t *testing.T) {
	for name, ips := range map[string][]IPAddress{
		"public addresses only": {sharedV4IP, publicV6IP},
		"no address":            nil,
	} {
		t.Run(name, func(t *testing.T) {
			r := demoRun(t, &fakeIPs{ips: ips})
			c := byName(t, r)["demo app flycast address"]
			if c.Status != Fail || c.NextStep != "allocate one with fly ips allocate-v6 --private -a nightwatch-demo" {
				t.Errorf("flycast check = %+v", c)
			}
			public := Pass
			if len(ips) > 0 {
				public = Fail
			}
			wantStatus(t, r, map[string]Status{"demo app public addresses": public})
		})
	}
}

// Only a Flycast address counts as private. An egress address or a type
// that the doctor does not know fails the check.
func TestOrgDemoAppCountsEveryOtherTypeAsPublic(t *testing.T) {
	for _, ip := range []IPAddress{
		{Address: "203.0.113.9", Type: "egress_v4"},
		{Address: "203.0.113.10", Type: "anycast_v4"},
		{Address: "203.0.113.11", Type: ""},
	} {
		r := demoRun(t, &fakeIPs{ips: []IPAddress{flycastIP, ip}})
		if c := byName(t, r)["demo app public addresses"]; c.Status != Fail || !strings.Contains(c.NextStep, "fly ips release "+ip.Address+" -a nightwatch-demo") {
			t.Errorf("%+v: public check = %+v", ip, c)
		}
	}
}

func TestOrgDemoAppListErrors(t *testing.T) {
	t.Run("fly fails", func(t *testing.T) {
		r := demoRun(t, &fakeIPs{err: errors.New("fly ips list: exit status 1: Error: app not found")})
		wantStatus(t, r, map[string]Status{"demo app addresses": Fail, "demo app flycast address": "", "demo app public addresses": ""})
		if c := byName(t, r)["demo app addresses"]; !strings.Contains(c.Detail, "app not found") || !strings.Contains(c.NextStep, "fly ips list -a nightwatch-demo") {
			t.Errorf("addresses check = %+v", c)
		}
	})
	t.Run("no fly runner", func(t *testing.T) {
		wantStatus(t, demoRun(t, nil), map[string]Status{"demo app addresses": Fail})
	})
}

func TestOrgWithoutTheDemoListsNoAddresses(t *testing.T) {
	ips := &fakeIPs{ips: []IPAddress{sharedV4IP}}
	r, _ := orgRun{conns: healthyOrg(), ips: ips}.run(t)
	wantStatus(t, r, map[string]Status{"demo app addresses": "", "demo app flycast address": "", "demo app public addresses": ""})
	if r.Failed() || len(ips.apps) != 0 {
		t.Errorf("failed = %v, listed %q", r.Failed(), ips.apps)
	}
}

// The address check needs neither the Sprites token nor the notifier
// config, so it still runs when those fail.
func TestOrgDemoAppCheckRunsWithoutTheSpritesToken(t *testing.T) {
	r, _ := orgRun{conns: healthyOrg(), vars: map[string]string{}, options: Options{DemoApp: "nightwatch-demo"},
		ips: &fakeIPs{ips: []IPAddress{sharedV4IP}}}.run(t)
	wantStatus(t, r, map[string]Status{"sprites token": Fail, "demo app public addresses": Fail})

	opts := Options{Role: RoleOrg, ConfigPath: "/nonexistent/notifier.json", DemoApp: "nightwatch-demo"}
	deps := testDeps(nil, &fakeHTTP{}, fakeDialer{}, nil)
	deps.IPs = &fakeIPs{ips: []IPAddress{flycastIP}}
	wantStatus(t, Run(context.Background(), opts, deps), map[string]Status{"config": Fail, "demo app public addresses": Pass})
}

// The evidence app gets the same two checks, with or without the demo.
func TestOrgEvidenceAppAddresses(t *testing.T) {
	for name, tt := range map[string]struct {
		ips             []IPAddress
		flycast, public Status
	}{
		"flycast only":      {[]IPAddress{flycastIP}, Pass, Pass},
		"no address":        {nil, Fail, Pass},
		"a public address":  {[]IPAddress{flycastIP, sharedV4IP}, Pass, Fail},
		"an egress address": {[]IPAddress{flycastIP, {Address: "203.0.113.9", Type: "egress_v4"}}, Pass, Fail},
	} {
		t.Run(name, func(t *testing.T) {
			ips := &fakeIPs{ips: tt.ips}
			r, _ := orgRun{conns: healthyOrg(), options: Options{EvidenceApp: "acme-evidence"}, ips: ips}.run(t)
			wantStatus(t, r, map[string]Status{"evidence app flycast address": tt.flycast, "evidence app public addresses": tt.public,
				"demo app flycast address": "", "demo app public addresses": ""})
			if !slices.Equal(ips.apps, []string{"acme-evidence"}) {
				t.Errorf("listed the addresses of %q", ips.apps)
			}
			checks := byName(t, r)
			if c := checks["evidence app flycast address"]; tt.flycast == Fail &&
				(c.NextStep != "allocate one with fly ips allocate-v6 --private -a acme-evidence" || !strings.Contains(c.Detail, "http://acme-evidence.flycast:8080")) {
				t.Errorf("flycast check = %+v", c)
			}
			if c := checks["evidence app public addresses"]; tt.public == Fail && !strings.Contains(c.NextStep, " -a acme-evidence") {
				t.Errorf("public check = %+v", c)
			}
		})
	}
}
