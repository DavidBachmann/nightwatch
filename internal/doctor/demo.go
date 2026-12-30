package doctor

import (
	"cmp"
	"fmt"
	"strings"
)

// flycastType is the type that fly ips list prints for a Flycast address.
const flycastType = "private_v6"

// demoAddresses checks the IP addresses of the demo app. The traffic
// generators reach it through its Flycast address on the private network.
// A public address lets anyone send it requests that Nightwatch treats as
// evidence: enough failed sign-ins from outside open a real case and page
// the operator. The check only reads, and the next steps leave each
// release to the operator.
func (r *run) demoAddresses() {
	app := r.opts.DemoApp
	if app == "" {
		return
	}
	if r.deps.IPs == nil {
		r.fail("demo app addresses", "this doctor cannot run fly to list the IP addresses of "+app,
			"run nightwatch doctor -role org on your computer, where fly is logged in")
		return
	}
	ips, err := r.deps.IPs.IPs(r.ctx, app)
	if err != nil {
		r.fail("demo app addresses", fmt.Sprintf("cannot list the IP addresses of %s: %v", app, err),
			fmt.Sprintf("check that fly ips list -a %s works, then run the doctor again", app))
		return
	}
	var flycast string
	var public, release []string
	for _, ip := range ips {
		// Every other type counts as public, also an egress or an unknown
		// type, so a new kind of address fails the check instead of passing.
		if ip.Type == flycastType {
			flycast = cmp.Or(flycast, ip.Address)
			continue
		}
		public = append(public, fmt.Sprintf("%s (%s)", ip.Address, cmp.Or(ip.Type, "unknown type")))
		release = append(release, fmt.Sprintf("fly ips release %s -a %s", ip.Address, app))
	}
	if flycast == "" {
		r.fail("demo app flycast address", fmt.Sprintf("%s has no Flycast address, so the traffic generators cannot reach http://%s.flycast", app, app),
			fmt.Sprintf("allocate one with fly ips allocate-v6 --private -a %s", app))
	} else {
		r.pass("demo app flycast address", fmt.Sprintf("the traffic generators reach %s at http://%s.flycast (%s)", app, app, flycast))
	}
	if len(public) > 0 {
		r.fail("demo app public addresses",
			fmt.Sprintf("%s has the public IP addresses %s, so anyone on the internet can send it requests that Nightwatch treats as evidence",
				app, strings.Join(public, ", ")),
			fmt.Sprintf("check them with fly ips list -a %s, then release each one: %s", app, strings.Join(release, "; ")))
	} else {
		r.pass("demo app public addresses", app+" has no public IP address")
	}
}
