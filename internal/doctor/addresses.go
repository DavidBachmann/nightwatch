package doctor

import (
	"cmp"
	"fmt"
	"strings"
)

// flycastType is the type that fly ips list prints for a Flycast address.
const flycastType = "private_v6"

// SplitAddresses returns the Flycast address of an app, or "", and its
// public addresses. Every other type counts as public, also an egress or an
// unknown type, so a new kind of address fails the check instead of
// passing.
func SplitAddresses(ips []IPAddress) (flycast string, public []IPAddress) {
	for _, ip := range ips {
		if ip.Type == flycastType {
			flycast = cmp.Or(flycast, ip.Address)
			continue
		}
		public = append(public, ip)
	}
	return flycast, public
}

// DescribeAddresses names each address with its type, and gives the command
// that releases it from app.
func DescribeAddresses(app string, ips []IPAddress) (names, release string) {
	var n, r []string
	for _, ip := range ips {
		n = append(n, fmt.Sprintf("%s (%s)", ip.Address, cmp.Or(ip.Type, "unknown type")))
		r = append(r, fmt.Sprintf("fly ips release %s -a %s", ip.Address, app))
	}
	return strings.Join(n, ", "), strings.Join(r, "; ")
}

// privateApp is a Fly app that callers reach only through its Flycast
// address.
type privateApp struct {
	// label starts the names of the checks.
	label, app string
	callers    string
	url        string
	// risk completes "anyone on the internet can".
	risk string
}

// evidenceAddresses checks the IP addresses of the evidence app. Its Fly
// service listens on every address of the app, so a public address would
// open the evidence service to the internet.
func (r *run) evidenceAddresses() {
	if app := r.opts.EvidenceApp; app != "" {
		r.appAddresses(privateApp{label: "evidence app", app: app, callers: "the detector and the investigator",
			url: "http://" + app + ".flycast:8080", risk: "send requests to the evidence service"})
	}
}

// demoAddresses checks the IP addresses of the demo app. The traffic
// generators reach it through its Flycast address on the private network.
// A public address lets anyone send it requests that Nightwatch treats as
// evidence: enough failed sign-ins from outside open a real case and page
// the operator.
func (r *run) demoAddresses() {
	if app := r.opts.DemoApp; app != "" {
		r.appAddresses(privateApp{label: "demo app", app: app, callers: "the traffic generators",
			url: "http://" + app + ".flycast", risk: "send it requests that Nightwatch treats as evidence"})
	}
}

// appAddresses only reads, and the next steps leave each release to the
// operator.
func (r *run) appAddresses(a privateApp) {
	if r.deps.IPs == nil {
		r.fail(a.label+" addresses", "this doctor cannot run fly to list the IP addresses of "+a.app,
			"run nightwatch doctor -role org on your computer, where fly is logged in")
		return
	}
	ips, err := r.deps.IPs.IPs(r.ctx, a.app)
	if err != nil {
		r.fail(a.label+" addresses", fmt.Sprintf("cannot list the IP addresses of %s: %v", a.app, err),
			fmt.Sprintf("check that fly ips list -a %s works, then run the doctor again", a.app))
		return
	}
	flycast, public := SplitAddresses(ips)
	if flycast == "" {
		r.fail(a.label+" flycast address", fmt.Sprintf("%s has no Flycast address, so %s cannot reach %s", a.app, a.callers, a.url),
			fmt.Sprintf("allocate one with fly ips allocate-v6 --private -a %s", a.app))
	} else {
		r.pass(a.label+" flycast address", fmt.Sprintf("%s reach %s at %s (%s)", a.callers, a.app, a.url, flycast))
	}
	if len(public) > 0 {
		names, release := DescribeAddresses(a.app, public)
		r.fail(a.label+" public addresses",
			fmt.Sprintf("%s has the public IP addresses %s, so anyone on the internet can %s", a.app, names, a.risk),
			fmt.Sprintf("check them with fly ips list -a %s, then release each one: %s", a.app, release))
	} else {
		r.pass(a.label+" public addresses", a.app+" has no public IP address")
	}
}
