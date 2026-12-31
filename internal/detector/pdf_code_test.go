package detector

import (
	"strings"
	"testing"
)

// ticked writes the segments of a text with code between ticks.
func ticked(f codeFinder, text string) string {
	var b strings.Builder
	for _, s := range f.split(text) {
		if s.Code {
			b.WriteString("‹" + s.Text + "›")
		} else {
			b.WriteString(s.Text)
		}
	}
	return b.String()
}

func TestCodeFinder(t *testing.T) {
	f := newCodeFinder([]string{"fictionalco-api", "analytics", "", "NW-42", "int_7f3a", "GET /v1/customers/export", "GET /v1/customers", "acct.7", "x"})
	for _, tt := range []struct{ in, want string }{
		{"Session sess-0000000000000010 used an operation that no earlier session of its account used.",
			"Session ‹sess-0000000000000010› used an operation that no earlier session of its account used."},
		{"Reset the password of account acct-0016.", "Reset the password of account ‹acct-0016›."},
		{"by cred_vendor, twice", "by ‹cred_vendor›, twice"},
		{"C1 (int_7f3a) called", "C1 (‹int_7f3a›) called"},
		{"Xint_7f3a and int_7f3ab", "Xint_7f3a and ‹int_7f3ab›"},
		{"It used GET /v1/customers/export.", "It used ‹GET /v1/customers/export›."},
		{"It used GET /v1/customers, and more", "It used ‹GET /v1/customers›, and more"},
		{"GET /v1/items/:id: 3 requests", "‹GET /v1/items/:id›: 3 requests"},
		{"POST /auth/login?", "‹POST /auth/login›?"},
		{"GET /v1/items/{id} on fictionalco-api in production.", "‹GET /v1/items/{id}› on ‹fictionalco-api› in production."},
		{"fictionalco-api-2 is another app", "fictionalco-api-2 is another app"},
		{"The analytics app and x", "The analytics app and x"},
		{"Watch W-1 (Guest export) opened NW-42 on 27 Dec 2026, 03:41:00 UTC with 2,844 requests.",
			"Watch ‹W-1› (Guest export) opened NW-42 on 27 Dec 2026, 03:41:00 UTC with 2,844 requests."},
		{"acct.7. Then acct.71", "‹acct.7›. Then acct.71"},
		{"Failed: session_source_mismatch, followed[0].session_ref, summary",
			"Failed: ‹session_source_mismatch›, ‹followed[0].session_ref›, summary"},
		{"accepted at 01:22 UTC (HTTP 200).", "accepted at 01:22 UTC (‹HTTP 200›)."},
		{"Send a test page with nightwatch watch test W-1, then enable the watch again with nightwatch watch enable W-1.",
			"Send a test page with ‹nightwatch watch test W-1›, then enable the watch again with ‹nightwatch watch enable W-1›."},
		{"Nightwatch cannot tell who started it. The nightwatch report is late.", "Nightwatch cannot tell who started it. The nightwatch report is late."},
		{"The job `sync all` ran, and `NW` too.", "The job ‹sync all› ran, and ‹NW› too."},
		{"One ` alone, and ` ` empty", "One ` alone, and ` ` empty"},
		{"Get /v1 or get /v1, a pre-paid, well-known e.g. this", "Get /v1 or get /v1, a pre-paid, well-known e.g. this"},
		{"`GET /a` and GET /b", "‹GET /a› and ‹GET /b›"},
		{"GET /x\"><script>alert(1)</script> `</td>`", "‹GET /x›\"><script>alert(1)</script> ‹</td>›"},
		{"", ""},
		{"Þjónusta sess-1é", "Þjónusta sess-1é"},
	} {
		got := ticked(f, tt.in)
		if got != tt.want {
			t.Errorf("split(%q)\n = %q\nwant %q", tt.in, got, tt.want)
		}
	}
}

// Whatever a text holds, the parts give it back, less the backquotes of
// quoted code.
func TestCodeFinderKeepsEveryCharacter(t *testing.T) {
	f := newCodeFinder([]string{"a-1", "a-1-b", "GET /a"})
	for _, text := range []string{"a-1 a-1-b GET /a GET /a-1", "`a-1` `` ``` `a` b`", strings.Repeat("GET /a-1 `x` ", 50), "\x00\xff`a\n`", "a-1a-1 a-1/a-1 .a-1. :a-1:"} {
		var b strings.Builder
		for _, s := range f.split(text) {
			b.WriteString(s.Text)
		}
		if strip := func(s string) string { return strings.ReplaceAll(s, "`", "") }; strip(b.String()) != strip(text) {
			t.Errorf("split(%q) gives %q", text, b.String())
		}
	}
}
