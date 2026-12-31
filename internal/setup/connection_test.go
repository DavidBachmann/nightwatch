package setup

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// listFrom parses a connector list as the Sprites API would send it.
func listFrom(t *testing.T, body string) ConnectionList {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &top); err != nil {
		t.Fatal(err)
	}
	list, err := parseConnections(top)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func TestFlyConnectionFailsClosed(t *testing.T) {
	const host = "acme-evidence.flycast"
	ours := `{"id": "conn_1", "provider": "fly", "access_policy": {"sprite_labels": ["nightwatch-investigator"]}}`
	tests := []struct {
		name  string
		body  string
		saved string
		want  Status
		says  []string
	}{
		{"empty list", `{"connections": []}`, "", Create,
			[]string{"label nightwatch-investigator only, destination acme-evidence.flycast port 8080 only"}},
		{"null list", `{"connections": null}`, "", Create, nil},
		{"other connectors only", `{"connections": [{"id": "c", "provider": "resend", "access_policy": {"allow_all": true}}]}`, "", Create, nil},
		{"saved connection is gone", `{"connections": []}`, "conn_9", Create, []string{"the connection conn_9 that setup created before is gone"}},
		{"our connection", `{"connections": [` + ours + `]}`, "conn_1", Exists, nil},

		{"a fly connection exists", `{"connections": [{"id": "conn_x", "provider": "fly", "access_policy": {"allow_all": true}}]}`, "", Stop,
			[]string{"already has a Fly private network connection that setup did not create", "conn_x", `{"allow_all":true}`, "never changes or deletes", "-org"}},
		{"upper case provider", `{"connections": [{"id": "conn_x", "provider": "FLY"}]}`, "", Stop, []string{"conn_x"}},
		{"provider with other spelling", `{"connections": [{"id": "conn_x", "provider": "F-L-Y_network"}]}`, "", Stop, []string{"conn_x"}},
		{"provider with fly inside", `{"connections": [{"id": "conn_x", "provider": "flyio"}]}`, "", Stop, []string{"conn_x"}},
		{"saved ID does not match", `{"connections": [` + ours + `]}`, "conn_2", Stop, []string{"setup did not create"}},
		{"no saved ID", `{"connections": [` + ours + `]}`, "", Stop, []string{"setup did not create"}},
		{"two fly connections", `{"connections": [` + ours + `, {"id": "conn_3", "provider": "fly"}]}`, "conn_1", Stop, []string{"conn_1", "conn_3"}},

		{"empty provider", `{"connections": [{"id": "conn_e", "provider": ""}]}`, "", Stop,
			[]string{`the connection "conn_e" has no provider`, "Check that connection in the Sprites dashboard"}},
		{"missing provider", `{"connections": [{"id": "conn_m"}]}`, "", Stop, []string{`"conn_m" has no provider`}},
		{"null provider", `{"connections": [{"id": "conn_n", "provider": null}]}`, "", Stop, []string{`"conn_n" has no provider`}},
		{"blank provider", `{"connections": [{"id": "conn_b", "provider": "  "}]}`, "", Stop, []string{`"conn_b" has no provider`}},

		{"our connection with allow all", `{"connections": [{"id": "conn_1", "provider": "fly", "access_policy": {"allow_all": true, "sprite_labels": ["nightwatch-investigator"]}}]}`, "conn_1", Stop,
			[]string{"which setup created, now has the access policy", "no allow all and no name prefix"}},
		{"our connection with a name prefix", `{"connections": [{"id": "conn_1", "provider": "fly", "access_policy": {"name_prefix": "nw-", "sprite_labels": ["nightwatch-investigator"]}}]}`, "conn_1", Stop,
			[]string{"now has the access policy"}},
		{"our connection with a second label", `{"connections": [{"id": "conn_1", "provider": "fly", "access_policy": {"sprite_labels": ["nightwatch-investigator", "other"]}}]}`, "conn_1", Stop,
			[]string{"now has the access policy"}},
		{"our connection without a policy", `{"connections": [{"id": "conn_1", "provider": "fly"}]}`, "conn_1", Stop, []string{"now has the access policy none"}},
	}
	for _, field := range []string{"next", "cursor", "has_more", "next_page", "next_continuation_token", "hasMore", "Next_Cursor"} {
		tests = append(tests, struct {
			name  string
			body  string
			saved string
			want  Status
			says  []string
		}{"paging field " + field, `{"connections": [], "` + field + `": "page-2"}`, "", Stop,
			[]string{"has the paging field \"" + field + "\"", "cannot be sure that it saw\nevery connection", "only when it can read the whole list"}})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, detail := checkConnectionShape(listFrom(t, tt.body), savedConnection{ID: tt.saved, Host: host}, connectionShape{label: LabelInvestigator, host: host})
			if st != tt.want {
				t.Fatalf("status = %s, want %s; detail:\n%s", st, tt.want, detail)
			}
			for _, s := range tt.says {
				if !strings.Contains(detail, s) {
					t.Errorf("detail lacks %q:\n%s", s, detail)
				}
			}
		})
	}
}

func TestNestedPagingFieldStops(t *testing.T) {
	for body, field := range map[string]string{
		`{"connections": [], "meta": {"next": "abc"}}`:                    "meta.next",
		`{"connections": [], "links": {"next": "/x?p=2", "self": "/x"}}`:  "links.next",
		`{"connections": [], "pagination": {"cursor": "c1", "total": 9}}`: "pagination.cursor",
		`{"connections": [], "data": {"page": {"next_page_token": "t"}}}`: "data.page.next_page_token",
		`{"connections": [], "has_more": true}`:                           "has_more",
	} {
		st, detail := checkConnectionShape(listFrom(t, body), savedConnection{}, connectionShape{label: LabelInvestigator, host: "acme-evidence.flycast"})
		if st != Stop || !strings.Contains(detail, `paging field "`+field+`"`) {
			t.Errorf("%s: status %s, detail:\n%s", body, st, detail)
		}
	}
	list := listFrom(t, `{"connections": [{"id": "c", "provider": "resend", "meta": {"next": "x"}}], "meta": {"total": 1}}`)
	if list.PagingField != "" {
		t.Errorf("paging field %q found inside a connection or in a plain meta object", list.PagingField)
	}
}

// A paging field that says "no more pages" lets setup go on.
func TestPagingFieldWithoutANextPage(t *testing.T) {
	for _, body := range []string{
		`{"connections": [], "has_more": false}`,
		`{"connections": [], "next_cursor": null}`,
		`{"connections": [], "next": ""}`,
		`{"connections": [], "links": {"next": null, "self": "/x"}}`,
		`{"connections": [], "meta": {"next_page": 0, "total": 0}}`,
	} {
		if list := listFrom(t, body); list.PagingField != "" {
			t.Errorf("%s: paging field %q, want none", body, list.PagingField)
		}
	}
}

func TestProviderThatIsNotAStringIsRefused(t *testing.T) {
	for _, provider := range []string{`7`, `{"name": "fly"}`, `["fly"]`, `true`} {
		var top map[string]json.RawMessage
		json.Unmarshal([]byte(`{"connections": [{"id": "conn_odd", "provider": `+provider+`}]}`), &top)
		_, err := parseConnections(top)
		if err == nil || !strings.Contains(err.Error(), `"conn_odd" has a provider that is not a string`) {
			t.Errorf("provider %s: err = %v", provider, err)
		}
	}
}

func TestConnectionListWithoutConnectionsField(t *testing.T) {
	var top map[string]json.RawMessage
	json.Unmarshal([]byte(`{"items": []}`), &top)
	if _, err := parseConnections(top); err == nil {
		t.Error("a list without a connections field was accepted")
	}
}

// A refusal stops setup at the plan: no fly command and no POST.
func TestExistingFlyConnectionStopsBeforeAnyChange(t *testing.T) {
	for name, setupFakes := range map[string]func(h *harness){
		"foreign connection": func(h *harness) { h.api.addConn("conn_old", "Fly", labels("someone-else")) },
		"paging field":       func(h *harness) { h.api.extra = map[string]any{"next_page": "abc"} },
		"empty provider":     func(h *harness) { h.api.addConn("conn_e", "", labels("x")) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			setupFakes(h)
			out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
			if err == nil || !strings.Contains(out, "stop    Fly private network connection: see below") ||
				!strings.Contains(out, "Setup stops before it changes anything:") {
				t.Fatalf("err = %v\n%s", err, out)
			}
			if m := h.fly.mutations(); len(m) != 0 {
				t.Errorf("setup changed something: %q", m)
			}
			if _, ok := h.api.versions[http.MethodPost+" /v1/oauth/connections/fly"]; ok {
				t.Error("setup sent POST /v1/oauth/connections/fly")
			}
		})
	}
}

// The create checks the list again: a connection that appeared after the
// plan stops it.
func TestConnectionCreateChecksTheListAgain(t *testing.T) {
	h := newHarness(t)
	h.api.onList = func(n int, s *fakeSprites) {
		if n == 2 {
			s.addConn("conn_late", "fly", labels("someone-else"))
		}
	}
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "conn_late") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if _, ok := h.api.versions[http.MethodPost+" /v1/oauth/connections/fly"]; ok {
		t.Error("setup sent POST /v1/oauth/connections/fly")
	}
}

// Minting the Fly token takes seconds. A connection that appears in that
// time must stop setup, because the POST would replace it.
func TestConnectionCreatedDuringTokenMintStopsSetup(t *testing.T) {
	h := newHarness(t)
	h.fly.onOrgToken = func() { h.api.addConn("conn_race", "fly", labels("someone-else")) }
	out, err := h.run(context.Background(), Options{Yes: true, Email: "ops@nightwatch.test"}, Auto{})
	if err == nil || !strings.Contains(err.Error(), "conn_race") {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if _, ok := h.api.versions[http.MethodPost+" /v1/oauth/connections/fly"]; ok {
		t.Error("setup sent POST /v1/oauth/connections/fly")
	}
	minted := false
	for _, e := range h.ev.all() {
		minted = minted || strings.HasPrefix(e, "fly tokens create org")
	}
	if !minted {
		t.Error("the probe never ran: setup minted no Fly organization token")
	}
}

func TestSavedConnectionMustLeadToThisPrefix(t *testing.T) {
	const host = "acme-evidence.flycast"
	list := listFrom(t, `{"connections": [{"id": "conn_1", "provider": "fly", "access_policy": {"sprite_labels": ["nightwatch-investigator"]}}]}`)
	for name, saved := range map[string]savedConnection{
		"other prefix":           {ID: "conn_1", Host: "nightwatch-evidence.flycast"},
		"old host, other prefix": {ID: "conn_1", Host: "nightwatch-evidence.internal"},
		"other app, same prefix": {ID: "conn_1", Host: "acme-detector.internal"},
		"wildcard":               {ID: "conn_1", Host: "*.internal"},
		"no host":                {ID: "conn_1"},
	} {
		st, detail := checkConnectionShape(list, saved, connectionShape{label: LabelInvestigator, host: host, oldHost: "acme-evidence.internal"})
		if st != Stop || !strings.Contains(detail, "leads to") || !strings.Contains(detail, "never changes it") {
			t.Errorf("%s: status %s, detail:\n%s", name, st, detail)
		}
	}
	if st, detail := checkConnectionShape(list, savedConnection{ID: "conn_1", Host: host}, connectionShape{label: LabelInvestigator, host: host}); st != Exists {
		t.Errorf("matching host: status %s, detail:\n%s", st, detail)
	}
}

func TestIsFlyProvider(t *testing.T) {
	for p, want := range map[string]bool{
		"fly": true, "Fly": true, "FLY_NETWORK": true, "f-l-y": true, "fly.io": true, "flyio": true,
		"resend": false, "openrouter": false, "custom_api": false, "": false,
	} {
		if got := isFlyProvider(p); got != want {
			t.Errorf("isFlyProvider(%q) = %v", p, got)
		}
	}
}
