package doctor

import (
	"maps"
	"strings"
	"testing"

	"github.com/DavidBachmann/nightwatch/internal/connector"
)

func channelSection(connectors ...string) map[string]any {
	out := map[string]any{}
	for i, c := range connectors {
		out["ch-"+string(rune('a'+i))] = map[string]any{"type": "http", "connector": c, "path": "/send", "body": map[string]any{"text": "{text}"}}
	}
	return out
}

func customConn(id, name string, policy any) map[string]any {
	c := conn(id, "custom_api", policy)
	c["provider_account_name"] = name
	return c
}

func TestOrgChannelConnectors(t *testing.T) {
	// The healthy investigator also has OpenRouter.
	telegram := customConn("conn_tg", "telegram-bot", labels(LabelNotifier))
	model := customConn("conn_model", "my-model", labels(LabelInvestigator))
	for name, tc := range map[string]struct {
		connectors []string
		add        []map[string]any
		want       map[string]Status
	}{
		"a channel names it": {[]string{"Telegram-Bot"}, []map[string]any{telegram, model},
			map[string]Status{"connector custom_api conn_tg": Pass, "connector custom_api conn_model": Pass, "model connectors": Warn}},
		"two channels share it": {[]string{"telegram-bot", "telegram-bot"}, []map[string]any{telegram},
			map[string]Status{"connector custom_api conn_tg": Pass}},
		"two channels, two connectors": {[]string{"telegram-bot", "ntfy"}, []map[string]any{telegram, customConn("conn_ntfy", "ntfy", labels(LabelNotifier))},
			map[string]Status{"connector custom_api conn_tg": Pass, "connector custom_api conn_ntfy": Pass, "custom_api connectors": ""}},
		"no channel names it": {[]string{"telegram-bot"}, []map[string]any{telegram, customConn("conn_x", "other", labels(LabelNotifier))},
			map[string]Status{"connector custom_api conn_tg": Pass, "connector custom_api conn_x": Fail}},
		"no channels": {nil, []map[string]any{telegram}, map[string]Status{"connector custom_api conn_tg": Fail}},
		"it is missing": {[]string{"telegram-bot"}, nil,
			map[string]Status{"telegram-bot connector": Fail}},
		// It must not pass as the model connector.
		"it admits the investigator": {[]string{"telegram-bot"}, []map[string]any{customConn("conn_tg", "telegram-bot", labels(LabelInvestigator))},
			map[string]Status{"connector custom_api conn_tg": Fail}},
		"it admits every Sprite": {[]string{"telegram-bot"}, []map[string]any{customConn("conn_tg", "telegram-bot", map[string]any{"allow_all": true})},
			map[string]Status{"connector custom_api conn_tg": Fail}},
		"the API shows no name": {[]string{"telegram-bot"}, []map[string]any{conn("conn_tg", "custom_api", labels(LabelNotifier))},
			map[string]Status{"connector custom_api conn_tg": Pass, "connector custom_api conn_tg name": Warn, "telegram-bot connector": Warn}},
		"the API shows another name": {[]string{"telegram-bot"}, []map[string]any{customConn("conn_tg", "Ops alerts", labels(LabelNotifier))},
			map[string]Status{"connector custom_api conn_tg": Pass, "connector custom_api conn_tg name": Warn, "telegram-bot connector": Warn}},
		"the same name twice": {[]string{"telegram-bot"}, []map[string]any{telegram, customConn("conn_tg2", "telegram-bot", labels(LabelNotifier))},
			map[string]Status{"telegram-bot connectors": Fail}},
	} {
		t.Run(name, func(t *testing.T) {
			o := orgRun{conns: append(healthyOrg(), tc.add...)}
			if tc.connectors != nil {
				o.patch = map[string]any{"channels": channelSection(tc.connectors...)}
			}
			r, _ := o.run(t)
			want := map[string]Status{"connector resend conn_resend": Pass, "connector openrouter conn_or": Pass, "model connector": ""}
			failed := false
			maps.Copy(want, tc.want)
			for _, s := range tc.want {
				failed = failed || s == Fail
			}
			wantStatus(t, r, want)
			for _, c := range r.Checks {
				if strings.Contains(c.Name, "conn_tg") && strings.Contains(c.NextStep, "prefix "+DefaultInvestigatorSprite) {
					t.Errorf("%s gives a delivery connector to the investigator: %s", c.Name, c.NextStep)
				}
			}
			if r.Failed() != failed {
				t.Errorf("failed = %t, checks %+v", r.Failed(), r.Checks)
			}
		})
	}
}

// channelWorld is a notifier Sprite with one Custom API connector and no
// Resend connector.
func channelWorld() (*spriteWorld, map[string]any) {
	w := notifierWorld()
	w.res.lookups["resend"] = lookup("resend", connector.MatchAvailable, "")
	w.res.lookups["telegram-bot"] = lookup("telegram-bot", connector.MatchConnected, "http://sprite.internal/v1/gateway/custom_api/conn_tg")
	w.gw.connections = []map[string]string{{"id": "conn_tg", "provider": "custom_api", "display_name": "telegram-bot"}}
	return w, map[string]any{"resend": nil, "primary": "ch-a", "channels": channelSection("telegram-bot", "telegram-bot")}
}

func TestNotifierSpriteWithAChannel(t *testing.T) {
	w, patch := channelWorld()
	r := w.run(t, RoleNotifier, patch)
	wantStatus(t, r, map[string]Status{"telegram-bot connector": Pass, "resend connector": "", "no resend access": Pass,
		"no slack_bot access": Pass, "connector allow list": Pass, "gateway through egress policy": Pass})
	if r.Failed() {
		t.Errorf("checks = %+v", r.Checks)
	}

	w, patch = channelWorld()
	w.res.lookups["telegram-bot"] = lookup("telegram-bot", connector.MatchRestricted, "")
	wantStatus(t, w.run(t, RoleNotifier, patch), map[string]Status{"telegram-bot connector": Fail})

	w, patch = channelWorld()
	w.gw.connections = append(w.gw.connections, map[string]string{"id": "conn_x", "provider": "custom_api", "display_name": "other"})
	c := byName(t, w.run(t, RoleNotifier, patch))["connector allow list"]
	if c.Status != Fail || !strings.Contains(c.Detail, "custom_api (other)") {
		t.Errorf("allow list with another connector = %+v", c)
	}
}

func TestInvestigatorMayNotCallAChannelConnector(t *testing.T) {
	w := investigatorWorld()
	w.gw.connections = append(w.gw.connections, map[string]string{"id": "conn_tg", "provider": "custom_api", "display_name": "telegram-bot"})
	wantStatus(t, w.run(t, RoleInvestigator, nil), map[string]Status{"connector allow list": Fail})
}
