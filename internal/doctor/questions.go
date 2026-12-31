package doctor

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/notifier"
)

var slackCode = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// slackHistory checks that the bot can read the channel, which questions
// need. It never shows a message.
func (r *run) slackHistory(base string, s notifier.Slack) {
	const name = "slack channel history"
	u := strings.TrimSuffix(base, "/") + s.ReadPath("conversations.history")
	rep, err := r.send(gatewayTimeout, http.MethodGet, u+"?"+url.Values{"channel": {s.ChannelID}, "limit": {"1"}}.Encode(), nil, maxBody,
		withHeaders(map[string]string{"Accept": "application/json"}))
	if err != nil {
		r.fail(name, fmt.Sprintf("GET %s: %v", u, err), "run the doctor again")
		return
	}
	if rep.status != http.StatusOK {
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d", u, rep.status), "run the doctor again in a minute, and check the Slack connector in the Sprites dashboard")
		return
	}
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if json.Unmarshal(rep.body, &res) != nil || !res.OK {
		if !slackCode.MatchString(res.Error) {
			res.Error = "an unknown error"
		}
		r.fail(name, fmt.Sprintf("Slack does not let the bot read %s: %s", s.ChannelID, res.Error),
			"questions need a public channel with the bot as a member, because the scope channels:history does not cover private channels: "+
				"invite the bot, choose a public channel, or remove questions from the notifier config")
		return
	}
	r.pass(name, "the bot reads "+s.ChannelID)
}
