package requestset

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNewTrigger(t *testing.T) {
	type rule struct {
		Outcome string  `json:"outcome"`
		Count   *int    `json:"count"`
		Within  Minutes `json:"within"`
	}
	for body, want := range map[string]any{
		`{}`:                              Trigger{},
		`{"outcome":"success"}`:           Trigger{},
		`{"outcome":"success","count":1}`: Trigger{},
		`{"outcome":"denied"}`:            Trigger{Outcome: "denied", Count: 1},
		`{"count":2,"within":"1m"}`:       Trigger{Outcome: "success", Count: 2, Within: 1},
		`{"outcome":"any","count":1000,"within":"1h"}`: Trigger{Outcome: "any", Count: 1000, Within: 60},
		`{"outcome":"refused"}`:                        "outcome must be success, denied, client_error, server_error or any",
		`{"count":0}`:                                  "count must be 1 to 1000",
		`{"count":1001,"within":"10m"}`:                "count must be 1 to 1000",
		`{"count":5}`:                                  "within is missing: a count of more than 1 needs it, such as 10m",
		`{"within":"10m"}`:                             "within needs a count of more than 1",
		`{"count":5,"within":"61m"}`:                   "from 1m to 60m",
		`{"count":5,"within":"90s"}`:                   "whole minutes",
		`{"count":5,"within":"0m"}`:                    "whole minutes",
		`{"count":5,"within":""}`:                      "whole minutes",
		`{"count":5,"within":"ten minutes"}`:           "whole minutes",
	} {
		var r rule
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		got, err := NewTrigger(r.Outcome, r.Count, r.Within)
		if problem, ok := want.(string); ok {
			if err == nil || !strings.Contains(err.Error(), problem) {
				t.Errorf("%s: err = %v, want %q", body, err, problem)
			}
			continue
		}
		if err != nil || got != want || got.Check() != nil {
			t.Errorf("%s = %+v, %v, want %+v", body, got, err, want)
		}
		if again, err := NewTrigger(got.Fields()); err != nil || again != got {
			t.Errorf("%s: Fields gives %+v, %v", body, again, err)
		}
		// The signals of a case carry the rule as JSON.
		b, _ := json.Marshal(got)
		var back Trigger
		if err := json.Unmarshal(b, &back); err != nil || back != got {
			t.Errorf("%s: %s reads back as %+v, %v", body, b, back, err)
		}
	}
	for _, bad := range []Trigger{{Outcome: "success", Count: 1}, {Outcome: "denied"}, {Count: 5, Within: 10}, {Outcome: "denied", Count: 5}} {
		if bad.Check() == nil {
			t.Errorf("%+v passes", bad)
		}
	}
}

func TestTriggerWords(t *testing.T) {
	for _, tc := range []struct {
		t                         Trigger
		sentence, requests, reach string
	}{
		{Trigger{}, "any caller successfully calls GET /x", "2 successful requests", "1 successful request"},
		{Trigger{Outcome: "denied", Count: 5, Within: 10}, "any caller calls GET /x and is denied, 5 times within 10 minutes",
			"2 denied requests", "5 denied requests within 10 minutes"},
		{Trigger{Outcome: "success", Count: 2, Within: 1}, "any caller successfully calls GET /x, 2 times within 1 minute",
			"2 successful requests", "2 successful requests within 1 minute"},
		{Trigger{Outcome: "client_error", Count: 1}, "any caller calls GET /x and gets a client error", "2 requests with a client error",
			"1 request with a client error"},
		{Trigger{Outcome: "server_error", Count: 1}, "any caller calls GET /x and gets a server error", "2 requests with a server error",
			"1 request with a server error"},
		{Trigger{Outcome: "any", Count: 1}, "any caller calls GET /x, with any outcome", "2 requests", "1 request"},
	} {
		if s, r, reach := tc.t.Sentence("any caller", "GET /x"), tc.t.Requests(2), tc.t.Reach(); s != tc.sentence || r != tc.requests || reach != tc.reach {
			t.Errorf("%+v reads %q, %q, %q", tc.t, s, r, reach)
		}
	}
}
