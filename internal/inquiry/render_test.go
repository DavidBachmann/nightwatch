package inquiry

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// The terminal text leads with the answer: the headline, what changed, the
// limits and the next step, before any detail.
func TestTextAnswerFirst(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "app", true)
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	answer, detail, ok := strings.Cut(text, strings.Repeat("-", 72))
	if !ok {
		t.Fatalf("no detail separator:\n%s", text)
	}
	want := "47 successful requests for GET /api/v1/hotels/:hotelId/guests/export.csv need review.\n\n" +
		"Between 03:41:00 and 03:41:55 UTC, the logs show 859 successful requests from 1 credential. " +
		"Each of the 7 observed prior windows had the same total. " +
		"The logs show 47 successful requests for GET /api/v1/hotels/:hotelId/guests/export.csv from credential int_7f3a " +
		"between 03:41:52 and 03:41:55 UTC. The 7 observed prior windows show none for this operation from any credential. " +
		"2 tenant IDs appear in the 47 requests: hotel_042, hotel_073. " +
		"The export starts or ends inside these prior windows, so they are only partly observed: 2026-12-21.\n\n" +
		"The logs do not show which records the responses held. " +
		"Nightwatch cannot tell who operated the credential or whether anyone approved the requests.\n\n" +
		"Next step for the operator: Preserve the logs. Ask the credential's owner to reconcile the 47 request IDs against its job history.\n\n"
	if answer != want {
		t.Errorf("answer =\n%s\nwant\n%s", answer, want)
	}
	for _, want := range []string{
		"Authorization  Unknown. No approval records were supplied. 0 matched, 0 unmatched, 47 unknown.",
		"Exposure       Not recorded. The logs hold no row counts or record refs for the 47 successful requests.",
		"The window also holds 2 denied, 0 client error and 0 server error requests. Success counts exclude them.",
		"Counts         requests: the request IDs are confirmed unique",
		"Lines          6877 in the export: 6876 completion lines, 6875 accepted, 1 ignored, 0 rejected, 1 duplicate, 0 conflicting",
		"2026-12-21         859 partly     859 partly     0 partly       0 partly",
		"2026-12-27         859            859            0              0",
		"2026-12-28 (case)  861            859            47             47",
		"  S2: GET /api/v1/hotels/:hotelId/guests/export.csv, credential int_7f3a",
		"  S3: GET /api/v1/hotels/:hotelId/guests/export.csv, any credential",
		"S4   GET /api/v1/hotels/:hotelId/guests, credential int_7f3a: 812 successful requests, 6013 in the observed prior windows",
		"  - Who operated the credential.",
		"  - Whether the export holds every request. Nightwatch cannot verify full coverage.",
		"History     1 of 8 observed periods had a match, 47 matching requests",
	} {
		if !strings.Contains(detail, want) {
			t.Errorf("detail lacks %q:\n%s", want, detail)
		}
	}
}

// Logs without a credential or tenant field say so, and offer only a
// route-only watch, named as such.
func TestTextWithoutCredential(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ variant, noun string }{{"express", "completion lines"}, {"sparse", "requests"}} {
		t.Run(tc.variant, func(t *testing.T) {
			t.Parallel()
			_, c := exampleCase(t, tc.variant, true)
			text, err := c.Text()
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{
				"The logs show 47 successful " + tc.noun + " for GET /api/v1/hotels/:hotelId/guests/export.csv between",
				"These logs cannot identify the tenants. These logs cannot identify the credential.",
				"Ask the team that runs scheduled jobs on this app to check the completions from 03:41:52 to 03:41:55 UTC.",
				"When        any caller successfully calls GET /api/v1/hotels/:hotelId/guests/export.csv",
				"Scope       Route only. These logs cannot identify the credential, so this rule matches every caller. " +
					"A rule for one credential needs a credential field that the app sets after authentication.",
			} {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %q:\n%s", want, text)
				}
			}
			if strings.Contains(text, "from credential") || strings.Contains(text, "tenant IDs appear") {
				t.Errorf("text names a credential or tenants:\n%s", text)
			}
		})
	}
}

// The briefing is three sentences with no internal IDs, refs or labels.
func TestBriefing(t *testing.T) {
	internal := regexp.MustCompile(`\b[CSE][0-9]+\b|int_7f3a|hotel_|analytics-vendor|novel|subset|evidence`)
	for _, tc := range []struct {
		variant string
		focus   bool
		want    string
	}{
		{"app", true, "From 03:41 to 03:42 UTC, our logs show 47 successful requests for GET /api/v1/hotels/:hotelId/guests/export.csv, and none at this time on 7 earlier days. " +
			"They involve 2 customer accounts, but the logs cannot show which records left or whether anyone approved them. " +
			"We will preserve the logs and ask the credential's owner to check these requests against its job history."},
		{"retained", true, "From 03:41 to 03:42 UTC, our logs show 47 successful requests for GET /api/v1/hotels/:hotelId/guests/export.csv, and none at this time on 6 earlier days. " +
			"They involve 2 customer accounts, but the logs cannot show which records left or whether anyone approved them. " +
			"We will preserve the logs and ask the credential's owner to check these requests against its job history."},
		{"unsure", true, "From 03:41 to 03:42 UTC, our logs show 48 successful completion lines for GET /api/v1/hotels/:hotelId/guests/export.csv, and none at this time on 7 earlier days. " +
			"They involve 2 customer accounts, but some lines may repeat a request, and returned records and approval are unknown. " +
			"We will preserve the logs and ask the credential's owner to check its job history for that time."},
		{"express", true, "From 03:41 to 03:42 UTC, our logs show 47 successful completion lines for GET /api/v1/hotels/:hotelId/guests/export.csv, and none at this time on 7 earlier days. " +
			"The logs cannot show which customers or records, some lines may repeat a request, and approval is unknown. " +
			"We will preserve the logs and ask the team that runs scheduled jobs to check that time."},
		{"single", true, "From 03:41 to 03:42 UTC, our logs show 47 successful requests for GET /api/v1/hotels/:hotelId/guests/export.csv, and we have no earlier days to compare. " +
			"They involve 2 customer accounts, but the logs cannot show which records left or whether anyone approved them. " +
			"We will preserve the logs and ask the credential's owner to check these requests against its job history."},
		{"ordinary", true, "Our logs hold no requests for GET /api/v1/hotels/:hotelId/guests/export.csv on any date in the export. " +
			"This covers only the logs we have, and they may not hold every request. " +
			"We will check the name of the operation and run the check again."},
		{"ordinary", false, "Our logs show 859 successful requests from 03:41 to 03:42 UTC, all for operations seen at this time before. " +
			"They involve 83 customer accounts, but the logs cannot show which records left or whether anyone approved them. " +
			"We will keep the logs with this review."},
	} {
		t.Run(tc.variant, func(t *testing.T) {
			t.Parallel()
			_, c := exampleCase(t, tc.variant, tc.focus)
			got, err := c.Briefing()
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("briefing =\n%s\nwant\n%s", got, tc.want)
			}
			if n := strings.Count(got, ". "); n != 2 || !strings.HasSuffix(got, ".") {
				t.Errorf("briefing has %d sentence breaks, want three sentences", n)
			}
			if m := internal.FindString(got); m != "" {
				t.Errorf("briefing holds %q", m)
			}
		})
	}
}

// A named operator takes the next step in every rendering.
func TestOperatorName(t *testing.T) {
	t.Parallel()
	k := example()
	c := investigate(t, newStore(t), k.variant("single"), Question{Window: k.window(), Focus: k.changed, Operator: "Jón"})
	text, err := c.Text()
	if err != nil {
		t.Fatal(err)
	}
	briefing, err := c.Briefing()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "Next step for Jón: Preserve the logs.") || !strings.HasSuffix(briefing, "Jón will preserve the logs and ask the credential's owner to check these requests against its job history.") {
		t.Errorf("text or briefing lacks the operator:\n%s\n%s", text, briefing)
	}
}

func TestMarkdown(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "retained", true)
	out, err := c.Markdown()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# 47 successful requests for GET /api/v1/hotels/:hotelId/guests/export.csv need review.\n",
		"**Next step for the operator:** Preserve the logs.",
		"| Focus | `GET /api/v1/hotels/:hotelId/guests/export.csv` |",
		"| 2026-12-21 | not observed | not observed | not observed | not observed |",
		"| 2026-12-22 | 859 partly | 859 partly | 0 partly | 0 partly |",
		"| Counts | requests: the request IDs are confirmed unique |",
		"- These prior windows have no observations: 2026-12-21. The case counts them as unknown, not as zero. (",
		"## Watch for this again\n\n```text\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown lacks %q:\n%s", want, out)
		}
	}
	if got := md("a_b*c|d<e>`f`"); got != `a\_b\*c\|d&lt;e&gt;\`+"`f\\`" {
		t.Errorf("md = %s", got)
	}
}

// The JSON holds every fact with its binding, and the text fields match the
// other renderings.
func TestJSON(t *testing.T) {
	t.Parallel()
	_, c := exampleCase(t, "app", true)
	out, err := c.JSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Headline struct {
			Kind  string `json:"kind"`
			Novel bool   `json:"novel"`
			Text  string `json:"text"`
		} `json:"headline"`
		Authorization struct {
			Matched, Unmatched, Unknown *int64
			Receipts                    string
		} `json:"authorization"`
		Exposure struct {
			Status          string `json:"status"`
			DistinctRecords *int64 `json:"distinct_records"`
		} `json:"exposure"`
		Watch *struct {
			Rule struct {
				Credential string `json:"credential_ref"`
				RouteOnly  bool   `json:"route_only"`
			} `json:"rule"`
			Mode string `json:"mode"`
		} `json:"watch"`
		Facts []struct {
			ID, Subset, Metric, Unit, Coverage string
			Value                              *int64
		} `json:"facts"`
		Identity struct {
			Unique bool   `json:"owner_confirmed_unique"`
			Unit   string `json:"unit"`
		} `json:"identity"`
		Tenants struct {
			Listed []string `json:"listed"`
		} `json:"tenants"`
		Subsets  []map[string]json.RawMessage `json:"subsets"`
		Briefing string                       `json:"briefing"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Headline.Kind != "focus" || !doc.Headline.Novel || !strings.HasPrefix(doc.Headline.Text, "47 successful requests") {
		t.Errorf("headline = %+v", doc.Headline)
	}
	a := doc.Authorization
	if !sameValue(a.Matched, i64(0)) || !sameValue(a.Unmatched, i64(0)) || !sameValue(a.Unknown, i64(47)) || a.Receipts != "none" {
		t.Errorf("authorization = %+v", a)
	}
	if doc.Exposure.Status != "not_recorded" || doc.Exposure.DistinctRecords != nil {
		t.Errorf("exposure = %+v", doc.Exposure)
	}
	if doc.Watch == nil || doc.Watch.Rule.Credential != "int_7f3a" || doc.Watch.Rule.RouteOnly || doc.Watch.Mode != "observe_only" {
		t.Errorf("watch = %+v", doc.Watch)
	}
	if len(doc.Facts) != len(c.Facts) || doc.Facts[0].ID != "E1" || doc.Facts[0].Unit == "" || doc.Facts[0].Coverage == "" {
		t.Errorf("facts = %d, first %+v", len(doc.Facts), doc.Facts[0])
	}
	if !doc.Identity.Unique || doc.Identity.Unit != "requests" || strings.Join(doc.Tenants.Listed, ",") != "hotel_042,hotel_073" {
		t.Errorf("identity = %+v, tenants = %+v", doc.Identity, doc.Tenants)
	}
	if _, ok := doc.Subsets[0]["members"]; ok {
		t.Error("subsets list a member count without a fact")
	}
	if b, _ := c.Briefing(); doc.Briefing != b {
		t.Errorf("briefing differs: %q", doc.Briefing)
	}
}
