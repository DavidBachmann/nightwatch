package investigator

import (
	"encoding/json"
	"regexp"
	"slices"

	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const filterSchema = `{
      "type": "object",
      "description": "Counts only the requests that match every field you set. Leave a field out to match everything. Leave filter out to count every request of the copy.",
      "properties": {
        "operation": {"type": "string", "minLength": 1, "maxLength": 256, "description": "One operation, copied exactly from the signal or from a key of a result, such as GET /v1/orders/:id."},
        "caller": {"type": "string", "pattern": "^(C[1-9][0-9]{0,3}|none)$", "description": "One caller ref, such as C1, or none for requests whose logs name no caller. Never a name."},
        "outcome": {"type": "string", "enum": ["success", "denied", "client_error", "server_error"], "description": "One outcome."}
      },
      "additionalProperties": false
    }`

const groupBySchema = `{
      "type": "string", "enum": ["operation", "caller", "outcome", "status", "region", "tenant"],
      "description": "What each group stands for: operation (method and route), caller (refs such as C1), outcome, status (HTTP status), region, or tenant (refs such as T1)."
    }`

const summarizeRequestsSchema = `{
  "type": "object",
  "properties": {
    "period": {"type": "string", "pattern": "^P[0-8]$", "description": "The period to count. P0 is the minute of the match."},
    "group_by": ` + groupBySchema + `,
    "filter": ` + filterSchema + `
  },
  "required": ["period", "group_by"],
  "additionalProperties": false
}`

const comparePeriodsSchema = `{
  "type": "object",
  "properties": {
    "group_by": ` + groupBySchema + `,
    "filter": ` + filterSchema + `
  },
  "required": ["group_by"],
  "additionalProperties": false
}`

const comparePeriodsDescription = `Shows whether something in the minute of the match is new. It counts the requests of every period, by group. ` +
	`periods lists each period with its start, end, coverage and requests. Each group has a key, requests (one count per period, in the order of periods, so the first count is P0) and new. ` +
	`new is yes when P0 has the group, no earlier period has it, and at least 3 earlier periods have complete coverage. It is no when an earlier period has the group, or P0 does not. It is unknown when the logs cannot tell. ` +
	`complete_prior counts the earlier periods with complete coverage. At most 20 groups are listed, and other_groups counts the rest. ` +
	`new is always unknown for the keys none and other. ` +
	`In the first call, set filter.operation to the watched operation: the copy keeps those requests first, so their history is the most complete. Without it, coverage can be partial for a busy caller. ` +
	`Set filter.outcome to success, because the watch matches only successful requests. Then query denied, to see earlier refusals. ` +
	`Example: {"group_by":"operation","filter":{"operation":"GET /v1/orders/:id","caller":"C1","outcome":"success"}} shows whether C1 used that operation for the first time.`

const summarizeRequestsDescription = `Shows the details of one period, by group. Each group has a key, requests, distinct_records (how many different records the app returned, or null when the logs do not list them), ` +
	`rows_returned (the sum of returned rows, or null when the logs do not say), first_at and last_at. requests counts every request that matches the filter. ` +
	`At most 20 groups are listed, the largest first. other_groups and other_requests count the rest. ` +
	`Example: {"period":"P0","group_by":"operation","filter":{"caller":"C1"}} shows what C1 did in the minute of the match.`

// The rules of the request tools' arguments, as invalid_args states them.
const (
	errPeriodArg        argsError = "period must be P0 to P8, such as P0 for the minute of the match."
	errGroupByArg       argsError = "group_by must be operation, caller, outcome, status, region or tenant."
	errFilterCallerArg  argsError = "filter.caller must be a caller ref such as C1, or none. Leave it out for every caller."
	errFilterOutcomeArg argsError = "filter.outcome must be success, denied, client_error or server_error. Leave it out for every outcome."
	errFilterOpArg      argsError = "filter.operation must be one operation, copied exactly from the signal or from a result."
	errFilterFieldArg   argsError = "filter takes operation, caller and outcome."
	errSummarizeArgs    argsError = `the fields are period, group_by and an optional filter object with operation, caller and outcome, such as {"period":"P0","group_by":"operation","filter":{"caller":"C1"}}.`
	errCompareArgs      argsError = `the fields are group_by and an optional filter object with operation, caller and outcome, such as {"group_by":"operation","filter":{"caller":"C1","outcome":"success"}}. This tool takes no period, because it counts them all.`
)

var (
	periodPattern    = regexp.MustCompile(`^P[0-8]$`)
	callerPattern    = regexp.MustCompile(`^(C[1-9][0-9]{0,3}|none)$`)
	callerKeyPattern = regexp.MustCompile(`^(C[1-9][0-9]{0,3}|none|other)$`)
	tenantKeyPattern = regexp.MustCompile(`^(T[1-9][0-9]{0,3}|none|other)$`)
	statusKeyPattern = regexp.MustCompile(`^[1-5][0-9]{2}$`)
	rowsKeyPattern   = regexp.MustCompile(`^([0-9]{1,9}|none)$`)
	// Only the copy for a question has a period after P8.
	anyPeriodPattern = regexp.MustCompile(`^P[0-9]$`)
	regionKeyPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

func parseSummarizeArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a requestset.SummarizeArgs
	if decodeStrict(raw, &a) != nil {
		return nil, errSummarizeArgs
	}
	if !periodPattern.MatchString(a.Period) {
		return nil, errPeriodArg
	}
	if err := checkQuery(a.GroupBy, a.Filter); err != nil {
		return nil, err
	}
	return json.Marshal(a)
}

func parseCompareArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a requestset.CompareArgs
	if decodeStrict(raw, &a) != nil {
		return nil, errCompareArgs
	}
	if err := checkQuery(a.GroupBy, a.Filter); err != nil {
		return nil, err
	}
	return json.Marshal(a)
}

func checkQuery(groupBy string, f requestset.Filter) error {
	switch {
	case !slices.Contains(requestset.GroupBys, groupBy):
		return errGroupByArg
	case f.Caller != "" && !callerPattern.MatchString(f.Caller):
		return errFilterCallerArg
	case f.Outcome != "" && !slices.Contains(requestset.Outcomes, f.Outcome):
		return errFilterOutcomeArg
	case f.Operation != "" && !plainText(f.Operation):
		return errFilterOpArg
	case f.Region != "" || f.Rows != "":
		return errFilterFieldArg
	}
	return nil
}

// requestToolHelp says how to repair a call that the evidence service
// refused, for the codes that only the request tools have.
func requestToolHelp(tool, code string) string {
	if tool != toolSummarizeRequests && tool != toolComparePeriods {
		return ""
	}
	switch code {
	case "unknown_period":
		return "The copy has no such period. The periods list of a compare_periods result names every period."
	case "unknown_operation":
		return "The copy has no request for that operation. Copy the operation of the signal, or a key of a result with group_by operation."
	case "unknown_caller":
		return "The copy has no such caller. Copy a key of a result with group_by caller."
	case "unknown_group_by":
		return string(errGroupByArg)
	case "unknown_outcome":
		return string(errFilterOutcomeArg)
	}
	return ""
}

// keyView returns a group key as the model may see it. A key of the wrong
// form becomes other.
func keyView(groupBy, key string) string {
	ok := false
	switch groupBy {
	case requestset.ByOperation:
		ok = plainText(key)
	case requestset.ByCaller:
		ok = callerKeyPattern.MatchString(key)
	case requestset.ByTenant:
		ok = tenantKeyPattern.MatchString(key)
	case requestset.ByOutcome:
		ok = slices.Contains(requestset.Outcomes, key)
	case requestset.ByStatus:
		ok = statusKeyPattern.MatchString(key)
	case requestset.ByRegion:
		ok = regionKeyPattern.MatchString(key)
	case requestset.ByRows:
		ok = rowsKeyPattern.MatchString(key)
	}
	if !ok {
		return requestset.KeyOther
	}
	return key
}

func coverageView(c string) string {
	return oneOf(c, requestset.Complete, requestset.Partial, requestset.None)
}

func summaryView(data json.RawMessage) (any, bool) {
	var v requestset.Summary
	if json.Unmarshal(data, &v) != nil || !slices.Contains(requestset.QuestionGroupBys, v.GroupBy) || !anyPeriodPattern.MatchString(v.Period) {
		return nil, false
	}
	v.Coverage = coverageView(v.Coverage)
	v.Groups = nonNil(v.Groups[:min(len(v.Groups), requestset.MaxGroups)])
	for i := range v.Groups {
		v.Groups[i].Key = keyView(v.GroupBy, v.Groups[i].Key)
	}
	return v, true
}

func comparisonView(data json.RawMessage) (any, bool) {
	var v requestset.Comparison
	if json.Unmarshal(data, &v) != nil || !slices.Contains(requestset.QuestionGroupBys, v.GroupBy) || len(v.Periods) > requestset.MaxQuestionPeriods {
		return nil, false
	}
	v.Periods = nonNil(v.Periods)
	for i := range v.Periods {
		v.Periods[i].Period = matchOrEmpty(anyPeriodPattern, v.Periods[i].Period)
		v.Periods[i].Coverage = coverageView(v.Periods[i].Coverage)
	}
	v.Groups = nonNil(v.Groups[:min(len(v.Groups), requestset.MaxGroups)])
	for i, g := range v.Groups {
		if len(g.Requests) != len(v.Periods) {
			return nil, false
		}
		v.Groups[i].Key = keyView(v.GroupBy, g.Key)
		v.Groups[i].New = oneOf(g.New, requestset.Yes, requestset.No, requestset.Unknown)
	}
	return v, true
}
