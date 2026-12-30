package investigator

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// evidenceTool is one evidence query that a recipe may offer the model.
type evidenceTool struct {
	description string
	schema      string
	// parseArgs checks the model's arguments and returns the exact JSON
	// that goes to the evidence service, so the model never sends a field
	// the tool does not define.
	parseArgs func(raw json.RawMessage) (json.RawMessage, error)
}

const windowSchema = `{
  "type": "object",
  "properties": {
    "window_start": {"type": "string", "format": "date-time", "description": "RFC 3339 start of the window, inclusive."},
    "window_end": {"type": "string", "format": "date-time", "description": "RFC 3339 end of the window, exclusive."}
  },
  "required": ["window_start", "window_end"],
  "additionalProperties": false
}`

func lookupEvidenceTool(name string) (evidenceTool, bool) {
	switch name {
	case toolIdentityHistory:
		return evidenceTool{
			description: "Age, status and scope changes of the case credential within the case window. Takes no arguments.",
			schema:      `{"type": "object", "properties": {}, "additionalProperties": false}`,
			parseArgs:   parseNoArgs,
		}, true
	case toolCompareActivity:
		return evidenceTool{
			description: "Observed and expected request counts and regions of the case credential in a window. New regions appear as opaque refs such as R1. first_new_region_at is the first request in the window from a region outside the baseline, or null.",
			schema:      windowSchema,
			parseArgs:   parseWindowArgs,
		}, true
	case toolOwnershipHistory:
		return evidenceTool{
			description: "Approved handovers of the case credential in a window, from signed change records: each handover's time and its owners as opaque refs such as H1 and P1. The coverage says whether the change source has signed every change up to the window end: complete, partial or none. After a partial answer, a new call for the same window waits at the evidence service while the history is incomplete; waited and waited_ms say whether and how long it waited.",
			schema:      windowSchema,
			parseArgs:   parseWindowArgs,
		}, true
	case toolGetDeployment:
		return evidenceTool{
			description: "Releases of the case service deployed within the case window, and the age of the release that was live at a time. Use the signal window_start as at. Releases appear as opaque refs such as D1.",
			schema: `{
  "type": "object",
  "properties": {"at": {"type": "string", "format": "date-time", "description": "RFC 3339 time to check."}},
  "required": ["at"],
  "additionalProperties": false
}`,
			parseArgs: parseDeploymentArgs,
		}, true
	case toolMatchJobs:
		return evidenceTool{
			description: "How many requests of the case credential in a window signed scheduler job receipts account for, how many no receipt accounts for, and the scheduler coverage of the window: complete, partial or none. Jobs appear as opaque refs such as J1.",
			schema:      windowSchema,
			parseArgs:   parseWindowArgs,
		}, true
	case toolSummarizeExposure:
		return evidenceTool{
			description: "Distinct records and rows that successful responses returned to the case credential in a window, and the counting method.",
			schema:      windowSchema,
			parseArgs:   parseWindowArgs,
		}, true
	case toolCheckAdvisory:
		return evidenceTool{
			description: "Whether a curated provider advisory for the case integration overlaps a window, and whether it was issued before the window. The advisory appears as an opaque ref such as A1.",
			schema:      windowSchema,
			parseArgs:   parseWindowArgs,
		}, true
	case toolLinkRequest:
		return evidenceTool{
			description: "Links the request that the case signal for a window names, and no other, to the job that the API gateway attached and to the upload that created the job, by request ID only. Use the exact signal window. A link needs exactly one gateway record and one scheduler job record in the case scope that agree with the case; otherwise the request gets the status link_missing, link_conflicting or principal_mismatch and no job. The request, job, upload and operation appear as opaque refs such as Q1, W1, U1 and O1.",
			schema:      windowSchema,
			parseArgs:   parseWindowArgs,
		}, true
	case toolCompareResponseShape:
		return evidenceTool{
			description: "Compares the successful responses of the case credential in a window with the window of the same length right before it, by how many rows each response returned and when. Response receipts do not name the route, so it covers every route of the credential. Each window lists up to four row counts by their responses, then an unknown group for responses without a row count and an other group for the rest, each with its first and last time and its responses per second as [offset, responses]. Offsets are whole seconds after the window start. In pattern, regular_rows is the row count that dominates the earlier window, new_rows the row count with the most responses in this window and none in the earlier one, and regular_in_new_span how many regular responses came from the first to the last new response. Every number is a count of measured responses.",
			schema:      windowSchema,
			parseArgs:   parseWindowArgs,
		}, true
	case toolJobActivity:
		return evidenceTool{
			description: "What a linked job accessed in the case window: its requests, the operations it used, the distinct records it received when every response listed them, and the time span. Takes the job_ref of the linked request from link_request, such as W1. It checks the link again and withholds the activity with a gap code when the link has changed.",
			schema: `{
  "type": "object",
  "properties": {"job_ref": {"type": "string", "pattern": "^W[1-9][0-9]{0,8}$", "description": "The job_ref of a linked request."}},
  "required": ["job_ref"],
  "additionalProperties": false
}`,
			parseArgs: parseJobRefArgs,
		}, true
	case toolSessionsStarted:
		return evidenceTool{
			description: sessionsStartedDescription,
			schema:      sessionsStartedSchema,
			parseArgs:   parseSessionsStartedArgs,
		}, true
	case toolSessionActivity:
		return evidenceTool{
			description: sessionActivityDescription,
			schema: `{
  "type": "object",
  "properties": {"session_ref": {"type": "string", "pattern": "^sess-[0-9a-f]{16}$", "description": "A session_ref from a sessions_started list."}},
  "required": ["session_ref"],
  "additionalProperties": false
}`,
			parseArgs: parseSessionRefArgs,
		}, true
	case toolSummarizeRequests:
		return evidenceTool{description: summarizeRequestsDescription, schema: summarizeRequestsSchema, parseArgs: parseSummarizeArgs}, true
	case toolComparePeriods:
		return evidenceTool{description: comparePeriodsDescription, schema: comparePeriodsSchema, parseArgs: parseCompareArgs}, true
	}
	return evidenceTool{}, false
}

// argsError names the argument of a tool call that is wrong and the rule
// that it breaks. Its text is fixed and never quotes the arguments.
type argsError string

func (e argsError) Error() string { return string(e) }

// The rules of the tool arguments, as invalid_args states them.
const (
	errWindowArgs  argsError = "window_start and window_end must both be RFC 3339 times, such as 2026-12-29T03:00:00Z, and no other field is allowed."
	errWindowOrder argsError = "window_end must be after window_start."
	errAtArg       argsError = "at must be an RFC 3339 time, such as 2026-12-29T03:00:00Z, and no other field is allowed."
	errJobRefArg   argsError = "job_ref must be the job_ref of a linked request from link_request, such as W1, and no other field is allowed."
	errSessionArg  argsError = "session_ref must be a session_ref from a sessions_started list, such as sess-0123456789abcdef, and no other field is allowed."
	errFilterArg   argsError = "filter must be all, new_operation or new_or_unknown, or left out, and no other field is allowed."
	errNoArgs      argsError = "this tool takes no arguments, so send {}."
)

// invalidArgsMessage tells the model which argument of a tool is wrong and
// the rule that it breaks. The tool is one that the recipe offers, so its
// name is not model text.
func invalidArgsMessage(tool string, err error) string {
	var ae argsError
	if !errors.As(err, &ae) {
		return "The arguments of " + tool + " do not match its schema."
	}
	return "The arguments of " + tool + " do not match its schema: " + string(ae)
}

type windowArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

func parseWindowArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a windowArgs
	switch err := decodeStrict(raw, &a); {
	case err != nil || a.WindowStart.IsZero() || a.WindowEnd.IsZero():
		return nil, errWindowArgs
	case !a.WindowEnd.After(a.WindowStart):
		return nil, errWindowOrder
	}
	return json.Marshal(windowArgs{WindowStart: a.WindowStart.UTC(), WindowEnd: a.WindowEnd.UTC()})
}

type deploymentArgs struct {
	At time.Time `json:"at"`
}

func parseDeploymentArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a deploymentArgs
	if err := decodeStrict(raw, &a); err != nil || a.At.IsZero() {
		return nil, errAtArg
	}
	return json.Marshal(deploymentArgs{At: a.At.UTC()})
}

type jobRefArgs struct {
	JobRef string `json:"job_ref"`
}

func parseJobRefArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a jobRefArgs
	if err := decodeStrict(raw, &a); err != nil || !workerJobRef.MatchString(a.JobRef) {
		return nil, errJobRefArg
	}
	return json.Marshal(a)
}

type sessionRefArgs struct {
	SessionRef string `json:"session_ref"`
}

func parseSessionRefArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a sessionRefArgs
	if err := decodeStrict(raw, &a); err != nil || !report.ValidSessionRef(a.SessionRef) {
		return nil, errSessionArg
	}
	return json.Marshal(a)
}

// sessionsStartedArgs takes the optional filter of sessions_started.
type sessionsStartedArgs struct {
	Filter string `json:"filter,omitempty"`
}

// parseSessionsStartedArgs sends {} without a filter, as the fallback
// does, and the filter as the model chose it otherwise.
func parseSessionsStartedArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a sessionsStartedArgs
	if err := decodeStrict(raw, &a); err != nil || (a.Filter != "" && !report.ValidFilter(a.Filter)) {
		return nil, errFilterArg
	}
	return json.Marshal(a)
}

// windowed reports a tool that takes the signal window as its arguments.
func windowed(tool string) bool {
	t, _ := lookupEvidenceTool(tool)
	return t.schema == windowSchema
}

func parseNoArgs(raw json.RawMessage) (json.RawMessage, error) {
	if err := decodeStrict(raw, &struct{}{}); err != nil {
		return nil, errNoArgs
	}
	return json.RawMessage(`{}`), nil
}

const sessionsStartedDescription = "Lists the sessions that started inside the signal window, at most 20, in order of start. " +
	"sessions counts every session that started, also those that the list leaves out; new_operation_sessions counts those " +
	"whose new_operation_so_far is yes, and new_operation_unknown_sessions those whose new_operation_so_far is unknown. " +
	"Each entry has session_ref, account_ref, started_at, earlier_sessions (how many sessions of the same account started " +
	"before it), requests_so_far and new_operation_so_far: yes when the session has used an operation " +
	"that no earlier session of its account used, no when it has not, and unknown when the session records cannot tell. Both " +
	"so-far values are a snapshot at the time of the call. truncated is true when the filter keeps more sessions than the list " +
	"shows. The optional filter lists only some sessions: new_operation those with new_operation_so_far yes, and new_or_unknown " +
	"those with yes or unknown. No records or rows. Next: follow sessions with session_activity, or call again with a filter to " +
	"reach sessions past the first 20."

const sessionsStartedSchema = `{
  "type": "object",
  "properties": {
    "filter": {
      "type": "string", "enum": ["all", "new_operation", "new_or_unknown"],
      "description": "Which sessions the list keeps: all, the default; new_operation, only those whose new_operation_so_far is yes; or new_or_unknown, those whose new_operation_so_far is yes or unknown. Counts stay over the whole window."
    }
  },
  "additionalProperties": false
}`

var sessionActivityDescription = "What one session that started inside the signal window did up to now, by operation, as " +
	"opaque refs such as O1. Each operation has requests, outcome counts (success, denied, invalid, other), rows, distinct_records " +
	"(null when some requests did not list their records), new_for_account (yes when no earlier session of the account used the " +
	"operation, no when one did, unknown when the session records cannot tell) and earlier_sessions_using (how many earlier " +
	"sessions of the account used it, over the account's whole history). earlier_operations lists up to 20 operations of the " +
	"account's earlier sessions. Takes a session_ref from a sessions_started list; a job may make at most " + maxFollowedText +
	" calls. Next: follow another session, or call the submit tool."

// decodeStrict decodes one JSON object into dst. It rejects unknown fields
// and trailing data. Empty input decodes as {}.
func decodeStrict(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return errors.New("data after the JSON object")
	}
	return nil
}

// Envelope statuses from the evidence service.
const (
	envOK        = "ok"
	envMissing   = "missing"
	envDenied    = "denied"
	envAmbiguous = "ambiguous"
	envTimeout   = "timeout"
	envInvalid   = "invalid"
)

// answered reports a status that holds data the model may read.
func answered(status string) bool { return status == envOK || status == envAmbiguous }

var (
	codePattern  = regexp.MustCompile(`^[a-z_]{1,64}$`)
	regionRef    = regexp.MustCompile(`^R[1-9][0-9]{0,8}$`)
	jobRef       = regexp.MustCompile(`^J[1-9][0-9]{0,8}$`)
	releaseRef   = regexp.MustCompile(`^D[1-9][0-9]{0,8}$`)
	advisoryRef  = regexp.MustCompile(`^A[1-9][0-9]{0,8}$`)
	requestRef   = regexp.MustCompile(`^Q[1-9][0-9]{0,8}$`)
	workerJobRef = regexp.MustCompile(`^W[1-9][0-9]{0,8}$`)
	uploadRef    = regexp.MustCompile(`^U[1-9][0-9]{0,8}$`)
	operationRef = regexp.MustCompile(`^O[1-9][0-9]{0,8}$`)
	handoverRef  = regexp.MustCompile(`^H[1-9][0-9]{0,8}$`)
	ownerRef     = regexp.MustCompile(`^P[1-9][0-9]{0,8}$`)
)

// maxListedRefs matches the evidence service's bound on refs per list.
const maxListedRefs = 20

// maxGaps bounds the gap codes that reach the model per result.
const maxGaps = 10

// envelopeView is what the model sees of an evidence envelope. It drops the
// gap details and every field the allowlist does not name, so no free text
// from the evidence service reaches the model.
type envelopeView struct {
	Status     string   `json:"status"`
	EvidenceID string   `json:"evidence_id"`
	Coverage   string   `json:"coverage"`
	Truncated  bool     `json:"truncated"`
	Data       any      `json:"data"`
	Gaps       []string `json:"gaps"`
	ErrorCode  string   `json:"error_code"`
	// Message is fixed text that says how to repair a refused call.
	Message string `json:"message,omitempty"`
}

// toolResultFor re-filters an envelope through the tool's allowlist and
// returns it as the result of a model's tool call.
func toolResultFor(callID, tool string, env client.Envelope) model.ToolResult {
	v := envelopeView{
		Status:     oneOf(env.Status, envOK, envMissing, envDenied, envAmbiguous, envTimeout, envInvalid),
		EvidenceID: matchOrEmpty(evidenceIDPattern, env.EvidenceID),
		Coverage:   oneOf(env.Coverage, "complete", "partial", "none", "not_applicable"),
		Truncated:  env.Truncated,
		Data:       struct{}{},
		Gaps:       []string{},
		ErrorCode:  matchOrEmpty(codePattern, env.ErrorCode),
	}
	if v.Status == "" {
		v.Status = envInvalid
	}
	for _, g := range env.Gaps {
		if codePattern.MatchString(g.Code) && len(v.Gaps) < maxGaps {
			v.Gaps = append(v.Gaps, g.Code)
		}
	}
	if answered(v.Status) {
		if d, ok := dataView(tool, env.Data); ok {
			v.Data = d
		}
	}
	if v.Status == envInvalid {
		v.Message = requestToolHelp(tool, v.ErrorCode)
	}
	content, err := json.Marshal(v)
	if err != nil {
		return errorResult(callID, "internal", "The investigator could not encode this result.")
	}
	failed := v.Status == envDenied || v.Status == envInvalid || v.Status == envTimeout
	return model.ToolResult{CallID: callID, Content: content, IsError: failed}
}

// dataView decodes strict data through the tool's allowlist. Fields that the
// view does not name are dropped, and refs that do not look like refs are
// removed.
func dataView(tool string, data json.RawMessage) (any, bool) {
	switch tool {
	case toolIdentityHistory:
		var v identityView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		v.Status = matchOrEmpty(codePattern, v.Status)
		return v, true
	case toolCompareActivity:
		var v activityView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		v.NewRegionRefs = keepRefs(regionRef, v.NewRegionRefs)
		return v, true
	case toolOwnershipHistory:
		var v historyView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		entries := []handoverView{}
		for _, e := range v.Entries {
			if len(entries) == maxListedRefs {
				break
			}
			e.HandoverRef = matchOrEmpty(handoverRef, e.HandoverRef)
			e.FromOwnerRef = matchOrEmpty(ownerRef, e.FromOwnerRef)
			e.ToOwnerRef = matchOrEmpty(ownerRef, e.ToOwnerRef)
			entries = append(entries, e)
		}
		v.Entries = entries
		return v, true
	case toolGetDeployment:
		var v deploymentView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		if v.ReleaseRef != nil && !releaseRef.MatchString(*v.ReleaseRef) {
			v.ReleaseRef = nil
		}
		return v, true
	case toolMatchJobs:
		var v jobsView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		v.Coverage = oneOf(v.Coverage, "complete", "partial", "none")
		v.JobRefs = keepRefs(jobRef, v.JobRefs)
		return v, true
	case toolSummarizeExposure:
		var v exposureView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		v.CountingMethod = oneOf(v.CountingMethod, "distinct_record_refs", "rows_only")
		return v, true
	case toolCheckAdvisory:
		var v advisoryView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		if v.AdvisoryRef != nil && !advisoryRef.MatchString(*v.AdvisoryRef) {
			v.AdvisoryRef = nil
		}
		if math.IsNaN(v.OverlapMinutes) || math.IsInf(v.OverlapMinutes, 0) {
			v.OverlapMinutes = 0
		}
		return v, true
	case toolLinkRequest:
		var v linkView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		links := []linkEntryView{}
		for _, l := range v.Links {
			if len(links) == maxListedRefs {
				break
			}
			l.RequestRef = matchOrEmpty(requestRef, l.RequestRef)
			l.Status = oneOf(l.Status, "linked", "link_missing", "link_conflicting", "principal_mismatch", "operation_mismatch", "time_mismatch")
			l.JobRef = matchOrEmpty(workerJobRef, l.JobRef)
			l.UploadRef = matchOrEmpty(uploadRef, l.UploadRef)
			l.OperationRef = matchOrEmpty(operationRef, l.OperationRef)
			links = append(links, l)
		}
		v.Links = links
		return v, true
	case toolCompareResponseShape:
		var v shapeView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		v.Earlier, v.Current = v.Earlier.bounded(), v.Current.bounded()
		v.Pattern.RegularInNewSpanOffsets = boundedInts(v.Pattern.RegularInNewSpanOffsets, maxShapeOffsets)
		return v, true
	case toolJobActivity:
		var v jobActivityView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		v.JobRef = matchOrEmpty(workerJobRef, v.JobRef)
		v.UploadRef = matchOrEmpty(uploadRef, v.UploadRef)
		ops := []operationView{}
		for _, op := range v.ByOperation {
			if len(ops) == maxListedRefs {
				break
			}
			op.OperationRef = matchOrEmpty(operationRef, op.OperationRef)
			ops = append(ops, op)
		}
		v.ByOperation = ops
		return v, true
	case toolSessionsStarted:
		var v sessionsStartedView
		if json.Unmarshal(data, &v) != nil {
			return nil, false
		}
		entries := []startedSessionView{}
		for _, e := range v.Entries {
			if len(entries) == maxListedRefs {
				break
			}
			if !report.ValidSessionRef(e.SessionRef) {
				continue
			}
			e.AccountRef = accountRefOrEmpty(e.AccountRef)
			e.NewOperationSoFar = oneOf(e.NewOperationSoFar, report.AnswerYes, report.AnswerNo, report.AnswerUnknown)
			entries = append(entries, e)
		}
		v.Entries, v.Listed = entries, len(entries)
		v.Filter = oneOf(v.Filter, report.FilterAll, report.FilterNewOperation, report.FilterNewOrUnknown)
		return v, true
	case toolSessionActivity:
		var v sessionActivityView
		if json.Unmarshal(data, &v) != nil || !report.ValidSessionRef(v.SessionRef) {
			return nil, false
		}
		v.AccountRef = accountRefOrEmpty(v.AccountRef)
		ops := []sessionOperationView{}
		for _, op := range v.Operations {
			if len(ops) == maxListedRefs {
				break
			}
			op.OperationRef = matchOrEmpty(operationRef, op.OperationRef)
			op.NewForAccount = oneOf(op.NewForAccount, report.AnswerYes, report.AnswerNo, report.AnswerUnknown)
			ops = append(ops, op)
		}
		earlier := []earlierOperationView{}
		for _, op := range v.EarlierOperations {
			if len(earlier) == maxListedRefs {
				break
			}
			op.OperationRef = matchOrEmpty(operationRef, op.OperationRef)
			earlier = append(earlier, op)
		}
		v.Operations, v.EarlierOperations = ops, earlier
		return v, true
	case toolSummarizeRequests:
		return summaryView(data)
	case toolComparePeriods:
		return comparisonView(data)
	}
	return nil, false
}

func accountRefOrEmpty(ref string) string {
	if report.ValidAccountRef(ref) {
		return ref
	}
	return ""
}

// The allowlists: the fields of each tool's strict projection that may reach
// the model.
type (
	identityView struct {
		AgeDays              int    `json:"age_days"`
		Status               string `json:"status"`
		ScopeChangesInWindow int    `json:"scope_changes_in_window"`
		LastRotatedDays      *int   `json:"last_rotated_days"`
	}
	activityView struct {
		ObservedRequests int        `json:"observed_requests"`
		ExpectedRequests int        `json:"expected_requests"`
		RegionsObserved  int        `json:"regions_observed"`
		RegionsExpected  int        `json:"regions_expected"`
		NewRegionRefs    []string   `json:"new_region_refs"`
		FirstNewRegionAt *time.Time `json:"first_new_region_at"`
	}
	historyView struct {
		Handovers int            `json:"handovers"`
		Entries   []handoverView `json:"entries"`
		Waited    bool           `json:"waited"`
		WaitedMS  int64          `json:"waited_ms"`
	}
	handoverView struct {
		HandoverRef  string    `json:"handover_ref"`
		At           time.Time `json:"at"`
		FromOwnerRef string    `json:"from_owner_ref"`
		ToOwnerRef   string    `json:"to_owner_ref"`
	}
	deploymentView struct {
		ReleasesInWindow      int     `json:"releases_in_window"`
		LastReleaseAgeMinutes *int    `json:"last_release_age_minutes"`
		ReleaseRef            *string `json:"release_ref"`
	}
	jobsView struct {
		MatchedRequests   int      `json:"matched_requests"`
		UnmatchedRequests int      `json:"unmatched_requests"`
		Coverage          string   `json:"coverage"`
		JobRefs           []string `json:"job_refs"`
	}
	exposureView struct {
		DistinctRecords *int   `json:"distinct_records"`
		RowsReturned    int    `json:"rows_returned"`
		DuplicateRows   *int   `json:"duplicate_rows"`
		CountingMethod  string `json:"counting_method"`
	}
	advisoryView struct {
		AdvisoryRef        *string `json:"advisory_ref"`
		Applies            bool    `json:"applies"`
		OverlapMinutes     float64 `json:"overlap_minutes"`
		IssuedBeforeWindow *bool   `json:"issued_before_window"`
	}
	linkView struct {
		Requests int             `json:"requests"`
		Linked   int             `json:"linked"`
		Links    []linkEntryView `json:"links"`
	}
	linkEntryView struct {
		RequestRef   string    `json:"request_ref"`
		ObservedAt   time.Time `json:"observed_at"`
		Status       string    `json:"status"`
		JobRef       string    `json:"job_ref"`
		UploadRef    string    `json:"upload_ref"`
		OperationRef string    `json:"operation_ref"`
	}
	jobActivityView struct {
		JobRef          string          `json:"job_ref"`
		UploadRef       string          `json:"upload_ref"`
		Requests        int             `json:"requests"`
		Operations      int             `json:"operations"`
		DistinctRecords *int            `json:"distinct_records"`
		FirstAt         *time.Time      `json:"first_at"`
		LastAt          *time.Time      `json:"last_at"`
		ByOperation     []operationView `json:"by_operation"`
	}
	operationView struct {
		OperationRef    string `json:"operation_ref"`
		Requests        int    `json:"requests"`
		DistinctRecords *int   `json:"distinct_records"`
	}
	sessionsStartedView struct {
		Filter                      string               `json:"filter"`
		Sessions                    int                  `json:"sessions"`
		NewOperationSessions        int                  `json:"new_operation_sessions"`
		NewOperationUnknownSessions int                  `json:"new_operation_unknown_sessions"`
		Listed                      int                  `json:"listed"`
		Entries                     []startedSessionView `json:"entries"`
	}
	startedSessionView struct {
		SessionRef        string    `json:"session_ref"`
		AccountRef        string    `json:"account_ref"`
		StartedAt         time.Time `json:"started_at"`
		EarlierSessions   int       `json:"earlier_sessions"`
		RequestsSoFar     int       `json:"requests_so_far"`
		NewOperationSoFar string    `json:"new_operation_so_far"`
	}
	sessionActivityView struct {
		SessionRef        string                 `json:"session_ref"`
		AccountRef        string                 `json:"account_ref"`
		StartedAt         time.Time              `json:"started_at"`
		Requests          int                    `json:"requests"`
		Operations        []sessionOperationView `json:"operations"`
		EarlierSessions   int                    `json:"earlier_sessions"`
		EarlierOperations []earlierOperationView `json:"earlier_operations"`
	}
	sessionOperationView struct {
		OperationRef         string `json:"operation_ref"`
		Requests             int    `json:"requests"`
		Success              int    `json:"success"`
		Denied               int    `json:"denied"`
		Invalid              int    `json:"invalid"`
		Other                int    `json:"other"`
		Rows                 int    `json:"rows"`
		DistinctRecords      *int   `json:"distinct_records"`
		NewForAccount        string `json:"new_for_account"`
		EarlierSessionsUsing int    `json:"earlier_sessions_using"`
	}
	earlierOperationView struct {
		OperationRef string `json:"operation_ref"`
		Sessions     int    `json:"sessions"`
		Requests     int    `json:"requests"`
	}
	shapeView struct {
		IntervalSeconds int              `json:"interval_seconds"`
		BucketSeconds   int              `json:"bucket_seconds"`
		Earlier         shapeWindowView  `json:"earlier"`
		Current         shapeWindowView  `json:"current"`
		Pattern         shapePatternView `json:"pattern"`
	}
	shapeWindowView struct {
		Start                   time.Time        `json:"start"`
		End                     time.Time        `json:"end"`
		Responses               int              `json:"responses"`
		Groups                  []shapeGroupView `json:"groups"`
		RegularOffsets          []int            `json:"regular_offsets"`
		RegularOffsetsTruncated bool             `json:"regular_offsets_truncated"`
	}
	shapeGroupView struct {
		Kind      string    `json:"kind"`
		Rows      *int      `json:"rows"`
		Responses int       `json:"responses"`
		FirstAt   time.Time `json:"first_at"`
		LastAt    time.Time `json:"last_at"`
		PerSecond [][2]int  `json:"per_second"`
	}
	shapePatternView struct {
		RegularRows             *int  `json:"regular_rows"`
		RegularEarlier          int   `json:"regular_earlier"`
		RegularCurrent          int   `json:"regular_current"`
		NewRows                 *int  `json:"new_rows"`
		NewResponses            int   `json:"new_responses"`
		NewFirstOffset          *int  `json:"new_first_offset"`
		NewLastOffset           *int  `json:"new_last_offset"`
		NewSpanSeconds          int   `json:"new_span_seconds"`
		RegularInNewSpan        *int  `json:"regular_in_new_span"`
		RegularInNewSpanOffsets []int `json:"regular_in_new_span_offsets"`
	}
)

// The bounds of a compare_response_shape result, as the evidence service
// keeps them: four row counts per window besides the unknown and the other
// group.
const (
	maxShapeGroups  = 6
	maxShapeBuckets = 120
	maxShapeOffsets = 120
)

// bounded keeps the window within the service's bounds and drops a group of
// an unknown kind.
func (w shapeWindowView) bounded() shapeWindowView {
	groups := []shapeGroupView{}
	for _, g := range w.Groups {
		if len(groups) == maxShapeGroups {
			break
		}
		if g.Kind = oneOf(g.Kind, "rows", "unknown", "other"); g.Kind == "" {
			continue
		}
		if g.PerSecond == nil {
			g.PerSecond = [][2]int{}
		}
		g.PerSecond = g.PerSecond[:min(len(g.PerSecond), maxShapeBuckets)]
		groups = append(groups, g)
	}
	w.Groups = groups
	w.RegularOffsets = boundedInts(w.RegularOffsets, maxShapeOffsets)
	return w
}

func boundedInts(s []int, limit int) []int {
	if s == nil {
		return []int{}
	}
	return s[:min(len(s), limit)]
}

// errorResult is a tool result that reports a refusal by the investigator
// itself. message is fixed text; it never quotes model or evidence text.
func errorResult(callID, code, message string) model.ToolResult {
	content, _ := json.Marshal(map[string]string{"error": code, "message": message})
	return model.ToolResult{CallID: callID, Content: content, IsError: true}
}

func oneOf(v string, allowed ...string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return ""
}

func matchOrEmpty(p *regexp.Regexp, v string) string {
	if p.MatchString(v) {
		return v
	}
	return ""
}

func keepRefs(p *regexp.Regexp, refs []string) []string {
	out := []string{}
	for _, r := range refs {
		if p.MatchString(r) && len(out) < maxListedRefs {
			out = append(out, r)
		}
	}
	return out
}
