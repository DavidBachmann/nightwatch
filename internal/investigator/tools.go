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
			description: "Observed and expected request counts and regions of the case credential in a window. New regions appear as opaque refs such as R1.",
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
	}
	return evidenceTool{}, false
}

var errInvalidArgs = errors.New("invalid tool arguments")

type windowArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

func parseWindowArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a windowArgs
	if err := decodeStrict(raw, &a); err != nil || a.WindowStart.IsZero() || !a.WindowEnd.After(a.WindowStart) {
		return nil, errInvalidArgs
	}
	return json.Marshal(windowArgs{WindowStart: a.WindowStart.UTC(), WindowEnd: a.WindowEnd.UTC()})
}

type deploymentArgs struct {
	At time.Time `json:"at"`
}

func parseDeploymentArgs(raw json.RawMessage) (json.RawMessage, error) {
	var a deploymentArgs
	if err := decodeStrict(raw, &a); err != nil || a.At.IsZero() {
		return nil, errInvalidArgs
	}
	return json.Marshal(deploymentArgs{At: a.At.UTC()})
}

func parseNoArgs(raw json.RawMessage) (json.RawMessage, error) {
	if err := decodeStrict(raw, &struct{}{}); err != nil {
		return nil, errInvalidArgs
	}
	return json.RawMessage(`{}`), nil
}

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
	codePattern = regexp.MustCompile(`^[a-z_]{1,64}$`)
	regionRef   = regexp.MustCompile(`^R[1-9][0-9]{0,8}$`)
	jobRef      = regexp.MustCompile(`^J[1-9][0-9]{0,8}$`)
	releaseRef  = regexp.MustCompile(`^D[1-9][0-9]{0,8}$`)
	advisoryRef = regexp.MustCompile(`^A[1-9][0-9]{0,8}$`)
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
	}
	return nil, false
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
		ObservedRequests int      `json:"observed_requests"`
		ExpectedRequests int      `json:"expected_requests"`
		RegionsObserved  int      `json:"regions_observed"`
		RegionsExpected  int      `json:"regions_expected"`
		NewRegionRefs    []string `json:"new_region_refs"`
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
)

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
