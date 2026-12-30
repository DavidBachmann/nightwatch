package report

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The access tools, as the evidence service names them.
const (
	ToolLinkRequest = "link_request"
	ToolJobActivity = "job_activity"
	// ToolLinkCheck is the detector's own link check. The investigator never
	// calls it.
	ToolLinkCheck = "link_check"
)

// The assessments of an access report. Neither explains an access away, so
// both need a person.
const (
	AssessmentLinkedAccess   Assessment = "linked_unexpected_access"
	AssessmentUnlinkedAccess Assessment = "unlinked_unexpected_access"
)

// The actions of an access report.
const (
	ActionReviewJobAccess          ActionType = "review_permissions_and_job_access"
	ActionInvestigateCredentialUse ActionType = "investigate_credential_use"
)

// The link statuses of link_request. Every status but LinkLinked is also a
// gap code.
const (
	LinkLinked            = "linked"
	LinkMissing           = "link_missing"
	LinkConflicting       = "link_conflicting"
	LinkPrincipalMismatch = "principal_mismatch"
	LinkOperationMismatch = "operation_mismatch"
	LinkTimeMismatch      = "time_mismatch"
)

// linkGapCodes are the link statuses other than LinkLinked, in a fixed
// order.
var linkGapCodes = []string{LinkMissing, LinkConflicting, LinkPrincipalMismatch, LinkOperationMismatch, LinkTimeMismatch}

// The codes of missing evidence that an access report lists, besides the
// link gap codes.
const (
	// MissingLink: no link_request result for the signal window exists.
	MissingLink = "link_unknown"
	// MissingResponses: no response receipt holds the case's request.
	MissingResponses = "responses_missing"
	// MissingLinkChanged: a later job_activity result withheld the job,
	// because the link of the case's request no longer holds.
	MissingLinkChanged = "link_changed"
	// MissingJobActivity: a linked job has no job_activity result.
	MissingJobActivity = "job_activity_unknown"
	// MissingRecordRefs: a linked job's distinct record count is unknown.
	MissingRecordRefs = "record_refs_missing"
)

var (
	requestRefPattern   = regexp.MustCompile(`^Q[1-9][0-9]{0,8}$`)
	workerJobRefPattern = regexp.MustCompile(`^W[1-9][0-9]{0,8}$`)
	uploadRefPattern    = regexp.MustCompile(`^U[1-9][0-9]{0,8}$`)
	operationRefPattern = regexp.MustCompile(`^O[1-9][0-9]{0,8}$`)
)

// AccessReport is the investigator's report on an unexpected access, such as
// a credential that read a route it never read before.
type AccessReport struct {
	Assessment   Assessment    `json:"assessment"`
	Summary      string        `json:"summary"`
	Observations []Observation `json:"observations"`
	Hypotheses   []Hypothesis  `json:"hypotheses"`
	Unknowns     []string      `json:"unknowns"`
	// MissingEvidence lists the codes of the evidence that the case lacks.
	MissingEvidence   []string           `json:"missing_evidence"`
	RecommendedAction Action             `json:"recommended_action"`
	Link              LinkClaim          `json:"link"`
	JobActivity       []JobActivityClaim `json:"job_activity"`
	// Focus tells the person on call what to review and from when.
	Focus  FocusClaim `json:"focus"`
	Source Source     `json:"source"`
}

// LinkClaim repeats the link of the case's request. JobRefs and UploadRefs
// list its job and upload when it is linked.
type LinkClaim struct {
	Requests   int      `json:"requests"`
	Linked     int      `json:"linked"`
	JobRefs    []string `json:"job_refs"`
	UploadRefs []string `json:"upload_refs"`
	Evidence   []string `json:"evidence"`
}

// JobActivityClaim repeats the job_activity result for one linked job.
type JobActivityClaim struct {
	JobRef          string   `json:"job_ref"`
	Requests        int      `json:"requests"`
	Operations      int      `json:"operations"`
	DistinctRecords *int     `json:"distinct_records"`
	Evidence        []string `json:"evidence"`
}

// AccessFacts is what a case's evidence establishes about an access. Build
// it with BuildAccessFacts.
type AccessFacts struct {
	// EvidenceIDs lists the evidence IDs that a report may cite.
	EvidenceIDs []string
	Signal      Signal
	// Link is the latest usable link_request result for the signal window.
	// Nil means there is none, and then the case's request has no known
	// link.
	Link *Link
	// Challenge is the evidence ID of a result after Link that found the
	// link of the case's request changed: a job_activity result that
	// withheld the job, or the detector's link check that no longer finds the
	// same job. Then Link no longer holds.
	Challenge string
	// Jobs holds the latest usable job_activity result for each job ref.
	Jobs map[string]JobActivity
	// Activity and Identity follow the rules of BuildFacts.
	Activity *Activity
	Identity *Identity
	// Timeline and Ownership are the latest usable compare_activity and
	// ownership_history results whose window holds the approved interval.
	Timeline  *Timeline
	Ownership *Ownership
	// tools names the tool of each evidence ID that a tool call produced.
	tools map[string]string
}

// Link is a link_request result for the case's request. Requests is 1
// when a response receipt holds the request, and Links then holds its link.
type Link struct {
	EvidenceID string
	Requests   int
	Linked     int
	Links      []RequestLink
}

// RequestLink is the link of one request. JobRef and UploadRef are set only
// when Status is linked. ObservedAt is the time of the request's response
// receipt, and zero when the result does not give it.
type RequestLink struct {
	RequestRef   string
	Status       string
	JobRef       string
	UploadRef    string
	OperationRef string
	ObservedAt   time.Time
}

// JobActivity is a job_activity result. DistinctRecords is nil when some of
// the job's responses did not list their records.
type JobActivity struct {
	EvidenceID      string
	JobRef          string
	UploadRef       string
	Requests        int
	Operations      int
	DistinctRecords *int
}

// BuildAccessFacts decides what the evidence establishes about an access.
// Every item's evidence ID becomes citable. A link_request result is a fact
// only for the signal window. A job_activity result is a fact for its job
// ref. For each, the highest evidence number wins, whatever the order of
// items. Data that does not parse, or that contradicts itself, is never a
// fact.
func BuildAccessFacts(signal Signal, items []EvidenceItem) AccessFacts {
	base := BuildFacts(signal, items)
	f := AccessFacts{
		EvidenceIDs: base.EvidenceIDs,
		Signal:      signal,
		Jobs:        map[string]JobActivity{},
		Activity:    base.Activity,
		Identity:    base.Identity,
		tools:       map[string]string{},
	}
	bestLink, bestChallenge, bestTimeline, bestOwnership := 0, 0, 0, 0
	bestJob := map[string]int{}
	type linkCheck struct {
		n      int
		holds  bool
		jobRef string
	}
	var checks []linkCheck
	for _, it := range items {
		if it.Tool == ToolLinkCheck && evidenceIDPattern.MatchString(it.EvidenceID) {
			var d struct {
				LinkStatus string `json:"link_status"`
				JobRef     string `json:"job_ref"`
			}
			holds := it.Status == "ok" && json.Unmarshal(it.Data, &d) == nil && d.LinkStatus == LinkLinked
			checks = append(checks, linkCheck{n: evidenceNumber(it.EvidenceID), holds: holds, jobRef: d.JobRef})
		}
		if it.Tool == ToolJobActivity && it.Status == "missing" && withheldCode(it.ErrorCode) && evidenceIDPattern.MatchString(it.EvidenceID) {
			bestChallenge = max(bestChallenge, evidenceNumber(it.EvidenceID))
		}
		if evidenceIDPattern.MatchString(it.EvidenceID) && it.Tool != "" {
			f.tools[it.EvidenceID] = it.Tool
		}
		if !evidenceIDPattern.MatchString(it.EvidenceID) || it.Status != "ok" {
			continue
		}
		n := evidenceNumber(it.EvidenceID)
		switch it.Tool {
		case ToolLinkRequest:
			if !it.WindowStart.Equal(signal.WindowStart) || !it.WindowEnd.Equal(signal.WindowEnd) || n <= bestLink {
				continue
			}
			if l, ok := parseLink(it); ok {
				f.Link, bestLink = &l, n
			}
		case ToolJobActivity:
			j, ok := parseJobActivity(it)
			if !ok || n <= bestJob[j.JobRef] {
				continue
			}
			f.Jobs[j.JobRef], bestJob[j.JobRef] = j, n
		case ToolCompareActivity:
			if n <= bestTimeline || !holdsApproved(it, signal) {
				continue
			}
			if t, ok := parseTimeline(it, signal); ok {
				f.Timeline, bestTimeline = &t, n
			}
		case ToolOwnershipHistory:
			if n <= bestOwnership || !holdsApproved(it, signal) {
				continue
			}
			if o, ok := parseOwnership(it); ok {
				f.Ownership, bestOwnership = &o, n
			}
		}
	}
	if jobs, _ := f.linkedJobs(); f.Link != nil {
		for _, c := range checks {
			if c.n > bestLink && (!c.holds || !slices.Contains(jobs, c.jobRef)) {
				bestChallenge = max(bestChallenge, c.n)
			}
		}
	}
	if f.Link != nil && bestChallenge > bestLink {
		f.Challenge = "E" + strconv.Itoa(bestChallenge)
	}
	return f
}

// withheldCode reports the error codes with which job_activity withholds a
// job whose link changed.
func withheldCode(code string) bool {
	switch code {
	case LinkMissing, LinkConflicting, LinkPrincipalMismatch, LinkOperationMismatch, LinkTimeMismatch, "job_not_linked", "request_not_found":
		return true
	}
	return false
}

func parseLink(it EvidenceItem) (Link, bool) {
	var d struct {
		Requests int `json:"requests"`
		Linked   int `json:"linked"`
		Links    []struct {
			RequestRef   string    `json:"request_ref"`
			Status       string    `json:"status"`
			JobRef       string    `json:"job_ref"`
			UploadRef    string    `json:"upload_ref"`
			OperationRef string    `json:"operation_ref"`
			ObservedAt   time.Time `json:"observed_at"`
		} `json:"links"`
	}
	if json.Unmarshal(it.Data, &d) != nil || d.Requests != len(d.Links) || d.Requests > 1 {
		return Link{}, false
	}
	l := Link{EvidenceID: it.EvidenceID, Requests: d.Requests, Linked: d.Linked, Links: make([]RequestLink, 0, len(d.Links))}
	linked := 0
	for _, x := range d.Links {
		if !requestRefPattern.MatchString(x.RequestRef) || (x.OperationRef != "" && !operationRefPattern.MatchString(x.OperationRef)) {
			return Link{}, false
		}
		switch x.Status {
		case LinkLinked:
			if !workerJobRefPattern.MatchString(x.JobRef) || !uploadRefPattern.MatchString(x.UploadRef) {
				return Link{}, false
			}
			linked++
		case LinkMissing, LinkConflicting, LinkPrincipalMismatch, LinkOperationMismatch, LinkTimeMismatch:
			if x.JobRef != "" || x.UploadRef != "" {
				return Link{}, false
			}
		default:
			return Link{}, false
		}
		l.Links = append(l.Links, RequestLink(x))
	}
	if linked != d.Linked {
		return Link{}, false
	}
	return l, true
}

func parseJobActivity(it EvidenceItem) (JobActivity, bool) {
	var d struct {
		JobRef          string `json:"job_ref"`
		UploadRef       string `json:"upload_ref"`
		Requests        int    `json:"requests"`
		Operations      int    `json:"operations"`
		DistinctRecords *int   `json:"distinct_records"`
	}
	if json.Unmarshal(it.Data, &d) != nil || !workerJobRefPattern.MatchString(d.JobRef) || !uploadRefPattern.MatchString(d.UploadRef) ||
		d.Requests < 0 || d.Operations < 0 || (d.DistinctRecords != nil && *d.DistinctRecords < 0) {
		return JobActivity{}, false
	}
	return JobActivity{EvidenceID: it.EvidenceID, JobRef: d.JobRef, UploadRef: d.UploadRef, Requests: d.Requests,
		Operations: d.Operations, DistinctRecords: d.DistinctRecords}, true
}

// linkedJobs returns the job refs of the linked requests and their upload
// refs, each without repeats, in the order of the link_request result.
func (f AccessFacts) linkedJobs() (jobs, uploads []string) {
	jobs, uploads = []string{}, []string{}
	if f.Link == nil || f.Challenge != "" {
		return jobs, uploads
	}
	for _, l := range f.Link.Links {
		if l.Status != LinkLinked {
			continue
		}
		if !slices.Contains(jobs, l.JobRef) {
			jobs = append(jobs, l.JobRef)
		}
		if !slices.Contains(uploads, l.UploadRef) {
			uploads = append(uploads, l.UploadRef)
		}
	}
	return jobs, uploads
}

// FullyLinked reports that the case's request has a verified link that no
// later result has challenged.
func (f AccessFacts) FullyLinked() bool {
	return f.Link != nil && f.Challenge == "" && f.Link.Requests == 1 && f.Link.Linked == 1
}

// LinkedJobRefs returns the job refs of the linked requests, in the order
// of the link_request result.
func (f AccessFacts) LinkedJobRefs() []string {
	jobs, _ := f.linkedJobs()
	return jobs
}

// linkClaim returns the link claim that a report must make.
func (f AccessFacts) linkClaim() LinkClaim {
	jobs, uploads := f.linkedJobs()
	c := LinkClaim{JobRefs: jobs, UploadRefs: uploads, Evidence: []string{}}
	switch {
	case f.Link == nil:
	case f.Challenge != "":
		c.Requests, c.Evidence = f.Link.Requests, []string{f.Link.EvidenceID, f.Challenge}
	default:
		c.Requests, c.Linked, c.Evidence = f.Link.Requests, f.Link.Linked, []string{f.Link.EvidenceID}
	}
	return c
}

// jobClaims returns the job activity claims that a report must make: one
// for each linked job with a job_activity result.
func (f AccessFacts) jobClaims() []JobActivityClaim {
	out := []JobActivityClaim{}
	for _, ref := range f.LinkedJobRefs() {
		if j, ok := f.Jobs[ref]; ok {
			out = append(out, JobActivityClaim{JobRef: ref, Requests: j.Requests, Operations: j.Operations,
				DistinctRecords: j.DistinctRecords, Evidence: []string{j.EvidenceID}})
		}
	}
	return out
}

// missingEvidence returns the codes of the evidence that the case lacks, in
// a fixed order.
func (f AccessFacts) missingEvidence() []string {
	if f.Link == nil {
		return []string{MissingLink}
	}
	var out []string
	for _, code := range linkGapCodes {
		if slices.ContainsFunc(f.Link.Links, func(l RequestLink) bool { return l.Status == code }) {
			out = append(out, code)
		}
	}
	if f.Link.Requests == 0 {
		out = append(out, MissingResponses)
	}
	if f.Challenge != "" {
		out = append(out, MissingLinkChanged)
	}
	jobs := f.LinkedJobRefs()
	if slices.ContainsFunc(jobs, func(ref string) bool { _, ok := f.Jobs[ref]; return !ok }) {
		out = append(out, MissingJobActivity)
	}
	if slices.ContainsFunc(jobs, func(ref string) bool { j, ok := f.Jobs[ref]; return ok && j.DistinctRecords == nil }) {
		out = append(out, MissingRecordRefs)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func knownMissingCode(code string) bool {
	switch code {
	case MissingLink, MissingResponses, MissingLinkChanged, MissingJobActivity, MissingRecordRefs,
		LinkMissing, LinkConflicting, LinkPrincipalMismatch, LinkOperationMismatch, LinkTimeMismatch:
		return true
	}
	return false
}

// accessAssessment returns the one assessment that the facts permit, its
// action, and the reason in words.
func accessAssessment(f AccessFacts) (Assessment, ActionType, string) {
	l := f.Link
	switch {
	case l == nil:
		return AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, "no link_request result for the signal window exists"
	case f.Challenge != "":
		return AssessmentUnlinkedAccess, ActionInvestigateCredentialUse,
			fmt.Sprintf("%s shows that the link of %s no longer holds", f.Challenge, l.EvidenceID)
	case l.Requests == 0:
		return AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, "no response receipt holds the case's request"
	case l.Linked == 0:
		return AssessmentUnlinkedAccess, ActionInvestigateCredentialUse, "the case's request has no verified link"
	}
	return AssessmentLinkedAccess, ActionReviewJobAccess, "the case's request has a verified link to a job"
}

// ValidateAccess checks an access report against the facts of its case and
// returns every problem it finds. A valid report returns nil.
//
// The assessment and the action follow from the link of the case's request
// alone: a verified link calls for a review of the worker's permissions and
// the job's other accesses, and anything less, including a link that a
// later result withdrew, calls for an investigation of the credential's
// other uses. The link claim, the job activity claims and the
// missing evidence must repeat the facts, and each claim must cite the
// result it repeats. The focus must be the one that AccessFacts.Focus
// derives, with the exact review times. An observation that counts a job's requests must
// repeat that job's result and cite it.
//
// No report may explain the access away. No hypothesis may be supported,
// because a link shows which job made an access, never why. At least one
// hypothesis stays open, and a contradicted one needs evidence besides the
// link_request result. The summary, the rationale and the impact must not
// call the access explained, expected, benign, harmless, legitimate,
// routine or authorized, unless "not" or "no" comes right before the word.
func ValidateAccess(r AccessReport, f AccessFacts) []Problem {
	c := newChecker(Facts{EvidenceIDs: f.EvidenceIDs})

	c.prose("summary", r.Summary, MaxSummaryChars)
	c.noExcuse("summary", r.Summary)
	switch n := len(r.Observations); {
	case n == 0:
		c.add("observations", "must list at least one observation")
	case n > MaxObservations:
		c.add("observations", "has %d entries; the limit is %d", n, MaxObservations)
	}
	for i, o := range r.Observations {
		field := fmt.Sprintf("observations[%d]", i)
		c.prose(field+".text", o.Text, MaxTextChars)
		c.cites(field+".evidence", o.Evidence, 1)
		c.jobCounts(field, o, f)
	}

	switch n := len(r.Hypotheses); {
	case n == 0:
		c.add("hypotheses", "must list at least one hypothesis, including a competing explanation")
	case n > MaxHypotheses:
		c.add("hypotheses", "has %d entries; the limit is %d", n, MaxHypotheses)
	}
	for i, h := range r.Hypotheses {
		field := fmt.Sprintf("hypotheses[%d]", i)
		c.prose(field+".text", h.Text, MaxTextChars)
		minCites := 0
		switch h.Status {
		case HypothesisOpen:
		case HypothesisContradicted:
			minCites = 1
			if len(h.Evidence) > 0 && !slices.ContainsFunc(h.Evidence, func(id string) bool { return f.tools[id] != ToolLinkRequest }) {
				c.add(field+".evidence", "must cite evidence besides the link_request result: a link shows which job made an access, so it cannot rule an explanation out")
			}
		case HypothesisSupported:
			c.add(field+".status", "must be open or contradicted: a link shows which job made an access, but no evidence shows why")
		default:
			c.add(field+".status", "must be open or contradicted")
		}
		c.cites(field+".evidence", h.Evidence, minCites)
		c.prose(field+".would_distinguish", h.WouldDistinguish, MaxTextChars)
	}
	if len(r.Hypotheses) > 0 && !slices.ContainsFunc(r.Hypotheses, func(h Hypothesis) bool { return h.Status == HypothesisOpen }) {
		c.add("hypotheses", "must keep at least one hypothesis open, because the cause of the access is unknown")
	}

	switch n := len(r.Unknowns); {
	case n == 0:
		c.add("unknowns", "must list at least one thing the evidence cannot tell, such as why the access happened")
	case n > MaxUnknowns:
		c.add("unknowns", "has %d entries; the limit is %d", n, MaxUnknowns)
	}
	for i, u := range r.Unknowns {
		c.prose(fmt.Sprintf("unknowns[%d]", i), u, MaxTextChars)
	}

	a := r.RecommendedAction
	c.prose("recommended_action.rationale", a.Rationale, MaxTextChars)
	c.prose("recommended_action.impact", a.Impact, MaxTextChars)
	c.noExcuse("recommended_action.rationale", a.Rationale)
	c.noExcuse("recommended_action.impact", a.Impact)
	c.cites("recommended_action.evidence", a.Evidence, 1)
	if f.Link != nil && !slices.Contains(a.Evidence, f.Link.EvidenceID) {
		c.add("recommended_action.evidence", "must cite the link_request result %s", f.Link.EvidenceID)
	}

	if r.Source != SourceModel && r.Source != SourceDeterministic {
		c.add("source", "must be model or deterministic")
	}

	want, action, why := accessAssessment(f)
	switch {
	case r.Assessment != AssessmentLinkedAccess && r.Assessment != AssessmentUnlinkedAccess:
		c.add("assessment", "must be linked_unexpected_access or unlinked_unexpected_access")
	case r.Assessment != want:
		c.add("assessment", "must be %s, because %s", want, why)
	case a.Type != action:
		c.add("recommended_action.type", "must be %s for %s", action, want)
	}

	c.missingEvidence(r.MissingEvidence, f.missingEvidence())
	c.linkClaim(r.Link, f)
	c.jobClaims(r.JobActivity, f)
	c.focus(r.Focus, f)
	return c.problems
}

// excuseWords call an access fine. A report on an unexpected access must
// not use them, because nothing in its evidence shows why the access
// happened.
var excuseWords = []string{"explained", "expected", "benign", "harmless", "legitimate", "routine", "authorized", "authorised"}

// noExcuse checks that a text does not call the access fine. As for proof
// words, "not" or "no" right before the word lets it pass, so "not
// expected" and "unexpected" are fine.
func (c *checker) noExcuse(field, s string) {
	ws := wordsOf(s)
	for i, w := range ws {
		if !slices.Contains(excuseWords, w.lower) {
			continue
		}
		if i > 0 && (ws[i-1].lower == "not" || ws[i-1].lower == "no") && strings.TrimSpace(s[ws[i-1].end:w.start]) == "" {
			continue
		}
		c.add(field, "must not call the access %q: the evidence shows at most which job made it, not why", w.lower)
		return
	}
}

// jobCountPattern finds a job count in an observation, such as "Job W1
// made 3 requests through 2 operations".
var jobCountPattern = regexp.MustCompile(`(?i)\b(W[1-9][0-9]{0,8})\s+made\s+(\d+)\s+requests?(?:\s+through\s+(\d+)\s+operations?)?`)

// jobCounts checks the job counts that an observation states against the
// job_activity result of that job. The observation must cite the result.
func (c *checker) jobCounts(field string, o Observation, f AccessFacts) {
	for _, m := range jobCountPattern.FindAllStringSubmatch(o.Text, -1) {
		ref := strings.ToUpper(m[1])
		j, ok := f.Jobs[ref]
		if !ok || !slices.Contains(f.LinkedJobRefs(), ref) {
			c.add(field+".text", "counts the requests of %s, but no job_activity result for a linked %s exists", ref, ref)
			continue
		}
		requests, _ := strconv.Atoi(m[2])
		operations := j.Operations
		if m[3] != "" {
			operations, _ = strconv.Atoi(m[3])
		}
		if requests != j.Requests || operations != j.Operations {
			c.add(field+".text", "must repeat the job_activity result %s: %s made %d requests through %d operations", j.EvidenceID, ref, j.Requests, j.Operations)
		}
		if !slices.Contains(o.Evidence, j.EvidenceID) {
			c.add(field+".evidence", "must cite the job_activity result %s, which counts the requests of %s", j.EvidenceID, ref)
		}
	}
}

func (c *checker) missingEvidence(got, want []string) {
	for i, code := range got {
		if !knownMissingCode(code) {
			c.add(fmt.Sprintf("missing_evidence[%d]", i), "is not a missing evidence code")
		}
	}
	if !sameSet(got, want) {
		if len(want) == 0 {
			c.add("missing_evidence", "must be empty, because the evidence lacks nothing that the rules name")
		} else {
			c.add("missing_evidence", "must list exactly %s", strings.Join(want, ", "))
		}
	}
}

func (c *checker) linkClaim(got LinkClaim, f AccessFacts) {
	want := f.linkClaim()
	if got.Requests != want.Requests || got.Linked != want.Linked || !sameSet(got.JobRefs, want.JobRefs) || !sameSet(got.UploadRefs, want.UploadRefs) {
		switch {
		case f.Link == nil:
			c.add("link", "no link_request result for the signal window exists, so it must be requests 0, linked 0, job_refs [] and upload_refs []")
		case f.Challenge != "":
			c.add("link", "%s shows that the link of %s no longer holds, so it must be requests %d, linked 0, job_refs [] and upload_refs []",
				f.Challenge, f.Link.EvidenceID, want.Requests)
		default:
			c.add("link", "must repeat the link_request result %s: requests %d, linked %d, job_refs [%s], upload_refs [%s]",
				f.Link.EvidenceID, want.Requests, want.Linked, strings.Join(want.JobRefs, ", "), strings.Join(want.UploadRefs, ", "))
		}
	}
	c.cites("link.evidence", got.Evidence, 0)
	if !sameSet(got.Evidence, want.Evidence) {
		switch {
		case f.Link == nil:
			c.add("link.evidence", "must be empty, because no link_request result for the signal window exists")
		case f.Challenge != "":
			c.add("link.evidence", "must cite %s and %s and nothing else", f.Link.EvidenceID, f.Challenge)
		default:
			c.add("link.evidence", "must cite the link_request result %s and nothing else", f.Link.EvidenceID)
		}
	}
}

func (c *checker) jobClaims(got []JobActivityClaim, f AccessFacts) {
	linked := f.LinkedJobRefs()
	want := f.jobClaims()
	seen := map[string]bool{}
	for i, jc := range got {
		field := fmt.Sprintf("job_activity[%d]", i)
		name := "this job ref"
		if workerJobRefPattern.MatchString(jc.JobRef) {
			name = jc.JobRef
		}
		c.cites(field+".evidence", jc.Evidence, 1)
		j, ok := f.Jobs[jc.JobRef]
		switch {
		case seen[jc.JobRef]:
			c.add(field+".job_ref", "repeats %s", name)
		case !slices.Contains(linked, jc.JobRef):
			c.add(field+".job_ref", "%s is not a job that the link_request result for the signal window links", name)
		case !ok:
			c.add(field, "no job_activity result exists for %s, so list job_activity_unknown in missing_evidence instead", name)
		default:
			if jc.Requests != j.Requests || jc.Operations != j.Operations || !sameCount(jc.DistinctRecords, j.DistinctRecords) {
				c.add(field, "must repeat the job_activity result %s: requests %d, operations %d, distinct_records %s",
					j.EvidenceID, j.Requests, j.Operations, countText(j.DistinctRecords))
			}
			if !slices.Equal(jc.Evidence, []string{j.EvidenceID}) {
				c.add(field+".evidence", "must cite the job_activity result %s and nothing else", j.EvidenceID)
			}
		}
		seen[jc.JobRef] = true
	}
	for _, w := range want {
		if !seen[w.JobRef] {
			c.add("job_activity", "must repeat the job_activity result %s for %s", w.Evidence[0], w.JobRef)
		}
	}
}

// sameSet reports whether a and b hold the same strings, with no repeats in
// a.
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y) && len(slices.Compact(x)) == len(a)
}

func sameCount(a, b *int) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func countText(n *int) string {
	if n == nil {
		return "null"
	}
	return fmt.Sprint(*n)
}
