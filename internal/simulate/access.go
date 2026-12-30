package simulate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The upload worker's installation. Its thumbnail worker reads guest
// records through the guest API. Today the detector opens its case with the
// region rule: the read comes from a region outside the worker's baseline.
const (
	workerService     = "guest-api"
	workerIntegration = "thumbnail-worker"
	workerCredential  = "cred-thumb"
	workerPrincipal   = "thumbnail-worker"
	workerScope       = "guests.records"
	workerReadRegion  = "fly-ams"
	guestOperation    = "GET /v1/guests/{id}"
	installationName  = "nw-simulate"
	workerPerMin      = 4
	// toolSubmitAccessReport is the terminal tool of the access recipe.
	toolSubmitAccessReport = "submit_access_report"
)

// workerRequest is one request of the worker: its response receipt and,
// when gateway is set, the gateway's record of it.
type workerRequest struct {
	ref, job, operation, record, region string
	at                                  time.Time
	gateway                             bool
}

// workerTraffic is the worker's story around the minute. The variant's
// hour work comes first, with gateway records but no job. The scheduler
// creates job 1 for upload 1 and job 2 for upload 2 in the same second.
// Each job reads its upload and writes a thumbnail in the minute before. At
// 15 seconds into the minute the guest API returns one guest record to the
// worker's credential, and the gateway attaches job 2 to that read, unless
// the variant says that the gateway lost its record.
func workerTraffic(minute time.Time, v accessVariant) (read workerRequest, all []workerRequest) {
	for _, w := range v.hour {
		for m := w.from; m <= w.to; m += 2 {
			all = append(all, workerRequest{newRequestRef(), "", "GET /v1/uploads/{id}", "upload-rec-hour", w.region,
				minute.Add(time.Duration(m) * time.Minute), false})
		}
	}
	jobRegion := v.jobRegion
	if jobRegion == "" {
		jobRegion = homeRegion
	}
	for i, n := range []string{"1", "2"} {
		at := minute.Add(-20*time.Second + time.Duration(i)*time.Second)
		all = append(all,
			workerRequest{newRequestRef(), "job-" + n, "GET /v1/uploads/{id}", "upload-rec-" + n, jobRegion, at, true},
			workerRequest{newRequestRef(), "job-" + n, "PUT /v1/uploads/{id}/thumbnail", "upload-rec-" + n, jobRegion, at.Add(10 * time.Second), true})
	}
	read = workerRequest{newRequestRef(), "job-2", guestOperation, "guest-0042", workerReadRegion, minute.Add(15 * time.Second), v.linked}
	return read, append(all, read)
}

// heldChanges are the signed change records of a variant that the story
// does not send at once: the late ones and the timed ones.
type heldChanges struct {
	late, timed []receipt.Envelope
}

// sendAccess delivers the worker's story through the real HTTP APIs: the
// response receipts, the gateway records, the signed job records and the
// signed change records reach the evidence service before the one read
// event, with its operation, reaches the detector. It returns the change
// records that it holds back.
func (st *stack) sendAccess(ctx context.Context, minute time.Time, v accessVariant) (heldChanges, error) {
	read, all := workerTraffic(minute, v)
	receipts := struct {
		Receipts []receiptJSON `json:"receipts"`
	}{}
	type gatewayJSON struct {
		Installation  string    `json:"installation"`
		Environment   string    `json:"environment"`
		Service       string    `json:"service"`
		RequestRef    string    `json:"request_ref"`
		CredentialRef string    `json:"credential_ref"`
		PrincipalRef  string    `json:"principal_ref"`
		JobRef        string    `json:"job_ref"`
		Operation     string    `json:"operation"`
		ObservedAt    time.Time `json:"observed_at"`
	}
	gateway := struct {
		Records []gatewayJSON `json:"records"`
	}{}
	for _, r := range all {
		receipts.Receipts = append(receipts.Receipts, receiptJSON{
			RequestRef: r.ref, CredentialRef: workerCredential, IntegrationRef: workerIntegration, RegionRef: r.region,
			ObservedAt: r.at, Outcome: ingest.OutcomeSuccess, RecordRefs: []string{r.record},
		})
		if r.gateway {
			gateway.Records = append(gateway.Records, gatewayJSON{
				Installation: installationName, Environment: environment, Service: workerService, RequestRef: r.ref,
				CredentialRef: workerCredential, PrincipalRef: workerPrincipal, JobRef: r.job, Operation: r.operation, ObservedAt: r.at,
			})
		}
	}
	if err := st.post(ctx, st.evidenceURL+"/v1/receipts", st.secrets.receipts, receipts); err != nil {
		return heldChanges{}, fmt.Errorf("send response receipts: %w", err)
	}
	if err := st.post(ctx, st.evidenceURL+"/v1/gateway/records", st.secrets.gateway, gateway); err != nil {
		return heldChanges{}, fmt.Errorf("send gateway records: %w", err)
	}
	created := minute.Add(-30 * time.Second)
	for _, n := range []string{"1", "2"} {
		env, err := receipt.SignJobRecord(st.secrets.schedulerKey, receipt.JobRecord{
			Installation: installationName, Environment: environment, Service: workerService, JobRef: "job-" + n,
			PrincipalRef: workerPrincipal, UploadRef: "upload-" + n, CreatedAt: created, SignedAt: created.Add(time.Second),
		})
		if err != nil {
			return heldChanges{}, err
		}
		if err := st.post(ctx, st.evidenceURL+"/v1/scheduler/jobs", st.secrets.scheduler, env); err != nil {
			return heldChanges{}, fmt.Errorf("send a job record: %w", err)
		}
	}
	held, err := st.sendChanges(ctx, minute, v)
	if err != nil {
		return heldChanges{}, err
	}
	events := struct {
		Events []eventJSON `json:"events"`
	}{[]eventJSON{{
		Schema: ingest.SchemaVersion, Source: eventSource, EventID: "evt-" + newRequestRef(),
		ObservedAt: read.at.Format(time.RFC3339Nano), Service: workerService, Environment: environment,
		Kind: ingest.KindReadCompleted, IntegrationRef: workerIntegration, CredentialRef: workerCredential,
		RequestRef: read.ref, RegionRef: read.region, Outcome: ingest.OutcomeSuccess, Operation: guestOperation,
	}}}
	if err := st.post(ctx, st.intakeURL+"/v1/events", st.secrets.accessAudit, events); err != nil {
		return heldChanges{}, fmt.Errorf("send the access event: %w", err)
	}
	return held, nil
}

// sendChanges signs the variant's change records with the change source's
// key, numbers them in order and sends those that it does not hold back. A
// withheld record keeps its number but is never signed. Without a change
// source it sends nothing.
func (st *stack) sendChanges(ctx context.Context, minute time.Time, v accessVariant) (heldChanges, error) {
	var held heldChanges
	if !v.history {
		return held, nil
	}
	now := time.Now().UTC().Add(-time.Second)
	handovers := 0
	for i, c := range v.changes {
		at := minute.Add(c.at)
		if c.now {
			at = now
		}
		r := receipt.ChangeRecord{
			Installation: installationName, Environment: environment, CredentialRef: workerCredential,
			Sequence: int64(i + 1), ChangeRef: fmt.Sprintf("chk-%d", i+1), Kind: receipt.ChangeCheckpoint,
			EffectiveAt: at, CoverageThrough: at, SignedAt: now,
		}
		if c.handover {
			r.Kind, r.ChangeRef = receipt.ChangeHandover, fmt.Sprintf("chg-%d", i+1)
			r.FromOwner, r.ToOwner = owners[handovers], owners[handovers+1]
			handovers++
		}
		if c.withheld {
			continue
		}
		env, err := receipt.SignChangeRecord(st.secrets.changesKey, r)
		if err != nil {
			return held, err
		}
		switch {
		case c.late:
			held.late = append(held.late, env)
		case c.timed:
			held.timed = append(held.timed, env)
		default:
			if err := st.post(ctx, st.evidenceURL+"/v1/changes", st.secrets.changes, env); err != nil {
				return held, fmt.Errorf("send a change record: %w", err)
			}
		}
	}
	return held, nil
}

// sendLateChanges sends the late change records once the case holds an
// ownership_history answer with partial coverage, so the first answer never
// sees them, and sends the time they arrived to arrived. No investigator
// gets a signal: one that asks again relies on the evidence service's wait.
func (st *stack) sendLateChanges(ctx context.Context, late []receipt.Envelope, arrived chan<- time.Time) {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		list, err := st.operator.Incidents(ctx)
		if err != nil || len(list) == 0 {
			continue
		}
		v, _, err := st.operator.Incident(ctx, list[len(list)-1].CaseID)
		if err != nil || !slices.ContainsFunc(v.Evidence, func(e detector.EvidenceView) bool {
			return e.Tool == report.ToolOwnershipHistory && e.Coverage == "partial"
		}) {
			continue
		}
		st.sendHeld(ctx, late, arrived)
		return
	}
}

// sendTimedChanges sends the timed change records at the time at, whatever
// any investigator has done by then, and sends that time to arrived.
func (st *stack) sendTimedChanges(ctx context.Context, timed []receipt.Envelope, at time.Time, arrived chan<- time.Time) {
	t := time.NewTimer(time.Until(at))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}
	st.sendHeld(ctx, timed, arrived)
}

// sendHeld sends held change records, and then the time to arrived.
func (st *stack) sendHeld(ctx context.Context, envs []receipt.Envelope, arrived chan<- time.Time) {
	for _, env := range envs {
		if err := st.post(ctx, st.evidenceURL+"/v1/changes", st.secrets.changes, env); err != nil {
			return
		}
	}
	arrived <- time.Now()
}

// accessFinished reports that an access case reached its end: the
// investigator's answer is on record, the detector shows a report or calls the
// answer unverified, and the page with the finding reached the gateway.
// The detector checks an access answer only when it arrives, so a view without
// a report then stays without one.
func accessFinished(v detector.CaseView) bool {
	return (v.Report != nil || v.Verification == "unverified") &&
		slices.ContainsFunc(v.Jobs, func(j detector.JobView) bool { return j.Result != nil }) &&
		slices.ContainsFunc(v.Deliveries, func(d detector.DeliveryView) bool {
			return d.Kind == "page" && d.Status == "accepted" && strings.Contains(d.Symptom, "Investigation finished")
		})
}

// fillAccess copies the parts of an access case that a run checks: the
// evidence calls in order, the detector's own link check, the missing
// evidence, the checked focus and how many calls the report does not use.
func (r *RunResult) fillAccess(v detector.CaseView) {
	for _, e := range v.Evidence {
		switch {
		case e.Tool == report.ToolLinkCheck:
			var d struct {
				LinkStatus string `json:"link_status"`
			}
			if json.Unmarshal(e.Strict, &d) == nil {
				r.LinkCheck = d.LinkStatus
			}
		case e.Kind == "tool":
			r.AccessCalls = append(r.AccessCalls, e.Tool)
		}
	}
	if a := v.Access; a != nil {
		r.MissingEvidence = a.MissingEvidence
		r.Focus = string(a.Focus.Kind)
		r.ReviewMinutes = a.Focus.ReviewMinutes()
		r.Settled = a.Settled
		r.OwnerRef, r.SkipOwnerRef = a.Focus.OwnerRef, a.Focus.SkipOwnerRef
	}
	r.WastedCalls, r.RepeatedRefusals = callUse(v, r.minute)
	r.fillTiming(v)
	for _, d := range v.Deliveries {
		if d.Kind == "page" && d.UpdateNo == 1 {
			r.PageText = d.Symptom
		}
	}
}

// CallTiming is one evidence call of an access case. The times run from the
// moment the detector accepted the access event. WaitedMS is how long the
// evidence service held the call before it answered.
type CallTiming struct {
	Tool            string  `json:"tool"`
	Coverage        string  `json:"coverage"`
	AskedSeconds    float64 `json:"asked_seconds"`
	AnsweredSeconds float64 `json:"answered_seconds"`
	Waited          bool    `json:"waited"`
	WaitedMS        int64   `json:"waited_ms"`
}

// fillTiming records when each evidence call was asked and answered, when
// a held change record arrived and when the investigator stopped. A call is
// asked when the evidence service took it, and answered after the time
// that the service says it held the call.
func (r *RunResult) fillTiming(v detector.CaseView) {
	since := func(t time.Time) float64 { return seconds(t.Sub(r.trafficIn)) }
	var held int64
	for _, e := range v.Evidence {
		if e.Kind != "tool" || e.Tool == report.ToolLinkCheck {
			continue
		}
		var w struct {
			Waited   bool  `json:"waited"`
			WaitedMS int64 `json:"waited_ms"`
		}
		_ = json.Unmarshal(e.Operator, &w)
		held += w.WaitedMS
		r.Timing = append(r.Timing, CallTiming{Tool: e.Tool, Coverage: e.Coverage, Waited: w.Waited, WaitedMS: w.WaitedMS,
			AskedSeconds: since(e.CollectedAt), AnsweredSeconds: since(e.CollectedAt.Add(time.Duration(w.WaitedMS) * time.Millisecond))})
	}
	r.HeldSeconds = seconds(time.Duration(held) * time.Millisecond)
	if !r.changeAt.IsZero() {
		r.ChangeSeconds = since(r.changeAt)
	}
	var stopped time.Time
	for _, j := range v.Jobs {
		if j.Result == nil {
			continue
		}
		for _, t := range j.Result.Trace {
			if t.At.After(stopped) {
				stopped = t.At
			}
		}
	}
	if !stopped.IsZero() {
		r.StoppedSeconds = since(stopped)
	}
}

// firstHistoryWaited reports whether the first ownership_history call of
// the run waited. It never may: only a repeated call waits.
func (r RunResult) firstHistoryWaited() bool {
	i := slices.IndexFunc(r.Timing, func(c CallTiming) bool { return c.Tool == report.ToolOwnershipHistory })
	return i >= 0 && r.Timing[i].Waited
}

// nextAccessStep plays the owner's flowchart with report.FlowchartNext, and
// then submits the report that the rules permit. It never waits itself: a
// repeated ownership_history call waits at the evidence service, as a real
// model's call does.
func (c conversation) nextAccessStep() (model.Response, error) {
	f := c.accessFacts()
	next, ok := report.FlowchartNext(f, c.countCalls)
	if !ok {
		r := report.DeterministicAccess(f)
		return c.toolUse(call{toolSubmitAccessReport, struct {
			Assessment        report.Assessment         `json:"assessment"`
			Summary           string                    `json:"summary"`
			Observations      []report.Observation      `json:"observations"`
			Hypotheses        []report.Hypothesis       `json:"hypotheses"`
			Unknowns          []string                  `json:"unknowns"`
			MissingEvidence   []string                  `json:"missing_evidence"`
			RecommendedAction report.Action             `json:"recommended_action"`
			Link              report.LinkClaim          `json:"link"`
			JobActivity       []report.JobActivityClaim `json:"job_activity"`
			Focus             report.FocusClaim         `json:"focus"`
		}{r.Assessment, r.Summary, r.Observations, r.Hypotheses, r.Unknowns, r.MissingEvidence, r.RecommendedAction, r.Link,
			r.JobActivity, r.Focus}})
	}
	if next.Tool == report.ToolJobActivity {
		return c.toolUse(call{next.Tool, struct {
			JobRef string `json:"job_ref"`
		}{next.JobRef}})
	}
	return c.toolUse(call{next.Tool, windowArgs{Start: next.WindowStart.UTC(), End: next.WindowEnd.UTC()}})
}

// countCalls counts the earlier calls of a flowchart step: the same tool
// with the same window, or with the same job ref.
func (c conversation) countCalls(fc report.FlowchartCall) int {
	n := 0
	for _, a := range c.calls {
		if a.tool != fc.Tool {
			continue
		}
		var args struct {
			windowArgs
			JobRef string `json:"job_ref"`
		}
		if json.Unmarshal(a.args, &args) != nil {
			continue
		}
		if args.JobRef == fc.JobRef && args.Start.Equal(fc.WindowStart) && args.End.Equal(fc.WindowEnd) {
			n++
		}
	}
	return n
}

// accessFacts decides what the tool results establish about the access,
// with the rules that the investigator and the detector apply.
func (c conversation) accessFacts() report.AccessFacts {
	var items []report.EvidenceItem
	for _, a := range c.calls {
		var r toolResult
		if a.tool == toolSubmitAccessReport || json.Unmarshal(a.content, &r) != nil || r.EvidenceID == "" {
			continue
		}
		it := report.EvidenceItem{EvidenceID: r.EvidenceID, Tool: a.tool, Status: r.Status, Coverage: r.Coverage,
			ErrorCode: r.ErrorCode, Data: r.Data}
		var w windowArgs
		if json.Unmarshal(a.args, &w) == nil && !slices.Contains(r.Gaps, "window_clamped") {
			it.WindowStart, it.WindowEnd = w.Start, w.End
		}
		items = append(items, it)
	}
	s := c.signal
	return report.BuildAccessFacts(report.Signal{
		EvidenceID: s.EvidenceID, IntegrationRef: s.IntegrationRef, WindowStart: s.WindowStart, WindowEnd: s.WindowEnd,
		ObservedRequests: s.ObservedRequests, ExpectedRequests: s.ExpectedRequests,
		RegionsObserved: s.RegionsObserved, RegionsExpected: s.RegionsExpected,
	}, items)
}

func writeAccessTraffic(w io.Writer, cfg Config, r RunResult) {
	v, _ := lookupVariant(r.Scenario)
	fmt.Fprintf(w, "Traffic around the minute %s UTC, sent through the real APIs with the real tokens:\n", r.minute.Format("15:04"))
	for _, h := range v.hour {
		fmt.Fprintf(w, "  hour       the credential reads uploads from %s, from minute %d to minute %d\n", h.region, h.from, h.to)
	}
	fmt.Fprintf(w, "  jobs       the scheduler creates job 1 for upload 1 and job 2 for upload 2 in the same second, in signed job records\n")
	fmt.Fprintf(w, "  job work   each job reads its upload and writes a thumbnail, with a gateway record for every request\n")
	fmt.Fprintf(w, "  read       one guest record goes to the %s credential from %s, outside the detector's baseline\n", workerIntegration, workerReadRegion)
	if v.evidenceRegions != nil {
		fmt.Fprintf(w, "  baseline   the evidence service's baseline for the credential lists %s\n", strings.Join(v.evidenceRegions, " and "))
	}
	if v.linked {
		fmt.Fprintf(w, "  gateway    the gateway attaches job 2 to that read\n")
	} else {
		fmt.Fprintf(w, "  gateway    the gateway lost its record of that read\n")
	}
	switch {
	case !v.history:
		fmt.Fprintf(w, "  changes    no change source is connected\n")
	default:
		for i, c := range v.changes {
			what := "a checkpoint that covers the time up to " + offsetText(c.at)
			switch {
			case c.handover:
				what = "a handover to a new owner at " + offsetText(c.at)
			case c.now:
				what = "a checkpoint that covers the time up to its sending"
			}
			switch {
			case c.late:
				what += ", sent only after the first ownership_history answer"
			case c.timed:
				what += fmt.Sprintf(", sent %s after the detector accepted the access event", cfg.releaseDelay)
			case c.withheld:
				what += ", never sent"
			}
			fmt.Fprintf(w, "  changes    record %d: %s\n", i+1, what)
		}
	}
	fmt.Fprintln(w)
}

// offsetText names a time relative to the start of the signal minute, such
// as "minute -20" or "minute -20, second 5".
func offsetText(d time.Duration) string {
	m, rest := d/time.Minute, d%time.Minute
	if rest < 0 {
		m, rest = m-1, rest+time.Minute
	}
	if rest == 0 {
		return fmt.Sprintf("minute %d", m)
	}
	return fmt.Sprintf("minute %d, second %g", m, rest.Seconds())
}
