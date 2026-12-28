package simulate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/ingest"
	"github.com/DavidBachmann/nightwatch/internal/model"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/watchman"
)

// The upload worker's installation. Its thumbnail worker reads guest
// records through the guest API. Today Watchman opens its case with the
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

// sendAccess delivers the worker's story through the real HTTP APIs: the
// response receipts, the gateway records, the signed job records and the
// signed change records reach the evidence service before the one read
// event, with its operation, reaches Watchman. It returns the late change
// records, signed but not sent.
func (st *stack) sendAccess(ctx context.Context, minute time.Time, v accessVariant) ([]receipt.Envelope, error) {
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
		return nil, fmt.Errorf("send response receipts: %w", err)
	}
	if err := st.post(ctx, st.evidenceURL+"/v1/gateway/records", st.secrets.gateway, gateway); err != nil {
		return nil, fmt.Errorf("send gateway records: %w", err)
	}
	created := minute.Add(-30 * time.Second)
	for _, n := range []string{"1", "2"} {
		env, err := receipt.SignJobRecord(st.secrets.schedulerKey, receipt.JobRecord{
			Installation: installationName, Environment: environment, Service: workerService, JobRef: "job-" + n,
			PrincipalRef: workerPrincipal, UploadRef: "upload-" + n, CreatedAt: created, SignedAt: created.Add(time.Second),
		})
		if err != nil {
			return nil, err
		}
		if err := st.post(ctx, st.evidenceURL+"/v1/scheduler/jobs", st.secrets.scheduler, env); err != nil {
			return nil, fmt.Errorf("send a job record: %w", err)
		}
	}
	late, err := st.sendChanges(ctx, minute, v)
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("send the access event: %w", err)
	}
	return late, nil
}

// sendChanges signs the variant's change records with the change source's
// key, numbers them in order and sends those that are not late. Without a
// change source it sends nothing.
func (st *stack) sendChanges(ctx context.Context, minute time.Time, v accessVariant) ([]receipt.Envelope, error) {
	if !v.history {
		return nil, nil
	}
	now := time.Now().UTC().Add(-time.Second)
	var late []receipt.Envelope
	handovers := 0
	for i, c := range v.changes {
		at := minute.Add(time.Duration(c.at) * time.Minute)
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
		env, err := receipt.SignChangeRecord(st.secrets.changesKey, r)
		if err != nil {
			return nil, err
		}
		if c.late {
			late = append(late, env)
			continue
		}
		if err := st.post(ctx, st.evidenceURL+"/v1/changes", st.secrets.changes, env); err != nil {
			return nil, fmt.Errorf("send a change record: %w", err)
		}
	}
	return late, nil
}

// sendLateChanges sends the late change records once the case holds an
// ownership_history answer with partial coverage, and then closes ready.
// So the first answer never sees them, and an investigator that asks again
// after ready closes always does.
func (st *stack) sendLateChanges(ctx context.Context, late []receipt.Envelope, ready chan<- struct{}) {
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
		if err != nil || !slices.ContainsFunc(v.Evidence, func(e watchman.EvidenceView) bool {
			return e.Tool == report.ToolOwnershipHistory && e.Coverage == "partial"
		}) {
			continue
		}
		for _, env := range late {
			if err := st.post(ctx, st.evidenceURL+"/v1/changes", st.secrets.changes, env); err != nil {
				return
			}
		}
		close(ready)
		return
	}
}

// accessFinished reports that an access case reached its end: the
// investigator's answer is on record, Watchman shows a report or calls the
// answer unverified, and the page with the finding reached the gateway.
// Watchman checks an access answer only when it arrives, so a view without
// a report then stays without one.
func accessFinished(v watchman.CaseView) bool {
	return (v.Report != nil || v.Verification == "unverified") &&
		slices.ContainsFunc(v.Jobs, func(j watchman.JobView) bool { return j.Result != nil }) &&
		slices.ContainsFunc(v.Deliveries, func(d watchman.DeliveryView) bool {
			return d.Kind == "page" && d.Status == "accepted" && strings.Contains(d.Symptom, "Investigation finished")
		})
}

// fillAccess copies the parts of an access case that a run checks: the
// evidence calls in order, Watchman's own link check, the missing
// evidence, the checked focus and how many calls the report does not use.
func (r *RunResult) fillAccess(v watchman.CaseView) {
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
	for _, d := range v.Deliveries {
		if d.Kind == "page" && d.UpdateNo == 1 {
			r.PageText = d.Symptom
		}
	}
}

// nextAccessStep plays the owner's flowchart with report.FlowchartNext, and
// then submits the report that the rules permit. When the flowchart waits
// for the change source, it waits for historyReady; a nil channel means
// that nothing is late, so it asks again at once.
func (c conversation) nextAccessStep(ctx context.Context, historyReady <-chan struct{}) (model.Response, error) {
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
	if next.Wait && historyReady != nil {
		select {
		case <-historyReady:
		case <-ctx.Done():
			return model.Response{}, ctx.Err()
		}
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
// with the rules that the investigator and Watchman apply.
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

func writeAccessTraffic(w io.Writer, r RunResult) {
	v, _ := lookupVariant(r.Scenario)
	fmt.Fprintf(w, "Traffic around the minute %s UTC, sent through the real APIs with the real tokens:\n", r.minute.Format("15:04"))
	for _, h := range v.hour {
		fmt.Fprintf(w, "  hour       the credential reads uploads from %s, from minute %d to minute %d\n", h.region, h.from, h.to)
	}
	fmt.Fprintf(w, "  jobs       the scheduler creates job 1 for upload 1 and job 2 for upload 2 in the same second, in signed job records\n")
	fmt.Fprintf(w, "  job work   each job reads its upload and writes a thumbnail, with a gateway record for every request\n")
	fmt.Fprintf(w, "  read       one guest record goes to the %s credential from %s, outside Watchman's baseline\n", workerIntegration, workerReadRegion)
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
			what := fmt.Sprintf("a checkpoint that covers the time up to minute %d", c.at)
			switch {
			case c.handover:
				what = fmt.Sprintf("a handover to a new owner at minute %d", c.at)
			case c.now:
				what = "a checkpoint that covers the time up to its sending"
			}
			if c.late {
				what += ", sent only after the first ownership_history answer"
			}
			fmt.Fprintf(w, "  changes    record %d: %s\n", i+1, what)
		}
	}
	fmt.Fprintln(w)
}
