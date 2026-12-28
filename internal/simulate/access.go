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

func accessScenario(s Scenario) bool { return s == UploadWorker || s == UploadWorkerUnlinked }

// workerRequest is one request of the worker: its response receipt and,
// when gateway is set, the gateway's record of it.
type workerRequest struct {
	ref, job, operation, record, region string
	at                                  time.Time
	gateway                             bool
}

// workerTraffic is the worker's story around the minute. The scheduler
// creates job 1 for upload 1 and job 2 for upload 2 in the same second. Each
// job reads its upload and writes a thumbnail in the minute before. At 15
// seconds into the minute the guest API returns one guest record to the
// worker's credential, and the gateway attaches job 2 to that read, unless
// the gateway lost its record.
func workerTraffic(minute time.Time, linked bool) (read workerRequest, all []workerRequest) {
	for i, n := range []string{"1", "2"} {
		at := minute.Add(-20*time.Second + time.Duration(i)*time.Second)
		all = append(all,
			workerRequest{newRequestRef(), "job-" + n, "GET /v1/uploads/{id}", "upload-rec-" + n, homeRegion, at, true},
			workerRequest{newRequestRef(), "job-" + n, "PUT /v1/uploads/{id}/thumbnail", "upload-rec-" + n, homeRegion, at.Add(10 * time.Second), true})
	}
	read = workerRequest{newRequestRef(), "job-2", guestOperation, "guest-0042", workerReadRegion, minute.Add(15 * time.Second), linked}
	return read, append(all, read)
}

// sendAccess delivers the worker's story through the real HTTP APIs: the
// response receipts, the gateway records and the signed job records reach
// the evidence service before the one read event, with its operation,
// reaches Watchman.
func (st *stack) sendAccess(ctx context.Context, minute time.Time, linked bool) error {
	read, all := workerTraffic(minute, linked)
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
		return fmt.Errorf("send response receipts: %w", err)
	}
	if err := st.post(ctx, st.evidenceURL+"/v1/gateway/records", st.secrets.gateway, gateway); err != nil {
		return fmt.Errorf("send gateway records: %w", err)
	}
	created := minute.Add(-30 * time.Second)
	for _, n := range []string{"1", "2"} {
		env, err := receipt.SignJobRecord(st.secrets.schedulerKey, receipt.JobRecord{
			Installation: installationName, Environment: environment, Service: workerService, JobRef: "job-" + n,
			PrincipalRef: workerPrincipal, UploadRef: "upload-" + n, CreatedAt: created, SignedAt: created.Add(time.Second),
		})
		if err != nil {
			return err
		}
		if err := st.post(ctx, st.evidenceURL+"/v1/scheduler/jobs", st.secrets.scheduler, env); err != nil {
			return fmt.Errorf("send a job record: %w", err)
		}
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
		return fmt.Errorf("send the access event: %w", err)
	}
	return nil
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
// evidence calls in order, Watchman's own link check and the missing
// evidence.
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
	}
	for _, d := range v.Deliveries {
		if d.Kind == "page" && d.UpdateNo == 1 {
			r.PageText = d.Symptom
		}
	}
}

// nextAccessStep plays the access recipe: link_request for the signal
// window first; with a link, job_activity for the linked job; without one,
// or when job_activity finds that the link changed, compare_activity for
// the signal window; then the report that the rules permit.
func (c conversation) nextAccessStep() (model.Response, error) {
	window := windowArgs{Start: c.signal.WindowStart.UTC(), End: c.signal.WindowEnd.UTC()}
	f := c.accessFacts()
	switch {
	case !c.called(report.ToolLinkRequest):
		return c.toolUse(call{report.ToolLinkRequest, window})
	case f.FullyLinked() && !c.called(report.ToolJobActivity):
		return c.toolUse(call{report.ToolJobActivity, struct {
			JobRef string `json:"job_ref"`
		}{f.LinkedJobRefs()[0]}})
	case !f.FullyLinked() && !c.called(report.ToolCompareActivity):
		return c.toolUse(call{report.ToolCompareActivity, window})
	}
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
	}{r.Assessment, r.Summary, r.Observations, r.Hypotheses, r.Unknowns, r.MissingEvidence, r.RecommendedAction, r.Link, r.JobActivity}})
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
	fmt.Fprintf(w, "Traffic around the minute %s UTC, sent through the real APIs with the real tokens:\n", r.minute.Format("15:04"))
	fmt.Fprintf(w, "  jobs       the scheduler creates job 1 for upload 1 and job 2 for upload 2 in the same second, in signed job records\n")
	fmt.Fprintf(w, "  job work   each job reads its upload and writes a thumbnail, with a gateway record for every request\n")
	fmt.Fprintf(w, "  read       one guest record goes to the %s credential from %s, outside its baseline\n", workerIntegration, workerReadRegion)
	if r.Scenario == UploadWorker {
		fmt.Fprintf(w, "  gateway    the gateway attaches job 2 to that read\n\n")
	} else {
		fmt.Fprintf(w, "  gateway    the gateway lost its record of that read\n\n")
	}
}
