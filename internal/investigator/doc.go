// Package investigator is the service that runs on the investigator Sprite.
//
// The detector wakes it with a signed POST /v1/jobs/run and keeps the request
// open while the job runs, which keeps the Sprite awake. The service checks
// the wake signature headers before it reads the body, then the signature
// over the body, then runs the job's recipe:
//
//   - integration-activity.v1 (the Expert) lets a model choose evidence
//     queries within fixed limits: five model calls, twelve tool calls, the
//     job deadline and a cost cap. The model must gather match_jobs,
//     summarize_exposure and check_advisory for the signal window before
//     submit_report, and the report must pass report.Validate. One repair
//     round is allowed. Config.ActivityPrompt selects the prompt: expert.v5
//     names every call, and expert.v6 enforces match_jobs and
//     compare_activity first and leaves get_deployment and
//     get_identity_history to the model. expert.v7, the default, is
//     expert.v6 that also works without job history: a missing match_jobs
//     answer leaves approval unknown and the job goes on. It offers
//     compare_response_shape as one more tool that the model may choose.
//   - integration-triage.v1 (the Guard) lets a smaller model make one
//     evidence query and submit a triage.
//   - access.v1 (the Expert) investigates one unexpected access within five
//     model calls and eight tool calls. link_request must answer for the
//     signal window before any other evidence tool. It links only the
//     request that the signal names. With a verified link the model follows
//     the job with job_activity, which checks the link again; without a
//     link, or after the link changed, it looks at the credential's other
//     uses with compare_activity. The report must pass report.ValidateAccess,
//     with one repair round. The detector sends it for a case that names exactly
//     one request.
//   - sign-in.v1 (the Expert) follows the sessions that started during a
//     surge of failed sign-ins, within five model calls and seven tool
//     calls. sessions_started must answer before session_activity. The
//     model chooses which sessions to follow, at most four, and submits a
//     report.SignInJudgment. report.BuildSignIn adds every count from the
//     evidence, and the report must pass report.ValidateSignIn, with one
//     repair round. The case names no
//     credential, so the signal names none either. Its signal carries
//     successful_sign_ins, the detector's count from the logs, which the facts
//     compare with the sessions that arrived. The detector sends it for a case
//     of baseline_sign_in_failures.
//   - watch.v1 (the Expert) answers an operator's question about a match of
//     a watch, within six model calls and ten tool calls. The model chooses
//     every query over the case's request copy with compare_periods and
//     summarize_requests, and compare_periods must answer once before the
//     report. The report must pass report.ValidateWatch, with one repair
//     round. The question goes to the model provider in its own field of
//     the first message, and never into the system prompt. The message says
//     whether a caller is watched, as C1, and never names the caller.
//
// Facts come from report.BuildFacts, the same function the detector uses. A
// result for a window other than the signal window stays citable, but it is
// never a fact, so a narrow or empty window cannot decide the case.
//
// Every evidence call carries its origin: the model turn, the initiator,
// the recipe's need for the tool from toolNeeds, and the prompt version.
// Every evidence result is filtered again through a per-tool allowlist before
// it reaches the model. When the model fails, runs out of budget, calls or
// time, or submits two invalid reports, the Expert gathers the missing
// signal-window evidence itself and returns report.Deterministic with status
// needs_human. For access.v1 it takes the recipe's branch itself and returns
// report.DeterministicAccess. For sign-in.v1 it follows the listed sessions
// with a new operation first, then those whose accounts have the fewest
// earlier sessions, with the session calls that the job has left, and
// builds the report from report.RuleSignInJudgment. For watch.v1 it asks the
// fixed questions of report.WatchRuleQueries and returns
// report.DeterministicWatch. When the
// model connector is not connected,
// every job runs that way.
//
// The cost cap applies per job. It reserves each call's highest possible
// cost before the call, including a configured fallback model. A monthly
// cap across jobs is future work.
//
// The state directory holds two files of JSON lines: the accepted wake
// nonces, so a replayed request fails after a restart too, and the finished
// job results for 24 hours, so the detector's retry of a job ID gets the same
// answer after the Sprite restarts its services on a wake. A job that was
// running when the process died runs again on retry. Without a working
// state directory the service does not start, and a nonce that cannot be
// written refuses the request with 503.
//
// Routes:
//
//	POST /v1/jobs/run  run one job and return its result
//	GET  /healthz      report whether a model is connected
//
// The service holds no secrets. It must never send model reasoning, prompts,
// model error text or evidence data to a log or to the trace, act on
// anything it finds, or return a model report that failed validation.
package investigator
