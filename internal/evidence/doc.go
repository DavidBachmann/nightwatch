// Package evidence is the private evidence service.
//
// The service owns the audit data for investigations: response receipts from
// the application, signed job receipts and signed job records from the
// scheduler, request records from the API gateway, case signals and curated
// advisories from the detector, and, in the demo only, synthetic identity and
// deployment fixtures. Without fixtures_dir the identity and deployment
// tools answer with the source_not_configured gap, and without a gateway the
// link tools do. The scheduler is optional too. Without it, no job history
// is connected: the scheduler routes refuse every post, and match_jobs and
// the request check answer missing with job_source_not_connected. The
// service answers bounded tool calls from the investigator, who presents a
// case grant, and it serves a fuller operator projection to
// the detector. Before the detector drops a page, it sends the request refs of the
// case's reads to the request check, and the service counts which of exactly
// those requests have a response receipt and a signed job receipt. The
// check's strict projection holds counts only.
//
// A signal may name the one request it is about: its private request ID
// and operation. link_request ties that request, and no other, to a job and
// an upload. The request ID is the only key, and a response receipt in the
// signal window must name it for the case credential. The link needs
// exactly one gateway record for the request and exactly one job record for
// the job the gateway attached, both from this installation and the case's
// environment and service. The gateway credential and operation must match
// the case, and the gateway and job principals must agree. The gateway time
// must be within 60 seconds of the receipt, and the job must be created no
// later than 5 seconds after the request. Otherwise the request gets the
// gap link_missing, link_conflicting, principal_mismatch,
// operation_mismatch or time_mismatch, and no job or upload ref. Names and
// times never make a link. A job ref belongs to the signal whose link
// minted it. job_activity decides that signal's link again at call time and
// withholds the job's activity when its request no longer links to the job.
// The detector's link check, POST /v1/cases/{case_id}/link-check, decides the
// link again for the detector when it checks a report. It reads the request from
// the stored signal, writes an evidence row of kind check and an audit row,
// and uses no grant.
//
// compare_response_shape groups the case credential's successful responses
// in a window, and in the window of the same length before it, by the rows
// that each response returned. Each window lists up to four row counts, an
// unknown group for responses without a row count and an other group for
// the rest, with counts, first and last times and responses per second in
// at most 120 buckets. The pattern names the row count that dominates the
// earlier window and the largest row count that the earlier window lacks,
// and counts the first group's responses between the first and the last
// response of the second, with their whole-second offsets. Response
// receipts do not name the route, so the comparison covers every route of
// the credential. The service learns of a response only from its receipt,
// so the answer flags an empty earlier window and a receipt feed that has
// not reached the end of the window.
//
// An application also sends session records: the sessions that its
// sign-ins started, and every request that named a session, also a refused
// one. A session ref is opaque ("sess-" and 16 lowercase hex characters)
// and is not the session's secret token, which never reaches this service.
// Only a receipt source with a sessions block may send them, and the block
// binds the source to one service in one environment. Each batch may carry
// a delivery mark: the source has sent every session record from
// delivered_from up to delivered_through. A batch with a mark and no
// records is a heartbeat. A source starts a new delivered_from when it
// starts or loses records, so one stored run is one unbroken stretch. The
// last batch of a graceful stop sets clean_end: the run ended at its
// delivered_through, and the source took no request after it. The session
// tools join such a run to the next run of the source when that run
// starts at most 10 minutes after the clean end, so a planned restart does
// not break the history. A crash still does.
//
// A case about failed sign-ins (code baseline_sign_in_failures) names no
// credential and no integration. Every tool that scopes by the case
// credential or integration refuses such a case with
// case_without_credential before it runs, and so does the detector's request
// check. Only such a case may call sessions_started and session_activity.
// Both read only the sessions of the source bound to the case's service
// and environment, also for an account's earlier sessions. A case without
// such a source gets session_source_not_bound and no rows. Their window is
// the case's sign-in signal window inside the grant window, never an
// argument. sessions_started lists the sessions that started in it, with
// each account's count of earlier sessions, the session's requests so far,
// and whether it has used an operation that no earlier session of its
// account used. Its filter new_operation lists only the sessions that have,
// and new_or_unknown also the sessions for which that is unknown.
// session_activity takes one session ref of such a session and groups
// every request of the session so far by operation. It counts distinct
// records only for a group whose requests all listed their records, and it
// compares the session with the account's earlier sessions: for each
// operation, how many earlier sessions used it and whether it is new for
// the account. "Yes" needs one delivery run over the account's whole
// earlier history. Without it the answer is "unknown", and the result
// carries the gap new_operation_unknown. Coverage is complete only when
// one delivery run covers the time range: the window for sessions_started,
// and for session_activity the session from its start to the end of the
// window and to two minutes before the call. Otherwise the gap
// session_source_silent, session_records_behind or
// session_delivery_interrupted says why, so zero sessions never reads as a
// quiet window when the records may be missing.
// A session ties to its requests only through the application's own
// session record; no tool ties failed sign-ins to a session.
//
// A match of an operator's watch (code watch_match) opens a watch case.
// Its signal names the watched operation, and the watched caller unless
// the watch matches any caller. Its rule says what opened the case, when
// that was not one successful request. It names no integration, and the caller
// need not be in this service's config. Such a case has exactly one
// signal. The detector stores one copy of requests for it: PUT
// /v1/cases/{case_id}/request-set takes a requestset.Set about the case's
// own minute, operation and caller. The first copy stays, the same copy
// again changes nothing, and another copy is refused. summarize_requests
// and compare_periods answer from that copy only, and only a watch case
// may call them. A watch case refuses every other tool, so no query can
// match rows by its missing credential. Both strict projections are the
// answers of package requestset, unchanged, so the detector can compute
// them again. They show approved operations, plain region codes, counts
// and times, with callers and tenants as refs such as C1 and T1. The
// operator projection adds the real values behind those refs. An answer
// cannot be clamped, so a grant whose window does not hold every period of
// the copy is refused.
//
// A question of a person about a case (code case_question) opens a case of
// its own here, which works like a watch case. Its copy can be larger, a row
// can stand for several requests, and it can hold the time after the alert.
// Its answers can also group by the row count of a response. The service
// deletes such a copy after an hour.
//
// A case starts with its first signal, which is always evidence E1. Every
// later tool call for the case produces one evidence row with two
// projections. The strict projection goes to the investigator. It holds
// counts, flags, times and opaque per-case refs (R1, J1, A1, D1, Q1, W1, U1,
// O1), and each tool builds it from its own allowlist struct. The session
// tools also show session refs and account refs, which the application made
// opaque. Each gap carries only a code and the fixed text for that code. The
// operator projection adds the real values behind the refs. Each grant may
// make a configured number of calls.
//
// Every tool call that reaches a case, every accepted ingest request
// and every operator read appends an audit row. Refused requests (a bad
// token or grant, a rejected batch or signature, a call for a case with no
// signal) are counted in memory and written as one summary row per route,
// code and caller each minute, so a caller cannot flood the audit table.
// The health reads, GET /v1/health and GET /v1/session-source, hold no
// case data and write no audit row. The second one names no session,
// account or record of the source.
//
// The audit and evidence tables are append-only; triggers reject updates and
// deletes. Retention therefore means exporting the database file and
// starting a new one. That rotation is future work.
//
// The service must never return raw records, job IDs, approvers, advisory
// text, release digests, record refs, request IDs, principals, job and
// upload references or the installation name to a grant holder. It returns
// region names and operations only from the request copy of a watch case.
// It never receives a username or a session token. It must never log
// tokens, grants, request bodies or any of those operator-only values. It
// must never accept a scheduler receipt or job record that fails signature
// verification.
package evidence
