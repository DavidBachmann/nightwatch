// Package evidence is the private evidence service.
//
// The service owns the audit data for investigations: response receipts from
// the application, signed job receipts from the scheduler, case signals and
// curated advisories from Watchman, and, in the demo only, synthetic
// identity and deployment fixtures. Without fixtures_dir the identity and
// deployment tools answer with the source_not_configured gap. It answers
// bounded tool calls from the investigator, who presents a case grant, and
// it serves a fuller operator projection to Watchman.
//
// A case starts with its first signal, which is always evidence E1. Every
// later tool call for the case produces one evidence row with two
// projections. The strict projection goes to the investigator. It holds
// counts, flags, times and opaque per-case refs (R1, J1, A1, D1), and each
// tool builds it from its own allowlist struct. Each gap carries only a code
// and the fixed text for that code. The operator projection adds the real
// values behind the refs. Each grant may make a configured number of calls.
//
// Every tool call that reaches a case, every accepted ingest request
// and every operator read appends an audit row. Refused requests (a bad
// token or grant, a rejected batch or signature, a call for a case with no
// signal) are counted in memory and written as one summary row per route,
// code and caller each minute, so a caller cannot flood the audit table.
//
// The audit and evidence tables are append-only; triggers reject updates and
// deletes. Retention therefore means exporting the database file and
// starting a new one. That rotation is future work.
//
// The service must never return raw records, region names, job IDs,
// approvers, advisory text, release digests or record refs to a grant
// holder. It must never log tokens, grants, request bodies or any of those
// operator-only values. It must never accept a scheduler receipt that fails
// signature verification.
package evidence
