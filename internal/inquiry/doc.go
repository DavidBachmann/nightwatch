// Package inquiry investigates a window of past activity from observations
// and produces a checked case.
//
// A Store is a private SQLite file. Import seals the observations as an
// immutable snapshot, with the reader's identity rule and line counts.
// Investigate binds a case to one snapshot, app and half-open UTC window.
// It records subsets (S1, S2, ...): the members that a selector picks,
// sealed when the subset is written. Every number in a case is a fact (E1,
// E2, ...) that binds to the snapshot, a subset, a window, a metric, a unit
// and coverage. The case text reads its numbers, and the words for them,
// only from facts. Verify reloads the observations, evaluates each selector
// again and recomputes every fact and its unit in Go. It does not reuse the
// SQL aggregates that built the facts.
//
// A count is in requests only when the owner confirmed that request IDs are
// unique and every observation in the count's scope names a unique request:
// it has a request ID and no ID scope. Otherwise the count is in
// completion lines, two lines may be one request, and the case lists no
// request IDs for that scope.
//
// A comparison applies a subset's selector to the same clock interval on
// each of the seven preceding dates. A prior window counts only when the
// source has observations in it; a window without them is unknown, never
// zero. A window that holds the export's first or last observation is only
// partly observed. A novelty claim needs at least three fully observed
// prior windows, and an operation is new only when no credential used it in
// them. When no operation is new, the case leads with a credential that
// the prior windows do not show on a known operation. It compares each
// named credential on each operation, most successful completions first,
// so a second credential leads even when the usual one makes most requests
// on the route. It calls that caller new only when every earlier success on
// the operation names a credential. A case led by a whole operation runs
// the same comparison on that operation and records the credential it finds
// as a further subset, so a chosen route never hides a new credential.
//
// The package must never claim more than the facts show. Without approval
// evidence, authorization is unknown and no request counts as unapproved.
// Without record refs on every successful response, distinct records are
// not recorded. A historical case never pages, queues a delivery or starts
// a job, and nothing in the package uses the network. The tables are
// append-only, so the evidence service can keep cases in the same schema.
package inquiry
