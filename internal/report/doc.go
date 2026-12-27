// Package report defines the investigation report and the Guard triage, and
// the rules that every report must pass before it reaches an operator.
//
// BuildFacts decides what a case's evidence establishes. A result becomes a
// fact only when its status is ok and, for a tool with a window, its window
// equals the signal window. Of several such results for one tool, the one
// with the highest evidence number counts. The investigator and Watchman
// both call it, so both judge a report against the same facts.
//
// Validate checks a report against those facts and returns every problem it
// finds, so a model can repair them all in one round. It checks citations,
// lengths and characters, that attribution repeats the match_jobs result,
// and that the assessment and the recommended action fit the facts:
//
//   - Complete coverage with unmatched requests allows suspected_misuse or
//     insufficient_evidence. Complete coverage without unmatched requests
//     allows attributed_to_approved_job, no_issue_observed or
//     insufficient_evidence. Partial or none coverage allows only
//     insufficient_evidence, because the scheduler has not vouched for every
//     approved job in the window. Without a match_jobs result, attribution
//     is unknown, so only insufficient_evidence is allowed. When match_jobs or
//     compare_activity for the signal window counts fewer requests than the
//     signal, only insufficient_evidence is allowed.
//   - suspected_misuse and insufficient_evidence call for
//     review_suspension_and_rotation or preserve_evidence_and_escalate.
//     attributed_to_approved_job and no_issue_observed call for
//     review_provider_guidance unless the advisory check found that no
//     advisory applies; then attributed_to_approved_job may also observe,
//     and no_issue_observed must observe.
//
// The Guard may choose observe only when match_jobs for the signal window has
// complete coverage, no unmatched requests and no fewer requests than the
// signal counted.
//
// No text may claim proof. Every free-text field of a report and a triage
// fails when it holds "confirmed", "proven", "proves" or "proof" as a whole
// word in any letter case, unless the word right before it is "not" or "no"
// and only whitespace separates the two. So "not confirmed", "no proof" and
// "unconfirmed" pass, and "breach confirmed" and "No. Confirmed theft." fail.
// The list is short on purpose: words such as "confirms" or "prove" also
// appear in fair text, so the assessment rules, not the word list, carry
// most of the weight. No assessment value claims confirmed theft either.
//
// Free text must not hold hidden characters: controls, format characters,
// line and paragraph separators, variation selectors and other characters
// that render as nothing. A field with nothing else is empty.
//
// Free text must not hold a link: "://" or "www." in any letter case fails,
// so no report text can turn into a link on a page or in a case file.
//
// Deterministic builds a report from the facts alone with fixed templates.
// The investigator uses it when the model fails. It takes the cautious
// choice wherever the facts leave room, and it always passes Validate when
// the facts include the signal.
//
// Confidence rates how far the facts carry a report's assessment: high,
// medium or low, with fixed reasons. High needs complete coverage, counts
// that match the signal exactly, a full result from every other tool, and
// an assessment that follows from the scheduler table. Code sets the level.
// The model never sets or sees it.
//
// The package performs no I/O and holds no state. It must never accept a
// report that cites evidence the case does not hold, or a report whose
// attribution differs from the match_jobs result for the signal window.
package report
