// Package report defines the investigation report and the Guard triage, and
// the rules that every report must pass before it reaches an operator.
//
// BuildFacts decides what a case's evidence establishes. A result becomes a
// fact only when its status is ok and, for a tool with a window, its window
// equals the signal window. Of several such results for one tool, the one
// with the highest evidence number counts. The investigator and the detector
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
// Once a compare_response_shape result for the signal window is a fact,
// every number written in digits in the summary, an observation or a
// hypothesis must be one that the facts or the signal state: a count, a
// row count per response, the window length or an offset of the new
// group. The rule skips digits inside a word, such as E5, and times,
// dates, ratios and ranges. So the usual count subtracted from the
// observed one fails, unless the evidence measured that very count.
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
// An AccessReport covers an unexpected access, such as a worker credential
// that read a route it never read before. BuildAccessFacts takes the
// link_request result for the signal window and the job_activity result of
// each job. ValidateAccess allows one assessment and one action for the
// facts. linked_unexpected_access needs a verified link for the case's own
// request, which the signal names, and no later job_activity result that
// withheld the job because the link changed. It calls for a review of the
// worker's permissions and the job's other accesses.
// unlinked_unexpected_access covers every other case, and it calls for an
// investigation of the credential's other uses. Neither explains the access away, so both need a person. The
// report must repeat the link, each job's counts and the missing evidence
// codes, and each claim must cite the one result it repeats. An observation
// that counts a job's requests must match and cite that job's result. No
// report may explain the access away: no hypothesis may be supported,
// because a link shows which job made an access, never why; one hypothesis
// stays open; a contradicted one needs evidence besides the link; and the
// summary, the rationale and the impact must not call the access explained,
// expected, benign, harmless, legitimate, routine or authorized.
// DeterministicAccess builds the same structure from the facts alone.
//
// A SignInReport covers a surge of failed sign-ins. BuildFacts takes every
// sessions_started result and the session_activity result of each followed
// session. An investigator submits a SignInJudgment: the assessment, the
// session to review, one line for each followed session, the summary and
// the unknowns. BuildSignIn turns the judgment and the facts into the
// report, so the report repeats each result, with every operation's counts
// and whether it is new for the account, and code writes the action. An
// operation counts as new only when the result says new_for_account yes.
// ValidateSignIn then checks the choices. A followed session that used a
// new operation and got records back through it makes the assessment
// possible_account_takeover, and the report must name such a session for
// review, also when the session coverage is partial. Without such a
// finding, no_unusual_session_activity needs all of these: the
// sessions_started result has complete coverage, it counts at least the
// successful sign-ins that the detector counted in the logs (Signal
// SuccessfulSignIns), and a session_activity result with complete coverage
// followed every session of the window. Otherwise the assessment is
// session_activity_unknown, and when sessions went unfollowed the summary
// must say so, such as "1 of 2 sessions examined". Every number in its
// text must be a measured one, and no text may speak about the same actor:
// SignInLimit, the detector's fixed statement, covers that question.
// RuleSignInJudgment writes a judgment from the facts alone, and
// DeterministicSignIn builds the report from it.
//
// A WatchReport covers a match of an operator's watch. BuildWatchFacts
// reads the ok answers of summarize_requests and compare_periods, each
// with the arguments that it answers. An investigator submits a
// WatchJudgment, and BuildWatch adds the fixed text of the next step.
// ValidateWatch checks the assessment. needs_attention needs a finding
// that cites a tool result. matches_history needs a cited comparison of
// the requests that the watch counts, by default the successful ones. It
// must show the watched operation, by the watched caller when the watch
// names one, in at least requestset.MinPriorPeriods complete earlier
// periods. For a watch on a count, the hour before the minute is part of
// the match and no earlier period. Without a watched caller it must compare
// by caller, and leave no caller of the minute unknown. The assessment fails
// while any comparison by operation, caller, outcome or status, cited or
// not, marks a group as new. cannot_tell is always allowed. Every number
// in the text must be one that the signal or an answer states, or a count
// of earlier periods. The rule sets aside times, dates, routes, regions
// and refs that the evidence names, and then checks every digit.
// DeterministicWatch says what happened in the minute and whether it is
// new. It never says matches_history. No assessment closes a case or stops
// a page.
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
