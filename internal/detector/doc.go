// Package detector wires the detector together: the HTTP intake server, the
// window evaluation loop, the watch evaluation loop, the evidence monitor,
// the baseline loop, the delivery loop, the dispatch loop, one collector
// per paired live feed and the private operator view.
//
// Intake, evaluation, delivery and dispatch run in separate goroutines and
// do bounded work per tick, so a slow notifier or investigator never blocks
// intake. The package defines the interfaces it depends on (Clock, Store,
// Notifier, Investigator, Evidence, Responder).
//
// With a containment section, a containment loop offers the revoke of a
// case's one credential once a checked report recommends it, or, for a
// sign-in failure case, the invalidation of the session that its verified
// report names, or the reset of that session's account where the
// application supports it. It carries out each action that a person
// approved: it checks the case, the target and the approval again, signs
// the action with the wake key and wakes the responder. The effect of an
// action comes from the detector's own count of the paired feed, never from
// the application's answer.
//
// The watch loop reads the observations that live feeds stored, in ID
// order, and applies each exact-operation watch that an operator added.
// One match opens or updates the watch's case. An enabled watch pages once
// per case and page approval through the outbox, with no job and no model
// on the path. After an approval of new recipients, an open case pages them
// once more, and that page counts only the matches since the approval.
// Enabling approves the route and recipient version of the watch's
// accepted test page, after the notifier confirms that the version is
// still current. A case-file approval, from a test page on route resend,
// covers the email recipients of the watch's case files. Each page and
// case file carries the approval in force when the detector queued it, and
// goes out only while that approval is current and unrefused. Otherwise it
// waits, private, until an operator releases it under a new approval of
// its kind. At start and every 6 hours the detector asks the notifier about
// each approval, so a change shows before any match. Each new paging hold
// sends one notice with no case data through the primary route. History
// and routes that the owner did not approve never match a watch.
//
// The evidence monitor checks that each watch in observe-only or enabled
// mode can still see a match. Its table holds one condition today: caller
// identity. It counts the completions of the watch's operation with the
// outcome of its rule that lack caller identity in a window of the latest ones. A watch that
// names a credential is degraded at watch_health.degraded_missing of them,
// and it recovers only at watch_health.recovered_missing or fewer. An
// enabled watch that becomes degraded sends one notice through its page
// approval, and one recovery notice follows. The outbox holds both as it
// holds the watch's pages: after an approval of new recipients, they stay
// private until an operator releases them. A watch that is still degraded
// at such an approval sends one current notice under it. A gap shows in
// coverage from the first completion without caller identity, long before
// the degraded count, and it sends nothing. Coverage shows each watch's
// evidence state, the counts of its window, its latest gap and its latest
// degraded episode.
//
// The baseline loop compares each closed window of every paired feed with
// the windows one period apart before it. It builds a temporary inquiry
// snapshot from the stored observations, history included for the prior
// windows only, and runs the engine and its Verify. A checked break opens
// or updates a baseline case with its facts and members. A window with
// more rows than baseline.max_rows is assessed from grouped SQL counts
// instead, and its cases hold those counts. Routes that a later pairing
// added count from that pairing on, in a snapshot of their own. The window
// and the move of the feed's cursor commit together, so a restart neither
// repeats nor skips a window. A new baseline case gets the job of its
// severity, as a case of a built-in rule does: a critical case is
// investigated under the triage hold, and a moderate case gets a triage. A
// break that names no credential cannot be investigated, so its case pages
// at once. A window that may hold a break that no checked case covers sends
// one notice per window and reason, with the feed, the window and the
// reason, and no case data.
//
// The dispatcher runs each job on the investigator Sprite. For each attempt
// it registers the signal with the evidence service, mints a case grant,
// sends a signed POST /v1/jobs/run and waits for the result. The detector is the
// trust root: it checks every report again with report.BuildFacts and
// report.Validate, against evidence it fetches itself. A report that fails
// stays on record, and operators see report.Deterministic instead. With a
// compare_response_shape result, that check also holds every number of the
// report's summary, observations and hypotheses to the measured counts, and
// the investigation view shows those counts as the detector's own, apart from
// the model's words. The detector rates the report that operators see with
// report.Confidence. The result, the incident's new state and the next page
// commit in one transaction.
//
// The first page of a critical case waits under the triage hold, so that a
// late signed receipt can still explain the requests. The detector's fixed rule
// decides that page; the investigator never does. The rule checks the
// scheduler itself: it sends the request refs of the case's reads, from its
// own events, or the request IDs of a baseline case's members, to the
// evidence service's request check. It checks at detection, on a grid that
// starts with the hold, and once more in a final check finalCheckLead
// before the deadline. It drops the page as soon as a check finds a
// response receipt and a signed job receipt for every case request, in
// every window of the case, and a drop resolves the case as explained. A
// receipt counts when it arrives before the final check starts. At the
// deadline the page goes out. When the request check answers that no job
// source is connected, because the evidence service has no scheduler, no
// receipt can ever arrive: the rule releases the page at once, the case
// says that approval is unknown, and in agent mode the investigation
// follows. A check without an answer keeps the hold, because the detector
// cannot know.
//
// In agent mode the investigator uses the hold. When the check at
// detection explains every request, the rule drops the page and no
// investigator runs. Otherwise the job runs at once, and the detector cuts the
// investigator's call answerLead before the final check, so the
// investigator's run time never moves a check. The detector records the checked
// answer without a page decision, and the held page carries its finding
// from then on. A failed attempt leaves the page to the rule too, and the
// investigation runs again after the rule decided the page. In rules-only
// mode no Expert runs for the held page. A case about one read is an
// exception in both modes: its page goes out at once, and in agent mode the
// access investigation follows. The first attempt of a job chooses its
// recipe and the request that its signal names, and every later attempt
// reuses them.
//
// The operator view listens on its own address. It serves a JSON API, the
// HTML case pages behind a sign-in page and, on resolution, queues the
// Markdown case file for export. It never shows model reasoning. Its live
// page follows the one credential that the config's live section names:
// the current window against the same window in the earlier periods, from
// the store, and the credential's latest baseline case, with the detector's
// own checks. Its
// script refreshes the page from JSON every two seconds. Its protection
// page lists what the detector checks for the app: each protection's intent
// and whether its evidence supports it, from the config and the store, and
// the stages of sign-in protection. The response-shape row reads one
// evidence row, through the case pages' cache, and the sign-in stages ask
// the evidence service for the health of each sign-in feed's session
// source. The first export attempt renders
// the case file and stores it, and every retry sends the stored bytes.
//
// With notifier.archive, a loop of its own keeps one PDF of each case in the
// notifier's archive, so a slow archive never delays a page. The store marks
// a case when it changes, and the loop uploads it again: soon after a change
// that people look for, and at a slow pace while the case only gets more
// matches. A case at rest makes no call. A failed upload is tried again
// without a limit. The archive is the operator's own folder, fixed in the
// notifier config, so it needs no approval of recipients. A page links
// to the case's file when the store knows it at the first attempt, else to
// the folder, and every retry does the same.
//
// The archive also holds one weekly report, which each Monday replaces. It
// comes from the detector's own database, so it wakes no evidence service,
// and no message tells about it.
//
// The package must never call a model, and it must never log tokens, grants,
// event payloads or report text.
package detector
