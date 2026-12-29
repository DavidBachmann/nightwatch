package watchman

import (
	"html"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/feed"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/observe"
	"github.com/DavidBachmann/nightwatch/internal/report"
)

// The states of the sign-in case that the view tests seed.
const (
	signInPending     = "pending"
	signInVerified    = "verified"
	signInRejected    = "rejected"
	signInInvalidated = "invalidated"
)

// signInViewCase opens the sign-in case NW-42 with containment on for the
// demo app's sessions, and brings it to state. Pending: the investigator
// listed the sessions and has not answered. Verified: Watchman verified
// the model's report and offers to invalidate the export session.
// Rejected: the model miscounted the sessions, so the case shows the
// rule-based report and offers nothing. Invalidated: a person approved the
// invalidation, the application accepted it, and Watchman's own count
// verified the effect.
func signInViewCase(t *testing.T, state string) *signInHarness {
	t.Helper()
	s := newSignInHarness(t)
	s.w.containment = sessionContainment(demoApp)
	f := &fakeResponder{}
	s.w.responder = f
	openSignInCase(t, s)
	h := s.harness
	rows := signInRows()
	start := h.clock.Now()
	for i := range rows {
		rows[i].CollectedAt = start.Add(time.Duration(2+i) * time.Second)
	}
	if state == signInPending {
		if _, ok, err := h.store.ClaimJob(ctx, start, h.w.dispatch.lease); err != nil || !ok {
			t.Fatalf("ClaimJob = %v, %v", ok, err)
		}
		h.evidence.setRows(rows[:2])
		h.clock.Set(start.Add(5 * time.Second))
		return s
	}
	h.evidence.setRows(rows)
	rep := signInModelReport(t)
	if state == signInRejected {
		rep.SessionsStarted.Sessions = signInStarted - 1
	}
	respond := answer(signInAnswer(investigator.StatusReported, rep))
	h.investigator.setRespond(func(n int, job investigator.Job, w http.ResponseWriter, r *http.Request) {
		h.clock.Set(start.Add(9 * time.Second))
		respond(n, job, w, r)
	})
	h.dispatch()
	h.w.deliverDue(ctx)
	s.w.runContainment(ctx)
	if state != signInInvalidated {
		return s
	}

	session := signInSessionRef(signInExport)
	h.clock.Advance(20 * time.Second)
	if status, body := s.approveTarget("NW-42", session); status != http.StatusOK {
		t.Fatalf("approve = %d %s", status, body)
	}
	h.clock.Advance(2 * time.Second)
	at := h.clock.Now()
	f.result = actionsig.Result{Result: actionsig.ResultAccepted, AppStatus: 200, Outcome: actionsig.OutcomeInvalidated,
		InvalidatedAt: &at, Attempts: 1}
	s.w.runContainment(ctx)
	since := h.clock.Now().Add(effectGrace)
	obs := []observe.Observation{
		s.completion("GET "+accountRoute, "sess-00000000000b0001", 200, since.Add(2*time.Second)),
		s.completion("GET "+recordsRoute, vendorCred, 200, since.Add(3*time.Second)),
	}
	for i := range 4 {
		obs = append(obs, s.completion("GET "+customersExport, session, 401, since.Add(time.Duration(i+1)*time.Second)))
	}
	s.load(obs)
	h.clock.Set(since.Add(10 * time.Second))
	return s
}

var (
	// markupPattern matches markup, and the hidden sections, such as the
	// empty containment card of a case that offers no action.
	markupPattern = regexp.MustCompile(`(?s)<section[^>]* hidden>.*?</section>|<script.*?</script>|<svg.*?</svg>|<[^>]+>`)
	// otherClients is the label of the other sessions and keys after an
	// invalidation. It is one figure that holds the keys too, so it is
	// the one text of a sign-in case that may say key.
	otherClients = regexp.MustCompile(`(?i)other sessions and keys|another session or key`)
)

// visibleText returns the text of a page without its markup.
func visibleText(page string) string {
	return html.UnescapeString(markupPattern.ReplaceAllString(page, "\n"))
}

// requireNoCredentialWords fails for a text that says key or credential,
// apart from the label of the other sessions and keys.
func requireNoCredentialWords(t *testing.T, where string, texts ...string) {
	t.Helper()
	for _, text := range texts {
		for _, line := range strings.Split(otherClients.ReplaceAllString(text, ""), "\n") {
			if w := credentialWord.FindString(line); w != "" {
				t.Errorf("%s says %q: %s", where, w, strings.TrimSpace(line))
			}
		}
	}
}

// requireInOrder fails unless page holds each part, in order.
func requireInOrder(t *testing.T, where, page string, parts ...string) {
	t.Helper()
	at := 0
	for _, p := range parts {
		i := strings.Index(page[at:], p)
		if i < 0 {
			t.Errorf("%s lacks %q after byte %d", where, p, at)
			continue
		}
		at += i + len(p)
	}
}

const (
	exportSession = "sess-0000000000000010"
	chosenLine    = "The investigator chose 3 sessions, on accounts with 1 to 2 earlier sessions. " +
		"The other 13 listed sessions belong to accounts with 100 to 104 earlier sessions."
	exportFinding = "Session " + exportSession + " of account acct-0016 used GET /v1/customers/export, which no earlier " +
		"session of its account used. The app returned 847 distinct records."
)

// The case page of a sign-in case leads with its counts, then the
// findings, the assessment with Watchman's fixed statement and the next
// step, then the containment card, in every state. While the report is
// pending, each finding says so. The model's verified report names the
// session to review, and the rule-based report after a rejection says
// who wrote it and offers no invalidation. After the invalidation, the
// card lists the approval, the application's acceptance and Watchman's
// own check in order. No text says key or credential, apart from the
// label of the other sessions and keys.
func TestSignInCasePageStates(t *testing.T) {
	for _, tc := range []struct {
		state string
		raw   []string
		text  []string
	}{
		{signInPending,
			[]string{`data-report="none"`, `data-pending="true"`, `data-containment="none"`,
				`id="session-mark-16" class="ss-mark" data-position="16" data-followed="false"`},
			[]string{"Waiting for the investigator's report.", "Sessions that started in the case window", "Pending", "Not known yet",
				signInWaitStep, "16 sessions started", "Up to 4 follow-ups"}},
		{signInVerified,
			[]string{`data-report="model"`, `data-assessment="possible_account_takeover"`,
				`id="story-branch-3" class="tree-branch" data-session="` + exportSession + `" data-review="true" data-position="16"`,
				`data-beat="first"`, `data-beat="records"`, `data-beat="checked"`, `data-containment="proposed"`,
				`<span id="containment-approve-label">Invalidate this session</span>`,
				`id="session-mark-16" class="ss-mark" data-position="16" data-followed="true" data-new="true"`,
				`id="session-mark-13" class="ss-mark" data-position="13" data-followed="false" data-new="false"`,
				`id="follow-E5" class="ss-branch" data-position="16"`},
			[]string{"Written by the investigator (Claude Opus 5.5). Watchman checked it against the evidence.",
				"16 sessions started in the case window.", "3 sessions followed", chosenLine, "GET /v1/customers/export",
				"First observed for this account", "847 distinct records", "Watchman checked", "GET /v1/account, as before",
				"Possible account takeover", "Review invalidating session " + exportSession + ", and contact the owner of account " +
					"acct-0016. Nightwatch cannot tell who started the session.",
				"Chosen by the investigator (Claude Opus 5.5) on Fly Sprite", sessionsVia}},
		{signInRejected,
			[]string{`data-report="deterministic"`, `data-containment="none"`},
			[]string{"Rule-based report: Watchman rejected the model's answer. This report comes from the evidence alone.",
				"From the evidence alone", "Review session " + exportSession + " by hand, and contact the owner of account acct-0016. " +
					"Watchman offers no invalidation, because it did not verify the investigator's report."}},
		{signInInvalidated,
			[]string{`data-containment="done"`, `id="containment-step-approved" class="cstep" data-step="approved" data-state="done"`,
				`id="containment-step-accepted" class="cstep" data-step="accepted" data-state="done"`,
				`id="containment-step-check" class="cstep" data-step="check" data-state="done"`,
				`id="containment-step-others" class="cstep" data-step="others" data-state="done"`},
			[]string{"Approved by sara", "Application accepted", "This session refused", "Other sessions and keys: 2 succeeded"}},
	} {
		t.Run(tc.state, func(t *testing.T) {
			s := signInViewCase(t, tc.state)
			_, cookie := s.signIn("")
			_, page := s.sessionPage("/cases/NW-42", cookie)
			requireInOrder(t, "case page", page, `id="count-failed"`, `id="sign-in-story"`, `id="story-findings"`,
				`id="story-assessment"`, `id="story-limit"`, `id="story-next-step"`, `id="containment"`, `id="investigation-block"`)
			if strings.Contains(page, `id="report"`) {
				t.Error("the case page shows the report section beside the findings")
			}
			for _, want := range tc.raw {
				if !strings.Contains(page, want) {
					t.Errorf("case page lacks %s", want)
				}
			}
			text := visibleText(page)
			for _, want := range append(tc.text, report.SignInLimit) {
				if !strings.Contains(text, want) {
					t.Errorf("case page lacks the text %q", want)
				}
			}
			if tc.state == signInInvalidated {
				requireInOrder(t, "steps", page, `id="containment-step-approved"`, `id="containment-step-accepted"`,
					`id="containment-step-check"`, `id="containment-step-others"`)
			}
			requireNoCredentialWords(t, "case page", text)
		})
	}
}

// The live view of a sign-in case names the failed sign-ins and their
// operation in its head, and needs no receipt check. Its investigation
// shows every listed session as a mark in start order, and the follow-up
// turn as one step with a branch per followed session, each the
// investigator's choice. Once a report shows, the tree of findings and
// the handoff with Watchman's fixed statement take over.
func TestSignInLiveStates(t *testing.T) {
	for _, state := range []string{signInPending, signInVerified, signInRejected, signInInvalidated} {
		t.Run(state, func(t *testing.T) {
			s := signInViewCase(t, state)
			live, _ := s.liveJSON()
			lc := live.Case
			if lc == nil || lc.Name != signInLiveName || lc.Operation != signInOp || lc.Investigation == nil {
				t.Fatalf("live case = %+v", lc)
			}
			i := slices.IndexFunc(lc.Steps, func(st LiveStep) bool { return st.Name == "check" })
			if st := lc.Steps[i]; st.State != LiveStepDone || st.Short != "not needed" || st.Label != "Receipt check" {
				t.Errorf("check step = %+v", st)
			}
			inv := lc.Investigation
			c := inv.Sessions
			if c == nil || c.Started != signInStarted || len(c.Marks) != signInStarted || c.StartedText != "16 sessions started" ||
				c.LimitText != "Up to 4 follow-ups" || c.EvidenceID != "E2" {
				t.Fatalf("sessions = %+v", c)
			}
			texts := []string{lc.Title, lc.Name, inv.Question, inv.Watchman, inv.Head.Text, c.StartedText, c.LimitText, c.Chosen, c.By, c.Via}
			for _, st := range lc.Steps {
				texts = append(texts, st.Label, st.Text, st.Short)
			}
			for _, n := range inv.Notes {
				texts = append(texts, n.Text)
			}
			for _, m := range c.Marks {
				texts = append(texts, m.Label)
				followed := state != signInPending && m.Position >= 14
				if m.Followed != followed || m.New != (followed && m.Position == signInExport) {
					t.Errorf("mark %d = %+v", m.Position, m)
				}
			}
			if state == signInPending {
				if len(c.Steps) != 0 || c.Chosen != "" || inv.Handoff != nil || inv.Tree != nil ||
					!slices.ContainsFunc(inv.Notes, func(n InvestigationNote) bool { return n.Text == report.SignInLimit }) {
					t.Errorf("pending investigation = sessions %+v, handoff %+v, notes %+v", c, inv.Handoff, inv.Notes)
				}
				requireNoCredentialWords(t, "live view", texts...)
				return
			}
			if len(c.Steps) != 1 || len(c.Steps[0].Branches) != 3 || c.Chosen != chosenLine || c.Via != sessionsVia {
				t.Fatalf("follow-up = %+v", c)
			}
			for k, b := range c.Steps[0].Branches {
				texts = append(texts, b.Account, b.Earlier, b.Text)
				if b.Position != 14+k || !b.Chosen || b.Result != "ok" || b.New != (b.Position == signInExport) {
					t.Errorf("branch %d = %+v", k, b)
				}
			}
			model := " (Claude Opus 5.5)"
			if state == signInRejected {
				model = ""
			}
			if c.By != sessionsBy+model+" on Fly Sprite" {
				t.Errorf("by = %q", c.By)
			}
			h, tree := inv.Handoff, inv.Tree
			if h == nil || tree == nil || h.Limit != report.SignInLimit || h.Sentence != exportFinding || len(tree.Branches) != 3 {
				t.Fatalf("handoff = %+v, tree = %+v", h, tree)
			}
			if slices.ContainsFunc(inv.Notes, func(n InvestigationNote) bool { return n.Text == report.SignInLimit }) {
				t.Error("the notes repeat the fixed statement that the handoff holds")
			}
			checked := "checked: Watchman checked"
			if state == signInRejected {
				checked = "evidence: From the evidence alone"
			}
			export := tree.Branches[2]
			if !export.Review || export.Position != signInExport || len(export.New) != 1 || export.New[0].Operation != "GET "+customersExport ||
				!slices.Equal(export.Did, []string{"GET " + accountRoute + ", as before"}) {
				t.Errorf("export branch = %+v", export)
			}
			var beats []string
			for _, b := range export.New[0].Beats {
				beats = append(beats, b.Kind+": "+b.Text)
			}
			if want := []string{"first: First observed for this account", "records: 847 distinct records", checked}; !slices.Equal(beats, want) {
				t.Errorf("beats = %q, want %q", beats, want)
			}
			texts = append(texts, h.Title, h.Sentence, h.ActionLabel, h.Checked, tree.Title)
			for _, b := range tree.Branches {
				texts = append(texts, b.Account, b.Earlier)
				texts = append(texts, b.Did...)
			}
			if state == signInInvalidated {
				var names []string
				for _, st := range lc.Containment.Steps {
					names = append(names, st.Name+" "+st.State)
					texts = append(texts, st.Label, st.Text)
				}
				if want := []string{"approved done", "accepted done", "check done", "others done"}; !slices.Equal(names, want) {
					t.Errorf("containment steps = %q, want %q", names, want)
				}
				if st := lc.Containment.Steps[3]; st.Label != "Other sessions and keys: 2 succeeded" {
					t.Errorf("others step = %+v", st)
				}
			}
			requireNoCredentialWords(t, "live view", texts...)
		})
	}
}

// The case list names the sign-in attempts. The case thread says what
// opened the case and why the page went out at once, then follows with
// what the report found once it arrives, and with the effect of the
// invalidation.
func TestSignInListAndThread(t *testing.T) {
	decision := "NW-42/decision decision Unusual sign-in failures. 2844 failed sign-ins in one minute. Usually 1. " +
		"I paged at once, because no signed job receipt can explain a failed sign-in."
	recommend := " I recommend reviewing the invalidation of the session and contacting the owner of its account."
	for _, tc := range []struct {
		state string
		lines []string
	}{
		{signInPending, []string{decision}},
		{signInVerified, []string{decision, "NW-42/finding follow_up The investigation finished. " + exportFinding + recommend}},
		{signInRejected, []string{decision, "NW-42/finding follow_up The investigation finished. Watchman rejected the investigator's " +
			"report, so this comes from the evidence alone. " + exportFinding + recommend}},
	} {
		t.Run(tc.state, func(t *testing.T) {
			s := signInViewCase(t, tc.state)
			th, _ := s.threadJSON("NW-42")
			var got []string
			for _, m := range th.Messages {
				text := m.ID + " " + m.Kind + " " + m.Text
				got = append(got, text)
				requireNoCredentialWords(t, "thread", m.Text)
			}
			if !slices.Equal(got, tc.lines) {
				t.Errorf("thread:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.lines, "\n"))
			}
			list := s.get("/cases")
			i := strings.Index(list, `data-case-id="NW-42"`)
			j := strings.Index(list[i:], "</tr>")
			row := visibleText(list[i : i+j])
			for _, want := range []string{"sign-in", "POST /auth/login", "sign-in attempts"} {
				if !strings.Contains(row, want) {
					t.Errorf("case list row lacks %q:\n%s", want, row)
				}
			}
			requireNoCredentialWords(t, "case list row", row)
		})
	}
}

// With a feed that names a sign-in operation, the protection page has a
// row for failed sign-ins: what it watches, how its baseline stands and
// its last case. With containment that lists sessions, a response row
// for invalidating a session follows the revoke.
func TestSignInProtectionRows(t *testing.T) {
	s := signInViewCase(t, signInVerified)
	r, _ := s.protectionJSON()
	p := findProtection(t, r, "sign_in_failures")
	if p.Intent != IntentPage || p.Evidence != EvidenceSufficient || !p.CanPage || p.LastCase == nil || p.LastCase.CaseID != "NW-42" ||
		p.LastCase.Title != "Possible account takeover after a sign-in surge" ||
		p.Question != "Do failed sign-ins on POST /auth/login surge?" ||
		!strings.Contains(p.Reason, "compares the failed sign-ins of each window with 7 ordinary earlier windows") || p.LastEvaluated == nil {
		t.Errorf("sign-in row = %+v", p)
	}
	inv := findProtection(t, r, "invalidate_session")
	if inv.Intent != IntentObserve || inv.Evidence != EvidenceSufficient || inv.CanPage ||
		!strings.Contains(inv.Reason, "paired feed of Demo analytics API") {
		t.Errorf("invalidate row = %+v", inv)
	}
	var ids []string
	for _, sec := range r.Sections {
		for _, p := range sec.Protections {
			ids = append(ids, sec.ID+" "+p.ID)
		}
	}
	requireInOrder(t, "rows", strings.Join(ids, "\n"), "access worker_access", "access sign_in_failures", "response revoke_key",
		"response invalidate_session")
	_, cookie := s.signIn("")
	_, page := s.sessionPage("/protection", cookie)
	for _, want := range []string{`id="protection-sign_in_failures"`, `id="protection-invalidate_session"`,
		`id="protection-sign_in_failures-last-case"><a class="ref" href="/cases/NW-42">NW-42</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("protection page lacks %s", want)
		}
	}
	requireNoCredentialWords(t, "sign-in row", p.Name, p.Question, p.Reason, inv.Name, inv.Question, inv.Reason)
}

// Without a sign-in section the page has neither row. A rule that still
// learns, an impaired feed and an application whose feed names no session
// prefix need evidence.
func TestSignInProtectionStates(t *testing.T) {
	if _, ok := signInProtection(protectionFacts{}); ok {
		t.Error("a sign-in row without a sign-in feed")
	}
	if _, ok := invalidateSessionProtection(protectionFacts{containment: config.Containment{Apps: []config.ContainmentApp{{App: "a"}}}}); ok {
		t.Error("an invalidate row without sessions")
	}
	receiving := FeedCoverage{Name: "api", State: string(feed.StateReceiving)}
	for name, tc := range map[string]struct {
		si       protectionSignIn
		evidence string
		reason   string
	}{
		"never":    {protectionSignIn{feed: "api", operation: signInOp, coverage: receiving}, EvidenceLearning, "evaluated no window"},
		"learning": {protectionSignIn{feed: "api", operation: signInOp, coverage: receiving, evaluated: true, learning: true, ordinary: 2}, EvidenceLearning, "2 of the 3"},
		"impaired": {protectionSignIn{feed: "api", operation: signInOp, coverage: FeedCoverage{Name: "api", State: string(feed.StateImpaired)},
			evaluated: true}, EvidenceDegraded, "impaired"},
		"ready": {protectionSignIn{feed: "api", operation: signInOp, coverage: receiving, evaluated: true, ordinary: 7, median: 1, threshold: 500},
			EvidenceSufficient, "Usually 1 failed sign-in; a case needs 500."},
	} {
		p, ok := signInProtection(protectionFacts{signIns: []protectionSignIn{tc.si}, route: "primary"})
		if !ok || p.Evidence != tc.evidence || !strings.Contains(p.Reason, tc.reason) {
			t.Errorf("%s: row = %+v", name, p)
		}
	}
	apps := config.Containment{Apps: []config.ContainmentApp{{App: "demo", Name: "Demo", Feed: "api", Sessions: true}}}
	for name, tc := range map[string]struct {
		facts    protectionFacts
		evidence string
	}{
		"no responder": {protectionFacts{containment: apps, prefixes: map[string]string{"api": "sess-"}}, EvidenceUnavailable},
		"no prefix":    {protectionFacts{containment: apps, responder: true}, EvidenceDegraded},
		"ready":        {protectionFacts{containment: apps, responder: true, prefixes: map[string]string{"api": "sess-"}}, EvidenceSufficient},
	} {
		if p, ok := invalidateSessionProtection(tc.facts); !ok || p.Evidence != tc.evidence {
			t.Errorf("%s: row = %+v", name, p)
		}
	}
}
