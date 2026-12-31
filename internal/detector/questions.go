package detector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notify"
	"github.com/DavidBachmann/nightwatch/internal/report"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const (
	questionInterval = 10 * time.Second
	// questionWindow is how long after an accepted page or an answer the
	// detector looks for new questions.
	questionWindow = 30 * time.Minute
	// The limits of questions that can cost a model call.
	maxCaseQuestions  = 5
	maxDailyQuestions = 20
	// maxQuestionAttempts and maxAnswerPosts end the work on a question.
	maxQuestionAttempts = 2
	maxAnswerPosts      = 12
	questionRetry       = 20 * time.Second
	answerRetryCap      = 5 * time.Minute
	// questionDeadline is shorter than the one of an investigation, because
	// a person waits in the chat.
	questionDeadline = 2 * time.Minute
	// questionLease outlasts one attempt.
	questionLease = 5 * time.Minute

	// maxAnswerName bounds a real name in an answer, in characters.
	maxAnswerName = 40
)

// The fixed replies. None holds a number or a word of the question.
const (
	replyLooking   = "Looking at the logs."
	replySurgeOnly = "Questions work for a surge of requests by one key only, and this case is another kind. Open the case to see what the logs show."
	replyRulesOnly = "Nobody can answer questions here, because this installation runs without the AI investigator."
	replyTooLong   = "This question is too long for me. Please ask it in one or two short sentences."
	replyUnusable  = "I cannot read this question. Please ask it in plain text on one line."
	replyCaseLimit = "I have answered all the questions that I can take for this case. Open the case to look further."
	replyDayLimit  = "I have answered all the questions that I can take for today. Open the case to look further."
	replyNoLog     = "I cannot answer questions about this case, because no request log that I can search holds its requests."
	replyFailed    = "I could not answer this question from the logs. Open the case to look at the requests."
)

// errQuestionNoLog ends a question about a case whose requests no feed
// logged.
var errQuestionNoLog = errors.New("no feed logged the requests of the case")

func surgeSignal(s detect.Signal) bool {
	return s == detect.ReadSurge || s == detect.BaselineVolumeSurge
}

// questionsDue takes the new questions from the chat threads and works on
// the stored ones, one after another. It has a loop of its own, so a
// question never delays a page.
func (w *Detector) questionsDue(ctx context.Context) {
	w.collectQuestions(ctx)
	for range maxDeliveriesPerTick {
		if ctx.Err() != nil {
			return
		}
		q, found, err := w.store.DueQuestion(ctx, w.clock.Now())
		if err != nil {
			w.log.Error("find a due question", "err", err)
			return
		}
		if !found {
			return
		}
		if q.State == cases.QuestionAsked {
			w.workOnQuestion(ctx, q)
		} else {
			w.postAnswer(ctx, q)
		}
	}
}

// collectQuestions stores each new question before any work on it. After
// the question that breaks a limit, the detector stops looking at the case,
// so nobody can make it write without end.
func (w *Detector) collectQuestions(ctx context.Context) {
	open, err := w.store.QuestionCases(ctx, w.clock.Now().Add(-questionWindow))
	if err != nil {
		w.log.Error("find the cases with open questions", "err", err)
		return
	}
	for _, c := range open {
		limit := maxCaseQuestions
		if !surgeSignal(c.Signal) || w.rulesOnly {
			limit = 0
		}
		if ctx.Err() != nil || c.Asked > limit {
			continue
		}
		caseID := cases.CaseID(c.IncidentID)
		page, err := w.thread.Questions(ctx, notify.QuestionsRequest{CaseID: caseID, Installation: c.InstallationID, After: c.After})
		if err != nil {
			w.log.Warn("the notifier gave no questions", "case_id", caseID, "err", err)
			continue
		}
		for _, q := range page.Questions {
			if c.Asked > limit {
				break
			}
			if !notify.ValidQuestionID(q.ID) || q.ID <= c.After {
				continue
			}
			now := w.clock.Now()
			today, err := w.store.CountedQuestions(ctx, now.Add(-day))
			if err == nil {
				text, reply := q.Text, w.fixedReply(c, q, c.Asked >= limit, today)
				if reply == replyTooLong || reply == replyUnusable {
					text = ""
				}
				err = w.store.AddQuestion(ctx, c.IncidentID, q.ID, text, reply, now)
			}
			if err != nil {
				w.log.Error("store a question", "case_id", caseID, "err", err)
				break
			}
			c.Asked, c.After = c.Asked+1, q.ID
			w.log.Info("question stored", "case_id", caseID, "question_id", q.ID)
		}
	}
}

// fixedReply is the reply to a question that gets no investigation, or "".
func (w *Detector) fixedReply(c cases.QuestionCase, q notify.Question, overLimit bool, today int) string {
	switch {
	case w.rulesOnly:
		return replyRulesOnly
	case !surgeSignal(c.Signal):
		return replySurgeOnly
	case overLimit:
		return replyCaseLimit
	case q.TooLong || len([]rune(q.Text)) > notify.MaxQuestion:
		return replyTooLong
	case requestset.CheckQuestion(q.Text) != nil:
		return replyUnusable
	case today >= maxDailyQuestions:
		return replyDayLimit
	}
	return ""
}

// workOnQuestion makes one attempt to answer q and stores the reply.
func (w *Detector) workOnQuestion(ctx context.Context, q cases.Question) {
	attrs := []any{"case_id", q.CaseID(), "question_id", q.ID, "attempt", q.Attempts + 1}
	if q.Attempts >= maxQuestionAttempts {
		w.storeAnswer(ctx, q, replyFailed, false)
		return
	}
	if err := w.store.StartQuestion(ctx, q, w.clock.Now().Add(questionLease)); err != nil {
		w.log.Error("start a question", append(attrs, "err", err)...)
		return
	}
	if q.Attempts == 0 {
		if err := w.postMessage(ctx, q, "looking", replyLooking); err != nil {
			w.log.Warn("the receipt of a question was not posted", append(attrs, "err", err)...)
		}
	}
	answer, err := w.answerQuestion(ctx, q)
	switch {
	case err == nil:
		w.storeAnswer(ctx, q, answer, true)
		return
	case ctx.Err() != nil:
		err = w.store.ReleaseQuestion(context.WithoutCancel(ctx), q, w.clock.Now())
	case errors.Is(err, errQuestionNoLog):
		w.storeAnswer(ctx, q, replyNoLog, false)
		return
	default:
		w.log.Warn("a question got no answer", append(attrs, "err", err)...)
		if q.Attempts+1 >= maxQuestionAttempts {
			w.storeAnswer(ctx, q, replyFailed, false)
			return
		}
		err = w.store.DeferQuestion(ctx, q, w.clock.Now().Add(questionRetry))
	}
	if err != nil {
		w.log.Error("record a question", append(attrs, "err", err)...)
	}
}

func (w *Detector) storeAnswer(ctx context.Context, q cases.Question, reply string, answered bool) {
	if err := w.store.AnswerQuestion(context.WithoutCancel(ctx), q, reply, answered, w.clock.Now()); err != nil {
		w.log.Error("store an answer", "case_id", q.CaseID(), "question_id", q.ID, "err", err)
	}
}

// postAnswer posts the stored reply. The key stays the same for every try,
// so the chat gets it once.
func (w *Detector) postAnswer(ctx context.Context, q cases.Question) {
	err := w.postMessage(ctx, q, "answer", q.Answer)
	if err != nil && ctx.Err() != nil {
		return
	}
	attrs := []any{"case_id", q.CaseID(), "question_id", q.ID}
	var status *notify.StatusError
	switch {
	case err == nil:
		err = w.store.FinishQuestion(context.WithoutCancel(ctx), q, cases.QuestionPosted)
		w.log.Info("answer posted", attrs...)
	case q.Posts+1 >= maxAnswerPosts, errors.As(err, &status) && status.Status < 500 && status.Code != "" && status.Code != "in_progress" && !status.Retryable:
		w.log.Error("answer not posted", append(attrs, "err", err)...)
		err = w.store.FinishQuestion(ctx, q, cases.QuestionDropped)
	default:
		w.log.Warn("answer not posted, retry scheduled", append(attrs, "err", err)...)
		err = w.store.RetryAnswer(ctx, q, w.clock.Now().Add(backoff(q.Posts+1, questionInterval, answerRetryCap, rand.Float64())))
	}
	if err != nil {
		w.log.Error("record a posted answer", append(attrs, "err", err)...)
	}
}

func (w *Detector) postMessage(ctx context.Context, q cases.Question, message, text string) error {
	return w.thread.Answer(ctx, q.Key(message), notify.AnswerRequest{CaseID: q.CaseID(), Installation: q.InstallationID, QuestionID: q.ID, Text: text})
}

// answerQuestion runs one investigation and checks its answer. Every
// attempt is a case of its own in the evidence service, with a fresh copy of
// requests, so nothing about the real case changes there.
func (w *Detector) answerQuestion(ctx context.Context, q cases.Question) (string, error) {
	set, matches, err := w.questionCopy(ctx, q.IncidentID)
	if err != nil {
		return "", err
	}
	sig := client.Signal{Code: investigator.QuestionSignal, Service: set.Service, Environment: set.Environment, CredentialRef: set.Caller,
		Operation: set.Operation, WindowStart: set.Periods[0].Start, WindowEnd: set.Periods[0].End, ObservedRequests: matches}
	// The time keeps an attempt apart from one that a shutdown interrupted,
	// because each has its own copy.
	caseID := fmt.Sprintf("%s-Q%s-%d", q.CaseID(), strings.ReplaceAll(q.ID, ".", "-"), w.clock.Now().Unix())
	wake := func() {
		if err := w.evidence.Wake(ctx); err != nil {
			w.log.Warn("the evidence service did not start in time", "case_id", q.CaseID(), "err", err)
		}
	}
	wake()
	evidenceID, err := w.evidence.Signal(ctx, caseID, sig)
	if err != nil {
		return "", fmt.Errorf("register the question: %w", err)
	}
	if err := w.evidence.RequestSet(ctx, caseID, set); err != nil {
		return "", fmt.Errorf("send the requests: %w", err)
	}
	from, to := set.Span()
	deadline := min(w.dispatch.deadline, questionDeadline)
	job, err := w.buildJob(caseID+":ask", caseID, sig, evidenceID, investigator.RecipeAsk, deadline, from, to)
	if err != nil {
		return "", err
	}
	job.Question, job.Signal.Operation = QuestionWithRefs(q.Text, set), sig.Operation
	res, err := w.investigator.Run(ctx, job)
	if err == nil {
		err = checkAnswer(job, res)
	}
	if err != nil {
		return "", fmt.Errorf("run the investigator: %w", err)
	}
	wake()
	rows, err := w.evidence.Evidence(ctx, caseID)
	if err != nil {
		return "", fmt.Errorf("fetch the evidence: %w", err)
	}
	return CheckAnswer(caseID, sig, evidenceID, set, rows, job.Question, *res.Answer)
}

// questionCopy builds the copy of requests for a question about a surge
// case. matches is how many requests of the key the time of the surge
// holds.
func (w *Detector) questionCopy(ctx context.Context, incidentID int64) (set requestset.Set, matches int, err error) {
	rec, err := w.store.CaseRecord(ctx, incidentID)
	if err != nil {
		return set, 0, err
	}
	if len(rec.Jobs) == 0 || rec.Jobs[0].Signal == nil || rec.Jobs[0].Signal.Key.CredentialRef == "" {
		return set, 0, errQuestionNoLog
	}
	sig := *rec.Jobs[0].Signal
	feed, rule, found, err := w.store.SurgeRequests(ctx, sig)
	if err == nil && !found {
		err = errQuestionNoLog
	}
	if err != nil {
		return set, 0, err
	}
	start, err := w.store.SurgeStart(ctx, feed, rule, sig.WindowStart, sig.WindowEnd())
	if err != nil {
		return set, 0, err
	}
	seen, err := w.seenThrough(ctx, feed)
	if err != nil {
		return set, 0, err
	}
	sc := cases.RequestScope{Rule: rule, Feed: feed, IncidentID: incidentID, Question: true}
	periods := questionPeriods(start, sig.WindowEnd(), seen)
	if err := w.coverPeriods(ctx, &sc, periods); err != nil {
		return set, 0, err
	}
	if set, matches, err = w.store.RequestCopy(ctx, sc, periods); err != nil {
		return set, 0, err
	}
	if matches == 0 {
		return set, 0, errQuestionNoLog
	}
	if !w.logsCallerRegion(feed) {
		// The region of the app's own Machine would look like the caller's.
		for i := range set.Rows {
			set.Rows[i].Region = ""
		}
	}
	set.CountPartial()
	return set, matches, nil
}

// logsCallerRegion reports whether the feed says where a request came in.
func (w *Detector) logsCallerRegion(feed string) bool {
	return slices.ContainsFunc(w.feeds, func(f config.Feed) bool { return f.Name == feed && f.Mapping.Fields.CallerRegion != "" })
}

// seenThrough is the time up to which the feed surely delivered, and at
// most now.
func (w *Detector) seenThrough(ctx context.Context, feed string) (time.Time, error) {
	statuses, err := w.store.FeedStatuses(ctx)
	if err != nil {
		return time.Time{}, err
	}
	now := w.clock.Now()
	for _, st := range statuses {
		if at := seenThrough(st); st.Name == feed && at.Before(now) {
			return at, nil
		}
	}
	return now, nil
}

// questionPeriods are the periods of a question about a surge from start to
// end: the surge, the hour before it, the same time on each of the seven
// days before, and the time after it up to seen.
func questionPeriods(start, end, seen time.Time) []requestset.Period {
	start, end, seen = start.UTC(), end.UTC(), seen.UTC().Truncate(time.Second)
	out := []requestset.Period{{Start: start, End: end}, {Start: start.Add(-watchHour), End: start}}
	for k := 1; k <= watchDaysBack; k++ {
		back := time.Duration(k) * day
		out = append(out, requestset.Period{Start: start.Add(-watchHour - back), End: end.Add(-back)})
	}
	if seen.After(end) {
		out = append(out, requestset.Period{Start: end, End: seen})
	}
	return out
}

// QuestionView is a question about the case and its reply, as the case page
// and the case file show them.
type QuestionView struct {
	AskedAt  time.Time `json:"asked_at"`
	Question string    `json:"question"`
	Answer   string    `json:"answer"`
}

func questionViews(qs []cases.Question) []QuestionView {
	var out []QuestionView
	for _, q := range qs {
		v := QuestionView{AskedAt: q.AskedAt, Question: q.Text, Answer: q.Answer}
		if v.Question == "" {
			v.Question = "The question had no text that Nightwatch could use."
		}
		if v.Answer == "" {
			v.Answer = "No answer yet."
		}
		out = append(out, v)
	}
	return out
}

var (
	errAnswerDiffers = errors.New("a tool answer differs from the detector's own")
	errAnswerInvalid = errors.New("the answer states something that no result holds")
	errAnswerTooLong = errors.New("the answer is too long with the real names in it")
)

var answerRef = regexp.MustCompile(`\b[CT][1-9][0-9]*\b`)

// CheckAnswer checks an answer to a question against the evidence rows and
// the detector's own copy of requests, and returns the text that people
// read, with the real names. It computes every tool answer again, and one
// that differs refuses the answer. It proves the numbers, not the meaning.
func CheckAnswer(caseID string, sig client.Signal, evidenceID string, set requestset.Set, rows []client.OperatorEvidence,
	question string, a report.Answer) (string, error) {
	facts, _, different := recomputedFacts(caseID, sig, evidenceID, set, rows)
	if different > 0 {
		return "", errAnswerDiffers
	}
	if len(report.ValidateAnswer(question, a, facts)) > 0 {
		return "", errAnswerInvalid
	}
	names := realNames(set)
	text := answerRef.ReplaceAllStringFunc(a.Shown(facts), func(ref string) string { return cmp.Or(answerName(names[ref]), ref) })
	if len([]rune(text)) > notify.MaxAnswer {
		return "", errAnswerTooLong
	}
	return text, nil
}

// realNames maps each caller and tenant ref of the copy to its real name.
func realNames(set requestset.Set) map[string]string {
	names := map[string]string{}
	for _, refs := range []map[string]string{set.Callers(), set.Tenants()} {
		for value, ref := range refs {
			names[ref] = value
		}
	}
	return names
}

// minQuestionName keeps a name such as web out of QuestionWithRefs, because
// a person can mean the word.
const minQuestionName = 4

// QuestionWithRefs writes the ref of each key and customer in place of its
// name. The model knows only the refs, so it would have to guess which one a
// name in the question means.
func QuestionWithRefs(question string, set requestset.Set) string {
	refs := map[string]string{}
	var names []string
	for ref, name := range realNames(set) {
		if len(name) >= minQuestionName {
			refs[strings.ToLower(name)] = ref
			names = append(names, regexp.QuoteMeta(name))
		}
	}
	if len(names) == 0 {
		return question
	}
	// The longest name comes first, so a part of it never wins.
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(len(b)-len(a), strings.Compare(a, b)) })
	// The runs of name characters keep hotel-1 out of hotel-12.
	found := regexp.MustCompile(`(?i)(^|[^\pL\pN_-])(` + strings.Join(names, "|") + `)($|[^\pL\pN_-])`)
	// The search goes on behind each ref, because a name can look like one.
	var out strings.Builder
	for {
		at := found.FindStringSubmatchIndex(question)
		if at == nil {
			return out.String() + question
		}
		out.WriteString(question[:at[4]] + refs[strings.ToLower(question[at[4]:at[5]])])
		question = question[at[5]:]
	}
}

// answerName makes a name from the logs fit for a chat: without hidden
// characters, and without a link that the chat would make clickable.
func answerName(s string) string {
	s = strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ReplaceAll(strings.ToValidUTF8(s, ""), "://", ":"))
	return clip(s, maxAnswerName)
}
