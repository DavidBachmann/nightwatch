package notifier

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/notify"
)

const (
	routeQuestions = "/v1/questions"
	routeAnswers   = "/v1/answers"
	maxAskBody     = 8 << 10
	// A longer thread is cut. Its first replies come first.
	repliesPerPage  = 100
	maxReplyPages   = 10
	maxRepliesBytes = 1 << 20
	// Slack's wait when it names none, and the longest one that counts.
	defaultSlackWait = 30 * time.Second
	maxSlackWait     = 5 * time.Minute
)

var (
	installationPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	slackUserID         = regexp.MustCompile(`^[UW][A-Z0-9]{2,20}$`)
)

// slackReads is what the reads of Slack share.
type slackReads struct {
	mu sync.Mutex
	// bot is the bot's user ID behind the gateway base URL botBase.
	bot, botBase string
	// waitUntil is the time before which Slack wants no read.
	waitUntil time.Time
}

func checkQuestions(add func(string, ...any), c Config) {
	if c.Questions && c.Primary != ProviderSlack && c.CopyTo != ProviderSlack {
		add("questions needs Slack: set primary or copy_to to slack")
	}
}

// ReadPath returns the path of another Slack method beside PostMessagePath.
func (s Slack) ReadPath(method string) string {
	return path.Join(path.Dir(s.PostMessagePath), method)
}

// slackThread returns the first message of a case in Slack, or "". The
// version names the channel, and a thread of another channel does not count.
func (s *service) slackThread(installation, caseID string) string {
	r, found := s.idempotency.stored(threadKey(installation, caseID, ProviderSlack))
	if !found || r.RecipientVersion != s.versions[ProviderSlack] {
		return ""
	}
	return r.ProviderRef
}

// keepThread stores the receipt of a case's first page to Slack, as sendCopy
// does for a copy.
func (s *service) keepThread(installation, caseID string, receipt acceptedResponse) {
	if err := s.idempotency.finish(threadKey(installation, caseID, ProviderSlack), &receipt); err != nil {
		s.log.Error("receipt file did not take the thread of a case", "case_id", caseID, "err", err)
	}
}

// signedRequest reads a signed JSON request into req. It answers a bad one
// itself and returns false.
func (s *service) signedRequest(w http.ResponseWriter, r *http.Request, route string, req any) bool {
	if !s.precheck(w, r, route) {
		return false
	}
	body, ok := s.readBody(w, r, route, maxAskBody)
	if !ok || !s.authenticate(w, r, route, body) {
		return false
	}
	if json.Unmarshal(body, req) != nil {
		s.reject(w, route, http.StatusBadRequest, "invalid_json")
		return false
	}
	return true
}

func caseProblem(caseID, installation string) string {
	switch {
	case !caseIDPattern.MatchString(caseID):
		return "invalid_case_id"
	case !installationPattern.MatchString(installation):
		return "invalid_installation"
	}
	return ""
}

// handleQuestions answers with the new questions in the thread of a case.
func (s *service) handleQuestions(w http.ResponseWriter, r *http.Request) {
	var req notify.QuestionsRequest
	if !s.signedRequest(w, r, routeQuestions, &req) {
		return
	}
	code := caseProblem(req.CaseID, req.Installation)
	if code == "" && req.After != "" && !notify.ValidQuestionID(req.After) {
		code = "invalid_after"
	}
	if code != "" {
		s.reject(w, routeQuestions, http.StatusUnprocessableEntity, code)
		return
	}
	none := notify.QuestionsPage{Questions: []notify.Question{}}
	thread := s.slackThread(req.Installation, req.CaseID)
	if thread == "" {
		writeJSON(w, http.StatusOK, none)
		return
	}
	base, err := s.gatewayBase(r.Context(), ProviderSlack)
	if err != nil {
		s.unavailable(w, routeQuestions, ProviderSlack, err)
		return
	}
	// One deadline covers all calls, because the write timeout of the server
	// allows for one provider timeout.
	ctx, cancel := context.WithTimeout(r.Context(), s.providerTimeout)
	defer cancel()
	questions, err := s.readQuestions(ctx, base, thread, req.After)
	if err == nil {
		writeJSON(w, http.StatusOK, notify.QuestionsPage{Thread: true, Questions: questions})
		return
	}
	var pe *providerError
	if !errors.As(err, &pe) {
		pe = &providerError{code: "internal_error", retryable: true}
	}
	if pe.code == "thread_not_found" {
		writeJSON(w, http.StatusOK, none)
		return
	}
	s.log.Warn("cannot read the thread of a case", "case_id", req.CaseID, "error_code", pe.code, "retryable", pe.retryable)
	if refusedByGateway(pe.status) {
		s.markStale(ProviderSlack, pe.status)
	}
	writeJSON(w, http.StatusBadGateway, failedResponse{Status: "failed", Provider: ProviderSlack, ErrorCode: pe.code, Retryable: pe.retryable})
}

// slackReply is one message of a thread.
type slackReply struct {
	Subtype string    `json:"subtype"`
	User    string    `json:"user"`
	BotID   string    `json:"bot_id"`
	Edited  *struct{} `json:"edited"`
	Text    string    `json:"text"`
	TS      string    `json:"ts"`
}

func (s *service) readQuestions(ctx context.Context, base, thread, after string) ([]notify.Question, error) {
	bot, err := s.slackBot(ctx, base)
	if err != nil {
		return nil, err
	}
	query := url.Values{"channel": {s.cfg.Slack.ChannelID}, "ts": {thread}, "limit": {strconv.Itoa(repliesPerPage)}}
	if after != "" {
		query.Set("oldest", after)
	}
	out := []notify.Question{}
	for range maxReplyPages {
		var page struct {
			Messages []slackReply `json:"messages"`
			Metadata struct {
				NextCursor string `json:"next_cursor"`
			} `json:"response_metadata"`
		}
		if err := s.readSlack(ctx, base, "conversations.replies", query, &page); err != nil {
			return nil, err
		}
		for _, m := range page.Messages {
			if q, ok := m.question(bot); ok && q.ID > after {
				out = append(out, q)
			}
		}
		if page.Metadata.NextCursor == "" {
			break
		}
		query.Set("cursor", page.Metadata.NextCursor)
	}
	slices.SortFunc(out, func(a, b notify.Question) int { return cmp.Compare(a.ID, b.ID) })
	return out[:min(len(out), notify.MaxQuestions)], nil
}

// question returns the question that a person asks the bot in m.
func (m slackReply) question(bot string) (notify.Question, bool) {
	// A person can send a reply to the channel too.
	if m.Subtype != "" && m.Subtype != "thread_broadcast" || m.BotID != "" || m.Edited != nil || !slackUserID.MatchString(m.User) || m.User == bot || !notify.ValidQuestionID(m.TS) {
		return notify.Question{}, false
	}
	text, mentioned := plainQuestion(m.Text, bot)
	if !mentioned || text == "" {
		return notify.Question{}, false
	}
	if utf8.RuneCountInString(text) > notify.MaxQuestion {
		return notify.Question{ID: m.TS, TooLong: true}, true
	}
	return notify.Question{ID: m.TS, Text: text}, true
}

var (
	// Slack escapes each < and > that a person types, so these are its own.
	slackToken     = regexp.MustCompile(`<([^<>]*)>`)
	slackQuote     = regexp.MustCompile(`(?m)^(&gt;)+ ?`)
	slackUnescaper = strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">")
	// A name such as int_7f3a or GET /v1/* keeps its characters.
	slackStyles = []*regexp.Regexp{
		regexp.MustCompile(`(^|[^\pL\pN*])\*([^\s*]|[^\s*][^*\n]*[^\s*])\*($|[^\pL\pN*])`),
		regexp.MustCompile(`(^|[^\pL\pN_])_([^\s_]|[^\s_][^_\n]*[^\s_])_($|[^\pL\pN_])`),
		regexp.MustCompile(`(^|[^\pL\pN~])~([^\s~]|[^\s~][^~\n]*[^\s~])~($|[^\pL\pN~])`),
	}
)

// plainQuestion turns the text of a Slack message into one line of plain
// text without the mention of bot, and reports whether it had one.
func plainQuestion(text, bot string) (plain string, mentioned bool) {
	text = slackToken.ReplaceAllStringFunc(text, func(token string) string {
		target, label, _ := strings.Cut(token[1:len(token)-1], "|")
		switch {
		case target == "@"+bot:
			mentioned = true
			return " "
		case strings.HasPrefix(target, "#"):
			return "#" + cmp.Or(label, "channel")
		case strings.HasPrefix(target, "!date"):
			return label
		case strings.HasPrefix(target, "@"), strings.HasPrefix(target, "!"):
			return "someone"
		}
		return cmp.Or(label, target)
	})
	text = slackQuote.ReplaceAllString(strings.ReplaceAll(text, "`", ""), "")
	for _, style := range slackStyles {
		// Two neighbors share the space between them, so the second pass
		// finds the one that the first pass left.
		text = style.ReplaceAllString(style.ReplaceAllString(text, "$1$2$3"), "$1$2$3")
	}
	text = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case hiddenRune(r):
			return -1
		}
		return r
	}, slackUnescaper.Replace(text))
	return strings.Join(strings.Fields(text), " "), mentioned
}

// slackBot returns the bot's own user ID. Another connection can have
// another bot.
func (s *service) slackBot(ctx context.Context, base string) (string, error) {
	s.slack.mu.Lock()
	bot, known := s.slack.bot, s.slack.botBase == base
	s.slack.mu.Unlock()
	if known {
		return bot, nil
	}
	var self struct {
		UserID string `json:"user_id"`
	}
	if err := s.readSlack(ctx, base, "auth.test", nil, &self); err != nil {
		return "", err
	}
	if !slackUserID.MatchString(self.UserID) {
		return "", &providerError{code: "bad_provider_response", retryable: true}
	}
	s.slack.mu.Lock()
	defer s.slack.mu.Unlock()
	s.slack.bot, s.slack.botBase = self.UserID, base
	return self.UserID, nil
}

// readSlack calls a method that only reads. After a rate limit it calls
// none until the wait that Slack asked for is over.
func (s *service) readSlack(ctx context.Context, base, method string, query url.Values, into any) error {
	limited := &providerError{code: "ratelimited", retryable: true}
	s.slack.mu.Lock()
	waits := s.clock.Now().Before(s.slack.waitUntil)
	s.slack.mu.Unlock()
	if waits {
		return limited
	}
	resp, err := s.call(ctx, http.MethodGet, base+s.cfg.Slack.ReadPath(method)+"?"+query.Encode(), "", nil, nil, maxRepliesBytes)
	if err != nil {
		return err
	}
	var res slackResult
	badJSON := json.Unmarshal(resp.body, &res) != nil
	switch {
	case resp.status == http.StatusTooManyRequests, res.Error == "ratelimited":
		wait := defaultSlackWait
		if n, err := strconv.Atoi(resp.header.Get("Retry-After")); err == nil && n > 0 {
			wait = time.Duration(min(n, int(maxSlackWait/time.Second))) * time.Second
		}
		s.slack.mu.Lock()
		s.slack.waitUntil = s.clock.Now().Add(wait)
		s.slack.mu.Unlock()
		return limited
	case resp.status != http.StatusOK:
		return httpFailure(resp.status, "")
	case badJSON:
		return &providerError{code: "bad_provider_response", retryable: true}
	case !res.OK:
		return slackFailure(res.Error)
	}
	if json.Unmarshal(resp.body, into) != nil {
		return &providerError{code: "bad_provider_response", retryable: true}
	}
	return nil
}

// handleAnswer posts the answer to a question in the thread of its case.
func (s *service) handleAnswer(w http.ResponseWriter, r *http.Request) {
	var req notify.AnswerRequest
	if !s.signedRequest(w, r, routeAnswers, &req) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !validIdempotencyKey(key) {
		s.reject(w, routeAnswers, http.StatusBadRequest, "invalid_idempotency_key")
		return
	}
	code := caseProblem(req.CaseID, req.Installation)
	switch {
	case code != "":
	case !notify.ValidQuestionID(req.QuestionID):
		code = "invalid_question_id"
	case !validText(req.Text, notify.MaxAnswer):
		code = "invalid_text"
	}
	if code != "" {
		s.reject(w, routeAnswers, http.StatusUnprocessableEntity, code)
		return
	}
	thread := s.slackThread(req.Installation, req.CaseID)
	if thread == "" {
		s.reject(w, routeAnswers, http.StatusConflict, "no_thread")
		return
	}
	attrs := []any{"case_id", req.CaseID, "question_id", req.QuestionID}
	s.sendOnce(w, r, sendRequest{route: routeAnswers, noun: "answer", key: key, to: ProviderSlack, attrs: attrs},
		func(base string) (string, error) {
			plain := false
			return slackRoute{*s.cfg.Slack, s.post}.postText(r.Context(), base, slackMessage{Text: req.Text, ThreadTS: thread, Markdown: &plain})
		})
}
