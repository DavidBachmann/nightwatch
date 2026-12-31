package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"unicode/utf8"
)

// The bounds of a question and of its answer, in characters, and the most
// questions of one page.
const (
	MaxQuestion  = 300
	MaxAnswer    = 600
	MaxQuestions = 10
)

// questionID is the ts of a Slack message.
var questionID = regexp.MustCompile(`^[0-9]{10}\.[0-9]{6}$`)

// ValidQuestionID reports whether id has the form of a question's ID. Two IDs
// compare as strings in the order of their messages.
func ValidQuestionID(id string) bool { return questionID.MatchString(id) }

// QuestionsRequest is the body of POST /v1/questions. Installation is the
// first part of the case's delivery keys. After is the ID of the last known
// question, or "".
type QuestionsRequest struct {
	CaseID       string `json:"case_id"`
	Installation string `json:"installation"`
	After        string `json:"after"`
}

// QuestionsPage is the answer: at most MaxQuestions new questions, oldest
// first. Thread is false when the notifier has no thread for the case.
type QuestionsPage struct {
	Thread    bool       `json:"thread"`
	Questions []Question `json:"questions"`
}

// Question is a message that a person wrote to the bot. Its text is hostile
// input. A question that is too long has no text.
type Question struct {
	ID      string `json:"id"`
	Text    string `json:"text"`
	TooLong bool   `json:"too_long,omitempty"`
}

// AnswerRequest is the body of POST /v1/answers. Text is plain text.
type AnswerRequest struct {
	CaseID       string `json:"case_id"`
	Installation string `json:"installation"`
	QuestionID   string `json:"question_id"`
	Text         string `json:"text"`
}

// Questions asks the notifier for the new questions in the thread of a case.
func (c *Client) Questions(ctx context.Context, q QuestionsRequest) (QuestionsPage, error) {
	body, err := json.Marshal(q)
	if err != nil {
		return QuestionsPage{}, fmt.Errorf("encode questions request: %w", err)
	}
	r, err := c.send(ctx, c.questionsURL, body, nil)
	if err != nil {
		return QuestionsPage{}, err
	}
	if len(r.Questions) > MaxQuestions || !r.Thread && len(r.Questions) > 0 {
		return QuestionsPage{}, errors.New("notifier answer holds too many questions")
	}
	for _, q := range r.Questions {
		if !ValidQuestionID(q.ID) || (q.Text == "") != q.TooLong || utf8.RuneCountInString(q.Text) > MaxQuestion {
			return QuestionsPage{}, errors.New("notifier answer holds a malformed question")
		}
	}
	return r.QuestionsPage, nil
}

// Answer posts a in the thread of its case, with key as its Idempotency-Key,
// as Deliver does.
func (c *Client) Answer(ctx context.Context, key string, a AnswerRequest) error {
	body, err := json.Marshal(a)
	if err != nil {
		return fmt.Errorf("encode answer: %w", err)
	}
	r, err := c.send(ctx, c.answersURL, body, http.Header{"Idempotency-Key": {key}})
	if err != nil {
		return err
	}
	if r.Status != "accepted" {
		return errors.New("notifier response is not an acceptance")
	}
	return nil
}
