package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func questionsClient(t *testing.T, status int, answer string) (*Client, *string) {
	t.Helper()
	got := new(string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = r.URL.Path + " " + r.Header.Get("Idempotency-Key") + " " + string(b)
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, "token", newSigner(t), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c, got
}

func TestQuestions(t *testing.T) {
	c, got := questionsClient(t, 200, `{"thread":true,"questions":[{"id":"1766807001.000100","text":"new?"},{"id":"1766807002.000100","text":"","too_long":true}]}`)
	page, err := c.Questions(context.Background(), QuestionsRequest{CaseID: "NW-70", Installation: "i"})
	if err != nil || !page.Thread || len(page.Questions) != 2 || page.Questions[0].Text != "new?" || !page.Questions[1].TooLong {
		t.Errorf("page = %+v, %v", page, err)
	}
	if want := `/v1/questions  {"case_id":"NW-70","installation":"i","after":""}`; *got != want {
		t.Errorf("request = %s, want %s", *got, want)
	}
	c, _ = questionsClient(t, 200, `{"thread":false,"questions":[]}`)
	if page, err := c.Questions(context.Background(), QuestionsRequest{}); err != nil || page.Thread {
		t.Errorf("no thread = %+v, %v", page, err)
	}

	question := `{"id":"1766807001.000100","text":"hostile"}`
	for _, bad := range []string{
		`{"thread":false,"questions":[` + question + `]}`,
		`{"thread":true,"questions":[` + strings.Repeat(question+",", 10) + question + `]}`,
		`{"thread":true,"questions":[{"id":"hostile","text":"q"}]}`,
		`{"thread":true,"questions":[{"id":"1766807001.000100","text":""}]}`,
		`{"thread":true,"questions":[{"id":"1766807001.000100","text":"` + strings.Repeat("a", 301) + `"}]}`,
		`{"thread":true,"questions":"hostile"}`,
	} {
		c, _ := questionsClient(t, 200, bad)
		if page, err := c.Questions(context.Background(), QuestionsRequest{}); err == nil || strings.Contains(err.Error(), "hostile") || len(page.Questions) > 0 {
			t.Errorf("%s = %+v, %v", bad, page, err)
		}
	}
}

func TestAnswer(t *testing.T) {
	c, got := questionsClient(t, 200, `{"status":"accepted"}`)
	if err := c.Answer(context.Background(), "key", AnswerRequest{CaseID: "NW-70", Installation: "i", QuestionID: "1766807001.000100", Text: "No."}); err != nil {
		t.Error(err)
	}
	if want := `/v1/answers key {"case_id":"NW-70","installation":"i","question_id":"1766807001.000100","text":"No."}`; *got != want {
		t.Errorf("request = %s, want %s", *got, want)
	}
	for status, body := range map[int]string{200: `{}`, 409: `{"status":"rejected","error_code":"no_thread"}`} {
		c, _ := questionsClient(t, status, body)
		if err := c.Answer(context.Background(), "key", AnswerRequest{}); err == nil {
			t.Errorf("%d %s is an acceptance", status, body)
		}
	}
}
