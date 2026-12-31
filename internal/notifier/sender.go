package notifier

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/mail"
	"slices"
	"strings"
)

// sender sends messages through one route of the config. base is the
// gateway base URL of its connector, and key the Idempotency-Key for a
// service that supports one. Both sends return the provider reference.
type sender interface {
	// connector returns the connector lookup name and the upstream paths.
	connector() (query string, paths []string)
	// recipients returns what the route's recipient version covers.
	recipients() any
	sendPage(ctx context.Context, base string, p page, key string) (string, error)
	send(ctx context.Context, base string, m message, key string) (string, error)
}

// postFunc makes one call through the gateway.
type postFunc func(ctx context.Context, url, contentType string, body []byte, header http.Header) (providerResponse, error)

// newSenders returns the sender of each configured route.
func newSenders(cfg Config, post postFunc) map[string]sender {
	out := map[string]sender{}
	if c := cfg.Slack; c != nil {
		out[ProviderSlack] = slackRoute{*c, post}
	}
	if c := cfg.Resend; c != nil {
		out[ProviderResend] = resendRoute{*c, post}
	}
	for name, c := range cfg.Channels {
		out[name] = httpRoute{name, c, post}
	}
	return out
}

// providerOf returns the provider that receipts name for a route.
func providerOf(route string) string {
	if route == ProviderSlack || route == ProviderResend || route == ProviderArchive {
		return route
	}
	return ProviderHTTP
}

// message is a rendered message without a case: a test page, a notice or
// the text of a case file email. marked is the text with Slack's
// formatting, or "" when it is the same.
type message struct {
	subject, text, marked string
}

// fixedMessage renders the subject and the text of one message kind.
func fixedMessage(name string, data any) (message, error) {
	subject, err := render(name+"_subject", data)
	if err != nil {
		return message{}, err
	}
	text, err := render(name+"_text", data)
	if err != nil {
		return message{}, err
	}
	return message{subject: subject, text: text}, nil
}

// fixedRecipients is what the recipient version of Slack and Resend
// covers. Stored approvals depend on its exact JSON form.
type fixedRecipients struct {
	Route     string   `json:"route"`
	Connector string   `json:"connector"`
	Channel   string   `json:"channel,omitempty"`
	To        []string `json:"to,omitempty"`
}

// slackRoute posts to one Slack channel.
type slackRoute struct {
	cfg  Slack
	post postFunc
}

func (r slackRoute) connector() (string, []string) {
	return r.cfg.Connector, []string{r.cfg.PostMessagePath}
}

func (r slackRoute) recipients() any {
	return fixedRecipients{Route: ProviderSlack, Connector: r.cfg.Connector, Channel: r.cfg.ChannelID}
}

// slackEscaper escapes the characters that Slack mrkdwn treats as control
// characters.
var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

type slackMessage struct {
	Channel     string `json:"channel"`
	Text        string `json:"text"`
	LinkNames   bool   `json:"link_names"`
	UnfurlLinks bool   `json:"unfurl_links"`
	UnfurlMedia bool   `json:"unfurl_media"`
	// ThreadTS is the message that this one replies to.
	ThreadTS string `json:"thread_ts,omitempty"`
	// ReplyBroadcast shows a reply in the channel too, because Slack tells
	// only the people who follow a thread about its replies.
	ReplyBroadcast bool `json:"reply_broadcast,omitempty"`
}

type slackResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
	TS    string `json:"ts"`
}

// slackRetryable lists the Slack error codes that a later attempt can fix.
var slackRetryable = map[string]bool{
	"ratelimited":         true,
	"rate_limited":        true,
	"internal_error":      true,
	"fatal_error":         true,
	"service_unavailable": true,
	"request_timeout":     true,
}

func (r slackRoute) sendPage(ctx context.Context, base string, p page, _ string) (string, error) {
	text, err := render("slack", p)
	if err != nil {
		return "", err
	}
	return r.postText(ctx, base, text, p.Thread)
}

func (r slackRoute) send(ctx context.Context, base string, m message, _ string) (string, error) {
	return r.postText(ctx, base, cmp.Or(m.marked, m.text), "")
}

// postText posts rendered text to the configured channel, as a reply when
// thread names a message, and returns the message ts.
// Slack answers HTTP 200 with ok false for most failures.
func (r slackRoute) postText(ctx context.Context, base, text, thread string) (string, error) {
	body, err := json.Marshal(slackMessage{
		Channel: r.cfg.ChannelID,
		Text:    slackEscaper.Replace(text),
		// A name such as @channel in the text must not notify anyone.
		LinkNames: false,
		// The case page needs sign-in, so an unfurl attempt would only fail.
		UnfurlLinks: false,
		UnfurlMedia: false,
		ThreadTS:    thread,

		ReplyBroadcast: thread != "",
	})
	if err != nil {
		return "", err
	}
	resp, err := r.post(ctx, base+r.cfg.PostMessagePath, "application/json; charset=utf-8", body, nil)
	if err != nil {
		return "", err
	}
	if resp.status == http.StatusTooManyRequests {
		return "", &providerError{code: "ratelimited", retryable: true}
	}
	if resp.status != http.StatusOK {
		return "", httpFailure(resp.status, "")
	}
	var res slackResult
	if err := json.Unmarshal(resp.body, &res); err != nil {
		// The message may have been posted, so the outcome is uncertain.
		return "", &providerError{code: "bad_provider_response", retryable: true}
	}
	if !res.OK {
		code := errorCode(res.Error)
		if code == "" {
			code = "slack_error"
		}
		return "", &providerError{code: code, retryable: slackRetryable[code]}
	}
	if !validReceipt(res.TS) {
		return "", &providerError{code: "bad_provider_receipt", retryable: false}
	}
	return res.TS, nil
}

// resendRoute emails the configured recipient list.
type resendRoute struct {
	cfg  Resend
	post postFunc
}

func (r resendRoute) connector() (string, []string) {
	return r.cfg.Connector, []string{r.cfg.EmailsPath}
}

func (r resendRoute) recipients() any {
	to := make([]string, 0, len(r.cfg.To))
	for _, raw := range r.cfg.To {
		// validate parsed every address, so ParseAddress cannot fail here.
		if a, err := mail.ParseAddress(raw); err == nil {
			to = append(to, strings.ToLower(a.Address))
		}
	}
	slices.Sort(to)
	return fixedRecipients{Route: ProviderResend, Connector: r.cfg.Connector, To: to}
}

type resendEmail struct {
	From        string             `json:"from"`
	To          []string           `json:"to"`
	Subject     string             `json:"subject"`
	Text        string             `json:"text"`
	Attachments []resendAttachment `json:"attachments,omitempty"`
}

// resendAttachment is one file of an email. Resend derives the content type
// from the file name.
type resendAttachment struct {
	Filename string `json:"filename"`
	// Content is the file in standard base64.
	Content string `json:"content"`
}

type resendResult struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (r resendRoute) sendPage(ctx context.Context, base string, p page, key string) (string, error) {
	m, err := fixedMessage("email", p)
	if err != nil {
		return "", err
	}
	return r.send(ctx, base, m, key)
}

func (r resendRoute) send(ctx context.Context, base string, m message, key string) (string, error) {
	return r.sendFiles(ctx, base, m, nil, key)
}

// sendFiles posts one email and returns the Resend email ID. Resend keeps
// its own Idempotency-Key record, which also covers a retry after a Sprite
// restart.
func (r resendRoute) sendFiles(ctx context.Context, base string, m message, files []resendAttachment, key string) (string, error) {
	body, err := json.Marshal(resendEmail{From: r.cfg.From, To: r.cfg.To, Subject: m.subject, Text: m.text, Attachments: files})
	if err != nil {
		return "", err
	}
	resp, err := r.post(ctx, base+r.cfg.EmailsPath, "application/json", body, http.Header{"Idempotency-Key": {key}})
	if err != nil {
		return "", err
	}
	var res resendResult
	jsonErr := json.Unmarshal(resp.body, &res)
	if resp.status != http.StatusOK {
		code := errorCode(res.Name)
		if code == "concurrent_idempotent_requests" {
			return "", &providerError{code: code, retryable: true}
		}
		return "", httpFailure(resp.status, code)
	}
	if jsonErr != nil {
		return "", &providerError{code: "bad_provider_response", retryable: true}
	}
	if !validReceipt(res.ID) {
		return "", &providerError{code: "bad_provider_receipt", retryable: false}
	}
	return res.ID, nil
}
