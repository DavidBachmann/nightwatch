package notifier

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Channel posts one JSON request for each message through a connector.
type Channel struct {
	// Type is "http", the only kind.
	Type string `json:"type"`
	// Connector is the lookup name for `sprite-env connectors find`.
	Connector string `json:"connector"`
	Path      string `json:"path"`
	// Body is a JSON object. Its string values may hold placeholders.
	Body json.RawMessage `json:"body"`
	// TextLimit bounds the filled {text} in characters.
	TextLimit int `json:"text_limit,omitempty"`
	// Receipt and OK are JSON pointers into the answer: the reference of
	// the message, and a value that is true when the service took it.
	Receipt string `json:"receipt,omitempty"`
	OK      string `json:"ok,omitempty"`
	// IdempotencyHeader names the header that carries the delivery key.
	IdempotencyHeader string `json:"idempotency_header,omitempty"`
}

const (
	channelHTTP      = "http"
	defaultTextLimit = 1000
	maxTextLimit     = 4000
	maxChannels      = 16
	maxChannelBody   = 8 << 10
	maxBodyDepth     = 8
	maxPointer       = 256
)

var (
	channelName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	headerName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	// keyHeader keeps the delivery key out of a header with another
	// meaning.
	keyHeader   = regexp.MustCompile(`(?i)idempotency|request-id|dedup`)
	placeholder = regexp.MustCompile(`\{(` + strings.Join(placeholders, "|") + `)\}`)
	// nameInBraces also matches a mistyped placeholder, such as {case-id}
	// or { link }.
	nameInBraces = regexp.MustCompile(`\{[\s\p{Z}\p{L}\p{M}\p{N}_.-]*\p{L}[\s\p{Z}\p{L}\p{M}\p{N}_.-]*\}`)
	arrayIndex   = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})$`)
	integer      = regexp.MustCompile(`^-?[0-9]+$`)
)

// placeholders are the fields that a channel body may show.
var placeholders = []string{"title", "text", "severity", "case_id", "link"}

// ParseChannels reads the channels section of a notifier config, fills
// defaults and validates each channel.
func ParseChannels(data []byte) (map[string]Channel, error) {
	var channels map[string]Channel
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&channels); err != nil {
		return nil, fmt.Errorf("channels: %w", err)
	}
	channels = channelDefaults(channels)
	var problems []error
	checkChannels(func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }, channels)
	return channels, errors.Join(problems...)
}

func channelDefaults(channels map[string]Channel) map[string]Channel {
	out := maps.Clone(channels)
	for name, c := range out {
		if c.TextLimit == 0 {
			c.TextLimit = defaultTextLimit
			out[name] = c
		}
	}
	return out
}

func checkChannels(add func(string, ...any), channels map[string]Channel) {
	if len(channels) > maxChannels {
		add("channels must hold at most %d channels", maxChannels)
	}
	for _, name := range slices.Sorted(maps.Keys(channels)) {
		field := "channels." + name
		switch {
		case !channelName.MatchString(name):
			add("channels: the name %q must be 1 to 32 lower-case letters, digits and dashes that start with a letter", name)
			continue
		case name == ProviderSlack || name == ProviderResend:
			add("channels: the name %s is reserved for the %s section", name, name)
			continue
		}
		c := channels[name]
		if c.Type != channelHTTP {
			add("%s.type must be %q", field, channelHTTP)
		}
		checkConnector(add, field, c.Connector)
		if c.Path != "/" {
			checkPath(add, field+".path", c.Path)
		}
		if err := checkBody(c.Body); err != nil {
			add("%s.body %w", field, err)
		}
		if c.TextLimit < 1 || c.TextLimit > maxTextLimit {
			add("%s.text_limit must be 1 to %d", field, maxTextLimit)
		}
		for _, p := range []struct{ key, value string }{{"receipt", c.Receipt}, {"ok", c.OK}} {
			if p.value != "" && !validPointer(p.value) {
				add("%s.%s must be a JSON pointer such as /result/id", field, p.key)
			}
		}
		if h := c.IdempotencyHeader; h != "" && (!headerName.MatchString(h) || !keyHeader.MatchString(h)) {
			add("%s.idempotency_header must be a header name that contains idempotency, request-id or dedup, such as Idempotency-Key", field)
		}
	}
}

// decodeJSON keeps every number as written.
func decodeJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	err := dec.Decode(&v)
	return v, err
}

func checkBody(raw json.RawMessage) error {
	shown, err := checkTemplate(raw, placeholders)
	if err == nil && !slices.Contains(shown, "title") && !slices.Contains(shown, "text") {
		err = errors.New("must show {text} or {title} in a string")
	}
	return err
}

// checkTemplate checks a JSON object whose strings may hold the
// placeholders names, and returns those that it holds.
func checkTemplate(raw json.RawMessage, names []string) (shown []string, err error) {
	if len(raw) > maxChannelBody {
		return nil, fmt.Errorf("must be at most %d bytes", maxChannelBody)
	}
	v, err := decodeJSON(raw)
	body, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, errors.New("must be a JSON object")
	}
	if depth(body) > maxBodyDepth {
		return nil, fmt.Errorf("must be at most %d levels deep", maxBodyDepth)
	}
	var unknown []string
	mapStrings(body, func(s string) string {
		for _, m := range nameInBraces.FindAllString(s, -1) {
			if name := m[1 : len(m)-1]; slices.Contains(names, name) {
				shown = append(shown, name)
			} else {
				unknown = append(unknown, m)
			}
		}
		return s
	})
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return nil, fmt.Errorf("holds the unknown placeholder %s: use {%s}", unknown[0], strings.Join(names, "}, {"))
	}
	return shown, nil
}

func depth(v any) int {
	deepest := 0
	switch v := v.(type) {
	case map[string]any:
		for _, e := range v {
			deepest = max(deepest, depth(e))
		}
	case []any:
		for _, e := range v {
			deepest = max(deepest, depth(e))
		}
	default:
		return 0
	}
	return deepest + 1
}

// mapStrings returns v with every string value replaced by f of it. Object
// keys stay as they are.
func mapStrings(v any, f func(string) string) any {
	switch v := v.(type) {
	case string:
		return f(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[k] = mapStrings(e, f)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = mapStrings(e, f)
		}
		return out
	}
	return v
}

// fill replaces the placeholders of one string value in a single pass, so a
// value that looks like a placeholder stays text. It drops a line whose
// placeholders are all empty: a message without a case then shows no label
// with nothing after it.
func fill(template string, values map[string]string) string {
	var lines []string
	for line := range strings.SplitSeq(template, "\n") {
		found, empty := false, true
		filled := placeholder.ReplaceAllStringFunc(line, func(p string) string {
			v := values[p[1:len(p)-1]]
			found, empty = true, empty && v == ""
			return v
		})
		if !found || !empty {
			lines = append(lines, filled)
		}
	}
	return strings.Join(lines, "\n")
}

// muteMentions keeps a name from the monitored application from notifying
// people. Chat services read @name, <@id> and <!name> as a mention. A
// zero-width space after the first character breaks each form, and the text
// looks the same.
var muteMentions = strings.NewReplacer("@", "@\u200b", "<", "<\u200b")

// cut bounds s to limit characters and marks a cut with an ellipsis.
func cut(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit-1]) + "…"
}

// httpRoute posts the filled body of one channel.
type httpRoute struct {
	name string
	cfg  Channel
	post postFunc
}

func (r httpRoute) connector() (string, []string) { return r.cfg.Connector, []string{r.cfg.Path} }

func (r httpRoute) recipients() any {
	// A decoded body has one form, whatever the config's spacing and key
	// order. validate decoded it before, so it cannot fail here.
	body, _ := decodeJSON(r.cfg.Body)
	return struct {
		Route     string `json:"route"`
		Type      string `json:"type"`
		Connector string `json:"connector"`
		Path      string `json:"path"`
		Body      any    `json:"body"`
		Receipt   string `json:"receipt"`
		OK        string `json:"ok"`
		Header    string `json:"idempotency_header"`
	}{r.name, r.cfg.Type, r.cfg.Connector, r.cfg.Path, body, r.cfg.Receipt, r.cfg.OK, http.CanonicalHeaderKey(r.cfg.IdempotencyHeader)}
}

func (r httpRoute) sendPage(ctx context.Context, base string, p page, key string) (string, error) {
	title, err := render("email_subject", p)
	if err != nil {
		return "", err
	}
	text, err := render("page_text", p)
	if err != nil {
		return "", err
	}
	link := p.CaseLink
	if p.Proxied {
		link = ""
		if p.Archive != nil {
			link = p.Archive.URL
		}
	}
	return r.sendValues(ctx, base, title, text, map[string]string{"severity": p.Severity, "case_id": p.CaseID, "link": link}, key)
}

func (r httpRoute) send(ctx context.Context, base string, m message, key string) (string, error) {
	return r.sendValues(ctx, base, m.subject, m.text, map[string]string{}, key)
}

func (r httpRoute) sendValues(ctx context.Context, base, title, text string, values map[string]string, key string) (string, error) {
	values["title"] = muteMentions.Replace(title)
	values["text"] = cut(muteMentions.Replace(text), r.cfg.TextLimit)
	template, err := decodeJSON(r.cfg.Body)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(mapStrings(template, func(s string) string { return fill(s, values) }))
	if err != nil {
		return "", err
	}
	header := http.Header{}
	if r.cfg.IdempotencyHeader != "" {
		header.Set(r.cfg.IdempotencyHeader, key)
	}
	resp, err := r.post(ctx, base+r.cfg.Path, "application/json", body, header)
	// After a success, a body that breaks off is an answer without values.
	if err != nil && resp.status/100 != 2 {
		return "", err
	}
	return r.outcome(resp)
}

// outcome reads the provider reference from an answer. A success that does
// not hold what the config expects counts as taken: the message may be out,
// and a wrong pointer in the config must not repeat every page.
func (r httpRoute) outcome(resp providerResponse) (string, error) {
	if resp.status/100 != 2 {
		return "", httpFailure(resp.status, "")
	}
	// An answer that is not JSON has none of the expected values.
	answer, _ := decodeJSON(resp.body)
	if r.cfg.OK != "" {
		switch v, _ := lookup(answer, r.cfg.OK); v {
		case true:
		case false:
			return "", &providerError{code: "provider_refused"}
		default:
			return "", &providerError{code: "bad_provider_response", taken: true}
		}
	}
	if r.cfg.Receipt == "" {
		return fmt.Sprintf("http-%d", resp.status), nil
	}
	ref := textOf(answer, r.cfg.Receipt)
	if !validReceipt(ref) {
		return "", &providerError{code: "bad_provider_receipt", taken: true}
	}
	return ref, nil
}

// textOf returns the string or the whole number at a JSON pointer, or "".
func textOf(answer any, pointer string) string {
	v, _ := lookup(answer, pointer)
	if n, ok := v.(json.Number); ok && integer.MatchString(n.String()) {
		return n.String()
	}
	s, _ := v.(string)
	return s
}

// textAt is textOf for an answer that may not be JSON.
func textAt(body []byte, pointer string) string {
	answer, _ := decodeJSON(body)
	return textOf(answer, pointer)
}

func validPointer(p string) bool {
	if len(p) > maxPointer || !utf8.ValidString(p) || !strings.HasPrefix(p, "/") {
		return false
	}
	rest := strings.NewReplacer("~0", "", "~1", "").Replace(p)
	return !strings.Contains(rest, "~")
}

// lookup returns the value at an RFC 6901 JSON pointer.
func lookup(v any, pointer string) (any, bool) {
	for part := range strings.SplitSeq(pointer[1:], "/") {
		part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
		switch node := v.(type) {
		case map[string]any:
			next, ok := node[part]
			if !ok {
				return nil, false
			}
			v = next
		case []any:
			i, err := strconv.Atoi(part)
			if err != nil || !arrayIndex.MatchString(part) || i >= len(node) {
				return nil, false
			}
			v = node[i]
		default:
			return nil, false
		}
	}
	return v, true
}
