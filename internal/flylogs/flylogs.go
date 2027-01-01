package flylogs

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultBase is Fly's API.
const DefaultBase = "https://api.fly.io"

// Limits of one fetch. An app with 2,800 lines an hour stays inside them for
// the whole week.
const (
	DefaultMaxLines = 600_000
	DefaultMaxBytes = 1 << 30
	DefaultMaxTime  = 4 * time.Minute
)

const (
	// week is how long Fly keeps logs.
	week = 7 * 24 * time.Hour
	// settle keeps the end of a fetch away from now, because a line can
	// arrive late.
	settle = time.Minute
	// partLength is the time that one worker fetches in one go.
	partLength = 6 * time.Hour
	workers    = 4

	requestTimeout = 30 * time.Second
	// maxAttempts bounds the tries of one page.
	maxAttempts = 5
	firstWait   = 500 * time.Millisecond
	// maxWait is the longest Retry-After that a fetch waits for.
	maxWait      = 2 * time.Minute
	maxPageBytes = 32 << 20
	// pageLines asks for more than the documented 100 lines a page. Fly does
	// not document the parameter, and gives at most 500. Without it, a fetch
	// only takes longer.
	pageLines = 500
	// maxStuck is how many pages in a row may bring nothing new. A burst at
	// one time, read from an API that repeats the cursor's own time, needs
	// three.
	maxStuck = 3
)

var (
	// ErrRefused means that Fly did not accept the token for this app.
	ErrRefused = errors.New("fly refused the token; it needs read access to the app")
	// ErrNotFound means that Fly knows no such app, or hides it from the
	// token.
	ErrNotFound = errors.New("fly has no app with this name that the token can read")
	// ErrDisk means that this computer could not keep the lines.
	ErrDisk = errors.New("the temporary log file could not be written; check the free space on this computer")
)

var appPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Client fetches stored logs with one token.
type Client struct {
	base string
	// authorize sets the token. A closure keeps the token out of a printed
	// Client.
	authorize func(http.Header)
	http      *http.Client
	sleep     func(context.Context, time.Duration) error
}

// New returns a client for base, or for DefaultBase when base is empty. It
// takes a token as fly tokens create prints it, with or without its scheme.
func New(token, base string) (*Client, error) {
	header, err := authorization(token)
	if err != nil {
		return nil, err
	}
	if base == "" {
		base = DefaultBase
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the log API must be a plain https URL")
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" && (u.Scheme != "http" || ip == nil || !ip.IsLoopback()) {
		return nil, errors.New("the log API must use https, because each request carries the token")
	}
	return &Client{
		base:      strings.TrimSuffix(base, "/"),
		authorize: func(h http.Header) { h.Set("Authorization", header) },
		http: &http.Client{
			Timeout:       requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sleep: sleep,
	}, nil
}

// authorization builds the header as flyctl does for this API: FlyV1 with
// the macaroons alone when the token holds any, and Bearer otherwise.
func authorization(token string) (string, error) {
	token = strings.TrimSpace(token)
	for {
		scheme, rest, ok := strings.Cut(token, " ")
		if !ok || !strings.EqualFold(scheme, "FlyV1") && !strings.EqualFold(scheme, "Bearer") {
			break
		}
		token = strings.TrimSpace(rest)
	}
	if token == "" || strings.ContainsFunc(token, func(r rune) bool { return r < ' ' || r > '~' }) {
		return "", errors.New("the Fly token is empty or holds a character that no token has")
	}
	var macaroons, others []string
	for part := range strings.SplitSeq(token, ",") {
		part = strings.TrimSpace(part)
		switch prefix, _, _ := strings.Cut(part, "_"); prefix {
		case "fm2", "fm1r", "fm1a":
			macaroons = append(macaroons, part)
		default:
			others = append(others, part)
		}
	}
	if len(macaroons) > 0 {
		return "FlyV1 " + strings.Join(macaroons, ","), nil
	}
	return "Bearer " + strings.Join(others, ","), nil
}

// Request names the app whose newest logs to fetch. A zero limit takes its
// default.
type Request struct {
	App string
	// Now is the current time.
	Now      time.Time
	MaxLines int
	MaxBytes int64
	MaxTime  time.Duration
	// Progress, when set, gets what the fetch holds so far.
	Progress func(Result)
}

// Limit names the limit that ended a fetch early.
type Limit string

const (
	LimitLines Limit = "lines"
	LimitBytes Limit = "bytes"
	LimitTime  Limit = "time"
)

// Result describes one unbroken stretch of logs. It ends a minute before now,
// or earlier when the newest part alone was too much.
type Result struct {
	// From and To bound the stretch: the fetch asked for every line in it.
	// They are equal when the fetch got nothing.
	From, To time.Time
	// First and Last are the times of the oldest and the newest line. They
	// are zero without a line. Fly does not say which older lines it no
	// longer holds, so nothing is known about the time before First.
	First, Last time.Time
	// Limit is the limit that left out the oldest logs, or empty.
	Limit Limit
	Lines int
	Bytes int64
}

// part is one stretch of the week, and the file that holds its lines.
type part struct {
	from, to, covered time.Time
	first, last       time.Time
	lines             int
	bytes             int64
	complete          bool
	stop              context.CancelFunc
	path              string
}

// fetch is the state that the workers share. The parts run from the newest
// to the oldest.
type fetch struct {
	Request
	mu    sync.Mutex
	parts []*part
	// started counts the parts that a worker took, and end is where the
	// fetch stops: no part from end on counts.
	started, end int
	limit        Limit
	err          error
}

// Fetch writes the newest lines of an app to a new file at path that only
// this user can read, one JSON object on each line, oldest part first. It
// reads several parts of the last seven days at a time and starts with the
// newest one. So a limit, or an error, leaves out the oldest logs. Next to an
// error, the result describes the part that the file holds.
func (c *Client) Fetch(ctx context.Context, path string, r Request) (Result, error) {
	if !appPattern.MatchString(r.App) {
		return Result{}, errors.New("fetch logs: the app name is not one that Fly accepts")
	}
	r.MaxLines = cmp.Or(r.MaxLines, DefaultMaxLines)
	r.MaxBytes = cmp.Or(r.MaxBytes, DefaultMaxBytes)
	r.MaxTime = cmp.Or(r.MaxTime, DefaultMaxTime)
	f := &fetch{Request: r}
	to := r.Now.UTC().Add(-settle)
	for end := to; end.After(to.Add(-week)); end = end.Add(-partLength) {
		from := end.Add(-partLength)
		f.parts = append(f.parts, &part{from: from, to: end, covered: from, path: fmt.Sprintf("%s.%d", path, len(f.parts))})
	}
	f.end = len(f.parts)
	defer func() {
		for _, p := range f.parts {
			os.Remove(p.path)
		}
	}()

	timed, cancel := context.WithTimeout(ctx, r.MaxTime)
	defer cancel()
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for f.next(timed, c) {
			}
		})
	}
	wg.Wait()
	if ctx.Err() != nil {
		return Result{}, ctx.Err()
	}
	res := f.result()
	if err := f.join(path, res); err != nil {
		return Result{}, fmt.Errorf("fetch logs: %w (%v)", ErrDisk, err)
	}
	if f.err != nil {
		return res, fmt.Errorf("fetch logs: %w", f.err)
	}
	return res, nil
}

// next fetches the next part. It returns false when there is none.
func (f *fetch) next(ctx context.Context, c *Client) bool {
	f.mu.Lock()
	i := f.started
	if i >= f.end || ctx.Err() != nil {
		if i < f.end {
			f.limit = LimitTime
		}
		f.mu.Unlock()
		return false
	}
	p := f.parts[i]
	f.started++
	pctx, cancel := context.WithCancel(ctx)
	p.stop = cancel
	f.mu.Unlock()
	defer cancel()

	err := c.fetchPart(pctx, f, p)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case err == nil:
	case i >= f.end || f.limit != "" && pctx.Err() != nil:
		// A limit stopped this part.
	case ctx.Err() != nil:
		f.limit = LimitTime
	default:
		f.cut(i + 1)
		f.err = err
	}
	return true
}

// cut drops the parts from n on.
func (f *fetch) cut(n int) {
	for i := n; i < min(f.started, f.end); i++ {
		f.parts[i].stop()
	}
	f.end = min(f.end, n)
}

// add counts a page of p. At a limit it drops the oldest part, so that the
// newer ones can go on. The newest part keeps what it has.
func (f *fetch) add(p *part, lines int, size int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p.lines += lines
	p.bytes += size
	for {
		total := f.count(min(f.started, f.end))
		switch {
		case total.Lines >= f.MaxLines:
			f.limit = LimitLines
		case total.Bytes >= f.MaxBytes:
			f.limit = LimitBytes
		default:
			if f.Progress != nil {
				f.Progress(f.result())
			}
			return
		}
		last := min(f.started, f.end) - 1
		if last == 0 {
			f.parts[0].stop()
			f.end = 1
			return
		}
		f.cut(last)
	}
}

func (f *fetch) count(parts int) Result {
	var r Result
	for _, p := range f.parts[:parts] {
		r.Lines += p.lines
		r.Bytes += p.bytes
	}
	return r
}

// kept counts the parts that form one stretch without a hole: the complete
// ones before the first that is not. A newest part that is not complete
// counts alone.
func (f *fetch) kept() int {
	for i, p := range f.parts[:f.end] {
		if !p.complete {
			return max(i, 1)
		}
	}
	return f.end
}

func (f *fetch) result() Result {
	n := f.kept()
	r := f.count(n)
	r.Limit = f.limit
	r.From, r.To = f.parts[n-1].from, f.parts[0].covered
	for _, p := range f.parts[:n] {
		if p.lines > 0 {
			r.First = p.first
			if r.Last.IsZero() {
				r.Last = p.last
			}
		}
	}
	return r
}

// join writes the kept parts into one file.
func (f *fetch) join(path string, res Result) error {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	for i := f.kept() - 1; i >= 0 && res.Lines > 0; i-- {
		in, err := os.Open(f.parts[i].path)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, in)
		in.Close()
		if err != nil {
			return err
		}
		os.Remove(f.parts[i].path)
	}
	return out.Close()
}

// record is one line in the shape of fly logs --json. Meta stays empty: no
// reader looks inside it, and Fly puts raw request URLs there.
type record struct {
	Level     string   `json:"level"`
	Instance  string   `json:"instance"`
	Message   string   `json:"message"`
	Region    string   `json:"region"`
	Timestamp string   `json:"timestamp"`
	Meta      struct{} `json:"meta"`
}

type page struct {
	Data []struct {
		Attributes *record `json:"attributes"`
	} `json:"data"`
	Meta struct {
		NextToken string `json:"next_token"`
	} `json:"meta"`
}

// copies counts equal lines, and holds their time.
type copies struct {
	n  int
	at int64
}

// fetchPart writes the lines of one part to its file. Fly returns the lines
// after the cursor and ends a page after a fixed number of them, also between
// two lines of one time. So each page starts just before the last time that
// the fetch knows, and seen removes the lines that come again.
func (c *Client) fetchPart(ctx context.Context, f *fetch, p *part) error {
	out, err := os.OpenFile(p.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w (%v)", ErrDisk, err)
	}
	defer out.Close()
	cursor, end := p.from.UnixNano()-1, p.to.UnixNano()
	seen := map[record]copies{}
	for stuck := 0; ; {
		pg, err := c.page(ctx, f.App, cursor)
		if err != nil {
			return err
		}
		// Fly looks ahead without a bound, so an empty page is the end of the
		// logs.
		done := len(pg.Data) == 0
		var (
			buf         bytes.Buffer
			lines       int
			first, last time.Time
			newest      int64
			fresh       bool
			counts      = map[record]copies{}
		)
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		for _, d := range pg.Data {
			if d.Attributes == nil || d.Attributes.Timestamp == "" {
				return errors.New("fly sent a line without its time; the API may have changed")
			}
			e := *d.Attributes
			at, err := time.Parse(time.RFC3339Nano, e.Timestamp)
			if err != nil {
				return errors.New("fly sent a line whose time is not RFC 3339; the API may have changed")
			}
			at = at.UTC()
			newest = max(newest, at.UnixNano())
			k := copies{counts[e].n + 1, at.UnixNano()}
			counts[e] = k
			if k.n <= seen[e].n {
				continue
			}
			seen[e], fresh = k, true
			if at.Before(p.from) || !at.Before(p.to) {
				continue
			}
			if err := enc.Encode(e); err != nil {
				return err
			}
			if first.IsZero() || at.Before(first) {
				first = at
			}
			if at.After(last) {
				last = at
			}
			lines++
		}
		reached := newest
		if t := pg.Meta.NextToken; t != "" && !done {
			token, err := strconv.ParseInt(t, 10, 64)
			if err != nil {
				return errors.New("fly's next_token is not a time in nanoseconds; the API may have changed")
			}
			// Of a page that is not in order, the token can name an earlier
			// time than the newest line.
			reached = min(reached, token)
		}
		next := reached - 1
		if !fresh {
			next = max(reached, cursor+1)
		}
		switch {
		case fresh && next > cursor:
			stuck = 0
		case !done:
			if stuck++; stuck > maxStuck {
				return errors.New("fly's next_token does not move on; the API may have changed")
			}
		}
		cursor = max(cursor, next)
		done = done || reached >= end
		for e, k := range seen {
			if k.at < cursor {
				delete(seen, e)
			}
		}

		if _, err := out.Write(buf.Bytes()); err != nil {
			return fmt.Errorf("%w (%v)", ErrDisk, err)
		}
		f.mu.Lock()
		if lines > 0 {
			if p.first.IsZero() || first.Before(p.first) {
				p.first = first
			}
			if last.After(p.last) {
				p.last = last
			}
		}
		if p.covered = time.Unix(0, max(cursor, p.from.UnixNano())).UTC(); done {
			p.covered, p.complete = p.to, true
		}
		f.mu.Unlock()
		f.add(p, lines, int64(buf.Len()))
		if done {
			if err := out.Close(); err != nil {
				return fmt.Errorf("%w (%v)", ErrDisk, err)
			}
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// page reads one page and tries again after a failure that can pass.
func (c *Client) page(ctx context.Context, app string, cursor int64) (page, error) {
	backoff := firstWait
	for attempt := 1; ; attempt++ {
		p, wait, err := c.get(ctx, app, cursor)
		if err == nil {
			return p, nil
		}
		if ctx.Err() != nil {
			return page{}, ctx.Err()
		}
		var again *retryError
		if !errors.As(err, &again) {
			return page{}, err
		}
		if wait > maxWait {
			return page{}, fmt.Errorf("%w and asks for a long wait, so try again later", err)
		}
		if attempt == maxAttempts {
			return page{}, fmt.Errorf("%w, %d times in a row", err, maxAttempts)
		}
		if err := c.sleep(ctx, max(wait, backoff)); err != nil {
			return page{}, err
		}
		backoff *= 2
	}
}

// retryError is a failure that can pass.
type retryError struct{ text string }

func (e *retryError) Error() string { return e.text }

// get sends one request. wait is the time that Fly asks to wait.
func (c *Client) get(ctx context.Context, app string, cursor int64) (p page, wait time.Duration, err error) {
	target := c.base + "/api/v1/apps/" + app + "/logs?limit=" + strconv.Itoa(pageLines) + "&next_token=" + strconv.FormatInt(cursor, 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return page{}, 0, errors.New("the log API URL is not valid")
	}
	c.authorize(req.Header)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "nightwatch")
	resp, err := c.http.Do(req)
	if err != nil {
		// Go's own errors can quote a broken answer.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return page{}, 0, &retryError{"fly did not answer in time"}
		}
		return page{}, 0, &retryError{"the connection to fly failed"}
	}
	defer resp.Body.Close()
	switch code := resp.StatusCode; {
	case code == http.StatusOK:
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return page{}, 0, fmt.Errorf("%w (HTTP %d)", ErrRefused, code)
	case code == http.StatusNotFound:
		return page{}, 0, fmt.Errorf("%w (HTTP 404)", ErrNotFound)
	case code == http.StatusTooManyRequests || code >= 500:
		return page{}, retryAfter(resp.Header), &retryError{fmt.Sprintf("fly answered HTTP %d", code)}
	default:
		return page{}, 0, fmt.Errorf("fly answered HTTP %d", code)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPageBytes+1))
	if err != nil {
		return page{}, 0, &retryError{"fly's answer broke off"}
	}
	if len(body) > maxPageBytes {
		return page{}, 0, fmt.Errorf("fly's answer is larger than %d MiB", maxPageBytes>>20)
	}
	// A page without lines can hold null in place of a list.
	var shape map[string]json.RawMessage
	if json.Unmarshal(body, &shape) != nil || shape["data"] == nil || json.Unmarshal(body, &p) != nil {
		return page{}, 0, errors.New("fly's answer is not a list of log lines; the API may have changed")
	}
	return p, 0, nil
}

// retryAfter reads both forms of Retry-After. It counts a date from the
// answer's own Date header, so the clock of this computer does not matter.
func retryAfter(h http.Header) time.Duration {
	v := h.Get("Retry-After")
	if n, err := strconv.ParseInt(v, 10, 64); err == nil || errors.Is(err, strconv.ErrRange) {
		const day = 24 * 3600
		return time.Duration(min(max(n, 0), day)) * time.Second
	}
	at, err := http.ParseTime(v)
	now, errNow := http.ParseTime(h.Get("Date"))
	if err != nil || errNow != nil {
		return 0
	}
	return max(0, at.Sub(now))
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
