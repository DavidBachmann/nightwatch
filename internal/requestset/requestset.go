// Package requestset holds the bounded copy of requests that a watch
// investigation works from, and answers the investigator's questions about
// it.
//
// The detector freezes one Set per investigation and sends it to the
// evidence service. The evidence service answers tool calls from its copy.
// The detector then computes the same answers from the copy that it kept,
// so a report rests only on numbers that both agree on. Callers and tenants
// get refs such as C1 and T1 from their order in the set, so both sides
// name them alike. No answer holds a record ref, a request ID or an
// instance.
//
// A Trigger says which requests a watch counts and how many of them open a
// case. It builds the words for that rule, so every text agrees.
package requestset

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The bounds of a Set and of an answer.
const (
	MaxRows = 2000
	// MaxBytes keeps an encoded Set below the evidence service's body limit.
	MaxBytes      = 900 << 10
	MaxPeriods    = 9
	MaxRowRecords = 200
	MaxGroups     = 20
	// MinPriorPeriods is how many complete earlier periods an answer needs
	// before it calls something new.
	MinPriorPeriods = 3
	// MaxQuestion bounds the operator's question about a watch, in
	// characters.
	MaxQuestion = 500

	// The bounds of the copy for a person's question about a case. They hold
	// the history of a key with 12 requests a minute beside a surge of 5,000,
	// also when no two of these requests are alike.
	MaxQuestionRows    = 12000
	MaxQuestionBytes   = 4 << 20
	MaxQuestionPeriods = MaxPeriods + 1

	maxText = 256
)

// The coverage of a period.
const (
	Complete = "complete"
	Partial  = "partial"
	None     = "none"
)

// The groupings of an answer.
const (
	ByOperation = "operation"
	ByCaller    = "caller"
	ByOutcome   = "outcome"
	ByStatus    = "status"
	ByRegion    = "region"
	ByTenant    = "tenant"
	// ByRows groups by the row count of one response. Only the copy for a
	// question has it.
	ByRows = "rows"
)

// GroupBys lists the groupings of every copy, and QuestionGroupBys those of
// the copy for a question.
var (
	GroupBys         = []string{ByOperation, ByCaller, ByOutcome, ByStatus, ByRegion, ByTenant}
	QuestionGroupBys = append(slices.Clone(GroupBys), ByRows)
)

// Outcomes lists the valid outcomes of a request.
var Outcomes = []string{"success", "denied", "client_error", "server_error"}

// Keys of groups that name no single value.
const (
	// KeyNone groups the requests whose logs do not hold the value.
	KeyNone = "none"
	// KeyOther stands for a value that an answer does not show, such as a
	// route that the owner did not approve.
	KeyOther = "other"
)

// The answers of New.
const (
	Yes     = "yes"
	No      = "no"
	Unknown = "unknown"
)

// The errors of a question. Their text is a fixed code.
var (
	ErrPeriod    = errors.New("unknown_period")
	ErrGroupBy   = errors.New("unknown_group_by")
	ErrOperation = errors.New("unknown_operation")
	ErrCaller    = errors.New("unknown_caller")
	ErrOutcome   = errors.New("unknown_outcome")
	ErrFilter    = errors.New("unknown_filter")
)

// Set is the frozen copy. It holds the requests for the watched operation
// by any caller, and every request of the callers that matched the watch.
type Set struct {
	Service     string `json:"service"`
	Environment string `json:"environment"`
	// Operation is the watched operation, and Caller the watched caller, or
	// "" when the watch matches any caller.
	Operation string `json:"operation"`
	Caller    string `json:"caller"`
	// Periods[0] is the minute of the first match, or of the one that reached
	// the count of the watch. The others are earlier
	// and serve as the comparison.
	Periods []Period `json:"periods"`
	Rows    []Row    `json:"rows"`
	// Question marks the copy for a person's question about a case. Its first
	// period is the time of the alert. Its last period can follow that time,
	// up to the question. One of its rows can stand for several equal
	// requests of one minute, without their records.
	Question bool `json:"question,omitempty"`
}

// RowLimit is the most rows of this kind of copy.
func (s Set) RowLimit() int {
	if s.Question {
		return MaxQuestionRows
	}
	return MaxRows
}

func (s Set) maxPeriods() int {
	if s.Question {
		return MaxQuestionPeriods
	}
	return MaxPeriods
}

// ByteLimit is the largest encoded size of this kind of copy.
func (s Set) ByteLimit() int {
	if s.Question {
		return MaxQuestionBytes
	}
	return MaxBytes
}

// later reports a period that follows the first one, so it is no history.
func (s Set) later(i int) bool { return i > 0 && !s.Periods[i].Start.Before(s.Periods[0].End) }

// Span is the time from the earliest start to the latest end of a period.
func (s Set) Span() (from, to time.Time) {
	from, to = s.Periods[0].Start, s.Periods[0].End
	for _, p := range s.Periods {
		if p.Start.Before(from) {
			from = p.Start
		}
		if p.End.After(to) {
			to = p.End
		}
	}
	return from, to
}

// Period is a half-open interval [Start, End). Total counts every request
// in the set's scope, also those that the row limit left out. Watched
// counts those for the watched operation, by any caller and with any
// outcome. Coverage says whether the feed saw the whole period.
type Period struct {
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Total    int       `json:"total"`
	Watched  int       `json:"watched"`
	Coverage string    `json:"coverage"`
}

// Row is one completed request. Operation is "" for a route that the owner
// did not approve. Records is nil when the logs did not list them, or when
// the list was too long to copy.
type Row struct {
	Period    int       `json:"period"`
	At        time.Time `json:"at"`
	Operation string    `json:"operation"`
	Caller    string    `json:"caller"`
	Outcome   string    `json:"outcome"`
	Status    int       `json:"status"`
	Region    string    `json:"region"`
	Tenant    string    `json:"tenant"`
	Returned  *int      `json:"returned"`
	Records   []string  `json:"records"`
	// Count is how many equal requests the row stands for, and Last the time
	// of the last one. At is the time of the first. Only the copy for a
	// question has them.
	Count int       `json:"count,omitempty"`
	Last  time.Time `json:"last,omitzero"`
}

func (r Row) requests() int { return max(r.Count, 1) }

func (r Row) lastAt() time.Time {
	if r.Last.IsZero() {
		return r.At
	}
	return r.Last
}

// CountPartial marks a period without coverage as partly covered when it
// holds requests: the feed saw something of it after all.
func (s Set) CountPartial() {
	for i, p := range s.Periods {
		if p.Coverage == None && p.Total > 0 {
			s.Periods[i].Coverage = Partial
		}
	}
}

// Digest identifies the set: equal sets have equal digests, whatever the
// time zone of their times. No rows are equal to an empty list of rows.
func (s Set) Digest() (string, error) {
	s.Periods, s.Rows = slices.Clone(s.Periods), slices.Clone(s.Rows)
	if s.Rows == nil {
		s.Rows = []Row{}
	}
	for i, p := range s.Periods {
		s.Periods[i].Start, s.Periods[i].End = p.Start.UTC(), p.End.UTC()
	}
	for i, r := range s.Rows {
		s.Rows[i].At = r.At.UTC()
		if !r.Last.IsZero() {
			s.Rows[i].Last = r.Last.UTC()
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Validate reports the first problem of a set. Its text names a field and
// never a value.
func (s Set) Validate() error {
	switch {
	case !plain(s.Service) || !plain(s.Environment):
		return errors.New("service or environment is not plain text")
	case s.Operation == "" || !plain(s.Operation):
		return errors.New("operation is missing or not plain text")
	case !plain(s.Caller):
		return errors.New("caller is not plain text")
	case len(s.Periods) == 0 || len(s.Periods) > s.maxPeriods():
		return fmt.Errorf("periods must hold 1 to %d entries", s.maxPeriods())
	case len(s.Rows) > s.RowLimit():
		return fmt.Errorf("rows must hold at most %d entries", s.RowLimit())
	}
	for i, p := range s.Periods {
		switch {
		case p.Start.IsZero() || !p.End.After(p.Start):
			return fmt.Errorf("periods[%d] must end after it starts", i)
		case i > 0 && p.End.After(s.Periods[0].Start) && !(s.Question && i == len(s.Periods)-1 && s.later(i)):
			return fmt.Errorf("periods[%d] must end before the first period starts", i)
		case p.Coverage != Complete && p.Coverage != Partial && p.Coverage != None:
			return fmt.Errorf("periods[%d].coverage is unknown", i)
		}
		for j, o := range s.Periods[:i] {
			if p.Start.Before(o.End) && o.Start.Before(p.End) {
				return fmt.Errorf("periods[%d] overlaps periods[%d]", i, j)
			}
		}
	}
	for i, r := range s.Rows {
		if r.Period < 0 || r.Period >= len(s.Periods) {
			return fmt.Errorf("rows[%d].period is unknown", i)
		}
		p := s.Periods[r.Period]
		switch {
		case r.At.Before(p.Start) || !r.At.Before(p.End):
			return fmt.Errorf("rows[%d].at is outside its period", i)
		case !s.Question && (r.Count != 0 || !r.Last.IsZero()):
			return fmt.Errorf("rows[%d].count is only for the copy of a question", i)
		case r.Count < 0 || r.lastAt().Before(r.At) || !r.lastAt().Before(p.End) || r.lastAt().Sub(r.At) >= time.Minute:
			return fmt.Errorf("rows[%d].last must follow at within a minute", i)
		case !slices.Contains(Outcomes, r.Outcome):
			return fmt.Errorf("rows[%d].outcome is unknown", i)
		case r.Status < 100 || r.Status > 599:
			return fmt.Errorf("rows[%d].status is not an HTTP status", i)
		case r.Returned != nil && *r.Returned < 0:
			return fmt.Errorf("rows[%d].returned is negative", i)
		case !plain(r.Operation) || !plain(r.Caller) || !plain(r.Region) || !plain(r.Tenant):
			return fmt.Errorf("rows[%d] holds a value that is not plain text", i)
		case len(r.Records) > MaxRowRecords:
			return fmt.Errorf("rows[%d].records is too long", i)
		case slices.ContainsFunc(r.Records, func(ref string) bool { return !printable(ref) }):
			return fmt.Errorf("rows[%d].records holds a value that is not plain text", i)
		}
	}
	for i, p := range s.Periods {
		switch rows, watched := s.copied(i); {
		case p.Total < rows:
			return fmt.Errorf("periods[%d].total is less than its rows", i)
		case p.Watched < watched:
			return fmt.Errorf("periods[%d].watched is less than its rows for the watched operation", i)
		case p.Watched > p.Total:
			return fmt.Errorf("periods[%d].watched is more than its total", i)
		}
	}
	return nil
}

func plain(s string) bool { return len(s) <= maxText && printable(s) }

func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// CheckQuestion reports why text cannot be the operator's question about a
// watch. The error never quotes the text.
func CheckQuestion(text string) error {
	switch {
	case strings.TrimSpace(text) == "":
		return errors.New("the question is empty")
	case !utf8.ValidString(text):
		return errors.New("the question is not valid UTF-8")
	case utf8.RuneCountInString(text) > MaxQuestion:
		return fmt.Errorf("the question is longer than %d characters", MaxQuestion)
	case strings.ContainsFunc(text, func(r rune) bool { return !unicode.IsPrint(r) }):
		return errors.New("the question must be printable text on one line")
	}
	return nil
}

// Filter narrows a question. An empty field matches every request. Caller
// is a ref such as C1, or KeyNone.
type Filter struct {
	Operation string `json:"operation,omitempty"`
	Caller    string `json:"caller,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	// Region and Rows, the row count of one response in digits, are only for
	// the copy of a question.
	Region string `json:"region,omitempty"`
	Rows   string `json:"rows,omitempty"`
}

// SummarizeArgs asks for the requests of one period, by group. Period is a
// name such as P0.
type SummarizeArgs struct {
	Period  string `json:"period"`
	GroupBy string `json:"group_by"`
	Filter  Filter `json:"filter"`
}

// Summary answers SummarizeArgs. Groups are the largest ones. The rest
// count in OtherGroups and OtherRequests.
type Summary struct {
	Period        string    `json:"period"`
	Start         time.Time `json:"start"`
	End           time.Time `json:"end"`
	Coverage      string    `json:"coverage"`
	GroupBy       string    `json:"group_by"`
	Requests      int       `json:"requests"`
	Groups        []Group   `json:"groups"`
	OtherGroups   int       `json:"other_groups"`
	OtherRequests int       `json:"other_requests"`
}

// Group is one group of a Summary. DistinctRecords is nil when a request of
// the group did not list its records, and RowsReturned when one gave no row
// count.
type Group struct {
	Key             string    `json:"key"`
	Requests        int       `json:"requests"`
	DistinctRecords *int      `json:"distinct_records"`
	RowsReturned    *int      `json:"rows_returned"`
	FirstAt         time.Time `json:"first_at"`
	LastAt          time.Time `json:"last_at"`
	// BusiestMinute is the most requests in one clock minute. Only the copy
	// for a question has it.
	BusiestMinute int `json:"busiest_minute,omitempty"`
}

// CompareArgs asks how the first period compares with the earlier ones.
type CompareArgs struct {
	GroupBy string `json:"group_by"`
	Filter  Filter `json:"filter"`
}

// Comparison answers CompareArgs. CompletePrior counts the earlier periods
// with complete coverage for the question.
type Comparison struct {
	GroupBy       string          `json:"group_by"`
	Periods       []PeriodCount   `json:"periods"`
	CompletePrior int             `json:"complete_prior"`
	Groups        []ComparedGroup `json:"groups"`
	OtherGroups   int             `json:"other_groups"`
}

// PeriodCount is the count of one period.
type PeriodCount struct {
	Period   string    `json:"period"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Coverage string    `json:"coverage"`
	Requests int       `json:"requests"`
}

// ComparedGroup is one group of the first period or an earlier one, with
// its requests in each period, in the order of Comparison.Periods. New says
// whether the first period has it and no complete earlier period does.
type ComparedGroup struct {
	Key      string `json:"key"`
	Requests []int  `json:"requests"`
	New      string `json:"new"`
	// PerMinute is the rounded average in the first period, and
	// UsualPerMinute the one over the complete earlier periods, or nil
	// without one. Only the copy for a question has them.
	PerMinute      *int `json:"per_minute,omitempty"`
	UsualPerMinute *int `json:"usual_per_minute,omitempty"`
}

// PeriodName is the name of the period at index i, such as P0.
func PeriodName(i int) string { return "P" + strconv.Itoa(i) }

// coverageOf lowers a complete period to partial when the row limit left
// out requests that the question may count. A question about the watched
// operation counts only its requests, so other missing rows do not matter.
func (s Set) coverageOf(i int, f Filter) string {
	rows, watched := s.copied(i)
	p := s.Periods[i]
	if p.Coverage != Complete || rows == p.Total || (f.Operation == s.Operation && watched == p.Watched) {
		return p.Coverage
	}
	return Partial
}

// copied counts the rows of a period, and those for the watched operation.
func (s Set) copied(i int) (rows, watched int) {
	for _, r := range s.Rows {
		if r.Period == i {
			rows += r.requests()
			if r.Operation == s.Operation {
				watched += r.requests()
			}
		}
	}
	return rows, watched
}

// refs numbers the values of a field by their first row. first, when set,
// always gets number 1.
func (s Set) refs(prefix, first string, value func(Row) string) map[string]string {
	out := map[string]string{"": KeyNone}
	add := func(v string) {
		if _, ok := out[v]; !ok {
			out[v] = prefix + strconv.Itoa(len(out))
		}
	}
	add(first)
	for _, r := range s.Rows {
		add(value(r))
	}
	return out
}

// Callers maps each caller of the set to its ref. The watched caller, when
// the watch names one, is C1.
func (s Set) Callers() map[string]string {
	return s.refs("C", s.Caller, func(r Row) string { return r.Caller })
}

// Tenants maps each tenant of the set to its ref.
func (s Set) Tenants() map[string]string {
	return s.refs("T", "", func(r Row) string { return r.Tenant })
}

var regionPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// keyOf returns the function that gives a row its group key.
func (s Set) keyOf(groupBy string) (func(Row) string, error) {
	switch groupBy {
	case ByOperation:
		return operationKey, nil
	case ByCaller:
		refs := s.Callers()
		return func(r Row) string { return refs[r.Caller] }, nil
	case ByTenant:
		refs := s.Tenants()
		return func(r Row) string { return refs[r.Tenant] }, nil
	case ByOutcome:
		return func(r Row) string { return r.Outcome }, nil
	case ByStatus:
		return func(r Row) string { return strconv.Itoa(r.Status) }, nil
	case ByRegion:
		return regionKey, nil
	case ByRows:
		if s.Question {
			return rowsKey, nil
		}
	}
	return nil, ErrGroupBy
}

func regionKey(r Row) string {
	switch {
	case r.Region == "":
		return KeyNone
	case !regionPattern.MatchString(r.Region):
		return KeyOther
	}
	return r.Region
}

func rowsKey(r Row) string {
	if r.Returned == nil {
		return KeyNone
	}
	return strconv.Itoa(*r.Returned)
}

func operationKey(r Row) string {
	if r.Operation == "" {
		return KeyOther
	}
	return r.Operation
}

// match returns the test of a filter. A value that the set does not hold is
// an error, so a mistyped name never reads as zero requests.
func (s Set) match(f Filter) (func(Row) bool, error) {
	if f.Outcome != "" && !slices.Contains(Outcomes, f.Outcome) {
		return nil, ErrOutcome
	}
	if !s.Question && (f.Region != "" || f.Rows != "") {
		return nil, ErrFilter
	}
	if f.Operation != "" && f.Operation != s.Operation &&
		!slices.ContainsFunc(s.Rows, func(r Row) bool { return operationKey(r) == f.Operation }) {
		return nil, ErrOperation
	}
	refs := s.Callers()
	if f.Caller != "" {
		known := false
		for _, ref := range refs {
			known = known || ref == f.Caller
		}
		if !known {
			return nil, ErrCaller
		}
	}
	return func(r Row) bool {
		return (f.Operation == "" || operationKey(r) == f.Operation) &&
			(f.Caller == "" || refs[r.Caller] == f.Caller) &&
			(f.Outcome == "" || r.Outcome == f.Outcome) &&
			(f.Region == "" || regionKey(r) == f.Region) &&
			(f.Rows == "" || rowsKey(r) == f.Rows)
	}, nil
}

// Summarize answers a question about one period.
func (s Set) Summarize(a SummarizeArgs) (Summary, error) {
	index := -1
	for i := range s.Periods {
		if PeriodName(i) == a.Period {
			index = i
		}
	}
	if index < 0 {
		return Summary{}, ErrPeriod
	}
	key, err := s.keyOf(a.GroupBy)
	if err != nil {
		return Summary{}, err
	}
	match, err := s.match(a.Filter)
	if err != nil {
		return Summary{}, err
	}
	rows := map[string][]Row{}
	out := Summary{Period: a.Period, Start: s.Periods[index].Start.UTC(), End: s.Periods[index].End.UTC(),
		Coverage: s.coverageOf(index, a.Filter), GroupBy: a.GroupBy, Groups: []Group{}}
	for _, r := range s.Rows {
		if r.Period == index && match(r) {
			rows[key(r)] = append(rows[key(r)], r)
			out.Requests += r.requests()
		}
	}
	for k, rs := range rows {
		g := groupOf(k, rs)
		if s.Question {
			g.BusiestMinute = busiestMinute(rs)
		}
		out.Groups = append(out.Groups, g)
	}
	slices.SortFunc(out.Groups, func(a, b Group) int {
		if a.Requests != b.Requests {
			return b.Requests - a.Requests
		}
		return strings.Compare(a.Key, b.Key)
	})
	if len(out.Groups) > MaxGroups {
		for _, g := range out.Groups[MaxGroups:] {
			out.OtherGroups++
			out.OtherRequests += g.Requests
		}
		out.Groups = out.Groups[:MaxGroups]
	}
	return out, nil
}

func groupOf(key string, rows []Row) Group {
	g := Group{Key: key, FirstAt: rows[0].At.UTC(), LastAt: rows[0].At.UTC()}
	records, returned := map[string]bool{}, 0
	listed, counted := true, true
	for _, r := range rows {
		g.Requests += r.requests()
		if r.At.Before(g.FirstAt) {
			g.FirstAt = r.At.UTC()
		}
		if r.lastAt().After(g.LastAt) {
			g.LastAt = r.lastAt().UTC()
		}
		listed = listed && r.Records != nil
		for _, ref := range r.Records {
			records[ref] = true
		}
		if r.Returned == nil {
			counted = false
		} else {
			returned += *r.Returned * r.requests()
		}
	}
	if n := len(records); listed {
		g.DistinctRecords = &n
	}
	if counted {
		g.RowsReturned = &returned
	}
	return g
}

// busiestMinute reads At alone, because a row stays within one minute.
func busiestMinute(rows []Row) int {
	n, most := map[time.Time]int{}, 0
	for _, r := range rows {
		m := r.At.UTC().Truncate(time.Minute)
		n[m] += r.requests()
		most = max(most, n[m])
	}
	return most
}

// Compare answers a question about the first period against the earlier
// ones.
func (s Set) Compare(a CompareArgs) (Comparison, error) {
	key, err := s.keyOf(a.GroupBy)
	if err != nil {
		return Comparison{}, err
	}
	match, err := s.match(a.Filter)
	if err != nil {
		return Comparison{}, err
	}
	out := Comparison{GroupBy: a.GroupBy, Groups: []ComparedGroup{}}
	cut := false
	for i, p := range s.Periods {
		c := PeriodCount{Period: PeriodName(i), Start: p.Start.UTC(), End: p.End.UTC(), Coverage: s.coverageOf(i, a.Filter)}
		if i > 0 && !s.later(i) && c.Coverage == Complete {
			out.CompletePrior++
		}
		cut = cut || i > 0 && c.Coverage == Partial && p.Coverage == Complete
		out.Periods = append(out.Periods, c)
	}
	counts := map[string][]int{}
	for _, r := range s.Rows {
		if !match(r) {
			continue
		}
		k := key(r)
		if counts[k] == nil {
			counts[k] = make([]int, len(s.Periods))
		}
		counts[k][r.Period] += r.requests()
		out.Periods[r.Period].Requests += r.requests()
	}
	for k, n := range counts {
		g := ComparedGroup{Key: k, Requests: n, New: out.newInFirst(k, n)}
		if s.Question {
			g.PerMinute, g.UsualPerMinute = out.perMinute(n)
			// The row limit left requests out, so the group may be among them.
			if cut && g.New == Yes {
				g.New = Unknown
			}
		}
		out.Groups = append(out.Groups, g)
	}
	// The groups of the first period come first: they are what the case is
	// about.
	slices.SortFunc(out.Groups, func(a, b ComparedGroup) int {
		if a.Requests[0] != b.Requests[0] {
			return b.Requests[0] - a.Requests[0]
		}
		return strings.Compare(a.Key, b.Key)
	})
	if len(out.Groups) > MaxGroups {
		out.OtherGroups = len(out.Groups) - MaxGroups
		out.Groups = out.Groups[:MaxGroups]
	}
	return out, nil
}

// Earlier reports whether the period at index i is before the first one.
func (c Comparison) Earlier(i int) bool { return c.Periods[i].Start.Before(c.Periods[0].Start) }

func (c Comparison) perMinute(n []int) (first, usual *int) {
	rate := func(requests int, over time.Duration) *int {
		if over == 0 {
			return nil
		}
		v := int(math.Round(float64(requests) / over.Minutes()))
		return &v
	}
	requests, over := 0, time.Duration(0)
	for i, p := range c.Periods {
		if c.Earlier(i) && p.Coverage == Complete {
			requests, over = requests+n[i], over+p.End.Sub(p.Start)
		}
	}
	return rate(n[0], c.Periods[0].End.Sub(c.Periods[0].Start)), rate(requests, over)
}

func (c Comparison) newInFirst(key string, n []int) string {
	if key == KeyNone || key == KeyOther {
		return Unknown
	}
	if n[0] == 0 {
		return No
	}
	for i, prior := range n {
		if prior > 0 && c.Earlier(i) {
			return No
		}
	}
	// A period with a hole may hide the value, so the claim needs enough
	// complete periods. It speaks only about those.
	if c.CompletePrior < MinPriorPeriods {
		return Unknown
	}
	return Yes
}

// ForRule is c as a watch with rule t reads it. With a count, the first
// period holds the match that reached it, and the hour before can hold the
// others. So that hour joins the first period and is no earlier period. The
// groups keep their order.
func (c Comparison) ForRule(t Trigger) Comparison {
	if !t.Several() || len(c.Periods) < 2 || !c.Periods[1].End.Equal(c.Periods[0].Start) {
		return c
	}
	hour := c.Periods[1]
	c.Periods = slices.Delete(slices.Clone(c.Periods), 1, 2)
	c.Periods[0].Start = hour.Start
	c.Periods[0].Requests += hour.Requests
	if hour.Coverage == Complete {
		c.CompletePrior--
	}
	c.Groups = slices.Clone(c.Groups)
	for i, g := range c.Groups {
		n := slices.Delete(slices.Clone(g.Requests), 1, 2)
		n[0] += g.Requests[1]
		c.Groups[i] = ComparedGroup{Key: g.Key, Requests: n, New: c.newInFirst(g.Key, n)}
	}
	return c
}
