package evidence

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"time"
)

// toolCompareResponseShape compares the timing and the rows per response of
// the case credential's successful responses in a window with the window of
// the same length right before it.
const toolCompareResponseShape = "compare_response_shape"

// Bounds of a compare_response_shape answer. Each window lists at most
// maxShapeGroups row counts, besides the unknown and the other group.
const (
	maxShapeGroups  = 4
	maxShapeBuckets = 120
	maxShapeOffsets = 120
)

// The kinds of a response group.
const (
	shapeKindRows    = "rows"
	shapeKindUnknown = "unknown"
	shapeKindOther   = "other"
)

// shapeScope says what the comparison covers. Response receipts do not name
// the route, so it covers every route of the case credential.
const shapeScope = "credential"

type shapeArgs struct {
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
}

// shapeStrict is the investigator's allowlist for compare_response_shape.
// It holds counts, row counts per response, times and whole-second offsets.
type shapeStrict struct {
	IntervalSeconds int          `json:"interval_seconds"`
	BucketSeconds   int          `json:"bucket_seconds"`
	Earlier         shapeWindow  `json:"earlier"`
	Current         shapeWindow  `json:"current"`
	Pattern         shapePattern `json:"pattern"`
}

// shapeWindow is one window of the comparison. Offsets count whole seconds
// after Start.
type shapeWindow struct {
	Start     time.Time    `json:"start"`
	End       time.Time    `json:"end"`
	Responses int          `json:"responses"`
	Groups    []shapeGroup `json:"groups"`
	// RegularOffsets are the offsets of the regular group's responses, in
	// time order.
	RegularOffsets          []int `json:"regular_offsets"`
	RegularOffsetsTruncated bool  `json:"regular_offsets_truncated"`
}

// shapeGroup is the responses of one row count, or the responses without a
// row count (unknown), or the row counts past the bound (other).
type shapeGroup struct {
	Kind      string    `json:"kind"`
	Rows      *int      `json:"rows"`
	Responses int       `json:"responses"`
	FirstAt   time.Time `json:"first_at"`
	LastAt    time.Time `json:"last_at"`
	// PerSecond lists each bucket that holds a response as [offset,
	// responses], where offset is the bucket's first second.
	PerSecond [][2]int `json:"per_second"`
}

// shapePattern compares the regular group, the row count that dominates the
// earlier window, with the largest new group, the row count with the most
// responses in this window and none in the earlier one. Every number is a
// count of measured responses.
type shapePattern struct {
	RegularRows    *int `json:"regular_rows"`
	RegularEarlier int  `json:"regular_earlier"`
	RegularCurrent int  `json:"regular_current"`
	NewRows        *int `json:"new_rows"`
	NewResponses   int  `json:"new_responses"`
	NewFirstOffset *int `json:"new_first_offset"`
	NewLastOffset  *int `json:"new_last_offset"`
	// NewSpanSeconds counts the whole seconds from the first to the last
	// new response, both included.
	NewSpanSeconds int `json:"new_span_seconds"`
	// RegularInNewSpan counts the regular responses of this window from the
	// first to the last new response. It is null without both groups.
	RegularInNewSpan        *int  `json:"regular_in_new_span"`
	RegularInNewSpanOffsets []int `json:"regular_in_new_span_offsets"`
}

type shapeOperator struct {
	CredentialRef string `json:"credential_ref"`
	Scope         string `json:"scope"`
	shapeStrict
}

// shapeEffective is the window the tool used and the earlier window it
// compared it with.
type shapeEffective struct {
	scopedWindow
	Earlier window `json:"earlier"`
}

// rowGroup is the total of one row count in one window. A null rows value
// is the unknown group.
type rowGroup struct {
	rows        sql.NullInt64
	responses   int
	first, last string
}

func (g rowGroup) before(o rowGroup) bool {
	if g.responses != o.responses {
		return g.responses > o.responses
	}
	if g.first != o.first {
		return g.first < o.first
	}
	return g.rows.Int64 < o.rows.Int64
}

// runCompareResponseShape compares the case credential's successful
// responses in a window with the window of the same length before it.
func runCompareResponseShape(ctx context.Context, s *service, c toolCall, cs caseScope) toolResult {
	var a shapeArgs
	if r := decodeArgs(c.args, &a); r != nil {
		return *r
	}
	sw, r := c.scopeWindow(a.WindowStart, a.WindowEnd)
	if r != nil {
		return *r
	}
	length := sw.Window.End.Sub(sw.Window.Start)
	earlier, _, ok := window{Start: sw.Window.Start.Add(-length), End: sw.Window.Start}.clampTo(c.grantWindow())
	if !ok {
		// The case window starts at the grant window, so nothing earlier is
		// in scope. An empty earlier window still answers.
		earlier = window{Start: sw.Window.Start, End: sw.Window.Start}
	}
	seconds := ceilSeconds(sw.Window)
	bucket := max(1, (seconds+maxShapeBuckets-1)/maxShapeBuckets)

	var res shapeStrict
	var newest sql.NullString
	err := s.store.inRead(ctx, func(tx *sql.Tx) error {
		var err error
		res, err = responseShape(ctx, tx, cs.CredentialRef, earlier, sw.Window, bucket)
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT MAX(observed_at) FROM response_receipts`).Scan(&newest)
	})
	if err != nil {
		return s.unavailable(c, err)
	}
	res.IntervalSeconds, res.BucketSeconds = seconds, bucket

	gaps := sw.gaps()
	if earlier.End.Sub(earlier.Start) < length {
		gaps = append(gaps, gapFor(codeEarlierWindowShort))
	}
	if res.Earlier.Responses == 0 {
		gaps = append(gaps, gapFor(codeEarlierWindowEmpty))
	}
	if hasUnknownGroup(res.Earlier) || hasUnknownGroup(res.Current) {
		gaps = append(gaps, gapFor(codeRowCountMissing))
	}
	// The service learns of a response only from its receipt, so a feed
	// that stopped looks like a quiet credential. The newest receipt of any
	// credential shows how far the feed has delivered.
	if !newest.Valid || newest.String < dbTime(sw.Window.End) {
		gaps = append(gaps, gapFor(codeReceiptsBehind))
	}
	coverage := coverageComplete
	if len(gaps) > len(sw.gaps()) {
		coverage = coveragePartial
	}

	out := answered(coverage, gaps, shapeEffective{scopedWindow: sw, Earlier: earlier}, nil)
	out.truncated = res.Earlier.RegularOffsetsTruncated || res.Current.RegularOffsetsTruncated ||
		(res.Pattern.RegularInNewSpan != nil && len(res.Pattern.RegularInNewSpanOffsets) < *res.Pattern.RegularInNewSpan)
	out.project = func(context.Context, *refMinter) (any, any, error) {
		return res, shapeOperator{CredentialRef: cs.CredentialRef, Scope: shapeScope, shapeStrict: res}, nil
	}
	return out
}

func hasUnknownGroup(w shapeWindow) bool {
	return slices.ContainsFunc(w.Groups, func(g shapeGroup) bool { return g.Kind == shapeKindUnknown })
}

// shapeCounted selects one successful receipt per request_ref of a
// credential in a window, so a request that two sources report counts
// once. It takes the credential, the outcome, the window start and end.
const shapeCounted = `SELECT MIN(id) FROM response_receipts
	WHERE credential_ref = ? AND outcome = ? AND observed_at >= ? AND observed_at < ?
	GROUP BY request_ref`

// shapeSecond is the whole second of a receipt since the Unix epoch. The
// stored times are fixed width, so the first 19 characters are the second.
const shapeSecond = `CAST(strftime('%s', substr(observed_at, 1, 19)) AS INTEGER)`

// responseShape counts the credential's responses in both windows and
// derives the pattern. All queries run in tx, so they see one snapshot.
func responseShape(ctx context.Context, tx *sql.Tx, credentialRef string, earlier, current window,
	bucket int) (shapeStrict, error) {
	earlierGroups, err := rowGroups(ctx, tx, credentialRef, earlier)
	if err != nil {
		return shapeStrict{}, err
	}
	currentGroups, err := rowGroups(ctx, tx, credentialRef, current)
	if err != nil {
		return shapeStrict{}, err
	}

	var p shapePattern
	p.RegularInNewSpanOffsets = []int{}
	regular, hasRegular := dominantGroup(earlierGroups, nil)
	seenBefore := map[int64]bool{}
	for _, g := range earlierGroups {
		if g.rows.Valid {
			seenBefore[g.rows.Int64] = true
		}
	}
	fresh, hasNew := dominantGroup(currentGroups, seenBefore)
	var pinned []int64
	if hasRegular {
		n := int(regular.rows.Int64)
		p.RegularRows, p.RegularEarlier = &n, regular.responses
		p.RegularCurrent = groupResponses(currentGroups, regular.rows.Int64)
		pinned = append(pinned, regular.rows.Int64)
	}
	if hasNew {
		n := int(fresh.rows.Int64)
		p.NewRows, p.NewResponses = &n, fresh.responses
		first, err := offsetOf(fresh.first, current)
		if err != nil {
			return shapeStrict{}, err
		}
		last, err := offsetOf(fresh.last, current)
		if err != nil {
			return shapeStrict{}, err
		}
		p.NewFirstOffset, p.NewLastOffset, p.NewSpanSeconds = &first, &last, last-first+1
		pinned = append(pinned, fresh.rows.Int64)
	}

	numBuckets := (ceilSeconds(current) + bucket - 1) / bucket
	res := shapeStrict{}
	if res.Earlier, err = shapeWindowOf(ctx, tx, credentialRef, earlier, earlierGroups, pinned, bucket, numBuckets, p.RegularRows); err != nil {
		return shapeStrict{}, err
	}
	if res.Current, err = shapeWindowOf(ctx, tx, credentialRef, current, currentGroups, pinned, bucket, numBuckets, p.RegularRows); err != nil {
		return shapeStrict{}, err
	}
	if hasRegular && hasNew {
		n, offsets, err := regularInSpan(ctx, tx, credentialRef, current, regular.rows.Int64, fresh.first, fresh.last)
		if err != nil {
			return shapeStrict{}, err
		}
		p.RegularInNewSpan, p.RegularInNewSpanOffsets = &n, offsets
	}
	res.Pattern = p
	return res, nil
}

// rowGroups totals the credential's successful responses in a window by row
// count.
func rowGroups(ctx context.Context, tx *sql.Tx, credentialRef string, w window) ([]rowGroup, error) {
	rows, err := tx.QueryContext(ctx, `SELECT row_count, COUNT(*), MIN(observed_at), MAX(observed_at)
		FROM response_receipts WHERE id IN (`+shapeCounted+`)
		GROUP BY row_count`,
		credentialRef, outcomeSuccess, dbTime(w.Start), dbTime(w.End))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rowGroup
	for rows.Next() {
		var g rowGroup
		if err := rows.Scan(&g.rows, &g.responses, &g.first, &g.last); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// dominantGroup returns the group of a known row count with the most
// responses, leaving out the row counts in skip. Ties go to the earlier
// first response, then to the smaller row count, never to the row order.
func dominantGroup(groups []rowGroup, skip map[int64]bool) (rowGroup, bool) {
	var best rowGroup
	found := false
	for _, g := range groups {
		if !g.rows.Valid || skip[g.rows.Int64] {
			continue
		}
		if !found || g.before(best) {
			best, found = g, true
		}
	}
	return best, found
}

func groupResponses(groups []rowGroup, rows int64) int {
	for _, g := range groups {
		if g.rows.Valid && g.rows.Int64 == rows {
			return g.responses
		}
	}
	return 0
}

// shapeWindowOf lists the groups of one window: the pinned row counts and
// the largest others up to maxShapeGroups, then the unknown group and the
// other group. Each group gets its per-second counts, and the regular
// group's responses get their offsets.
func shapeWindowOf(ctx context.Context, tx *sql.Tx, credentialRef string, w window, groups []rowGroup, pinned []int64,
	bucket, numBuckets int, regularRows *int) (shapeWindow, error) {
	sw := shapeWindow{Start: w.Start, End: w.End, Groups: []shapeGroup{}, RegularOffsets: []int{}}
	var known []rowGroup
	var unknown *rowGroup
	for i, g := range groups {
		sw.Responses += g.responses
		if !g.rows.Valid {
			unknown = &groups[i]
			continue
		}
		known = append(known, g)
	}
	slices.SortFunc(known, func(a, b rowGroup) int {
		ap, bp := slices.Contains(pinned, a.rows.Int64), slices.Contains(pinned, b.rows.Int64)
		switch {
		case ap != bp && ap:
			return -1
		case ap != bp:
			return 1
		case a.before(b):
			return -1
		case b.before(a):
			return 1
		}
		return 0
	})
	listed := known[:min(len(known), maxShapeGroups)]
	slices.SortFunc(listed, func(a, b rowGroup) int {
		switch {
		case a.before(b):
			return -1
		case b.before(a):
			return 1
		}
		return 0
	})
	rest := known[len(listed):]

	buckets, err := groupBuckets(ctx, tx, credentialRef, w, listed, bucket, numBuckets)
	if err != nil {
		return shapeWindow{}, err
	}
	add := func(kind string, rows *int, g rowGroup, key int64) error {
		first, err := parseDBTime(g.first)
		if err != nil {
			return err
		}
		last, err := parseDBTime(g.last)
		if err != nil {
			return err
		}
		per := buckets[key]
		if per == nil {
			per = [][2]int{}
		}
		sw.Groups = append(sw.Groups, shapeGroup{Kind: kind, Rows: rows, Responses: g.responses, FirstAt: first, LastAt: last, PerSecond: per})
		return nil
	}
	for _, g := range listed {
		n := int(g.rows.Int64)
		if err := add(shapeKindRows, &n, g, g.rows.Int64); err != nil {
			return shapeWindow{}, err
		}
	}
	if unknown != nil {
		if err := add(shapeKindUnknown, nil, *unknown, bucketUnknown); err != nil {
			return shapeWindow{}, err
		}
	}
	if len(rest) > 0 {
		other := rowGroup{first: rest[0].first, last: rest[0].last}
		for _, g := range rest {
			other.responses += g.responses
			other.first, other.last = min(other.first, g.first), max(other.last, g.last)
		}
		if err := add(shapeKindOther, nil, other, bucketOther); err != nil {
			return shapeWindow{}, err
		}
	}

	if regularRows != nil {
		sw.RegularOffsets, sw.RegularOffsetsTruncated, err = regularOffsets(ctx, tx, credentialRef, w, int64(*regularRows))
		if err != nil {
			return shapeWindow{}, err
		}
	}
	return sw, nil
}

// Bucket keys of the groups that have no row count of their own.
const (
	bucketUnknown = -1
	bucketOther   = -2
)

// groupBuckets counts the responses of each listed row count, of the
// unknown group and of the other row counts per bucket. Only buckets that
// hold a response appear, in time order.
func groupBuckets(ctx context.Context, tx *sql.Tx, credentialRef string, w window, listed []rowGroup,
	bucket, numBuckets int) (map[int64][][2]int, error) {
	group := `-2`
	args := []any{}
	if len(listed) > 0 {
		marks := make([]string, len(listed))
		for i, g := range listed {
			marks[i] = "?"
			args = append(args, g.rows.Int64)
		}
		group = `CASE WHEN row_count IN (` + strings.Join(marks, ", ") + `) THEN row_count ELSE -2 END`
	}
	group = `CASE WHEN row_count IS NULL THEN -1 ELSE ` + group + ` END`
	args = append(args, w.Start.Unix(), bucket, credentialRef, outcomeSuccess, dbTime(w.Start), dbTime(w.End))
	rows, err := tx.QueryContext(ctx, `SELECT `+group+` AS g, (`+shapeSecond+` - ?) / ? AS b, COUNT(*)
		FROM response_receipts WHERE id IN (`+shapeCounted+`)
		GROUP BY g, b ORDER BY g, b`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][][2]int{}
	for rows.Next() {
		var g int64
		var b, n int
		if err := rows.Scan(&g, &b, &n); err != nil {
			return nil, err
		}
		b = min(max(b, 0), numBuckets-1)
		if l := len(out[g]); l > 0 && out[g][l-1][0] == b*bucket {
			out[g][l-1][1] += n
			continue
		}
		out[g] = append(out[g], [2]int{b * bucket, n})
	}
	return out, rows.Err()
}

// regularOffsets returns the offsets of a row count's responses in a window,
// at most maxShapeOffsets of them, and whether more exist.
func regularOffsets(ctx context.Context, tx *sql.Tx, credentialRef string, w window, rows int64) ([]int, bool, error) {
	return offsetsWhere(ctx, tx, `row_count = ?`, []any{rows}, credentialRef, w)
}

// regularInSpan counts the responses of a row count in a window from first
// to last, both stored times included, and returns their offsets.
func regularInSpan(ctx context.Context, tx *sql.Tx, credentialRef string, w window, rows int64, first, last string) (int, []int, error) {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM response_receipts
		WHERE id IN (`+shapeCounted+`) AND row_count = ? AND observed_at >= ? AND observed_at <= ?`,
		credentialRef, outcomeSuccess, dbTime(w.Start), dbTime(w.End), rows, first, last).Scan(&n); err != nil {
		return 0, nil, err
	}
	offsets, _, err := offsetsWhere(ctx, tx, `row_count = ? AND observed_at >= ? AND observed_at <= ?`,
		[]any{rows, first, last}, credentialRef, w)
	return n, offsets, err
}

func offsetsWhere(ctx context.Context, tx *sql.Tx, cond string, condArgs []any, credentialRef string, w window) ([]int, bool, error) {
	args := append([]any{w.Start.Unix(), credentialRef, outcomeSuccess, dbTime(w.Start), dbTime(w.End)}, condArgs...)
	args = append(args, maxShapeOffsets+1)
	rows, err := tx.QueryContext(ctx, `SELECT `+shapeSecond+` - ? FROM response_receipts
		WHERE id IN (`+shapeCounted+`) AND `+cond+`
		ORDER BY observed_at, id LIMIT ?`, args...)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []int{}
	for rows.Next() {
		var off int
		if err := rows.Scan(&off); err != nil {
			return nil, false, err
		}
		out = append(out, min(max(off, 0), ceilSeconds(w)-1))
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > maxShapeOffsets {
		return out[:maxShapeOffsets], true, nil
	}
	return out, false, nil
}

// offsetOf returns the whole seconds from the start of w to a stored time
// in w.
func offsetOf(stored string, w window) (int, error) {
	t, err := parseDBTime(stored)
	if err != nil {
		return 0, err
	}
	return min(max(int(t.Unix()-w.Start.Unix()), 0), ceilSeconds(w)-1), nil
}

// ceilSeconds is the length of w in whole seconds, rounded up. A window
// that starts inside a second can put a response's offset one past the
// last whole second, so offsets stay below this.
func ceilSeconds(w window) int {
	return int((w.End.Sub(w.Start) + time.Second - 1) / time.Second)
}
