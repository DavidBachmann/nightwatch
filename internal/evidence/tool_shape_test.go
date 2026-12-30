package evidence

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
)

const shapeCase = "NW-77"

func rowsOf(n int) *int { return &n }

// shapeReceipt is one successful response of the case credential that
// reports its row count, or no row count for nil.
func shapeReceipt(ref string, at time.Time, rows *int) responseReceiptJSON {
	return responseReceiptJSON{
		RequestRef: ref, CredentialRef: testCredential, IntegrationRef: testIntegration, RegionRef: "fly-iad",
		ObservedAt: at, Outcome: outcomeSuccess, RowCount: rows,
	}
}

// regularReads are n reads of 20 rows, one every step from start.
func regularReads(prefix string, start time.Time, n int, step time.Duration) []responseReceiptJSON {
	out := make([]responseReceiptJSON, n)
	for i := range out {
		out[i] = shapeReceipt(fmt.Sprintf("%s-%03d", prefix, i), start.Add(time.Duration(i)*step), rowsOf(20))
	}
	return out
}

// burstReads are n single-record reads spread evenly over span from start.
func burstReads(prefix string, start time.Time, n int, span time.Duration) []responseReceiptJSON {
	out := make([]responseReceiptJSON, n)
	step := span / time.Duration(n)
	for i := range out {
		out[i] = shapeReceipt(fmt.Sprintf("%s-%04d", prefix, i), start.Add(time.Duration(i)*step), rowsOf(1))
	}
	return out
}

// shapeHarness posts the receipts and the case signal, and returns a grant
// whose window reaches 60 minutes before the signal, as the detector's does.
func shapeHarness(t *testing.T, receipts []responseReceiptJSON) (*harness, string) {
	t.Helper()
	h := newHarness(t)
	h.postReceipts(receipts)
	h.postSignal(shapeCase, demoSignal(demoMinute))
	token := h.grant(shapeCase, window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(11 * time.Minute)},
		func(c *grant.Claims) { c.Tools = append(c.Tools, toolCompareResponseShape) })
	return h, token
}

func (h *harness) shape(token string) (toolResponse, shapeStrict) {
	h.t.Helper()
	res := h.tool(token, shapeCase, toolCompareResponseShape, windowArgs(minuteWindow(demoMinute)))
	var s shapeStrict
	res.data(h.t, &s)
	return res, s
}

func intOr(p *int, none int) int {
	if p == nil {
		return none
	}
	return *p
}

// TestShapeRegularReadsContinueThroughTheBurst is the vendor key case: 12
// reads of 20 rows a minute, and 500 single-record reads in 10 seconds
// beside them.
func TestShapeRegularReadsContinueThroughTheBurst(t *testing.T) {
	earlier := demoMinute.Add(-time.Minute)
	receipts := regularReads("before", earlier, 12, 5*time.Second)
	receipts = append(receipts, regularReads("during", demoMinute, 12, 5*time.Second)...)
	receipts = append(receipts, burstReads("burst", demoMinute.Add(20*time.Second), 500, 10*time.Second)...)
	receipts = append(receipts, regularReads("after", demoMinute.Add(time.Minute), 1, 0)...)
	h, token := shapeHarness(t, receipts)

	res, s := h.shape(token)
	if res.Coverage != coverageComplete || len(res.Gaps) != 0 || res.Truncated {
		t.Errorf("coverage %s, gaps %+v, truncated %v; want complete without gaps", res.Coverage, res.Gaps, res.Truncated)
	}
	p := s.Pattern
	if intOr(p.RegularRows, -1) != 20 || p.RegularEarlier != 12 || p.RegularCurrent != 12 ||
		intOr(p.NewRows, -1) != 1 || p.NewResponses != 500 || intOr(p.NewFirstOffset, -1) != 20 ||
		intOr(p.NewLastOffset, -1) != 29 || p.NewSpanSeconds != 10 {
		t.Errorf("pattern = %+v", p)
	}
	if intOr(p.RegularInNewSpan, -1) != 2 || !slices.Equal(p.RegularInNewSpanOffsets, []int{20, 25}) {
		t.Errorf("regular reads in the burst = %v at %v, want 2 at [20 25]", intOr(p.RegularInNewSpan, -1), p.RegularInNewSpanOffsets)
	}
	if s.IntervalSeconds != 60 || s.BucketSeconds != 1 || s.Current.Responses != 512 || s.Earlier.Responses != 12 {
		t.Errorf("interval %d, bucket %d, responses %d and %d", s.IntervalSeconds, s.BucketSeconds, s.Current.Responses, s.Earlier.Responses)
	}
	want := []int{0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55}
	if !slices.Equal(s.Earlier.RegularOffsets, want) || !slices.Equal(s.Current.RegularOffsets, want) {
		t.Errorf("regular offsets = %v and %v, want %v", s.Earlier.RegularOffsets, s.Current.RegularOffsets, want)
	}
	burst := s.Current.Groups[0]
	if burst.Kind != shapeKindRows || intOr(burst.Rows, -1) != 1 || burst.Responses != 500 || len(burst.PerSecond) != 10 {
		t.Fatalf("largest group = %+v", burst)
	}
	total := 0
	for i, b := range burst.PerSecond {
		if b[0] != 20+i {
			t.Errorf("bucket %d starts at %d, want %d", i, b[0], 20+i)
		}
		total += b[1]
	}
	if total != 500 {
		t.Errorf("buckets hold %d responses, want 500", total)
	}
	if !burst.FirstAt.Equal(demoMinute.Add(20*time.Second)) || burst.LastAt.Before(demoMinute.Add(29*time.Second)) {
		t.Errorf("burst from %s to %s", burst.FirstAt, burst.LastAt)
	}
}

// TestShapeRegularReadsStopBeforeTheBurst: when the usual reads stop before
// the new ones start, no regular read falls in the burst.
func TestShapeRegularReadsStopBeforeTheBurst(t *testing.T) {
	receipts := regularReads("before", demoMinute.Add(-time.Minute), 12, 5*time.Second)
	receipts = append(receipts, regularReads("during", demoMinute, 4, 5*time.Second)...)
	receipts = append(receipts, burstReads("burst", demoMinute.Add(20*time.Second), 500, 10*time.Second)...)
	receipts = append(receipts, burstReads("after", demoMinute.Add(time.Minute), 1, time.Second)...)
	h, token := shapeHarness(t, receipts)

	_, s := h.shape(token)
	p := s.Pattern
	if p.RegularCurrent != 4 || intOr(p.RegularInNewSpan, -1) != 0 || len(p.RegularInNewSpanOffsets) != 0 {
		t.Errorf("pattern = %+v, want 4 regular reads and none in the burst", p)
	}
	if !slices.Equal(s.Current.RegularOffsets, []int{0, 5, 10, 15}) {
		t.Errorf("current regular offsets = %v", s.Current.RegularOffsets)
	}
}

// TestShapeEveryNumberFollowsTheObservations: 490 single-record reads and
// 22 larger reads make 512. No number comes from subtracting the usual 12.
func TestShapeEveryNumberFollowsTheObservations(t *testing.T) {
	receipts := regularReads("before", demoMinute.Add(-time.Minute), 12, 5*time.Second)
	receipts = append(receipts, regularReads("during", demoMinute, 22, 2700*time.Millisecond)...)
	receipts = append(receipts, burstReads("burst", demoMinute.Add(20*time.Second), 490, 10*time.Second)...)
	receipts = append(receipts, regularReads("after", demoMinute.Add(time.Minute), 1, 0)...)
	h, token := shapeHarness(t, receipts)

	res, s := h.shape(token)
	p := s.Pattern
	if s.Current.Responses != 512 || p.NewResponses != 490 || p.RegularCurrent != 22 || p.RegularEarlier != 12 {
		t.Fatalf("responses %d, pattern %+v; want 512 = 490 + 22", s.Current.Responses, p)
	}
	// Reads at 2.7-second steps fall at 21.6, 24.3, 27.0 and 29.7 seconds,
	// and the last burst read comes at 29.98 seconds.
	if intOr(p.RegularInNewSpan, -1) != 4 || !slices.Equal(p.RegularInNewSpanOffsets, []int{21, 24, 27, 29}) {
		t.Errorf("regular reads in the burst = %v at %v", intOr(p.RegularInNewSpan, -1), p.RegularInNewSpanOffsets)
	}
	sum := 0
	for _, g := range s.Current.Groups {
		sum += g.Responses
		if g.Responses == 500 {
			t.Errorf("group %+v counts 500 responses", g)
		}
	}
	if sum != 512 || res.Coverage != coverageComplete {
		t.Errorf("groups hold %d responses with coverage %s, want 512 and complete", sum, res.Coverage)
	}
}

// TestShapeCountsResponsesWithoutRowCountApart: responses without a row
// count form the unknown group, and the answer says so.
func TestShapeCountsResponsesWithoutRowCountApart(t *testing.T) {
	receipts := regularReads("before", demoMinute.Add(-time.Minute), 12, 5*time.Second)
	receipts = append(receipts, regularReads("during", demoMinute, 12, 5*time.Second)...)
	receipts = append(receipts, burstReads("burst", demoMinute.Add(20*time.Second), 300, 10*time.Second)...)
	for i := range 40 {
		receipts = append(receipts, shapeReceipt(fmt.Sprintf("blind-%02d", i), demoMinute.Add(time.Duration(30+i/4)*time.Second), nil))
	}
	receipts = append(receipts, regularReads("after", demoMinute.Add(time.Minute), 1, 0)...)
	h, token := shapeHarness(t, receipts)

	res, s := h.shape(token)
	if res.Coverage != coveragePartial || !res.hasGap(codeRowCountMissing) {
		t.Errorf("coverage %s, gaps %+v; want partial with %s", res.Coverage, res.Gaps, codeRowCountMissing)
	}
	i := slices.IndexFunc(s.Current.Groups, func(g shapeGroup) bool { return g.Kind == shapeKindUnknown })
	if i < 0 || s.Current.Groups[i].Responses != 40 || s.Current.Groups[i].Rows != nil {
		t.Fatalf("groups = %+v, want an unknown group of 40", s.Current.Groups)
	}
	if s.Current.Responses != 352 || s.Pattern.NewResponses != 300 || intOr(s.Pattern.NewRows, -1) != 1 {
		t.Errorf("responses %d, pattern %+v; the unknown group must not become the new group", s.Current.Responses, s.Pattern)
	}
}

// TestShapeFeedGaps: a receipt feed that has delivered nothing past the
// window, and an earlier window without responses, make the answer partial
// and leave the regular group unknown.
func TestShapeFeedGaps(t *testing.T) {
	t.Run("receipts end inside the window", func(t *testing.T) {
		receipts := regularReads("before", demoMinute.Add(-time.Minute), 12, 5*time.Second)
		receipts = append(receipts, burstReads("burst", demoMinute.Add(20*time.Second), 100, 10*time.Second)...)
		h, token := shapeHarness(t, receipts)
		res, _ := h.shape(token)
		if res.Coverage != coveragePartial || !res.hasGap(codeReceiptsBehind) {
			t.Errorf("coverage %s, gaps %+v; want partial with %s", res.Coverage, res.Gaps, codeReceiptsBehind)
		}
	})
	t.Run("no earlier responses", func(t *testing.T) {
		receipts := burstReads("burst", demoMinute.Add(20*time.Second), 100, 10*time.Second)
		receipts = append(receipts, burstReads("after", demoMinute.Add(time.Minute), 1, time.Second)...)
		h, token := shapeHarness(t, receipts)
		res, s := h.shape(token)
		if res.Coverage != coveragePartial || !res.hasGap(codeEarlierWindowEmpty) || res.hasGap(codeReceiptsBehind) {
			t.Errorf("coverage %s, gaps %+v; want partial with only %s", res.Coverage, res.Gaps, codeEarlierWindowEmpty)
		}
		p := s.Pattern
		if p.RegularRows != nil || p.RegularInNewSpan != nil || intOr(p.NewRows, -1) != 1 || p.NewResponses != 100 {
			t.Errorf("pattern = %+v, want no regular group and 100 new reads", p)
		}
	})
}

// TestShapeBoundsTheGroups puts more row counts in the window than the
// answer lists. The regular and the new group always keep their place.
func TestShapeBoundsTheGroups(t *testing.T) {
	receipts := regularReads("before", demoMinute.Add(-time.Minute), 12, 5*time.Second)
	receipts = append(receipts, regularReads("during", demoMinute, 3, 5*time.Second)...)
	receipts = append(receipts, burstReads("burst", demoMinute.Add(20*time.Second), 50, 10*time.Second)...)
	for rows := 100; rows < 108; rows++ {
		for i := range 10 {
			receipts = append(receipts, shapeReceipt(fmt.Sprintf("wide-%d-%d", rows, i), demoMinute.Add(time.Duration(i)*time.Second), rowsOf(rows)))
		}
	}
	receipts = append(receipts, regularReads("after", demoMinute.Add(time.Minute), 1, 0)...)
	h, token := shapeHarness(t, receipts)

	_, s := h.shape(token)
	var kinds []string
	var rows []int
	for _, g := range s.Current.Groups {
		kinds = append(kinds, g.Kind)
		rows = append(rows, intOr(g.Rows, -1))
	}
	if len(s.Current.Groups) != maxShapeGroups+1 || kinds[maxShapeGroups] != shapeKindOther ||
		!slices.Contains(rows, 20) || !slices.Contains(rows, 1) {
		t.Fatalf("groups = %v %v, want %d listed with 20 and 1, then other", kinds, rows, maxShapeGroups)
	}
	if other := s.Current.Groups[maxShapeGroups]; other.Responses != 60 {
		t.Errorf("other holds %d responses, want 60", other.Responses)
	}
	if s.Pattern.RegularCurrent != 3 || s.Pattern.NewResponses != 50 {
		t.Errorf("pattern = %+v", s.Pattern)
	}
}

// TestShapeBucketsALongWindow keeps a ten-minute window to 120 buckets.
func TestShapeBucketsALongWindow(t *testing.T) {
	receipts := burstReads("burst", demoMinute, 600, 10*time.Minute)
	receipts = append(receipts, burstReads("after", demoMinute.Add(10*time.Minute), 1, time.Second)...)
	h, token := shapeHarness(t, receipts)
	w := window{Start: demoMinute, End: demoMinute.Add(10 * time.Minute)}
	res := h.tool(token, shapeCase, toolCompareResponseShape, windowArgs(w))
	var s shapeStrict
	res.data(t, &s)
	g := s.Current.Groups[0]
	if s.BucketSeconds != 5 || len(g.PerSecond) != maxShapeBuckets || g.PerSecond[maxShapeBuckets-1][0] != 595 {
		t.Errorf("bucket %d s, %d buckets, last at %v", s.BucketSeconds, len(g.PerSecond), g.PerSecond[len(g.PerSecond)-1])
	}
	if !res.hasGap(codeEarlierWindowEmpty) {
		t.Errorf("gaps = %+v", res.Gaps)
	}
}

// TestShapeIsRecordedWithTheEarlierWindow checks that the evidence row keeps
// the windows the tool used, and that the operator projection names the
// credential and the scope.
func TestShapeIsRecordedWithTheEarlierWindow(t *testing.T) {
	receipts := regularReads("before", demoMinute.Add(-time.Minute), 12, 5*time.Second)
	receipts = append(receipts, regularReads("after", demoMinute.Add(time.Minute), 1, 0)...)
	h, token := shapeHarness(t, receipts)
	res, _ := h.shape(token)

	status, body := h.do("GET", "/v1/cases/"+shapeCase+"/evidence/"+res.EvidenceID, testDetectorToken, nil)
	if status != http.StatusOK {
		t.Fatalf("operator get = %d %s", status, body)
	}
	var row struct {
		Request struct {
			Effective shapeEffective `json:"effective"`
		} `json:"request"`
		Operator shapeOperator `json:"operator"`
	}
	if err := json.Unmarshal(body, &row); err != nil {
		t.Fatal(err)
	}
	eff := row.Request.Effective
	if !eff.Window.Start.Equal(demoMinute) || !eff.Earlier.Start.Equal(demoMinute.Add(-time.Minute)) || !eff.Earlier.End.Equal(demoMinute) {
		t.Errorf("effective = %+v", eff)
	}
	if row.Operator.CredentialRef != testCredential || row.Operator.Scope != shapeScope || row.Operator.Earlier.Responses != 12 {
		t.Errorf("operator = %+v", row.Operator)
	}
}
