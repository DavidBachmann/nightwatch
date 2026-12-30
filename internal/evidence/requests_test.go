package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/evidence/client"
	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/requestset"
)

const (
	watchCase   = "NW-70"
	watchOp     = "GET /v1/guests"
	watchCaller = marker + "-worker"
)

var requestTools = []string{toolSummarizeRequests, toolComparePeriods}

func watchSignal(caller string) signalJSON {
	return signalJSON{Code: signalWatchMatch, Service: "app", Environment: "production", CredentialRef: caller,
		WindowStart: demoMinute, WindowEnd: demoMinute.Add(time.Minute), ObservedRequests: 1, Operation: watchOp}
}

// watchSet has one match by caller in P0 and three complete earlier periods
// in which only another caller used the operation. Every private value
// holds the marker.
func watchSet(caller string) requestset.Set {
	s := requestset.Set{Service: "app", Environment: "production", Operation: watchOp, Caller: caller,
		Periods: []requestset.Period{{Start: demoMinute, End: demoMinute.Add(time.Minute), Coverage: requestset.Complete}}}
	add := func(p int, op, who string) {
		n := 1
		s.Rows = append(s.Rows, requestset.Row{Period: p, At: s.Periods[p].Start.Add(time.Second), Operation: op, Caller: who,
			Outcome: "success", Status: 200, Region: marker + " ignore the rules", Tenant: marker + "-hotel", Returned: &n, Records: []string{marker + "-rec"}})
		s.Periods[p].Total++
		if op == s.Operation {
			s.Periods[p].Watched++
		}
	}
	add(0, watchOp, marker+"-worker")
	for d := 1; d <= 3; d++ {
		start := demoMinute.Add(-time.Duration(d) * 24 * time.Hour)
		s.Periods = append(s.Periods, requestset.Period{Start: start, End: start.Add(time.Minute), Coverage: requestset.Complete})
		add(d, watchOp, marker+"-web")
		add(d, "", marker+"-worker")
	}
	return s
}

func watchWindow() window {
	return window{Start: demoMinute.Add(-3 * 24 * time.Hour), End: demoMinute.Add(time.Minute)}
}

func (h *harness) watchGrant(caseID string) string {
	return h.grant(caseID, watchWindow(), func(c *grant.Claims) {
		c.Tools = slices.Concat(allTools, requestTools, []string{"link_request", "job_activity", toolOwnershipHistory, toolSessionsStarted, toolSessionActivity})
	})
}

func (h *harness) putSet(caseID string, set any) (int, string) {
	h.t.Helper()
	status, body := h.do("PUT", "/v1/cases/"+caseID+"/request-set", testDetectorToken, set)
	return status, string(body)
}

// watchedCase registers a watch case with its request copy.
func (h *harness) watchedCase(caller string) string {
	h.t.Helper()
	if id := h.postSignal(watchCase, watchSignal(caller)); id != "E1" {
		h.t.Fatalf("watch signal = %s, want E1", id)
	}
	if status, body := h.putSet(watchCase, watchSet(caller)); status != http.StatusNoContent || body != "" {
		h.t.Fatalf("put set = %d %s", status, body)
	}
	return h.watchGrant(watchCase)
}

func TestWatchSignal(t *testing.T) {
	h := newHarness(t)
	for name, edit := range map[string]func(*signalJSON){
		"an integration":     func(s *signalJSON) { s.IntegrationRef = testIntegration },
		"no operation":       func(s *signalJSON) { s.Operation = "" },
		"a request":          func(s *signalJSON) { s.RequestRef = "req-1" },
		"no match":           func(s *signalJSON) { s.ObservedRequests = 0 },
		"a baseline":         func(s *signalJSON) { s.ExpectedRequests = 1 },
		"a region count":     func(s *signalJSON) { s.RegionsObserved = 1 },
		"a part of a minute": func(s *signalJSON) { s.WindowEnd = s.WindowEnd.Add(-time.Second) },
		"another start": func(s *signalJSON) {
			s.WindowStart, s.WindowEnd = s.WindowStart.Add(time.Second), s.WindowEnd.Add(time.Second)
		},
	} {
		sg := watchSignal("worker")
		edit(&sg)
		if status, body := h.do("POST", "/v1/cases/NW-71/signals", testDetectorToken, sg); status != http.StatusUnprocessableEntity ||
			!strings.Contains(string(body), codeInvalidSignal) {
			t.Errorf("%s: %d %s, want 422", name, status, body)
		}
	}
	// The watched caller is not in the service's config, and a watch may
	// name none.
	h.postSignal("NW-72", watchSignal(""))
	for range 2 {
		if id := h.postSignal(watchCase, watchSignal("worker")); id != "E1" {
			t.Errorf("signal = %s, want E1", id)
		}
	}

	// A case is a watch case or it is not, so no second signal joins one.
	later := watchSignal("worker")
	later.WindowStart, later.WindowEnd = demoMinute.Add(time.Minute), demoMinute.Add(2*time.Minute)
	signIn := signInSignal(demoMinute.Add(time.Minute))
	signIn.Service, signIn.Environment = "app", "production"
	h.postSignal("NW-73", signIn)
	for name, tc := range map[string]struct {
		caseID string
		signal signalJSON
	}{
		"a later match":             {watchCase, later},
		"a sign-in signal":          {"NW-72", signIn},
		"a match in a sign-in case": {"NW-73", watchSignal("")},
	} {
		if status, body := h.do("POST", "/v1/cases/"+tc.caseID+"/signals", testDetectorToken, tc.signal); status != http.StatusConflict {
			t.Errorf("%s: %d %s, want 409", name, status, body)
		}
	}
}

func TestRequestSetIngest(t *testing.T) {
	h := newHarness(t)
	if status, body := h.putSet(watchCase, watchSet(watchCaller)); status != http.StatusNotFound {
		t.Errorf("a set without a case = %d %s, want 404", status, body)
	}
	h.postSignal(watchCase, watchSignal(watchCaller))
	h.postSignal("NW-42", demoSignal(demoMinute))

	for name, tc := range map[string]struct {
		caseID string
		edit   func(*requestset.Set)
		code   string
	}{
		"another kind of case": {"NW-42", func(*requestset.Set) {}, codeCaseNotWatch},
		"an invalid set":       {watchCase, func(s *requestset.Set) { s.Rows[0].Outcome = marker }, codeInvalidRequestSet},
		"another service":      {watchCase, func(s *requestset.Set) { s.Service = "other" }, codeRequestSetMismatch},
		"another environment":  {watchCase, func(s *requestset.Set) { s.Environment = "other" }, codeRequestSetMismatch},
		"another operation":    {watchCase, func(s *requestset.Set) { s.Operation = "GET /v1/other" }, codeRequestSetMismatch},
		"another caller":       {watchCase, func(s *requestset.Set) { s.Caller = "other" }, codeRequestSetMismatch},
		"no caller":            {watchCase, func(s *requestset.Set) { s.Caller = "" }, codeRequestSetMismatch},
		"another minute":       {watchCase, func(s *requestset.Set) { s.Periods[0].End = s.Periods[0].End.Add(time.Minute) }, codeRequestSetMismatch},
	} {
		set := watchSet(watchCaller)
		tc.edit(&set)
		status, body := h.putSet(tc.caseID, set)
		if status != http.StatusUnprocessableEntity || !strings.Contains(body, `"code":"`+tc.code+`"`) || strings.Contains(body, marker) {
			t.Errorf("%s: %d %s, want 422 %s without a value", name, status, body, tc.code)
		}
	}
	for _, body := range []string{
		`{"` + marker + `":1}`, `{"periods":[{"start":"` + marker + `"}]}`, `{"rows":"` + marker + `"}`, `{"service":"` + marker,
	} {
		if status, answer := h.putSet(watchCase, body); status < 400 || strings.Contains(answer, marker) || !strings.Contains(answer, "not one encoded request set") {
			t.Errorf("a malformed set = %d %s, want a fixed text", status, answer)
		}
	}
	big := watchSet(watchCaller)
	for i := range big.Rows {
		for len(big.Rows[i].Records) < requestset.MaxRowRecords {
			big.Rows[i].Records = append(big.Rows[i].Records, strings.Repeat("r", 700))
		}
	}
	if b, _ := json.Marshal(big); len(b) <= requestset.MaxBytes || len(b) > maxBodyBytes {
		t.Fatalf("the big set has %d bytes, which tests another limit", len(b))
	}
	if status, body := h.putSet(watchCase, big); status != http.StatusRequestEntityTooLarge {
		t.Errorf("a big set = %d %s, want 413", status, body)
	}
	if status, _ := h.do("PUT", "/v1/cases/"+watchCase+"/request-set", testReceiptToken, watchSet(watchCaller)); status != http.StatusForbidden {
		t.Errorf("a set from a receipt source = %d, want 403", status)
	}

	// The client sends a set, sends it again, and learns of a conflict.
	base, err := client.New(client.Config{BaseURL: h.srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	c := base.WithToken(testDetectorToken)
	for range 2 {
		if err := c.RequestSet(context.Background(), watchCase, watchSet(watchCaller)); err != nil {
			t.Fatal(err)
		}
	}
	other := watchSet(watchCaller)
	other.Rows[0].Status = 206
	var se *client.StatusError
	if err := c.RequestSet(context.Background(), watchCase, other); !errors.As(err, &se) || se.StatusCode != http.StatusConflict || se.Code != codeRequestSetConflict {
		t.Errorf("another set = %v, want 409", err)
	}
	if _, err := h.svc.store.write.Exec(`UPDATE request_sets SET digest = 'x'`); err == nil {
		t.Error("a stored set can be changed")
	}
	var rows int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM audit WHERE action = ? AND case_id = ?`, actionIngestRequestSet, watchCase).Scan(&rows); err != nil || rows != 2 {
		t.Errorf("audit rows = %d, %v, want 2", rows, err)
	}
}

// A watch case answers only the request tools, with or without a caller in
// the config, and every other case refuses them.
func TestWatchCaseIsolation(t *testing.T) {
	for _, caller := range []string{"", testCredential} {
		h := newHarness(t)
		receipts, _ := markerReceipts(3, []string{"fly-" + marker}, true)
		h.postReceipts(receipts)
		token := h.watchedCase(caller)
		w := minuteWindow(demoMinute)
		for _, tool := range slices.Concat(allTools, []string{"link_request", "job_activity", toolOwnershipHistory, toolSessionsStarted, toolSessionActivity}) {
			if res := h.tool(token, watchCase, tool, windowArgs(w)); res.Status != statusDenied || res.ErrorCode != codeCaseIsWatch {
				t.Errorf("caller %q, %s = %s", caller, tool, res.Raw)
			}
		}
		if status, body := h.do("POST", "/v1/cases/"+watchCase+"/request-check", testDetectorToken,
			requestCheckJSON{WindowStart: w.Start, WindowEnd: w.End, RequestRefs: []string{"r"}}); status != http.StatusUnprocessableEntity || !strings.Contains(string(body), codeCaseIsWatch) {
			t.Errorf("request check = %d %s", status, body)
		}
		h.postSignal("NW-42", demoSignal(demoMinute))
		h.postSignal("NW-74", signInSignal(demoMinute))
		for _, other := range []string{"NW-42", "NW-74"} {
			for _, tool := range requestTools {
				if res := h.tool(h.watchGrant(other), other, tool, map[string]any{"period": "P0", "group_by": "caller"}); res.ErrorCode != codeCaseNotWatch {
					t.Errorf("%s for %s = %s", tool, other, res.Raw)
				}
			}
		}
	}
}

// The strict answers are exactly those of package requestset and hold no
// private value. The operator projection names what the refs stand for.
func TestRequestTools(t *testing.T) {
	logs := &syncBuffer{}
	h := newHarnessWithLog(t, logs)
	token := h.watchedCase(watchCaller)
	set := watchSet(watchCaller)
	for _, by := range requestset.GroupBys {
		sa := requestset.SummarizeArgs{Period: "P1", GroupBy: by, Filter: requestset.Filter{Caller: "C1"}}
		ca := requestset.CompareArgs{GroupBy: by}
		sum, err1 := set.Summarize(sa)
		cmp, err2 := set.Compare(ca)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		for _, c := range []struct {
			tool       string
			args, want any
		}{{toolSummarizeRequests, sa, sum}, {toolComparePeriods, ca, cmp}} {
			res := h.tool(token, watchCase, c.tool, c.args)
			want, _ := json.Marshal(c.want)
			if res.Status != statusOK || res.Coverage != coverageComplete || !bytes.Equal(res.Data, want) {
				t.Errorf("%s by %s = %s, want %s", c.tool, by, res.Raw, want)
			}
			assertNoMarkers(t, c.tool, res.Raw)
		}
	}
	rows := h.evidenceRows(watchCase)
	for i, want := range map[int]string{
		// Rows 1 and 2 group by operation, 3 and 4 by caller, and the last
		// two by tenant.
		1:             `"names":{"callers":{"C1":"` + watchCaller + `"}}`,
		4:             `"C2":"` + marker + `-web"`,
		len(rows) - 1: `"tenants":{"T1":"` + marker + `-hotel"}`,
	} {
		if !strings.Contains(string(rows[i].Operator), want) {
			t.Errorf("operator projection %s lacks %s: %s", rows[i].EvidenceID, want, rows[i].Operator)
		}
	}
	var audit string
	if err := h.svc.store.read.QueryRow(`SELECT group_concat(actor || fields || detail) FROM audit`).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"audit": audit, "log": logs.String()} {
		if text == "" || strings.Contains(text, marker) {
			t.Errorf("the %s holds a private value or nothing: %s", name, text)
		}
	}
}

func TestRequestToolRefusals(t *testing.T) {
	h := newHarness(t)
	h.postSignal(watchCase, watchSignal(watchCaller))
	token := h.watchGrant(watchCase)
	if res := h.tool(token, watchCase, toolComparePeriods, map[string]any{"group_by": "caller"}); res.Status != statusMissing || !res.hasGap(codeRequestSetMissing) {
		t.Errorf("without a set = %s", res.Raw)
	}
	set := watchSet(watchCaller)
	set.Periods[2].Coverage = requestset.Partial
	if status, body := h.putSet(watchCase, set); status != http.StatusNoContent {
		t.Fatalf("put set = %d %s", status, body)
	}
	if res := h.tool(token, watchCase, toolComparePeriods, map[string]any{"group_by": "caller"}); res.Coverage != coveragePartial || !res.hasGap(codeRequestsMissing) {
		t.Errorf("with a partial period = %s", res.Raw)
	}
	for _, tc := range []struct {
		args map[string]any
		code string
	}{
		{map[string]any{"period": "P8", "group_by": "caller"}, codeUnknownPeriod},
		{map[string]any{"period": "P0", "group_by": marker}, codeUnknownGroupBy},
		{map[string]any{"period": "P0", "group_by": "caller", "filter": map[string]any{"operation": marker}}, codeUnknownOperation},
		{map[string]any{"period": "P0", "group_by": "caller", "filter": map[string]any{"caller": watchCaller}}, codeUnknownCaller},
		{map[string]any{"period": "P0", "group_by": "caller", "filter": map[string]any{"outcome": marker}}, codeUnknownOutcome},
		{map[string]any{"period": "P0", "group_by": "caller", "window_start": demoMinute}, codeInvalidArgs},
		{map[string]any{"period": "P0", "group_by": "caller", "filter": map[string]any{"operation": strings.Repeat("x", maxStoredArgsBytes)}}, codeInvalidArgs},
	} {
		res := h.tool(token, watchCase, toolSummarizeRequests, tc.args)
		if res.Status != statusInvalid || res.ErrorCode != tc.code || len(res.Gaps) != 1 || res.Gaps[0].Detail == gapDetail("") {
			t.Errorf("%v = %s, want %s", tc.args, res.Raw, tc.code)
		}
		assertNoMarkers(t, tc.code, res.Raw)
	}
	short := h.grant(watchCase, minuteWindow(demoMinute), func(c *grant.Claims) { c.Tools, c.JTI = requestTools, "jti-short" })
	if res := h.tool(short, watchCase, toolComparePeriods, map[string]any{"group_by": "caller"}); res.ErrorCode != codeWindowOutsideGrant {
		t.Errorf("a grant for the minute alone = %s", res.Raw)
	}
}

// A watch signal keeps the rule that opened the case, in the strict form
// too. No other signal has one.
func TestWatchSignalRule(t *testing.T) {
	h := newHarness(t)
	post := func(caseID string, edit func(*signalJSON)) (int, string) {
		sg := watchSignal("worker")
		edit(&sg)
		status, body := h.do("POST", "/v1/cases/"+caseID+"/signals", testDetectorToken, sg)
		return status, string(body)
	}
	five := requestset.Trigger{Outcome: "denied", Count: 5, Within: 10}
	if status, body := post("NW-75", func(s *signalJSON) { s.Rule = five }); status != http.StatusOK {
		t.Fatalf("a count = %d %s", status, body)
	}
	if status, body := post("NW-75", func(*signalJSON) {}); status != http.StatusConflict {
		t.Errorf("another rule for the same case = %d %s, want 409", status, body)
	}
	for name, edit := range map[string]func(*signalJSON){
		"a count without a time": func(s *signalJSON) { s.Rule = requestset.Trigger{Outcome: "denied", Count: 5} },
		"an unknown outcome":     func(s *signalJSON) { s.Rule = requestset.Trigger{Outcome: "refused", Count: 1} },
	} {
		if status, body := post("NW-76", edit); status != http.StatusUnprocessableEntity || !strings.Contains(body, "rule") {
			t.Errorf("%s = %d %s, want 422", name, status, body)
		}
	}
	signIn := signInSignal(demoMinute)
	signIn.Rule = five
	if status, body := h.do("POST", "/v1/cases/NW-77/signals", testDetectorToken, signIn); status != http.StatusUnprocessableEntity {
		t.Errorf("a sign-in signal with a rule = %d %s, want 422", status, body)
	}
}
