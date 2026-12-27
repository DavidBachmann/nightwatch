package inquiry

import (
	"context"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// kit builds synthetic observations in memory: one batch run per night at
// the same minute, where the last night switches some requests to another
// operation. The defaults reproduce the synthetic example the case
// templates were written against.
type kit struct {
	source, environment string
	usual, changed      string
	credential          string
	integration         string
	perNight, changedN  int
	tenantPrefix        string
	tenants             int      // tenant pool of the usual operation
	changedTenants      []string // tenants of the changed operation, in rotation
	year                int
	month               time.Month
	firstDay, lastDay   int
	hour, minute        int
}

func example() kit {
	return kit{
		source: "stayledger-api", environment: "production",
		usual:          "GET /api/v1/hotels/:hotelId/guests",
		changed:        "GET /api/v1/hotels/:hotelId/guests/export.csv",
		credential:     "int_7f3a",
		integration:    "analytics-vendor",
		perNight:       859,
		changedN:       47,
		tenantPrefix:   "hotel_",
		tenants:        83,
		changedTenants: []string{"hotel_042", "hotel_073"},
		year:           2026, month: time.December, firstDay: 21, lastDay: 28,
		hour: 3, minute: 41,
	}
}

// renamed has another app, route, credential, counts, dates and clock time,
// so no test passes because a value is built into the product.
func renamed() kit {
	return kit{
		source: "ledgerline", environment: "staging",
		usual:          "GET /v2/accounts/:accountId/invoices",
		changed:        "POST /v2/accounts/:accountId/invoices/bulk-download",
		credential:     "key_9b",
		integration:    "billing-sync",
		perNight:       500,
		changedN:       31,
		tenantPrefix:   "acct_",
		tenants:        12,
		changedTenants: []string{"acct_7", "acct_8", "acct_9"},
		year:           2027, month: time.March, firstDay: 9, lastDay: 18,
		hour: 22, minute: 7,
	}
}

// scaled keeps the example's shape with fewer requests, for tests that
// verify many times.
func (k kit) scaled(perNight, changed int) kit {
	k.perNight, k.changedN = perNight, changed
	return k
}

func (k kit) at(day int) time.Time {
	return time.Date(k.year, k.month, day, k.hour, k.minute, 0, 0, time.UTC)
}

// window is the question's window: from 11 minutes before the run to 19
// minutes after it starts.
func (k kit) window() Interval {
	at := k.at(k.lastDay)
	return Interval{From: at.Add(-11 * time.Minute), To: at.Add(19 * time.Minute)}
}

func (k kit) base(day, i int) observe.Observation {
	changed := day == k.lastDay && i >= k.perNight-k.changedN
	o := observe.Observation{
		Source: k.source, Environment: k.environment,
		Time:      k.at(day).Add(time.Duration(i) * 65 * time.Millisecond),
		RequestID: fmt.Sprintf("sl-%d-%d", day, i),
		Operation: k.usual, Status: 200, Outcome: observe.OutcomeSuccess,
		CredentialRef: k.credential, IntegrationRef: k.integration,
		TenantRef: fmt.Sprintf("%s%03d", k.tenantPrefix, 1+i%k.tenants),
	}
	if changed {
		o.Operation = k.changed
		o.TenantRef = k.changedTenants[i%len(k.changedTenants)]
	}
	return o
}

// observations is what the file reader hands over for the application's
// own log lines: every completion once, with the denied attempts and the
// request at the window's end, and without the start line and the
// duplicate.
func (k kit) observations() []observe.Observation {
	var out []observe.Observation
	for day := k.firstDay; day <= k.lastDay; day++ {
		for i := range k.perNight {
			out = append(out, k.base(day, i))
		}
	}
	for _, status := range []int{401, 403} {
		out = append(out, observe.Observation{
			Source: k.source, Environment: k.environment,
			Time:      k.at(k.lastDay).Add(58 * time.Second),
			RequestID: fmt.Sprintf("denied-%d", status),
			Operation: k.changed, Status: status, Outcome: observe.OutcomeDenied,
		})
	}
	outside := k.base(k.lastDay, k.perNight-1)
	outside.RequestID = "outside"
	outside.Time = k.window().To
	return append(out, outside)
}

// fly adds what Fly's log envelope supplies.
func fly(obs []observe.Observation) []observe.Observation {
	out := slices.Clone(obs)
	for i := range out {
		out[i].Service = out[i].Source
		out[i].Region = "fra"
		out[i].Instance = "demo01"
		out[i].Arrived = out[i].Time.Add(time.Second)
	}
	return out
}

func reversed(obs []observe.Observation) []observe.Observation {
	out := slices.Clone(obs)
	slices.Reverse(out)
	return out
}

func interleaved(obs []observe.Observation) []observe.Observation {
	var out []observe.Observation
	for i := 0; i < len(obs); i += 2 {
		out = append(out, obs[i])
	}
	for i := 1; i < len(obs); i += 2 {
		out = append(out, obs[i])
	}
	return out
}

func sparse(obs []observe.Observation) []observe.Observation {
	out := slices.Clone(obs)
	for i := range out {
		out[i].CredentialRef, out[i].IntegrationRef, out[i].TenantRef = "", "", ""
	}
	return out
}

func since(obs []observe.Observation, t time.Time) []observe.Observation {
	var out []observe.Observation
	for _, o := range obs {
		if !o.Time.Before(t) {
			out = append(out, o)
		}
	}
	return out
}

// ordinary sends the changed requests to the usual operation.
func (k kit) ordinary() []observe.Observation {
	out := k.observations()
	for i := range out {
		if out[i].Operation == k.changed {
			out[i].Operation = k.usual
		}
	}
	return out
}

// express is what a stock Express app with pino-http logs: no trusted
// credential, tenant or request ID, so the reader identifies each line by
// its position. One completion carries 403.
func (k kit) express() []observe.Observation {
	var out []observe.Observation
	for day := k.firstDay; day <= k.lastDay; day++ {
		for i := range k.perNight {
			b := k.base(day, i)
			out = append(out, observe.Observation{
				Source: k.source, Environment: k.environment, Time: b.Time,
				IDScope:   fmt.Sprintf("import-1:%d", len(out)),
				Operation: b.Operation, Status: 200, Outcome: observe.OutcomeSuccess,
				Instance: fmt.Sprintf("worker-%d", i%2),
			})
		}
	}
	denied := out[len(out)-1]
	denied.IDScope = fmt.Sprintf("import-1:%d", len(out))
	denied.Status, denied.Outcome = 403, observe.OutcomeDenied
	return append(out, denied)
}

// unsure is the application's lines when the owner cannot confirm that
// request IDs are unique: every completion line stays, identified by its
// position, so the line the export repeats counts twice.
func (k kit) unsure() []observe.Observation {
	out := k.observations()
	repeat := out[k.perNight*(k.lastDay-k.firstDay+1)-1]
	out = append(out, repeat)
	for i := range out {
		out[i].IDScope = fmt.Sprintf("import-1:%d", i)
	}
	return out
}

var variantNames = []string{"app", "fly", "loki", "mixed", "sparse", "single", "ordinary", "express", "retained", "unsure"}

// variant is one input of the synthetic example after decoding.
func (k kit) variant(name string) []observe.Observation {
	app := k.observations()
	switch name {
	case "app":
		return app
	case "fly":
		return fly(app)
	case "loki":
		return reversed(fly(app))
	case "mixed":
		// The reader keeps one copy of each completion that arrives over
		// both transports, in arrival order.
		return interleaved(fly(app))
	case "sparse":
		return sparse(app)
	case "single":
		return since(app, k.at(k.lastDay))
	case "ordinary":
		return k.ordinary()
	case "express":
		return k.express()
	case "retained":
		// Fly's retention drops the first night.
		return since(app, time.Date(k.year, k.month, k.firstDay, 9, 0, 0, 0, time.UTC))
	case "unsure":
		return k.unsure()
	}
	panic("unknown variant " + name)
}

// info is what the reader reports for obs: request IDs count as unique
// when every observation has one and the owner confirmed it. The line
// counts add one ignored start line and, with unique IDs, one duplicate.
func info(obs []observe.Observation, confirmed bool) ImportInfo {
	unique := confirmed && !slices.ContainsFunc(obs, func(o observe.Observation) bool { return o.RequestID == "" })
	in := ImportInfo{RequestIDsUnique: unique, Accepted: len(obs), Ignored: 1}
	if unique {
		in.Duplicates = 1
	}
	in.Completions = in.Accepted + in.Duplicates
	in.Lines = in.Completions + in.Ignored
	return in
}

// variantInfo is the reader's report for a variant. The owner confirms
// unique request IDs for every variant except the unsure one.
func variantInfo(name string, obs []observe.Observation) ImportInfo {
	if name != "unsure" {
		return info(obs, true)
	}
	in := info(obs, false)
	in.PossibleOverlaps = 1
	return in
}

func i64(n int64) *int64 { return &n }

func testClock() Clock { return clock.NewFake(time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)) }

// Full-size cases are slow under the race detector, so tests share one
// case per variant and question. Each has its own store, so parallel tests
// never wait for one another's connection. Tests that change a case work
// on a copy.
var (
	sharedMu     sync.Mutex
	sharedCases  = map[string]*sharedCase{}
	sharedStores []*Store
)

type sharedCase struct {
	once  sync.Once
	store *Store
	c     *Case
	err   error
}

func TestMain(m *testing.M) {
	code := m.Run()
	for _, s := range sharedStores {
		if err := s.Close(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	}
	os.Exit(code)
}

// exampleCase returns the shared, verified case for a variant of the
// example, with or without the focus on the changed operation.
func exampleCase(t *testing.T, variant string, focus bool) (*Store, *Case) {
	t.Helper()
	k := example()
	q := Question{Window: k.window()}
	if focus {
		q.Focus = k.changed
	}
	return shared(t, fmt.Sprintf("example/%s/%t", variant, focus), func() ([]observe.Observation, ImportInfo) {
		obs := k.variant(variant)
		return obs, variantInfo(variant, obs)
	}, q)
}

func shared(t *testing.T, key string, input func() ([]observe.Observation, ImportInfo), q Question) (*Store, *Case) {
	t.Helper()
	sharedMu.Lock()
	sc := sharedCases[key]
	if sc == nil {
		sc = &sharedCase{}
		sharedCases[key] = sc
	}
	sharedMu.Unlock()
	sc.once.Do(func() {
		ctx := context.Background()
		s, err := OpenTemp(ctx, "", testClock())
		if err != nil {
			sc.err = err
			return
		}
		sharedMu.Lock()
		sharedStores = append(sharedStores, s)
		sharedMu.Unlock()
		sc.store = s
		obs, in := input()
		snap, err := s.Import(ctx, obs, in)
		if err != nil {
			sc.err = err
			return
		}
		if sc.c, sc.err = s.Investigate(ctx, snap, q); sc.err != nil {
			return
		}
		sc.err = s.Verify(ctx, sc.c)
	})
	if sc.err != nil {
		t.Fatalf("%s: %v", key, sc.err)
	}
	return sc.store, sc.c
}

// clone copies a case deeply enough that a test can change it.
func clone(c *Case) *Case {
	out := *c
	out.Rules = slices.Clone(c.Rules)
	out.Findings = slices.Clone(c.Findings)
	for i := range out.Findings {
		out.Findings[i].Evidence = slices.Clone(c.Findings[i].Evidence)
	}
	out.Unknowns = slices.Clone(c.Unknowns)
	out.NextAction.Evidence = slices.Clone(c.NextAction.Evidence)
	out.Subsets = slices.Clone(c.Subsets)
	out.Breakdown = slices.Clone(c.Breakdown)
	out.Tenants = slices.Clone(c.Tenants)
	out.Facts = slices.Clone(c.Facts)
	for i, f := range out.Facts {
		if f.Value != nil {
			out.Facts[i].Value = i64(*f.Value)
		}
	}
	if c.Watch != nil {
		w := *c.Watch
		out.Watch = &w
	}
	return &out
}

func factOf(t *testing.T, c *Case, subset string, m Metric, w Interval) Fact {
	t.Helper()
	for _, f := range c.Facts {
		if f.Subset == subset && f.Metric == m && f.Window.equal(w) {
			return f
		}
	}
	t.Fatalf("no %s fact for %s", m, subset)
	return Fact{}
}

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := OpenTemp(context.Background(), t.TempDir(), testClock())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

// investigate imports obs with unique request IDs when they all have one,
// builds a case and verifies it.
func investigate(t *testing.T, s *Store, obs []observe.Observation, q Question) *Case {
	t.Helper()
	return investigateWith(t, s, obs, info(obs, true), q)
}

func investigateWith(t *testing.T, s *Store, obs []observe.Observation, in ImportInfo, q Question) *Case {
	t.Helper()
	ctx := context.Background()
	snap, err := s.Import(ctx, obs, in)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Investigate(ctx, snap, q)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Verify(ctx, c); err != nil {
		t.Fatal(err)
	}
	return c
}

func summaryOf(t *testing.T, c *Case) Summary {
	t.Helper()
	sum, err := c.Summary()
	if err != nil {
		t.Fatal(err)
	}
	return sum
}
