package inquiry

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

func TestOpenTempRemovesItsFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := OpenTemp(context.Background(), dir, testClock())
	if err != nil {
		t.Fatal(err)
	}
	obs := smallObservations([]night{usual(20)}, "k1")
	if _, err := s.Import(context.Background(), obs, info(obs, true)); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) == 0 {
		t.Fatal("no store file while open")
	}
	stat, err := os.Stat(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0o600 {
		t.Errorf("store file mode = %v, want 0600", stat.Mode().Perm())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*")); len(files) != 0 {
		t.Errorf("files left after close: %v", files)
	}
}

func TestImportRefusesBadInput(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := newStore(t)
	good := func() []observe.Observation { return smallObservations([]night{usual(20)}, "k1")[:2] }
	for _, tc := range []struct {
		name   string
		change func([]observe.Observation) []observe.Observation
		info   func(ImportInfo) ImportInfo
		want   string
	}{
		{name: "empty", change: func([]observe.Observation) []observe.Observation { return nil }, want: "no observations"},
		{name: "second source", change: func(o []observe.Observation) []observe.Observation { o[1].Source = "other"; return o }, want: "second source"},
		{name: "same key", change: func(o []observe.Observation) []observe.Observation { o[1].RequestID = o[0].RequestID; return o }, want: "same key"},
		{name: "no operation", change: func(o []observe.Observation) []observe.Observation { o[0].Operation = ""; return o }, want: "no operation"},
		{name: "control character in operation", change: func(o []observe.Observation) []observe.Observation { o[0].Operation = "GET /a\n"; return o }, want: "invalid operation"},
		{name: "no time", change: func(o []observe.Observation) []observe.Observation { o[0].Time = time.Time{}; return o }, want: "no time"},
		{name: "no identity", change: func(o []observe.Observation) []observe.Observation { o[0].RequestID = ""; return o },
			info: func(in ImportInfo) ImportInfo { in.RequestIDsUnique = false; return in }, want: "no request ID and no ID scope"},
		{name: "unknown outcome", change: func(o []observe.Observation) []observe.Observation { o[0].Outcome = "redirect"; return o }, want: "unknown outcome"},
		{name: "tenant ref", change: func(o []observe.Observation) []observe.Observation { o[0].TenantRef = "hotel 42"; return o }, want: "invalid tenant ref"},
		{name: "credential ref", change: func(o []observe.Observation) []observe.Observation { o[0].CredentialRef = "-k"; return o }, want: "invalid credential ref"},
		{name: "record ref", change: func(o []observe.Observation) []observe.Observation { o[0].RecordRefs = []string{"a b"}; return o }, want: "invalid record ref"},
		{name: "unique without an ID", change: func(o []observe.Observation) []observe.Observation {
			o[0].RequestID, o[0].IDScope = "", "import-1:0"
			return o
		}, want: "marked unique, but observation 0 has none"},
		{name: "accepted count", info: func(in ImportInfo) ImportInfo { in.Accepted++; in.Completions++; in.Lines++; return in },
			want: "accepted 3 lines, but 2 observations"},
		{name: "unique and overlapping", info: func(in ImportInfo) ImportInfo { in.PossibleOverlaps = 1; return in },
			want: "cannot be unique and overlap"},
	} {
		obs := good()
		if tc.change != nil {
			obs = tc.change(obs)
		}
		in := ImportInfo{RequestIDsUnique: true, Accepted: len(obs), Completions: len(obs), Lines: len(obs)}
		if tc.info != nil {
			in = tc.info(in)
		}
		if _, err := s.Import(ctx, obs, in); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	// A refused import leaves nothing behind.
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM snapshots`).Scan(&n); err != nil || n != 0 {
		t.Errorf("snapshots after refused imports = %d, %v", n, err)
	}
}

// Time is stored in UTC, whatever zone the observation carries.
func TestImportStoresUTC(t *testing.T) {
	t.Parallel()
	obs := smallObservations([]night{{20, map[string]int{"GET /a": 2}}}, "k1")
	zone := time.FixedZone("UTC+5", 5*3600)
	for i := range obs {
		obs[i].Time = obs[i].Time.In(zone)
	}
	c := investigate(t, newStore(t), obs, Question{Window: smallWindow})
	if got := summaryOf(t, c); !sameValue(got.SuccessfulReads, i64(2)) {
		t.Errorf("summary = %s", summaryJSON(t, got))
	}
}
