package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/grant"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

const testChangesToken = "changes-token-0123456789"

// changesKey signs change records. It differs from the scheduler key.
var changesKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))

// changesHarness is an access harness with a change source.
func changesHarness(t *testing.T, tag string) *harness {
	t.Helper()
	return accessHarness(t, tag, changeSource)
}

// changeSource connects the change source that changesKey signs for.
func changeSource(c *Config) {
	c.Changes = Changes{TokenEnv: "CHANGES_TOKEN", PublicKeyEnv: "CHANGES_KEY", Token: testChangesToken,
		PublicKey: base64.StdEncoding.EncodeToString(changesKey.Public().(ed25519.PublicKey))}
}

// approvedWindow is the hour before the signal minute and the minute.
func approvedWindow() window {
	return window{Start: demoMinute.Add(-time.Hour), End: demoMinute.Add(time.Minute)}
}

func changeRecord(tag string, seq int64, kind, ref string, at, through time.Time) receipt.ChangeRecord {
	r := receipt.ChangeRecord{
		Installation: tag + "nw-demo", Environment: accessEnv, CredentialRef: accessCredential, Sequence: seq, ChangeRef: tag + ref,
		Kind: kind, EffectiveAt: at, CoverageThrough: through, SignedAt: through,
	}
	if kind == receipt.ChangeHandover {
		r.FromOwner, r.ToOwner = tag+"team-media", tag+"team-guests"
	}
	return r
}

func (h *harness) postChange(r receipt.ChangeRecord) {
	h.t.Helper()
	env, err := receipt.SignChangeRecord(changesKey, r)
	if err != nil {
		h.t.Fatal(err)
	}
	if status, body := h.do("POST", "/v1/changes", testChangesToken, env); status != http.StatusOK {
		h.t.Fatalf("post change record = %d %s", status, body)
	}
}

// historyGrant registers the access signal and returns a grant that allows
// ownership_history and compare_activity over the approved hour.
func (h *harness) historyGrant(tag string) string {
	h.t.Helper()
	h.postSignal(accessCase, accessSignal(tag))
	return h.grant(accessCase, accessGrantWindow(), func(c *grant.Claims) {
		c.Tools = []string{"ownership_history", "compare_activity"}
	})
}

type historyData struct {
	Handovers int `json:"handovers"`
	Entries   []struct {
		HandoverRef  string    `json:"handover_ref"`
		At           time.Time `json:"at"`
		FromOwnerRef string    `json:"from_owner_ref"`
		ToOwnerRef   string    `json:"to_owner_ref"`
	} `json:"entries"`
	Waited   bool  `json:"waited"`
	WaitedMS int64 `json:"waited_ms"`
}

func TestOwnershipHistoryListsHandovers(t *testing.T) {
	h := changesHarness(t, "")
	handoverAt := demoMinute.Add(-20 * time.Minute)
	h.postChange(changeRecord("", 2, receipt.ChangeHandover, "chg-7", handoverAt, demoMinute.Add(-19*time.Minute)))
	h.postChange(changeRecord("", 3, receipt.ChangeCheckpoint, "chk-1", demoMinute.Add(2*time.Minute), demoMinute.Add(2*time.Minute)))
	// A handover outside the window and one of another installation do not
	// count.
	h.postChange(changeRecord("", 1, receipt.ChangeHandover, "chg-old", demoMinute.Add(-90*time.Minute), demoMinute.Add(-89*time.Minute)))
	other := changeRecord("other-", 1, receipt.ChangeHandover, "chg-8", handoverAt, demoMinute)
	h.postChange(other)
	token := h.historyGrant("")

	res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow()))
	var d historyData
	res.data(t, &d)
	if res.Coverage != coverageComplete || len(res.Gaps) != 0 || res.Truncated {
		t.Errorf("envelope = %s, want complete coverage without gaps", res.Raw)
	}
	if d.Handovers != 1 || len(d.Entries) != 1 {
		t.Fatalf("data = %s, want one handover", res.Data)
	}
	if e := d.Entries[0]; e.HandoverRef != "H1" || !e.At.Equal(handoverAt) || e.FromOwnerRef != "P1" || e.ToOwnerRef != "P2" {
		t.Errorf("entry = %+v", e)
	}

	status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence", testWatchmanToken, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"change_ref":"chg-7"`) ||
		!strings.Contains(string(body), `"to_owner":"team-guests"`) || strings.Contains(string(body), "chg-8") {
		t.Errorf("operator projection = %d %s", status, body)
	}
}

func TestOwnershipHistoryCoverage(t *testing.T) {
	for _, c := range []struct {
		name     string
		through  time.Time
		coverage string
		gap      string
	}{
		{"partial", demoMinute.Add(-30 * time.Minute), coveragePartial, codeHistoryCoveragePartial},
		{"before the window", demoMinute.Add(-2 * time.Hour), coverageNone, codeHistoryCoverageNone},
		{"through the window end", demoMinute.Add(time.Minute), coverageComplete, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := changesHarness(t, "")
			h.postChange(changeRecord("", 1, receipt.ChangeCheckpoint, "chk-1", c.through, c.through))
			token := h.historyGrant("")
			res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow()))
			if res.Status != statusOK || res.Coverage != c.coverage || (c.gap != "" && !res.hasGap(c.gap)) {
				t.Errorf("result = %s, want coverage %s with gap %q", res.Raw, c.coverage, c.gap)
			}
		})
	}

	// Without any record, nothing covers the window.
	h := changesHarness(t, "")
	token := h.historyGrant("")
	if res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow())); res.Coverage != coverageNone ||
		!res.hasGap(codeHistoryCoverageNone) {
		t.Errorf("no records = %s", res.Raw)
	}
	// A clamped window says so.
	wide := window{Start: demoMinute.Add(-2 * time.Hour), End: demoMinute.Add(time.Minute)}
	if res := h.tool(token, accessCase, "ownership_history", windowArgs(wide)); res.Status != statusOK || !res.hasGap(codeWindowClamped) {
		t.Errorf("wide window = %s, want window_clamped", res.Raw)
	}
}

// TestACheckpointNeedsEveryEarlierRecord delivers a checkpoint before the
// handover that it covers. Until the handover arrives, the change source
// covers the window only up to the earlier checkpoint, so the list cannot
// rule out a handover. Then the handover arrives, and the coverage becomes
// complete.
func TestACheckpointNeedsEveryEarlierRecord(t *testing.T) {
	h := changesHarness(t, "")
	handoverAt := demoMinute.Add(-20 * time.Minute)
	h.postChange(changeRecord("", 1, receipt.ChangeCheckpoint, "chk-1", demoMinute.Add(-30*time.Minute), demoMinute.Add(-30*time.Minute)))
	h.postChange(changeRecord("", 3, receipt.ChangeCheckpoint, "chk-2", demoMinute.Add(2*time.Minute), demoMinute.Add(2*time.Minute)))
	token := h.historyGrant("")

	type operator struct {
		Coverage        string     `json:"coverage"`
		CoverageThrough *time.Time `json:"coverage_through"`
		SequenceThrough int64      `json:"sequence_through"`
		SequenceMax     int64      `json:"sequence_max"`
	}
	read := func(id string) operator {
		t.Helper()
		_, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence/"+id, testWatchmanToken, nil)
		var row struct {
			Operator operator `json:"operator"`
		}
		if err := json.Unmarshal(body, &row); err != nil {
			t.Fatal(err)
		}
		return row.Operator
	}

	res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow()))
	var d historyData
	res.data(t, &d)
	if res.Coverage != coveragePartial || !res.hasGap(codeHistoryCoveragePartial) || d.Handovers != 0 {
		t.Errorf("before the handover = %s, want partial coverage and no handover", res.Raw)
	}
	if o := read(res.EvidenceID); o.SequenceThrough != 1 || o.SequenceMax != 3 || !o.CoverageThrough.Equal(demoMinute.Add(-30*time.Minute)) {
		t.Errorf("operator before the handover = %+v", o)
	}

	h.postChange(changeRecord("", 2, receipt.ChangeHandover, "chg-7", handoverAt, handoverAt))
	res = h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow()))
	d = historyData{}
	res.data(t, &d)
	if res.Coverage != coverageComplete || d.Handovers != 1 || !d.Entries[0].At.Equal(handoverAt) {
		t.Errorf("after the handover = %s, want complete coverage and the handover", res.Raw)
	}
	if o := read(res.EvidenceID); o.SequenceThrough != 3 || o.SequenceMax != 3 {
		t.Errorf("operator after the handover = %+v", o)
	}

	// A second, different record with sequence 2 contradicts the first, so
	// coverage ends before it.
	h.postChange(changeRecord("", 2, receipt.ChangeHandover, "chg-9", handoverAt.Add(time.Minute), handoverAt.Add(time.Minute)))
	if res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow())); res.Coverage != coveragePartial {
		t.Errorf("two records with one sequence = %s, want partial coverage", res.Raw)
	}
}

func TestOwnershipHistoryWithoutASource(t *testing.T) {
	h := accessHarness(t, "")
	token := h.historyGrant("")
	res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow()))
	if res.Status != statusMissing || res.ErrorCode != codeSourceNotConfigured || res.EvidenceID == "" {
		t.Errorf("without a change source = %s", res.Raw)
	}
	if status, _ := h.do("POST", "/v1/changes", testChangesToken, map[string]any{}); status != http.StatusUnauthorized {
		t.Errorf("change token on a service without a change source = %d, want 401", status)
	}
	// A grant without the tool is refused, with an evidence ID.
	other := h.grant(accessCase, accessGrantWindow(), func(c *grant.Claims) { c.JTI = "jti-other"; c.Tools = []string{"compare_activity"} })
	if res := h.tool(other, accessCase, "ownership_history", windowArgs(approvedWindow())); res.Status != statusDenied ||
		res.ErrorCode != codeToolNotGranted || res.EvidenceID == "" {
		t.Errorf("without the grant = %s", res.Raw)
	}
}

func TestChangeIngestRefusesUnsignedAndForeignRecords(t *testing.T) {
	h := changesHarness(t, "")
	rec := changeRecord("", 1, receipt.ChangeHandover, "chg-7", demoMinute.Add(-20*time.Minute), demoMinute)
	bySchedulerKey, err := receipt.SignChangeRecord(h.schedulerKey, rec)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := receipt.SignChangeRecord(changesKey, rec)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := signed
	unsigned.Signatures = nil
	jobEnv, err := receipt.SignJobRecord(changesKey, *newAccessSeed("").job(1))
	if err != nil {
		t.Fatal(err)
	}
	future := rec
	future.SignedAt = demoMinute.Add(time.Hour)
	futureEnv, err := receipt.SignChangeRecord(changesKey, future)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		body any
		code string
	}{
		{"plain record", rec, codeBadSignature},
		{"no signatures", unsigned, codeBadSignature},
		{"the scheduler key", bySchedulerKey, codeBadSignature},
		{"job record envelope", jobEnv, codeInvalidRecord},
		{"signed in the future", futureEnv, codeFutureTime},
	} {
		status, body := h.do("POST", "/v1/changes", testChangesToken, c.body)
		if status != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"code":"`+c.code+`"`) {
			t.Errorf("%s = %d %s, want 422 %s", c.name, status, body, c.code)
		}
	}
	if status, _ := h.do("POST", "/v1/changes", testSchedulerToken, signed); status != http.StatusForbidden {
		t.Errorf("change record with the scheduler token = %d, want 403", status)
	}
	if status, _ := h.do("POST", "/v1/scheduler/jobs", testChangesToken, jobEnv); status != http.StatusForbidden {
		t.Errorf("job record with the change token = %d, want 403", status)
	}
	var stored int
	if err := h.svc.store.read.QueryRow(`SELECT COUNT(*) FROM change_records`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatalf("%d change records stored after refusals", stored)
	}
	for _, want := range []string{"accepted", "duplicate"} {
		if status, body := h.do("POST", "/v1/changes", testChangesToken, signed); status != http.StatusOK || !strings.Contains(string(body), want) {
			t.Errorf("signed record = %d %s, want %s", status, body, want)
		}
	}
}

func TestCompareActivityGivesTheFirstNewRegionTime(t *testing.T) {
	h := changesHarness(t, "")
	at := func(d time.Duration) time.Time { return demoMinute.Add(d) }
	var receipts []responseReceiptJSON
	for i, r := range []struct {
		region string
		at     time.Time
	}{
		{"fly-iad", at(-40 * time.Minute)},
		{"fly-ams", at(-18 * time.Minute)},
		{"fly-sin", at(-10 * time.Minute)},
		{"fly-ams", at(15 * time.Second)},
	} {
		receipts = append(receipts, responseReceiptJSON{
			RequestRef: "req-" + string(rune('a'+i)), CredentialRef: accessCredential, IntegrationRef: "thumbnail-worker",
			RegionRef: r.region, ObservedAt: r.at, Outcome: outcomeSuccess, RecordRefs: []string{"rec"},
		})
	}
	h.postReceipts(receipts)
	token := h.historyGrant("")

	var d struct {
		NewRegionRefs    []string   `json:"new_region_refs"`
		FirstNewRegionAt *time.Time `json:"first_new_region_at"`
		ObservedRequests int        `json:"observed_requests"`
		ExpectedRequests int        `json:"expected_requests"`
		RegionsObserved  int        `json:"regions_observed"`
		RegionsExpected  int        `json:"regions_expected"`
	}
	h.tool(token, accessCase, "compare_activity", windowArgs(approvedWindow())).data(t, &d)
	if d.FirstNewRegionAt == nil || !d.FirstNewRegionAt.Equal(at(-18*time.Minute)) || len(d.NewRegionRefs) != 2 {
		t.Errorf("approved hour = %+v, want the first new region at -18 minutes", d)
	}
	d.FirstNewRegionAt = nil
	h.tool(token, accessCase, "compare_activity", windowArgs(window{Start: at(-60 * time.Minute), End: at(-30 * time.Minute)})).data(t, &d)
	if d.FirstNewRegionAt != nil {
		t.Errorf("home region only = %v, want null", d.FirstNewRegionAt)
	}

	status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence/E2", testWatchmanToken, nil)
	var row struct {
		Operator struct {
			FirstNewRegionAt *time.Time `json:"first_new_region_at"`
		} `json:"operator"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &row) != nil || row.Operator.FirstNewRegionAt == nil ||
		!row.Operator.FirstNewRegionAt.Equal(at(-18*time.Minute)) {
		t.Errorf("operator projection = %d %s", status, body)
	}
}

// TestOwnershipHistoryDoesNotLeak puts a marker in every change ref and
// owner. The strict projection holds only refs.
func TestOwnershipHistoryDoesNotLeak(t *testing.T) {
	h := changesHarness(t, marker)
	h.postChange(changeRecord(marker, 1, receipt.ChangeHandover, "chg-7", demoMinute.Add(-20*time.Minute), demoMinute.Add(time.Minute)))
	token := h.historyGrant(marker)
	res := h.tool(token, accessCase, "ownership_history", windowArgs(approvedWindow()))
	if res.Status != statusOK {
		t.Fatalf("result = %s", res.Raw)
	}
	assertNoMarkers(t, "ownership_history response", res.Raw)
	status, body := h.do("GET", "/v1/cases/"+accessCase+"/evidence", testWatchmanToken, nil)
	for _, want := range []string{marker + "chg-7", marker + "team-media", marker + "team-guests"} {
		if status != http.StatusOK || !strings.Contains(string(body), want) {
			t.Errorf("operator projection lacks %q", want)
		}
	}
}

func TestChangesConfig(t *testing.T) {
	env := exampleEnv(t)
	env["CHANGES_TOKEN"] = "changes-token"
	env["CHANGES_KEY"] = env["NIGHTWATCH_SCHEDULER_PUBLIC_KEY"]
	data := `{"database_path": "a.db",
		"credentials": [{"credential_ref": "cred-17", "dataset_scope": "s"}],
		"receipt_sources": [{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"}],
		"scheduler": {"token_env": "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN", "public_key_env": "NIGHTWATCH_SCHEDULER_PUBLIC_KEY"},
		"changes": {"token_env": "CHANGES_TOKEN", "public_key_env": "CHANGES_KEY"},
		"watchman_token_env": "NIGHTWATCH_EVIDENCE_WATCHMAN_TOKEN", "grant_key_env": "NIGHTWATCH_GRANT_KEY"}`
	_, err := parseConfig([]byte(data), func(k string) string { return env[k] })
	if err == nil {
		t.Fatal("parseConfig accepted the scheduler key for the change source")
	}
	for _, want := range []string{"also the scheduler key", "installation is required with a change source"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}

	env["CHANGES_KEY"] = base64.StdEncoding.EncodeToString(changesKey.Public().(ed25519.PublicKey))
	withInstallation := strings.Replace(data, `"database_path"`, `"installation": "nw-demo", "database_path"`, 1)
	cfg, err := parseConfig([]byte(withInstallation), func(k string) string { return env[k] })
	if err != nil || !cfg.Changes.configured() || cfg.Changes.Token != "changes-token" {
		t.Errorf("parseConfig = %+v, %v", cfg.Changes, err)
	}
}
