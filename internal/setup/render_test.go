package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func testRenderValues(demo bool) renderValues {
	return renderValues{names: names{prefix: "acme", investigator: "acme-investigator", notifier: "acme-notifier"},
		notifierURL: "https://n.sprites.app", investigatorURL: "https://i.sprites.app",
		wake: wakeKey{ID: "watchman-1", PublicKey: "k"}, email: "ops@nightwatch.test", from: DefaultFrom, demo: demo,
		jobReceipts: demo}
}

func TestRenderKeepsOperatorRegions(t *testing.T) {
	repo := testRepo(t)
	data, err := os.ReadFile(filepath.Join(repo, "deploy", "watchman.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	// regions nil leaves expected_regions out.
	baseline := func(cred string, regions []any) map[string]any {
		b := map[string]any{"service": "api", "environment": "production", "integration_ref": "vendor",
			"credential_ref": cred, "expected_per_minute": 12}
		if regions != nil {
			b["expected_regions"] = regions
		}
		return b
	}
	doc["baselines"] = []any{
		baseline("explicit", []any{"fly-fra", "fly-ams"}),
		baseline("empty", []any{}),
		baseline("unset", nil),
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "deploy", "watchman.json"), b)

	out, err := renderConfigs(repo, testRenderValues(true))
	if err != nil {
		t.Fatal(err)
	}
	var rendered struct {
		Baselines []struct {
			CredentialRef   string    `json:"credential_ref"`
			ExpectedRegions *[]string `json:"expected_regions"`
		} `json:"baselines"`
	}
	if err := json.Unmarshal(out["watchman"], &rendered); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"explicit": {"fly-fra", "fly-ams"}, "empty": {}, "unset": {"fly-iad"}}
	if len(rendered.Baselines) != len(want) {
		t.Fatalf("baselines = %+v", rendered.Baselines)
	}
	for _, got := range rendered.Baselines {
		if got.ExpectedRegions == nil || !slices.Equal(*got.ExpectedRegions, want[got.CredentialRef]) {
			t.Errorf("%s regions = %v, want %v", got.CredentialRef, got.ExpectedRegions, want[got.CredentialRef])
		}
	}
}

func TestRenderPointsAtFixturesOnlyForTheDemo(t *testing.T) {
	repo := testRepo(t)
	for _, demo := range []bool{true, false} {
		out, err := renderConfigs(repo, testRenderValues(demo))
		if err != nil {
			t.Fatal(err)
		}
		var evidence map[string]any
		if err := json.Unmarshal(out["evidence"], &evidence); err != nil {
			t.Fatal(err)
		}
		dir, set := evidence["fixtures_dir"]
		switch {
		case demo && dir != "/etc/nightwatch/fixtures/evidence":
			t.Errorf("demo fixtures_dir = %v", dir)
		case !demo && set:
			t.Errorf("an installation without the demo has fixtures_dir %v", dir)
		}
	}
}
