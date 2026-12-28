package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// recordMarker prefixes every record ref in the export, so a test can look
// for any ref in the output.
const recordMarker = "recref-marker-9c21-"

// writeReads writes eight nights of one job: 60 reads of one route at 02:10
// UTC by one credential, each returning one record. The first seven nights
// read three records; the last night reads lastDistinct records.
func writeReads(t *testing.T, lastDistinct int) string {
	t.Helper()
	var b bytes.Buffer
	for day := 3; day <= 10; day++ {
		distinct := 3
		if day == 10 {
			distinct = lastDistinct
		}
		for i := range 60 {
			at := time.Date(2026, 12, day, 2, 10, 0, 0, time.UTC).Add(time.Duration(i) * 500 * time.Millisecond)
			fmt.Fprintf(&b, `{"event":"http.completed","time":%d,"reqId":"r-%d-%d","method":"GET","route":%q,"res":{"statusCode":200},"keyId":"key_1","recordRefs":["%s%03d"]}`+"\n",
				at.UnixMilli(), day, i, usualRoute, recordMarker, i%distinct)
		}
	}
	path := filepath.Join(t.TempDir(), "api.jsonl")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The same job reads the same route as often as on every earlier night, but
// 60 distinct records instead of 3. Without a focus, the case leads with
// the breadth change; the narrow night leads with the window's counts.
// Neither the case nor the briefing prints a record ref.
func TestInvestigateLeadsWithABreadthChange(t *testing.T) {
	for _, tc := range []struct {
		name     string
		distinct int
		trust    string
		kind     string
		headline string
	}{
		{"broad", 60, "", "breadth_change",
			"60 successful requests for GET /api/v1/items/:itemId read 60 distinct records, at or above the breadth threshold of 50"},
		{"broad with the credential", 60, "keyId", "breadth_change",
			"60 successful requests for GET /api/v1/items/:itemId from credential key_1 read 60 distinct records"},
		{"narrow", 3, "", "observed_counts", "The window holds 60 successful requests."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeReads(t, tc.distinct)
			f := investigateFlags{date: "2026-12-10", from: "02:00", to: "02:30", ids: "yes", trust: tc.trust, asJSON: true}
			var stdout, stderr bytes.Buffer
			if err := investigate(context.Background(), path, f, session{}, &stdout, &stderr); err != nil {
				t.Fatalf("investigate: %v\n%s", err, stderr.String())
			}
			var doc struct {
				Headline struct {
					Kind string `json:"kind"`
					Text string `json:"text"`
				} `json:"headline"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.Headline.Kind != tc.kind || !strings.Contains(doc.Headline.Text, tc.headline) {
				t.Errorf("headline = %+v, want %s with %q", doc.Headline, tc.kind, tc.headline)
			}
			f.asJSON = false
			var text, textErr bytes.Buffer
			if err := investigate(context.Background(), path, f, session{}, &text, &textErr); err != nil {
				t.Fatalf("investigate: %v\n%s", err, textErr.String())
			}
			if !strings.Contains(text.String(), tc.headline) {
				t.Errorf("the text case lacks %q:\n%s", tc.headline, text.String())
			}
			for name, out := range map[string]string{"JSON stdout": stdout.String(), "JSON stderr": stderr.String(),
				"text stdout": text.String(), "text stderr": textErr.String()} {
				if strings.Contains(out, recordMarker) {
					t.Errorf("the %s prints a record ref", name)
				}
			}
		})
	}
}
