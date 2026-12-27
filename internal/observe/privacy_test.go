package observe

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// privateValues sit only in fields that no mapping reads: headers, a query
// string, a debug field, an unmapped URL, a cookie, a client address and the
// hotel segment of a raw path.
var privateValues = []string{kitMarker, kitPrivateIP, kitPrivatePath, "example.invalid", "Bearer", "session="}

func checkPrivate(t *testing.T, label, output string) {
	t.Helper()
	for _, v := range privateValues {
		if strings.Contains(output, v) {
			t.Errorf("%s holds the private value %q", label, v)
		}
	}
}

func TestPrivateValuesNeverLeave(t *testing.T) {
	for _, name := range kitVariantNames {
		t.Run(name, func(t *testing.T) {
			data := string(kitOnce()[name])
			if !strings.Contains(data, kitMarker) {
				t.Fatal("the input holds no marker, so the test proves nothing")
			}
			if name == "express" && (!strings.Contains(data, kitPrivateIP) || !strings.Contains(data, kitPrivatePath)) {
				t.Fatal("the express input lacks its private address or path")
			}

			m := kitMapping(t, name)
			if name == "express" {
				// Mapped but untrusted paths are never read.
				m.Fields.CredentialRef, m.Fields.TenantRef = "req.headers.x-credential-id", "req.headers.x-hotel-id"
			}
			imp := readKit(t, name, m)
			preview := NewPreview(imp, m)
			checkPrivate(t, "observations", fmt.Sprintf("%+v", imp.Observations))
			checkPrivate(t, "import", string(mustJSON(imp)))
			checkPrivate(t, "preview text", preview.Text())
			checkPrivate(t, "preview JSON", string(mustJSON(preview)))
			for _, p := range imp.Problems {
				checkPrivate(t, "problem", p.String())
			}

			proposal, questions := Propose(kitSample(name, 300, 20))
			checkPrivate(t, "proposal", string(mustJSON(proposal)))
			checkPrivate(t, "questions", string(mustJSON(questions)))
			proposal.Source = kitApp
			if proposal.Fields.RawURL != "" {
				proposal.AllowedRoutes = []string{kitUsualRoute, kitExportRoute}
			}
			path := filepath.Join(t.TempDir(), "mapping.json")
			if err := proposal.Save(path); err != nil {
				t.Fatal(err)
			}
			saved, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			checkPrivate(t, "saved mapping", string(saved))
		})
	}
}

// A hostile file puts the private values into mapped fields in forms that
// fail validation. Problems and counts name lines and fields only.
func TestPrivateValuesInRejectedFields(t *testing.T) {
	bad := `"` + kitMarker + ` ` + kitPrivateIP + `"`
	input := lines(
		done("route", `"/v1/items?email=`+kitMarker+`@example.invalid"`),
		done("status", bad),
		done("method", bad),
		done("time", bad),
		done("cred", bad),
		done("tenant", `"`+kitPrivatePath+`042/`+kitMarker+`?x"`),
		done("records", `["`+kitMarker+` x"]`),
		done("id", bad),
		`{"event":"done","`+kitMarker+`":`,
		`{"fly.app.name":"`+kitMarker+`"}`,
		`{"fly":{"app":{"name":`+bad+`}},"message":`+quote(done())+`}`,
		`{"fly":{"app":{"name":"api"}},"message":"{`+kitMarker+`"}`,
		strings.Repeat(kitMarker, 10),
	)
	m := testMapping()
	imp := readString(t, input, m)
	if imp.Stats.Rejected != 13 {
		t.Fatalf("stats %+v", imp.Stats)
	}
	checkPrivate(t, "import", string(mustJSON(imp)))
	checkPrivate(t, "preview", NewPreview(imp, m).Text())

	raw := testMapping()
	raw.Fields.RouteTemplate, raw.Fields.RawURL = "", "url"
	raw.AllowedRoutes = []string{"/v1/items/:id"}
	imp = readString(t, lines(
		done("route", "", "url", `"/v1/items/`+kitPrivatePath+`042?email=`+kitMarker+`"`),
		done("id", `"r2"`, "route", "", "url", `"/v1/`+kitPrivatePath+`042/x"`),
		done("id", `"r3"`, "route", "", "url", `"https://`+kitPrivateIP+`/v1/items/1"`),
	), raw)
	if imp.Stats.Accepted != 1 || imp.Stats.OutsideRoutes != 1 || imp.Stats.RejectedBy[ReasonUnsupportedPath] != 1 {
		t.Fatalf("stats %+v", imp.Stats)
	}
	checkPrivate(t, "raw URL import", string(mustJSON(imp)))
}
