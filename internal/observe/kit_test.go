package observe

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The kit is a synthetic API on Fly. On each of eight nights one credential
// makes 859 successful reads in the same minute. On the last night 47 of
// them switch to the contact export. Private markers sit in fields that no
// mapping names, so no output may ever contain them.
const (
	kitApp         = "fictionalco-api"
	kitMarker      = "NW_PRIVATE_SENTINEL"
	kitPrivateIP   = "192.0.2.71"
	kitPrivatePath = "private-hotel-"
	kitExportRoute = "/api/v1/hotels/:hotelId/guests/export.csv"
	kitUsualRoute  = "/api/v1/hotels/:hotelId/guests"
	kitReads       = 859
	kitExports     = 47
)

// kitMappingJSON is the mapping for the kit's custom completion event.
const kitMappingJSON = `{
  "version": 1,
  "source": "fictionalco-api",
  "environment": "production",
  "completed": {
    "field": "event",
    "equals": "http.completed"
  },
  "fields": {
    "time": "time",
    "request_id": "reqId",
    "method": "method",
    "route_template": "route",
    "status": "res.statusCode",
    "credential_ref": "accountKeyId",
    "integration_ref": "integration",
    "tenant_ref": "hotelId"
  },
  "time_unit": "unix_ms",
  "trusted_fields": [
    "accountKeyId",
    "integration",
    "hotelId"
  ],
  "allowed_routes": [
    "/api/v1/hotels/:hotelId/guests",
    "/api/v1/hotels/:hotelId/guests/export.csv"
  ],
  "request_ids_unique": true
}
`

// kitExpressMappingJSON is the mapping for stock Express with pino-http.
const kitExpressMappingJSON = `{
  "version": 1,
  "source": "fictionalco-api",
  "environment": "production",
  "completed": {
    "field": "msg",
    "equals": "request completed"
  },
  "fields": {
    "time": "time",
    "method": "req.method",
    "raw_url": "req.url",
    "status": "res.statusCode"
  },
  "time_unit": "unix_ms",
  "trusted_fields": [],
  "allowed_routes": [
    "/api/v1/hotels/:hotelId/guests",
    "/api/v1/hotels/:hotelId/guests/export.csv"
  ]
}
`

type row = map[string]any

func kitAt(day int) int64 {
	return time.Date(2026, 12, day, 3, 41, 0, 0, time.UTC).UnixMilli()
}

// kitRows builds the rows of the custom completion event, with its traps,
// and the stock Express rows.
func kitRows() (rows, express []row) {
	for day := 21; day <= 28; day++ {
		for i := range kitReads {
			exported := day == 28 && i >= kitReads-kitExports
			route, hotel := kitUsualRoute, "hotel_"+pad3(1+i%83)
			if exported {
				route, hotel = kitExportRoute, "hotel_042"
				if i%2 == 1 {
					hotel = "hotel_073"
				}
			}
			rows = append(rows, row{
				"level": 30, "time": kitAt(day) + int64(i)*65, "reqId": "sl-" + strconv.Itoa(day) + "-" + strconv.Itoa(i),
				"event": "http.completed", "method": "GET", "route": route,
				"res": row{"statusCode": 200}, "accountKeyId": "int_7f3a", "integration": "analytics-vendor",
				"hotelId": hotel,
			})
		}
	}

	// Express defaults carry no trusted credential, tenant or route field.
	// Two workers share counter IDs, and the counter restarts in the window.
	for index, r := range rows {
		i := index % kitReads
		hotel := kitPrivatePath + r["hotelId"].(string)[len("hotel_"):]
		url := strings.Replace(r["route"].(string), ":hotelId", hotel, 1) + "?email=" + kitMarker + "%40example.invalid"
		express = append(express, row{
			"level": 30, "time": r["time"], "pid": 1, "hostname": "worker-" + strconv.Itoa(i%2),
			"req": row{
				"id": 1 + (i%400)/2, "method": "GET", "url": url,
				"query": row{"email": kitMarker + "@example.invalid"}, "params": row{},
				"headers": row{
					"authorization": "Bearer " + kitMarker, "x-forwarded-for": kitPrivateIP,
					"x-hotel-id": kitMarker, "x-credential-id": kitMarker,
				},
				"remoteAddress": kitPrivateIP, "remotePort": 51712,
			},
			"res":          row{"statusCode": 200, "headers": row{"set-cookie": "session=" + kitMarker}},
			"responseTime": 8, "msg": "request completed",
		})
	}
	last := express[8*kitReads-1]
	for _, extra := range []struct {
		msg    string
		status int
	}{{"request completed", 403}, {"request aborted", 200}, {"request errored", 500}} {
		r := maps.Clone(last)
		r["msg"], r["res"] = extra.msg, row{"statusCode": extra.status}
		express = append(express, r)
	}

	// Traps for the sources with trusted IDs: private values in unmapped
	// fields, an exact duplicate, two refusals, a success at the window's
	// end and a line that is not a completion.
	rows[0]["headers"] = row{"authorization": kitMarker}
	rows[len(rows)-1]["debug"] = kitMarker
	rows = append(rows, maps.Clone(rows[len(rows)-1]))
	for _, status := range []int{401, 403} {
		rows = append(rows, row{
			"event": "http.completed", "method": "GET", "route": kitExportRoute, "time": kitAt(28) + 58000,
			"res": row{"statusCode": status}, "reqId": "denied-" + strconv.Itoa(status),
		})
	}
	outside := maps.Clone(rows[len(rows)-4])
	outside["reqId"], outside["time"] = "outside", time.Date(2026, 12, 28, 4, 0, 0, 0, time.UTC).UnixMilli()
	rows = append(rows, outside)
	rows = append(rows, row{"time": kitAt(28), "msg": "incoming request", "req": row{"url": "/" + kitMarker}})
	return rows, express
}

func pad3(n int) string {
	s := strconv.Itoa(n)
	for len(s) < 3 {
		s = "0" + s
	}
	return s
}

func kitEnvelope(r row) row {
	return row{
		"event": row{"provider": "app"}, "host": "demo01", "log": row{"level": "info"},
		"fly":       row{"app": row{"name": kitApp, "instance": "demo01"}, "region": "fra"},
		"timestamp": time.UnixMilli(r["time"].(int64) + 1000).UTC().Format("2006-01-02T15:04:05.000Z"),
		"message":   string(mustJSON(r)),
	}
}

// kitMerged is a Loki line: Fly's fields with the app's fields on top.
func kitMerged(r row) row {
	out := kitEnvelope(r)
	delete(out, "message")
	maps.Copy(out, r)
	return out
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func mapRows(rows []row, f func(row) row) []row {
	out := make([]row, len(rows))
	for i, r := range rows {
		out[i] = f(r)
	}
	return out
}

func filterRows(rows []row, keep func(row) bool) []row {
	var out []row
	for _, r := range rows {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

// kitVariantNames lists the seven original inputs, then the two research
// inputs.
var kitVariantNames = []string{"app", "fly", "loki", "sparse", "single", "ordinary", "mixed", "express", "retained"}

var kitOnce = sync.OnceValue(func() map[string][]byte {
	rows, express := kitRows()
	loki := mapRows(rows, kitMerged)
	for i, j := 0, len(loki)-1; i < j; i, j = i+1, j-1 {
		loki[i], loki[j] = loki[j], loki[i]
	}
	retainedFrom := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC).UnixMilli()
	variants := map[string][]row{
		"app":  rows,
		"fly":  mapRows(rows, kitEnvelope),
		"loki": loki,
		"sparse": mapRows(rows, func(r row) row {
			out := maps.Clone(r)
			delete(out, "accountKeyId")
			delete(out, "hotelId")
			delete(out, "integration")
			return out
		}),
		"single": filterRows(rows, func(r row) bool { return r["time"].(int64) >= kitAt(28) }),
		"ordinary": mapRows(rows, func(r row) row {
			if r["route"] != kitExportRoute {
				return r
			}
			out := maps.Clone(r)
			out["route"] = kitUsualRoute
			return out
		}),
		"mixed":    append(mapRows(rows, kitMerged), mapRows(rows, kitEnvelope)...),
		"express":  express,
		"retained": filterRows(rows, func(r row) bool { return r["time"].(int64) >= retainedFrom }),
	}
	out := map[string][]byte{}
	for name, rows := range variants {
		var buf bytes.Buffer
		for _, r := range rows {
			buf.Write(mustJSON(r))
			buf.WriteByte('\n')
		}
		out[name] = buf.Bytes()
	}
	return out
})

// kitFile writes one kit input to a temporary file and returns its path.
func kitFile(t *testing.T, name string) string {
	t.Helper()
	data, ok := kitOnce()[name]
	if !ok {
		t.Fatalf("no kit input %q", name)
	}
	path := filepath.Join(t.TempDir(), name+".jsonl")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func kitMapping(t *testing.T, name string) Mapping {
	t.Helper()
	data := kitMappingJSON
	if name == "express" {
		data = kitExpressMappingJSON
	}
	m, err := ParseMapping([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// kitSummary holds the facts that the kit expects for the 03:30 to 04:00
// UTC window on 28 December and the same window on the seven dates before.
type kitSummary struct {
	SuccessfulReads        int
	FocusReads             int
	DistinctTenantsInFocus int // -1 when unknown
	CredentialKnown        bool
	PriorWindowsObserved   int
	PriorFocusReads        int // -1 when unknown
}

var kitExpected = map[string]kitSummary{
	"app":      {859, 47, 2, true, 7, 0},
	"fly":      {859, 47, 2, true, 7, 0},
	"loki":     {859, 47, 2, true, 7, 0},
	"sparse":   {859, 47, -1, false, 7, 0},
	"single":   {859, 47, 2, true, 0, -1},
	"ordinary": {859, 0, -1, true, 7, 0},
	"mixed":    {859, 47, 2, true, 7, 0},
	"express":  {859, 47, -1, false, 7, 0},
	"retained": {859, 47, 2, true, 6, 0},
}

// summarize computes the kit's facts from observations, in the same way
// as the kit's own check.
func summarize(obs []Observation) kitSummary {
	focus := "GET " + kitExportRoute
	windows := make([][]Observation, 8)
	for _, o := range obs {
		if o.Outcome != OutcomeSuccess {
			continue
		}
		for n := range windows {
			start := time.UnixMilli(kitAt(21 + n)).Add(-11 * time.Minute)
			if !o.Time.Before(start) && o.Time.Before(start.Add(30*time.Minute)) {
				windows[n] = append(windows[n], o)
			}
		}
	}
	now := windows[7]
	s := kitSummary{SuccessfulReads: len(now), CredentialKnown: true, DistinctTenantsInFocus: -1, PriorFocusReads: -1}
	tenants := map[string]bool{}
	allTenants := true
	for _, o := range now {
		if o.CredentialRef == "" {
			s.CredentialKnown = false
		}
		if o.Operation == focus {
			s.FocusReads++
			tenants[o.TenantRef] = true
			allTenants = allTenants && o.TenantRef != ""
		}
	}
	if s.FocusReads > 0 && allTenants {
		s.DistinctTenantsInFocus = len(tenants)
	}
	for _, w := range windows[:7] {
		if len(w) == 0 {
			continue
		}
		if s.PriorWindowsObserved == 0 {
			s.PriorFocusReads = 0
		}
		s.PriorWindowsObserved++
		for _, o := range w {
			if o.Operation == focus {
				s.PriorFocusReads++
			}
		}
	}
	return s
}
