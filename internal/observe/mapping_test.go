package observe

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseKitMappings(t *testing.T) {
	m := kitMapping(t, "app")
	want := Mapping{
		Version: 1, Source: kitApp, Environment: "production",
		Completed: Completion{Field: "event", Equals: "http.completed"},
		Fields: Fields{Time: "time", RequestID: "reqId", Method: "method", RouteTemplate: "route", Status: "res.statusCode",
			CredentialRef: "accountKeyId", IntegrationRef: "integration", TenantRef: "hotelId"},
		TimeUnit:         TimeUnixMillis,
		TrustedFields:    []string{"accountKeyId", "integration", "hotelId"},
		AllowedRoutes:    []string{kitUsualRoute, kitExportRoute},
		RequestIDsUnique: true,
	}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("mapping\n got %+v\nwant %+v", m, want)
	}
	express := kitMapping(t, "express")
	if express.Fields.RawURL != "req.url" || express.Fields.RouteTemplate != "" || express.Fields.RequestID != "" ||
		express.Completed != (Completion{Field: "msg", Equals: "request completed"}) {
		t.Errorf("express mapping %+v", express)
	}
}

func TestMappingSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mapping.json")
	for _, name := range []string{"app", "express"} {
		m := kitMapping(t, name)
		m.FlyApp = "other-app"
		if err := m.Save(path); err != nil {
			t.Fatal(err)
		}
		got, err := LoadMapping(path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, m) {
			t.Errorf("%s: loaded\n%+v\nwant\n%+v", name, got, m)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", name, info.Mode().Perm())
		}
		data, _ := os.ReadFile(path)
		for _, value := range []string{"int_7f3a", "analytics-vendor", "hotel_0", "sl-2", "demo01", "fra", kitMarker, kitPrivatePath} {
			if strings.Contains(string(data), value) {
				t.Errorf("%s: saved mapping holds the example value %q", name, value)
			}
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("save left %d files", len(entries))
	}

	empty := testMapping()
	empty.TrustedFields, empty.AllowedRoutes = nil, nil
	if err := empty.Save(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"trusted_fields": []`) || !strings.Contains(string(data), `"allowed_routes": []`) {
		t.Errorf("empty lists saved as:\n%s", data)
	}

	bad := testMapping()
	bad.Version = 0
	if err := bad.Save(filepath.Join(t.TempDir(), "bad.json")); err == nil {
		t.Error("saved an invalid mapping")
	}
}

func TestMappingValidate(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Mapping)
		want   []string
	}{
		{"version", func(m *Mapping) { m.Version = 2 }, []string{"version must be 1"}},
		{"source", func(m *Mapping) { m.Source = "" }, []string{"source must be"}},
		{"environment", func(m *Mapping) { m.Environment = "prod env" }, []string{"environment must be"}},
		{"fly app", func(m *Mapping) { m.FlyApp = "two words" }, []string{"fly_app must be"}},
		{"completed", func(m *Mapping) { m.Completed = Completion{Field: "a..b", Equals: ""} },
			[]string{"completed.field must be", "completed.equals must be"}},
		{"required fields", func(m *Mapping) {
			m.Fields.Time, m.Fields.Method, m.Fields.Status, m.Fields.RouteTemplate = "", "", "", ""
		},
			[]string{"fields.time is required", "fields.method is required", "fields.status is required", "fields.route_template is required"}},
		{"bad path", func(m *Mapping) { m.Fields.Rows = "rows[0]" }, []string{"fields.rows must be a field path"}},
		{"route and raw URL", func(m *Mapping) { m.Fields.RawURL = "url" }, []string{"exclude each other"}},
		{"raw URL without routes", func(m *Mapping) { m.Fields.RouteTemplate, m.Fields.RawURL = "", "url" },
			[]string{"raw_url needs allowed_routes"}},
		{"raw URL route syntax", func(m *Mapping) {
			m.Fields.RouteTemplate, m.Fields.RawURL = "", "url"
			m.AllowedRoutes = []string{"/files/*", "/a/{id}", "/a/:x.:y"}
		}, []string{"allowed_routes[0] must be", "allowed_routes[1] must be", "allowed_routes[2] must be"}},
		{"raw URL routes that match the same paths", func(m *Mapping) {
			m.Fields.RouteTemplate, m.Fields.RawURL = "", "url"
			m.AllowedRoutes = []string{"/a/:x", "/a/:y"}
		}, []string{"allowed_routes[0] and allowed_routes[1] match the same paths"}},
		{"allowed route with query", func(m *Mapping) { m.AllowedRoutes = []string{"/a?b=1", "/a/42", "/a", "/a"} },
			[]string{"allowed_routes[0] must be", "allowed_routes[1] must be", "allowed_routes[3] repeats"}},
		{"time unit", func(m *Mapping) { m.TimeUnit = "ms" }, []string{"time_unit must be"}},
		{"trusted field", func(m *Mapping) { m.TrustedFields = []string{"route", "cred", "cred"} },
			[]string{"trusted_fields[0] must be", "trusted_fields[2] repeats"}},
		{"unique IDs without IDs", func(m *Mapping) { m.Fields.RequestID, m.RequestIDsUnique = "", true },
			[]string{"request_ids_unique needs fields.request_id"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := testMapping()
			tt.change(&m)
			err := m.Validate()
			if err == nil {
				t.Fatal("valid")
			}
			for _, want := range tt.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
			if got := strings.Count(err.Error(), "mapping: "); got != len(tt.want) {
				t.Errorf("%d errors, want %d: %v", got, len(tt.want), err)
			}
		})
	}
	if err := testMapping().Validate(); err != nil {
		t.Errorf("test mapping: %v", err)
	}
}

func TestParseMappingErrors(t *testing.T) {
	tests := []struct{ name, data, want string }{
		{"unknown key", `{"version":1,"sources":"api"}`, "unknown field"},
		{"unknown field key", strings.Replace(kitMappingJSON, `"route_template"`, `"routeTemplate"`, 1), `fields has an unknown key "routeTemplate"`},
		{"unknown field key with an escape", strings.Replace(kitMappingJSON, `"route_template"`, `"\u001b[31m"`, 1), `fields has an unknown key "\x1b[31m"`},
		{"field not a string", strings.Replace(kitMappingJSON, `"route"`, `7`, 1), "fields must be an object of path strings"},
		{"trailing data", kitMappingJSON + "{}", "data after the JSON object"},
		{"invalid", strings.Replace(kitMappingJSON, `"unix_ms"`, `"days"`, 1), "time_unit must be"},
		{"not JSON", "version: 1", "mapping: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseMapping([]byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want %q", err, tt.want)
			}
		})
	}
	if _, err := LoadMapping(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("loaded a missing file")
	}
}
