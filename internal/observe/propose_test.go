package observe

import (
	"bytes"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// kitSample returns the first n and the last k lines of a kit input.
func kitSample(name string, n, k int) [][]byte {
	all := bytes.Split(bytes.TrimSpace(kitOnce()[name]), []byte("\n"))
	return append(all[:n:n], all[len(all)-k:]...)
}

func kinds(qs []Question) []string {
	var out []string
	for _, q := range qs {
		out = append(out, string(q.Kind)+":"+q.Field+":"+q.Path)
	}
	return out
}

func TestProposeCustomEvent(t *testing.T) {
	for _, name := range []string{"app", "fly", "loki", "mixed"} {
		t.Run(name, func(t *testing.T) {
			m, questions := Propose(kitSample(name, 200, 20))
			want := Mapping{
				Version:   1,
				Completed: Completion{Field: "event", Equals: "http.completed"},
				Fields: Fields{Time: "time", RequestID: "reqId", Method: "method", RouteTemplate: "route", Status: "res.statusCode",
					CredentialRef: "accountKeyId", IntegrationRef: "integration", TenantRef: "hotelId"},
				TimeUnit:      TimeUnixMillis,
				TrustedFields: []string{},
				AllowedRoutes: []string{},
			}
			if name != "app" {
				want.Source = kitApp
			}
			if !reflect.DeepEqual(m, want) {
				t.Fatalf("mapping\n got %+v\nwant %+v", m, want)
			}
			wantQ := []string{"unique_ids:request_id:reqId", "trust:credential_ref:accountKeyId",
				"trust:integration_ref:integration", "trust:tenant_ref:hotelId"}
			if got := kinds(questions); !reflect.DeepEqual(got, wantQ) {
				t.Fatalf("questions %q, want %q", got, wantQ)
			}
			if !strings.Contains(questions[3].Text, "route parameter") {
				t.Errorf("tenant question does not warn about the route parameter: %s", questions[3].Text)
			}
			if !reflect.DeepEqual(questions[0].Answers, []string{"yes", "no", "unsure"}) ||
				!reflect.DeepEqual(questions[1].Answers, []string{"yes", "no"}) {
				t.Errorf("answers %q and %q", questions[0].Answers, questions[1].Answers)
			}

			// The command gives an unnamed source a temporary label. Untrusted
			// refs are never read.
			if m.Source == "" {
				m.Source = kitApp
			}
			imp := readKit(t, name, m)
			if imp.Presence("credential_ref") != PresentNone || imp.Presence("tenant_ref") != PresentNone {
				t.Errorf("untrusted refs were read")
			}

			// With every question answered yes, one at a time, the proposal
			// reads the same observations as the kit's own mapping.
			for _, q := range questions {
				var err error
				if m, err = q.Accept(m); err != nil {
					t.Fatal(err)
				}
			}
			m.Environment = "production"
			if got, want := readKit(t, name, m), readKit(t, name, kitMapping(t, name)); !reflect.DeepEqual(got, want) {
				t.Errorf("proposal reads differently from the kit mapping: %+v vs %+v", got.Stats, want.Stats)
			}
		})
	}
}

func TestProposeRefCandidates(t *testing.T) {
	line := func(extra string) []byte {
		return []byte(`{"event":"request.completed","time":1798429267412,"method":"GET","route":"/v1/items/:id","res":{"statusCode":200}` + extra + `}`)
	}
	// A JSON escape, so the decoded key holds a terminal escape code.
	escape := `\u001b[31maccountKeyId`
	sample := [][]byte{
		line(`,"` + escape + `":"k_1","NW_PRIVATE.tenantId":"t_1","auth":{"keyId":"k_1"},"tenantId":42,` +
			`"reqHeaders":{"x-tenant-id":"t_9"},"integration":"vendor-a"`),
		line(`,"` + escape + `":"k_1","NW_PRIVATE.tenantId":"t_1","auth":{"keyId":"k_2"},"tenantId":43,` +
			`"reqHeaders":{"x-tenant-id":"t_9"},"integration":"vendor-a"`),
	}
	m, questions := Propose(sample)
	want := []string{"trust:credential_ref:auth.keyId", "trust:integration_ref:integration", "trust:tenant_ref:tenantId"}
	if got := kinds(questions); !reflect.DeepEqual(got, want) {
		t.Fatalf("questions %q, want %q", got, want)
	}
	out := string(mustJSON(m)) + string(mustJSON(questions))
	for _, leak := range []string{"\\u001b", "\x1b", "NW_PRIVATE", "reqHeaders", "x-tenant-id"} {
		if strings.Contains(out, leak) {
			t.Errorf("proposal names %q:\n%s", leak, out)
		}
	}
	m.Source = "api"
	for _, q := range questions {
		var err error
		if m, err = q.Accept(m); err != nil {
			t.Fatal(err)
		}
	}
	imp := readString(t, string(bytes.Join(sample, []byte("\n")))+"\n", m)
	if imp.Stats.Accepted != 2 || imp.Observations[1].CredentialRef != "k_2" || imp.Observations[1].TenantRef != "43" {
		t.Fatalf("stats %+v, observations %+v", imp.Stats, imp.Observations)
	}
}

// A caller, tenant or integration field may be empty or null on some lines. A
// field without any value is never proposed.
func TestProposeEmptyRefs(t *testing.T) {
	line := func(ref string) []byte {
		return []byte(`{"event":"request.completed","time":1798429267412,"method":"GET","route":"/v1/items/:id","res":{"statusCode":200},` +
			`"keyId":` + ref + `,"tenantId":` + ref + `,"integration":` + ref + `}`)
	}
	empty := [][]byte{line(`""`), line(`null`)}
	if _, questions := Propose(empty); len(questions) != 0 {
		t.Errorf("questions about fields without a value: %q", kinds(questions))
	}
	if _, questions := Propose(append(empty, line(`"has spaces"`), line(`"a_1"`))); len(questions) != 0 {
		t.Errorf("questions about fields with free text: %q", kinds(questions))
	}
	sample := append(empty, line(`"a_1"`))
	m, questions := Propose(sample)
	want := []string{"trust:credential_ref:keyId", "trust:integration_ref:integration", "trust:tenant_ref:tenantId"}
	if got := kinds(questions); !reflect.DeepEqual(got, want) {
		t.Fatalf("questions %q, want %q", got, want)
	}
	m.Source, m.TrustedFields = "api", []string{"keyId", "integration", "tenantId"}
	imp := readString(t, string(bytes.Join(sample, []byte("\n"))), m)
	named := 0
	for _, o := range imp.Observations {
		if o.CredentialRef != "" || o.TenantRef != "" || o.IntegrationRef != "" {
			named++
		}
	}
	if imp.Stats.Accepted != 3 || named != 1 {
		t.Errorf("%d of %d observations name a ref, want 1 of 3", named, imp.Stats.Accepted)
	}
}

func TestProposeRawRouteField(t *testing.T) {
	var sample [][]byte
	for i := range 40 {
		sample = append(sample, []byte(`{"event":"request.completed","time":1798429267412,"method":"GET","route":"/hotels/h-`+
			strconv.Itoa(i%20)+`/guests","res":{"statusCode":200}}`))
	}
	m, questions := Propose(sample)
	if m.Fields.RouteTemplate != "" || m.Fields.RawURL != "route" {
		t.Fatalf("fields %+v", m.Fields)
	}
	if got := kinds(questions); !reflect.DeepEqual(got, []string{"routes:raw_url:route"}) {
		t.Errorf("questions %q", got)
	}
}

func TestProposeSparse(t *testing.T) {
	m, questions := Propose(kitSample("sparse", 200, 20))
	if m.Fields.CredentialRef != "" || m.Fields.TenantRef != "" || m.Fields.IntegrationRef != "" {
		t.Errorf("sparse refs %+v", m.Fields)
	}
	if got := kinds(questions); !reflect.DeepEqual(got, []string{"unique_ids:request_id:reqId"}) {
		t.Errorf("questions %q", got)
	}
}

func TestProposeExpress(t *testing.T) {
	m, questions := Propose(kitSample("express", 300, 3))
	want := Mapping{
		Version:       1,
		Completed:     Completion{Field: "msg", Equals: "request completed"},
		Fields:        Fields{Time: "time", Method: "req.method", RawURL: "req.url", Status: "res.statusCode"},
		TimeUnit:      TimeUnixMillis,
		TrustedFields: []string{},
		AllowedRoutes: []string{},
	}
	if !reflect.DeepEqual(m, want) {
		t.Fatalf("mapping\n got %+v\nwant %+v", m, want)
	}
	if got := kinds(questions); !reflect.DeepEqual(got, []string{"routes:raw_url:req.url"}) {
		t.Fatalf("questions %q", got)
	}
	if err := m.Validate(); err == nil || !strings.Contains(err.Error(), "raw_url needs allowed_routes") {
		t.Errorf("proposal without routes validates: %v", err)
	}
	if _, err := questions[0].Accept(m); err == nil {
		t.Error("a routes question accepted a plain yes")
	}
	m.Source, m.Environment, m.AllowedRoutes = kitApp, "production", []string{kitUsualRoute, kitExportRoute}
	if !reflect.DeepEqual(m, kitMapping(t, "express")) {
		t.Errorf("completed proposal differs from the kit's express mapping:\n%+v", m)
	}
}

func TestProposePinoWithRoute(t *testing.T) {
	line := `{"level":30,"time":1798429267412,"pid":7,"hostname":"web-1","req":{"id":17,"method":"GET","url":"/v1/items/9?q=1","headers":{"x-tenant-id":"t_1"}},` +
		`"res":{"statusCode":200},"route":"/v1/items/:itemId","tenantId":"t_1","responseTime":4,"msg":"request completed"}`
	m, questions := Propose([][]byte{[]byte(line), []byte(line)})
	if m.Fields.RouteTemplate != "route" || m.Fields.RawURL != "" || m.Fields.RequestID != "" || m.Fields.Method != "req.method" {
		t.Errorf("fields %+v", m.Fields)
	}
	if got := kinds(questions); !reflect.DeepEqual(got, []string{"trust:tenant_ref:tenantId"}) {
		t.Errorf("questions %q", got)
	}
	if len(m.TrustedFields) != 0 {
		t.Error("a proposal trusted a field")
	}
}

func TestProposeRequestIDs(t *testing.T) {
	line := func(id string) []byte {
		return []byte(`{"event":"request.completed","time":1798429267412,"reqId":` + id + `,"method":"GET","route":"/v1/items/:id","res":{"statusCode":200}}`)
	}
	for _, tt := range []struct {
		ids    []string
		mapped bool
	}{
		{[]string{`"0f8fad5b-d9cb-469f-a165-70867728950e"`, `"7c9e6679-7425-40de-944b-e07fc1f90ae7"`}, true},
		{[]string{`"req-1"`, `"req-2s"`}, false},
		{[]string{`1`, `2`}, false},
	} {
		m, questions := Propose([][]byte{line(tt.ids[0]), line(tt.ids[1])})
		if (m.Fields.RequestID != "") != tt.mapped || (len(questions) == 1) != tt.mapped {
			t.Errorf("%v: request ID %q, questions %q", tt.ids, m.Fields.RequestID, kinds(questions))
			continue
		}
		if tt.mapped {
			m, err := questions[0].Accept(m)
			if err != nil || !m.RequestIDsUnique {
				t.Errorf("accept unique IDs: %v %+v", err, m)
			}
		}
	}
}

func TestProposeUnsupported(t *testing.T) {
	fastify := [][]byte{
		[]byte(`{"level":30,"time":1798429267412,"pid":1,"hostname":"h","reqId":"req-1","req":{"method":"GET","url":"/v1/items/9","remoteAddress":"192.0.2.9"},"msg":"incoming request"}`),
		[]byte(`{"level":30,"time":1798429267420,"pid":1,"hostname":"h","reqId":"req-1","res":{"statusCode":200},"responseTime":7.5,"msg":"request completed"}`),
	}
	freeText := [][]byte{
		[]byte(`{"level":30,"time":1798429267412,"msg":"server listening on port 8080"}`),
		[]byte(`not json`),
		[]byte(`{"level":30,"time":1798429267412,"msg":"request completed in 12ms","res":{"statusCode":200}}`),
	}
	for _, tt := range []struct {
		name   string
		sample [][]byte
		want   string
	}{
		{"stock fastify", fastify, "separate incoming request line"},
		{"free text", freeText, "No line in the sample looks like a completed request"},
		{"empty", nil, "No line in the sample"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, questions := Propose(tt.sample)
			if len(questions) != 1 || questions[0].Kind != QuestionUnsupported || !strings.Contains(questions[0].Text, tt.want) {
				t.Fatalf("questions %+v", questions)
			}
			if strings.Contains(questions[0].Text, "192.0.2.9") || strings.Contains(questions[0].Text, "/v1/items/9") {
				t.Error("the explanation holds a value from the sample")
			}
		})
	}
}

// The example in the explanation must itself be a supported line.
func TestProposeExampleIsSupported(t *testing.T) {
	m, questions := Propose([][]byte{[]byte(exampleCompletion)})
	if got := kinds(questions); len(got) != 0 {
		t.Fatalf("questions %q", got)
	}
	m.Source = "api"
	imp := readString(t, exampleCompletion+"\n", m)
	if imp.Stats.Accepted != 1 || imp.Observations[0].Operation != "GET /v1/items/:id" {
		t.Fatalf("stats %+v", imp.Stats)
	}
}
