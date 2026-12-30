package observe

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

// liveDecoder binds m to the kit's app in production, with the mapping's
// own routes.
func liveDecoder(t *testing.T, m Mapping) *LineDecoder {
	t.Helper()
	d, err := NewLineDecoder(m, Binding{FlyApp: kitApp, Environment: "production"}, LiveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func kitCompletion(i int) row {
	return row{
		"level": 30, "time": kitAt(28) + int64(i)*65, "reqId": fmt.Sprintf("sl-28-%d", i),
		"event": "http.completed", "method": "GET", "route": kitExportRoute,
		"res": row{"statusCode": 200}, "accountKeyId": "int_7f3a", "integration": "analytics-vendor",
		"hotelId": "hotel_042",
	}
}

func TestLineDecoderMatchesTheFileReader(t *testing.T) {
	m := kitMapping(t, "fly")
	line := mustJSON(kitEnvelope(kitCompletion(822)))

	imp, err := Read(context.Background(), bytes.NewReader(line), m, ReadOptions{})
	if err != nil || len(imp.Observations) != 1 {
		t.Fatalf("file read: %d observations, err %v", len(imp.Observations), err)
	}
	o, v := liveDecoder(t, m).Decode(line)
	if v.Kind != VerdictAccepted || v.Reason != "" {
		t.Fatalf("verdict = %+v, want accepted", v)
	}
	if fmt.Sprintf("%+v", o) != fmt.Sprintf("%+v", imp.Observations[0]) {
		t.Errorf("live observation differs from the file's:\nlive %+v\nfile %+v", o, imp.Observations[0])
	}
	if o.Key() != imp.Observations[0].Key() || o.IDScope != "" {
		t.Errorf("a confirmed unique ID must give the file's key: live %q, file %q", o.Key(), imp.Observations[0].Key())
	}
	if o.Service != kitApp || o.Region != "fra" || o.Instance != "demo01" || o.Operation != "GET "+kitExportRoute ||
		o.Outcome != OutcomeSuccess || o.CredentialRef != "int_7f3a" || o.TenantRef != "hotel_042" || o.Arrived.IsZero() {
		t.Errorf("observation = %+v", o)
	}
}

func TestLineDecoderKeysWithoutConfirmedIDs(t *testing.T) {
	m := kitMapping(t, "fly")
	m.RequestIDsUnique = false
	line := mustJSON(kitEnvelope(kitCompletion(1)))

	d := liveDecoder(t, m)
	first, v1 := d.Decode(line)
	second, v2 := d.Decode(line)
	if v1.Kind != VerdictAccepted || v2.Kind != VerdictAccepted {
		t.Fatalf("verdicts = %+v, %+v", v1, v2)
	}
	if first.Key() == second.Key() {
		t.Errorf("two identical lines share the key %q; both must count", first.Key())
	}
	if first.RequestID != "sl-28-1" || !strings.HasPrefix(first.IDScope, "live:") {
		t.Errorf("first = request ID %q, scope %q", first.RequestID, first.IDScope)
	}

	noID := kitCompletion(2)
	delete(noID, "reqId")
	m.RequestIDsUnique = true
	unique := liveDecoder(t, m)
	o, v := unique.Decode(mustJSON(kitEnvelope(noID)))
	if v.Kind != VerdictAccepted || o.IDScope == "" {
		t.Errorf("a line without an ID = %+v with scope %q; it needs its own key", v, o.IDScope)
	}
	if again, _ := liveDecoder(t, m).Decode(mustJSON(kitEnvelope(noID))); again.Key() == o.Key() {
		t.Error("a new decoder reused a session key")
	}
}

// The demo app writes "credential_ref": "" on a sign-in attempt. The reader
// refused those lines as an invalid field, so the sign-in rule never saw an
// attempt. An empty ref is no value, as an absent field is; a malformed one
// is still refused.
func TestLineDecoderTakesAnEmptyRefAsNoValue(t *testing.T) {
	m, err := ParseMapping([]byte(`{"version": 1, "source": "demo", "completed": {"field": "msg", "equals": "request.completed"},
		"fields": {"time": "time", "request_id": "request_ref", "method": "method", "route_template": "route", "status": "status",
		"credential_ref": "credential_ref"}, "time_unit": "rfc3339", "trusted_fields": ["credential_ref"], "allowed_routes": [],
		"request_ids_unique": false}`))
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewLineDecoder(m, Binding{FlyApp: kitApp, Environment: "production", Routes: []string{"/auth/login"}}, LiveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	line := func(credential any) []byte {
		app := row{"time": "2026-12-30T10:35:12.942184861Z", "level": "INFO", "msg": "request.completed", "method": "POST",
			"route": "/auth/login", "status": 401, "outcome": "denied", "credential_ref": credential, "region_ref": "fly-iad",
			"request_ref": "83790f46-ef04-4c60-b5f9-b528b80d62dd", "records": 0, "duration_ms": 0}
		env := kitEnvelope(row{"time": int64(0)})
		env["timestamp"] = "2026-12-30T10:35:13.000Z"
		env["message"] = string(mustJSON(app))
		return mustJSON(env)
	}
	o, v := d.Decode(line(""))
	if v.Kind != VerdictAccepted || o.CredentialRef != "" || o.Operation != "POST /auth/login" {
		t.Errorf("empty credential: verdict %+v, credential %q, operation %q; want an accepted sign-in with no credential", v, o.CredentialRef, o.Operation)
	}
	if _, v := d.Decode(line("bad ref!")); v.Kind != VerdictRejected || v.Reason != ReasonInvalidField || v.Field != "credential_ref" {
		t.Errorf("malformed credential: verdict %+v, want rejected as an invalid credential_ref", v)
	}
	if _, v := d.Decode(line(false)); v.Kind != VerdictRejected || v.Field != "credential_ref" {
		t.Errorf("credential false: verdict %+v, want rejected", v)
	}
}

func TestLineDecoderVerdicts(t *testing.T) {
	m := kitMapping(t, "fly")
	d := liveDecoder(t, m)
	envelope := func(r row) []byte { return mustJSON(kitEnvelope(r)) }
	with := func(change func(row)) []byte {
		r := kitCompletion(5)
		change(r)
		return envelope(r)
	}
	otherApp := kitEnvelope(kitCompletion(6))
	otherApp["fly"] = row{"app": row{"name": "other-api", "instance": "x"}, "region": "fra"}
	badApp := maps.Clone(otherApp)
	badApp["fly"] = row{"app": row{"name": "fictionalco-api!"}, "region": "fra"}
	notJSON := kitEnvelope(kitCompletion(7))
	notJSON["message"] = "{not json"
	plain := kitEnvelope(kitCompletion(8))
	plain["message"] = "Listening on 0.0.0.0:3000"

	tests := []struct {
		name  string
		line  []byte
		want  Verdict
		field bool
	}{
		{"denied", with(func(r row) { r["res"] = row{"statusCode": 403} }), Verdict{Kind: VerdictAccepted}, false},
		{"start line", envelope(row{"time": kitAt(28), "msg": "incoming request", "req": row{"url": "/" + kitMarker}}),
			Verdict{Kind: VerdictIgnored, Reason: ReasonNotCompletion}, false},
		{"plain text message", mustJSON(plain), Verdict{Kind: VerdictIgnored, Reason: ReasonNotCompletion}, false},
		{"blank", []byte(" \n"), Verdict{Kind: VerdictIgnored, Reason: ReasonNotCompletion}, false},
		{"redirect", with(func(r row) { r["res"] = row{"statusCode": 302} }), Verdict{Kind: VerdictIgnored, Reason: ReasonUnsupportedStatus}, false},
		{"route outside the mapping", with(func(r row) { r["route"] = "/api/v1/admin" }), Verdict{Kind: VerdictIgnored, Reason: ReasonOutsideRoutes}, false},
		{"raw path", with(func(r row) { r["route"] = "/api/v1/hotels/" + kitPrivatePath + "042/guests?x=" + kitMarker }),
			Verdict{Kind: VerdictRejected, Reason: ReasonInvalidField, Field: "route", Path: "route"}, true},
		{"missing status", with(func(r row) { delete(r, "res") }),
			Verdict{Kind: VerdictRejected, Reason: ReasonMissingField, Field: "status", Path: "res.statusCode"}, true},
		{"invalid tenant", with(func(r row) { r["hotelId"] = kitMarker + "@example.invalid" }),
			Verdict{Kind: VerdictRejected, Reason: ReasonInvalidField, Field: "tenant_ref", Path: "hotelId"}, true},
		{"other app", mustJSON(otherApp), Verdict{Kind: VerdictRejected, Reason: ReasonOtherApp}, false},
		{"malformed app name", mustJSON(badApp), Verdict{Kind: VerdictRejected, Reason: ReasonOtherApp}, false},
		{"app line without the envelope", mustJSON(kitCompletion(9)), Verdict{Kind: VerdictRejected, Reason: ReasonNotEnvelope}, true},
		{"invalid JSON", []byte(`{"message": ` + kitMarker), Verdict{Kind: VerdictRejected, Reason: ReasonInvalidJSON}, false},
		{"message is not JSON", mustJSON(notJSON), Verdict{Kind: VerdictRejected, Reason: ReasonInvalidJSON, Path: "message"}, false},
		{"trailing whitespace", append(envelope(kitCompletion(10)), bytes.Repeat([]byte(" "), DefaultMaxLineBytes)...),
			Verdict{Kind: VerdictAccepted}, false},
		{"too long inside", envelope(row{"time": kitAt(28), "event": "http.completed", "pad": strings.Repeat("x", DefaultMaxLineBytes)}),
			Verdict{Kind: VerdictRejected, Reason: ReasonLineTooLong}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o, v := d.Decode(tc.line)
			if v != tc.want {
				t.Errorf("verdict = %+v, want %+v", v, tc.want)
			}
			if v.MissingFields() != tc.field {
				t.Errorf("MissingFields() = %v, want %v", v.MissingFields(), tc.field)
			}
			if v.Kind != VerdictAccepted && fmt.Sprintf("%+v", o) != fmt.Sprintf("%+v", Observation{}) {
				t.Errorf("a %s line returned an observation: %+v", v.Kind, o)
			}
			checkPrivate(t, "verdict", fmt.Sprintf("%+v", v))
			checkPrivate(t, "observation", fmt.Sprintf("%+v", o))
		})
	}
}

func TestLineDecoderKeepsNoPrivateValue(t *testing.T) {
	m := kitMapping(t, "fly")
	d := liveDecoder(t, m)
	r := kitCompletion(858)
	r["debug"] = kitMarker
	r["headers"] = row{"authorization": "Bearer " + kitMarker, "x-forwarded-for": kitPrivateIP}
	r["req"] = row{"url": "/api/v1/hotels/" + kitPrivatePath + "042/guests/export.csv?email=" + kitMarker + "%40example.invalid"}
	line := mustJSON(kitEnvelope(r))
	if !bytes.Contains(line, []byte(kitMarker)) || !bytes.Contains(line, []byte(kitPrivateIP)) {
		t.Fatal("the line holds no private value, so the test proves nothing")
	}
	o, v := d.Decode(line)
	if v.Kind != VerdictAccepted {
		t.Fatalf("verdict = %+v", v)
	}
	checkPrivate(t, "observation", fmt.Sprintf("%+v", o))
	checkPrivate(t, "observation JSON", string(mustJSON(o)))
}

// savedMapping is what investigate -save-mapping writes for an app it does
// not know: a temporary source label, no environment and no route list.
func savedMapping(t *testing.T) Mapping {
	t.Helper()
	m := kitMapping(t, "fly")
	m.Source, m.Environment, m.AllowedRoutes = "local-app", "", []string{}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBindPairsAnUneditedSavedMapping(t *testing.T) {
	m := savedMapping(t)
	bound, err := Bind(m, Binding{FlyApp: kitApp, Environment: "production", Routes: []string{kitExportRoute}})
	if err != nil {
		t.Fatal(err)
	}
	if bound.Source != kitApp || bound.FlyApp != kitApp || bound.Environment != "production" ||
		len(bound.AllowedRoutes) != 1 || bound.AllowedRoutes[0] != kitExportRoute {
		t.Errorf("bound mapping = %+v", bound)
	}
	if fmt.Sprint(bound.TrustedFields) != fmt.Sprint(m.TrustedFields) || bound.Fields != m.Fields || bound.RequestIDsUnique != m.RequestIDsUnique {
		t.Errorf("binding changed the owner's approvals: %+v", bound)
	}
	if m.Source != "local-app" || len(m.AllowedRoutes) != 0 {
		t.Errorf("binding changed the saved mapping: %+v", m)
	}

	d, err := NewLineDecoder(m, Binding{FlyApp: kitApp, Environment: "production", Routes: []string{kitExportRoute}}, LiveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	o, v := d.Decode(mustJSON(kitEnvelope(kitCompletion(1))))
	if v.Kind != VerdictAccepted || o.Source != kitApp || o.Service != kitApp || o.Environment != "production" || o.CredentialRef != "int_7f3a" {
		t.Errorf("bound decode = %+v, %+v", o, v)
	}
	if o.UnapprovedRoute {
		t.Errorf("a bound route is marked as unapproved: %+v", o)
	}
	usual := kitCompletion(2)
	usual["route"] = kitUsualRoute
	if _, v := d.Decode(mustJSON(kitEnvelope(usual))); v.Reason != ReasonOutsideRoutes {
		t.Errorf("a route outside the binding = %+v", v)
	}
}

// By default a live line outside the binding is counted and never kept.
// With the opt-in, a valid template is kept and marked as unapproved,
// under a route with only the words and placeholders of the approved
// templates. A route that carried a value, also as a placeholder name, is
// never kept, with or without the opt-in.
func TestLineDecoderUnapprovedRoutes(t *testing.T) {
	m := kitMapping(t, "fly")
	plain := liveDecoder(t, m)
	keep, err := NewLineDecoder(m, Binding{FlyApp: kitApp, Environment: "production"}, LiveOptions{KeepUnapprovedRoutes: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		route, stored string
	}{
		{"/api/v1/admin", "/api/v1/{unknown}"},
		{"/api/v1/hotels/:hotelId/rooms", "/api/v1/hotels/:hotelId/{unknown}"},
		{"/api/v1/hotels/acme/guests", ""},
		{"/api/v1/customers/globex", "/api/v1/{unknown}/{unknown}"},
		{"/api/v1/hotels/:acme/guests", ""},
		{"/api/v1/hotels/{acme}/guests", ""},
		{"/api/v1/hotels/:acme/rooms", "/api/v1/hotels/{unknown}/{unknown}"},
		{"/api/v1/{acme}", "/api/v1/{unknown}"},
	} {
		r := kitCompletion(5)
		r["route"] = tc.route
		reason := ReasonOutsideRoutes
		if tc.stored == "" {
			reason = ReasonRouteValue
		}
		if o, v := plain.Decode(mustJSON(kitEnvelope(r))); v != (Verdict{Kind: VerdictIgnored, Reason: reason}) || o.Operation != "" {
			t.Errorf("%s without the opt-in = %+v, %+v; want it counted and never kept", tc.route, o, v)
		}
		o, v := keep.Decode(mustJSON(kitEnvelope(r)))
		switch {
		case tc.stored != "" && (v.Kind != VerdictAccepted || !o.UnapprovedRoute || o.Operation != "GET "+tc.stored):
			t.Errorf("%s = %+v, %+v; want it kept as unapproved under %s", tc.route, o, v, tc.stored)
		case tc.stored == "" && (v != Verdict{Kind: VerdictIgnored, Reason: ReasonRouteValue} || o.Operation != ""):
			t.Errorf("%s = %+v, %+v; want it counted and never kept", tc.route, o, v)
		}
	}
}

// A file read keeps unapproved routes only when asked, as history import
// does.
func TestReadKeepsUnapprovedRoutesOnRequest(t *testing.T) {
	m := kitMapping(t, "fly")
	r := kitCompletion(5)
	r["route"] = "/api/v1/admin"
	line := append(mustJSON(kitEnvelope(r)), '\n')
	for _, keep := range []bool{false, true} {
		imp, err := Read(context.Background(), bytes.NewReader(line), m, ReadOptions{KeepUnapprovedRoutes: keep})
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case keep && (len(imp.Observations) != 1 || !imp.Observations[0].UnapprovedRoute || imp.Stats.UnapprovedRoutes != 1):
			t.Errorf("kept = %+v, stats %+v", imp.Observations, imp.Stats)
		case !keep && (len(imp.Observations) != 0 || imp.Stats.OutsideRoutes != 1):
			t.Errorf("without the option = %+v, stats %+v", imp.Observations, imp.Stats)
		}
	}
}

func TestBindRefuses(t *testing.T) {
	prod := func(routes ...string) Binding {
		return Binding{FlyApp: kitApp, Environment: "production", Routes: routes}
	}
	tests := []struct {
		name   string
		change func(*Mapping)
		b      Binding
		want   string
	}{
		{"no routes anywhere", nil, prod(), "needs the route templates"},
		{"no environment", nil, Binding{FlyApp: kitApp, Routes: []string{kitExportRoute}}, "environment is required"},
		{"no app", nil, Binding{Environment: "production", Routes: []string{kitExportRoute}}, "Fly app must be"},
		{"mapping for another app", func(m *Mapping) { m.FlyApp = "other-api" }, prod(kitExportRoute), `belongs to the Fly app "other-api"`},
		{"mapping for staging", func(m *Mapping) { m.Environment = "staging" }, prod(kitExportRoute), `approved for the environment "staging"`},
		{"route outside the mapping's list", func(m *Mapping) { m.AllowedRoutes = []string{kitUsualRoute} }, prod(kitExportRoute), "not in the mapping's allowed_routes"},
		{"raw path as a route", nil, prod("/api/v1/hotels/123/guests"), "allowed_routes[0] must be a route template"},
		{"invalid mapping", func(m *Mapping) { m.Version = 0 }, prod(kitExportRoute), "version must be"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := savedMapping(t)
			if tc.change != nil {
				tc.change(&m)
			}
			if _, err := Bind(m, tc.b); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Bind error = %v, want %q", err, tc.want)
			}
			if _, err := NewLineDecoder(m, tc.b, LiveOptions{}); err == nil {
				t.Error("NewLineDecoder accepted what Bind refuses")
			}
		})
	}
}

func TestLineDecoderTimesAreUTC(t *testing.T) {
	o, v := liveDecoder(t, kitMapping(t, "fly")).Decode(mustJSON(kitEnvelope(kitCompletion(0))))
	if v.Kind != VerdictAccepted || o.Time.Location() != time.UTC || o.Arrived.Location() != time.UTC {
		t.Errorf("times = %v, %v; want UTC", o.Time, o.Arrived)
	}
}
