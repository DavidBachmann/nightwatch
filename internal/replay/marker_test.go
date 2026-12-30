package replay

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detect"
	"github.com/DavidBachmann/nightwatch/internal/detector"
)

var (
	fixtureTime = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	// fixtureRoutes allowlists the operations of the table's examples.
	fixtureRoutes = func() Routes {
		r, err := NewRoutes([]string{"GET /v1/records", "POST /auth/login", "GET /v1/account", "GET /v1/customers/export"})
		if err != nil {
			panic(err)
		}
		return r
	}()
	fixtureScope = Scope{Names: Names{App: "Booking API", Vendor: "Acme Analytics"}, Routes: fixtureRoutes,
		From: fixtureTime.Add(-24 * time.Hour), To: fixtureTime.Add(24 * time.Hour)}
)

// fixture fills operator views so that every field holds a value. A
// private string holds a marker that no other field holds, and a public
// string the example value of the table. Every other private value comes
// from variant, so two fixtures of other variants differ in every private
// field and agree in every public one.
type fixture struct {
	t       *testing.T
	table   map[string]class
	tag     string
	variant int
	n       int
	// markers maps each marker to the field that holds it.
	markers map[string]string
}

func newFixture(t *testing.T, tag string, variant int) *fixture {
	return &fixture{t: t, table: loadTable(t), tag: tag, variant: variant, markers: map[string]string{}}
}

func (fx *fixture) marker(key string) string {
	fx.n++
	m := fmt.Sprintf("%s%05d%s", fx.tag, fx.n, fx.tag)
	fx.markers[m] = key
	return m
}

// fill sets v, the value of the field key, and everything that it holds.
func (fx *fixture) fill(v reflect.Value, key string) {
	c, ok := fx.table[key]
	if key != "" && !ok {
		fx.t.Fatalf("%s has no class", key)
	}
	tp := v.Type()
	switch {
	case tp == timeType:
		at := fixtureTime
		if !c.public {
			at = at.Add(time.Duration(fx.variant) * 1000 * time.Hour)
		}
		v.Set(reflect.ValueOf(at))
	case tp == rawType:
		if c.public {
			fx.t.Fatalf("%s is public raw JSON", key)
		}
		// The shape of a strict projection: the names that the evidence
		// service binds a signal to.
		raw := fmt.Sprintf(`{"service":%q,"environment":%q,"integration_ref":%q,"credential_ref":%q}`,
			fx.marker(key), fx.marker(key), fx.marker(key), fx.marker(key))
		v.SetBytes([]byte(raw))
	case tp.Kind() == reflect.Struct:
		for i := range tp.NumField() {
			f := tp.Field(i)
			if f.IsExported() {
				fx.fill(v.Field(i), fieldKey(tp, f))
			}
		}
	case tp.Kind() == reflect.Pointer:
		v.Set(reflect.New(tp.Elem()))
		fx.fill(v.Elem(), key)
	case tp.Kind() == reflect.Slice:
		v.Set(reflect.MakeSlice(tp, 1, 1))
		fx.fill(v.Index(0), key)
	case tp.Kind() == reflect.Array:
		for i := range v.Len() {
			fx.fill(v.Index(i), key)
		}
	case tp.Kind() == reflect.String:
		if c.public {
			v.SetString(c.text)
		} else {
			v.SetString(fx.marker(key))
		}
	case tp.Kind() == reflect.Bool:
		v.SetBool(c.public || fx.variant == 1)
	case tp.Kind() == reflect.Int || tp.Kind() == reflect.Int64:
		n := int64(fx.variant)
		if c.public {
			n = 1
			if c.text != "" {
				var err error
				if n, err = strconv.ParseInt(c.text, 10, 64); err != nil {
					fx.t.Fatalf("%s: example %q is not a number", key, c.text)
				}
			}
		}
		v.SetInt(n)
	case tp.Kind() == reflect.Float64:
		v.SetFloat(float64(fx.variant) + 0.25)
	default:
		fx.t.Fatalf("%s: cannot fill kind %s", key, tp.Kind())
	}
}

// publicFrames fills each operator view and converts it.
func (fx *fixture) publicFrames() map[string][]byte {
	fx.t.Helper()
	var live detector.LiveView
	var caseLive detector.CaseLive
	var view detector.CaseView
	for _, v := range []any{&live, &caseLive, &view} {
		fx.fill(reflect.ValueOf(v).Elem(), "")
	}
	out := map[string][]byte{}
	add := func(name string, v any, err error) {
		if err != nil {
			fx.t.Fatalf("%s: %v", name, err)
		}
		b, err := json.Marshal(v)
		if err != nil {
			fx.t.Fatal(err)
		}
		out[name] = b
	}
	l, err := PublicLive(live, fixtureScope)
	add("live", l, err)
	cl, err := PublicCaseLive(caseLive, fixtureScope)
	add("case live", cl, err)
	cv, err := PublicCase(view, fixtureScope)
	add("case view", cv, err)
	return out
}

// Every string of the operator views holds a marker of its own, unless the
// table names it public: the strict projections, operator names, delivery
// destinations, error texts, model text, model IDs and Sprite names among
// them. No marker reaches a public frame.
func TestPrivateFieldsNeverReachPublicFrames(t *testing.T) {
	fx := newFixture(t, "zq", 1)
	frames := fx.publicFrames()

	held := map[string]bool{}
	for _, key := range fx.markers {
		held[key] = true
	}
	for _, key := range []string{"detector.EvidenceView.Strict", "detector.liveField.Value", "detector.OperatorAction.By",
		"detector.OperatorAction.Reason", "detector.DeliveryView.Destination", "detector.DeliveryView.LastError",
		"detector.DeliveryView.Provider", "detector.JobView.LastError", "detector.ContainmentView.ErrorCode", "report.Report.Summary",
		"report.Hypothesis.Text", "detector.InvestigationHypothesis.Text", "detector.Investigation.Model", "detector.Investigation.Sprite",
		"detector.InvestigationPage.Sprite", "detector.ContainmentView.ApprovedBy", "detector.CaseLive.Rationale",
		"detector.caseEvent.Text", "detector.LiveStep.Short", "investigator.Usage.Model", "detector.InvestigationSessions.Sprite",
		"detector.InvestigationSessions.By", "detector.InvestigationSessions.Chosen", "detector.SessionMark.Label",
		"detector.SignInTree.Title", "detector.FollowUpStep.Heading", "detector.SignInReview.Source",
		"detector.SignInOperationView.OperationRef"} {
		if !held[key] {
			t.Errorf("the fixture holds no marker in %s", key)
		}
	}
	for name, b := range frames {
		for m, key := range fx.markers {
			if bytes.Contains(b, []byte(m)) {
				t.Errorf("the public %s holds the marker of %s", name, key)
			}
		}
		if bytes.Contains(b, []byte(fx.tag)) {
			t.Errorf("the public %s holds a part of a marker: %s", name, b)
		}
	}
	// The fixture went through the converters, not around them.
	for _, want := range []string{`"case_id":"NW-42"`, `"evidence_id":"E5"`, "Acme Analytics", "Booking API"} {
		if !bytes.Contains(frames["live"], []byte(want)) {
			t.Errorf("the public live frame does not hold %s", want)
		}
	}
	if !bytes.Contains(frames["case view"], []byte(`"evidence_id":"E12"`)) || !bytes.Contains(frames["case live"], []byte(`"evidence_id":"E9"`)) {
		t.Error("the public case frames lack their evidence rows")
	}
}

// Two fixtures that differ in every private value, strings, numbers,
// times and flags, give the same public frames, byte for byte. So no
// private field shapes a public frame, not even through a hash, a length
// or a count. A field that a view gains is unclassified until the table
// names it; once it is private, this test covers it too.
func TestPrivateFieldsCannotChangePublicFrames(t *testing.T) {
	a := newFixture(t, "zq", 1).publicFrames()
	// Longer markers make every private string differ in length too.
	b := newFixture(t, "zyx", 2).publicFrames()
	for name := range a {
		if !bytes.Equal(a[name], b[name]) {
			t.Errorf("the public %s changes with private fields:\n%s\n%s", name, a[name], b[name])
		}
	}
}

// The ATT&CK techniques of a public case come from the detector's table of the
// checked signal. A technique in the view, even one of a plausible form,
// never reaches the public case. A signal whose case the replay cannot
// tell stops the conversion.
func TestTechniquesComeFromTheSignal(t *testing.T) {
	var v detector.CaseView
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	v.Techniques = []detect.Technique{{ID: "T1078", Name: "Valid Accounts"}}
	for _, signal := range []string{"baseline_volume_surge", "baseline_sign_in_failures"} {
		v.Signal = signal
		c, err := PublicCase(v, fixtureScope)
		if err != nil {
			t.Fatal(err)
		}
		var want []Technique
		for _, tc := range detect.Signal(signal).Techniques() {
			want = append(want, Technique{ID: tc.ID, Name: tc.Name})
		}
		if len(c.Techniques) != len(want) || (len(want) > 0 && !reflect.DeepEqual(c.Techniques, want)) {
			t.Errorf("%s: techniques = %+v, want %+v", signal, c.Techniques, want)
		}
	}
	for _, signal := range []string{"baseline_new_operation", "integration_read_surge"} {
		v.Signal = signal
		var fe *FieldError
		if _, err := PublicCase(v, fixtureScope); !errors.As(err, &fe) || fe.Field != "signal" {
			t.Errorf("%s: error = %v, want a problem with signal", signal, err)
		}
	}
}

// A value that a converter cannot prove safe stops the conversion. The
// error names the field and never the value.
func TestConvertersRefuseUnknownValues(t *testing.T) {
	base := func() detector.LiveView {
		var v detector.LiveView
		newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
		return v
	}
	secret := "zqsecretzq"
	for _, tt := range []struct {
		name   string
		change func(*detector.LiveView)
		field  string
	}{
		{"unknown case state", func(v *detector.LiveView) { v.Case.State = secret }, "case.state"},
		{"case ID of another form", func(v *detector.LiveView) { v.Case.CaseID = "NW-42/../" + secret }, "case.case_id"},
		{"evidence ID of another form", func(v *detector.LiveView) { v.Case.Investigator.Queries[0].EvidenceID = secret },
			"case.investigator.queries[0].evidence_id"},
		{"unknown tool", func(v *detector.LiveView) { v.Case.Investigation.Batches[0].Calls[0].Tool = secret },
			"case.investigation.batches[0].calls[0].tool"},
		{"label outside the fixed set", func(v *detector.LiveView) { v.Case.Steps[0].Label = "Acknowledged by " + secret },
			"case.steps[0].label"},
		{"time outside the replay", func(v *detector.LiveView) { v.Case.OpenedAt = fixtureTime.AddDate(1, 0, 0) }, "case.opened_at"},
		{"negative count", func(v *detector.LiveView) { v.Window.Requests = -1 }, "window.requests"},
		{"offset outside the window", func(v *detector.LiveView) { v.Case.Investigation.Pattern.CurrentRegular[0] = 99 },
			"case.investigation.pattern.current_regular[0]"},
		{"handoff title outside the fixed set", func(v *detector.LiveView) { v.Case.Investigation.Handoff.Title = secret },
			"case.investigation.handoff.title"},
	} {
		v := base()
		tt.change(&v)
		_, err := PublicLive(v, fixtureScope)
		var fe *FieldError
		if !errors.As(err, &fe) || fe.Field != tt.field {
			t.Errorf("%s: error = %v, want a problem with %s", tt.name, err, tt.field)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the error repeats the value: %v", tt.name, err)
		}
	}
	if _, err := PublicLive(base(), Scope{Names: Names{App: "Booking API", Vendor: "<b>x</b>"}, From: fixtureScope.From,
		To: fixtureScope.To}); err == nil {
		t.Error("a vendor name with markup passed")
	}
}

// A frame of an older capture labels the approve button of a session
// "Invalidate this session". It still converts, and the public card
// labels the button by the action's kind, so the replay says "End".
func TestOlderSessionButtonSaysEnd(t *testing.T) {
	var v detector.CaseLive
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	v.Containment.Action, v.Containment.ApproveText = "invalidate_session", "Invalidate this session"
	cl, err := PublicCaseLive(v, fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	if c := cl.Containment; c == nil || c.ApproveText != "End this session" || c.ActionText != "End one session" {
		t.Errorf("containment = %+v, want the button and the action in the words of ending a session", cl.Containment)
	}
	v.Containment.ApproveText = "Delete this session"
	var fe *FieldError
	if _, err := PublicCaseLive(v, fixtureScope); !errors.As(err, &fe) || fe.Field != "containment.approve_text" {
		t.Errorf("an approve label outside the fixed set: error = %v", err)
	}
}

// A frame of an older capture names the detector Watchman in the labels
// that it may copy, such as "Watchman holds the page". It still converts,
// and the public frame says "The detector". A label outside the fixed set
// still fails, with the old name or the new one.
func TestOlderLabelsNameTheDetector(t *testing.T) {
	var v detector.CaseLive
	newFixture(t, "zq", 1).fill(reflect.ValueOf(&v).Elem(), "")
	v.Investigation.Hold.Label = "Watchman holds the page"
	v.Investigation.Handoff.Checked = "Watchman independently verified the findings."
	cl, err := PublicCaseLive(v, fixtureScope)
	if err != nil {
		t.Fatal(err)
	}
	inv := cl.Investigation
	if inv.Hold.Label != "The detector holds the page" || inv.Handoff.Checked != "The detector independently verified the findings." {
		t.Errorf("hold label %q and check %q, want both in the words of the detector", inv.Hold.Label, inv.Handoff.Checked)
	}
	for _, label := range []string{"Watchman sleeps", "The detector sleeps"} {
		v.Investigation.Hold.Label = label
		var fe *FieldError
		if _, err := PublicCaseLive(v, fixtureScope); !errors.As(err, &fe) || fe.Field != "investigation.hold.label" {
			t.Errorf("the hold label %q: error = %v", label, err)
		}
	}
}
