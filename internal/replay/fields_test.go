package replay

import (
	"bufio"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/detector"
)

// roots are the operator view types that the converters read, and the
// part of a strict projection that they read.
var roots = []reflect.Type{reflect.TypeFor[detector.LiveView](), reflect.TypeFor[detector.CaseLive](), reflect.TypeFor[detector.CaseView](),
	reflect.TypeFor[startedStrict]()}

var (
	timeType = reflect.TypeFor[time.Time]()
	rawType  = reflect.TypeFor[json.RawMessage]()
)

// fieldKey names a field by its package, its struct type and its name,
// such as detector.LiveCase.State. A struct type has the same fields
// wherever it appears, so the table classifies each field once.
func fieldKey(t reflect.Type, f reflect.StructField) string {
	pkg := strings.TrimPrefix(t.PkgPath(), "github.com/DavidBachmann/nightwatch/internal/")
	return pkg + "." + t.Name() + "." + f.Name
}

// walkFields calls visit for every exported field that a root reaches,
// through pointers, slices and arrays. It skips unexported fields: no
// other package can read them, and no JSON holds them. It fails on a map,
// an interface or another kind that the replay cannot classify by field.
func walkFields(t *testing.T, visit func(key string, owner reflect.Type, f reflect.StructField)) {
	t.Helper()
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(tp reflect.Type) {
		switch tp.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			if tp != rawType {
				walk(tp.Elem())
			}
			return
		case reflect.Struct:
			if tp == timeType || seen[tp] {
				return
			}
			seen[tp] = true
			for i := range tp.NumField() {
				f := tp.Field(i)
				if !f.IsExported() {
					continue
				}
				if f.Anonymous {
					t.Errorf("%s embeds a struct; classify its fields one by one", fieldKey(tp, f))
				}
				visit(fieldKey(tp, f), tp, f)
				walk(f.Type)
			}
			return
		case reflect.String, reflect.Bool, reflect.Int, reflect.Int64, reflect.Float64:
			return
		}
		t.Errorf("type %s has kind %s, which the field table cannot classify", tp, tp.Kind())
	}
	for _, r := range roots {
		walk(r)
	}
}

// class is one row of the field table.
type class struct {
	public bool
	// text is the reason of a private field. For a public field it is an
	// example value, which the marker fixture uses, or empty.
	text string
}

// loadTable reads testdata/fields.txt: one field per line, with its
// class and its text, separated by tabs.
func loadTable(t *testing.T) map[string]class {
	t.Helper()
	f, err := os.Open("testdata/fields.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	table := map[string]class{}
	s := bufio.NewScanner(f)
	for n := 1; s.Scan(); n++ {
		line := s.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) < 2 {
			t.Fatalf("fields.txt line %d: want a field, a class and a text, separated by tabs", n)
		}
		key, c := parts[0], class{public: parts[1] == "public"}
		if len(parts) == 3 {
			c.text = parts[2]
		}
		switch {
		case parts[1] != "public" && parts[1] != "private":
			t.Errorf("fields.txt line %d: class %q, want public or private", n, parts[1])
		case !c.public && strings.TrimSpace(c.text) == "":
			t.Errorf("fields.txt line %d: %s is private without a reason", n, key)
		case table[key] != class{}:
			t.Errorf("fields.txt line %d: %s is classified twice", n, key)
		}
		table[key] = c
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return table
}

// Every exported field that the operator views reach has a row in
// testdata/fields.txt, and every row names such a field. A new, renamed or
// removed field fails here until someone classifies it. The table cannot
// publish anything by itself: a converter copies only the fields that it
// names, and the marker tests prove that the private ones never show.
func TestEveryOperatorFieldIsClassified(t *testing.T) {
	table := loadTable(t)
	found := map[string]reflect.StructField{}
	walkFields(t, func(key string, _ reflect.Type, f reflect.StructField) { found[key] = f })

	var missing []string
	for key, f := range found {
		c, ok := table[key]
		if !ok {
			missing = append(missing, key+"\t?\t")
			continue
		}
		if c.public && leafKind(f.Type) == reflect.String && c.text == "" {
			t.Errorf("%s is a public string without an example value", key)
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		t.Errorf("%d fields have no class in testdata/fields.txt. Classify each as public or private, with a reason:\n%s",
			len(missing), strings.Join(missing, "\n"))
	}
	var gone []string
	for key := range table {
		if _, ok := found[key]; !ok {
			gone = append(gone, key)
		}
	}
	slices.Sort(gone)
	if len(gone) > 0 {
		t.Errorf("testdata/fields.txt classifies fields that the views no longer have:\n%s", strings.Join(gone, "\n"))
	}
}

// leafKind is the kind of the values that a field holds, through pointers
// and lists.
func leafKind(tp reflect.Type) reflect.Kind {
	for tp.Kind() == reflect.Pointer || (tp.Kind() == reflect.Slice && tp != rawType) || tp.Kind() == reflect.Array {
		tp = tp.Elem()
	}
	return tp.Kind()
}

// The public types hold only plain values and other public types: no
// detector type, no map, no interface and no raw JSON. So a field that a
// detector view gains can reach a public frame only through a converter
// that names it.
func TestPublicTypesHoldOnlyPlainValues(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(string, reflect.Type)
	walk = func(path string, tp reflect.Type) {
		switch tp.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			if tp == rawType {
				t.Errorf("%s holds raw JSON", path)
				return
			}
			walk(path, tp.Elem())
		case reflect.Struct:
			if tp == timeType || seen[tp] {
				return
			}
			seen[tp] = true
			if tp.PkgPath() != reflect.TypeFor[Live]().PkgPath() {
				t.Errorf("%s holds %s, a type of another package", path, tp)
				return
			}
			for i := range tp.NumField() {
				f := tp.Field(i)
				if f.Anonymous || !f.IsExported() {
					t.Errorf("%s.%s is embedded or unexported", path, f.Name)
				}
				walk(path+"."+f.Name, f.Type)
			}
		case reflect.String, reflect.Bool, reflect.Int, reflect.Int64:
		default:
			t.Errorf("%s has kind %s", path, tp.Kind())
		}
	}
	for _, v := range []any{Live{}, CaseLive{}, Case{}, Index{}, PublicManifest{}} {
		walk(reflect.TypeOf(v).Name(), reflect.TypeOf(v))
	}
}
