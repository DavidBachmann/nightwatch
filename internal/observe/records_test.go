package observe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

// scanned is one record that a RecordScanner returned.
type scanned struct{ data, reason string }

func scanAll(t *testing.T, input string, maxBytes int) []scanned {
	t.Helper()
	sc := NewRecordScanner(strings.NewReader(input), maxBytes)
	var out []scanned
	for sc.Scan() {
		out = append(out, scanned{string(sc.Bytes()), sc.Reason()})
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// indented writes each value as fly logs --json does: four spaces of
// indentation, one value after the other.
func indented(values ...any) string {
	var b strings.Builder
	for _, v := range values {
		data, err := json.MarshalIndent(v, "", "    ")
		if err != nil {
			panic(err)
		}
		b.Write(data)
		b.WriteByte('\n')
	}
	return b.String()
}

func compact(t *testing.T, record string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(record), &v); err != nil {
		t.Fatalf("record is not JSON: %v\n%s", err, record)
	}
	return string(mustJSON(v))
}

func TestRecordScannerStream(t *testing.T) {
	tricky := row{
		"message": `{"msg":"done","note":"} { \" \\ }"}`,
		"nested":  row{"a": row{"b": "}}}"}, "list": []any{"{", "}"}},
	}
	plain := row{"message": "listening on :8080", "level": "info"}
	stream := indented(tricky, plain, tricky)
	if !strings.HasPrefix(stream, "{\n    \"") {
		t.Fatalf("the stream is not indented:\n%s", stream)
	}
	for name, input := range map[string]string{
		"LF":        stream,
		"CRLF":      strings.ReplaceAll(stream, "\n", "\r\n"),
		"BOM":       "\xef\xbb\xbf" + stream,
		"blank gap": "\n\n" + strings.ReplaceAll(stream, "}\n{", "}\n\n   \n{"),
		"no EOL":    strings.TrimSuffix(stream, "\n"),
	} {
		t.Run(name, func(t *testing.T) {
			got := scanAll(t, input, 0)
			if len(got) != 3 {
				t.Fatalf("%d records, want 3: %q", len(got), got)
			}
			for i, want := range []row{tricky, plain, tricky} {
				if got[i].reason != "" || compact(t, got[i].data) != string(mustJSON(want)) {
					t.Errorf("record %d = %q", i+1, got[i])
				}
			}
		})
	}
}

func TestRecordScannerBrokenObjects(t *testing.T) {
	ok := func(i int) string { return indented(row{"message": "ok", "n": i}) }
	truncated := strings.Join(strings.SplitAfter(ok(2), "\n")[:2], "")
	unterminated := "{\n    \"message\": \"no end\n    \"n\": 3\n}\n"
	tests := []struct {
		name  string
		input string
		max   int
		want  []string
	}{
		{"truncated object", ok(1) + truncated + ok(3), 0, []string{"", ReasonInvalidJSON, ""}},
		{"string across lines", ok(1) + unterminated + ok(4), 0, []string{"", ReasonInvalidJSON, ""}},
		{"text between objects", ok(1) + "Error: connection reset\nretrying\n" + ok(2), 0, []string{"", ReasonInvalidJSON, ""}},
		{"stray brace line", ok(1) + "} {\n" + ok(2), 0, []string{"", ReasonInvalidJSON, ""}},
		{"truncated at the end", ok(1) + truncated, 0, []string{"", ReasonInvalidJSON}},
		{"oversize object", ok(1) + indented(row{"message": strings.Repeat("x", 200)}) + ok(3), 100,
			[]string{"", ReasonLineTooLong, ""}},
		{"oversize line", ok(1) + "{\n    \"pad\": \"" + strings.Repeat("{", 300) + "\"\n}\n" + ok(3), 100,
			[]string{"", ReasonLineTooLong, ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scanAll(t, tt.input, tt.max)
			var reasons []string
			for _, r := range got {
				reasons = append(reasons, r.reason)
				if (r.reason == "") == (r.data == "") {
					t.Errorf("record %q: data and reason disagree", r)
				}
			}
			if !reflect.DeepEqual(reasons, tt.want) {
				t.Fatalf("reasons %q, want %q", reasons, tt.want)
			}
			if last := got[len(got)-1]; tt.want[len(tt.want)-1] == "" && !strings.Contains(last.data, `"n": `) {
				t.Errorf("the record after the broken one was not read whole: %q", last.data)
			}
		})
	}
}

// An empty file holds no record. Blank lines are blank JSON lines, as
// before, and Read ignores them.
func TestRecordScannerEmpty(t *testing.T) {
	if got := scanAll(t, "", 0); len(got) != 0 {
		t.Errorf("an empty input gave records %q", got)
	}
	imp := readString(t, "", testMapping())
	if !reflect.DeepEqual(imp.Stats, Stats{RejectedBy: map[string]int{}}) || len(imp.Observations) != 0 || imp.Format != "" {
		t.Errorf("empty file: stats %+v, format %q", imp.Stats, imp.Format)
	}
	for _, input := range []string{"\n", " \r\n\t\n", "\xef\xbb\xbf"} {
		for _, r := range scanAll(t, input, 0) {
			if r != (scanned{}) {
				t.Errorf("%q gave the record %q", input, r)
			}
		}
	}
}

// JSON lines keep their framing: a blank line is an empty record, and a line
// of one object never becomes a stream.
func TestRecordScannerJSONLines(t *testing.T) {
	got := scanAll(t, "\r\n"+done()+"\n\n{\"a\":1}\n", 0)
	want := []scanned{{}, {done(), ""}, {}, {`{"a":1}`, ""}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
}

// A read error ends the scan. An object that it cuts off is broken.
func TestRecordScannerReadError(t *testing.T) {
	var values []any
	for i := range 10 {
		values = append(values, row{"n": i})
	}
	// The objects fill more than the scanner's buffer, so the error comes
	// after the framing is chosen.
	input := io.MultiReader(strings.NewReader(indented(values...)+"{\n"), errReader{})
	sc := NewRecordScanner(input, 100)
	var reasons []string
	for sc.Scan() {
		reasons = append(reasons, sc.Reason())
	}
	want := append(make([]string, 10), ReasonInvalidJSON)
	if !errors.Is(sc.Err(), errBroken) || !reflect.DeepEqual(reasons, want) {
		t.Errorf("reasons %q, err %v; want 10 objects, one broken and the read error", reasons, sc.Err())
	}
}

// In a stream, each object is one line of the import: its index is its
// position, so problems name it and two identical objects stay two
// completions when request IDs are not confirmed unique.
func TestReadStream(t *testing.T) {
	m := testMapping()
	var completion row
	if err := json.Unmarshal([]byte(done("id", `"r1"`)), &completion); err != nil {
		t.Fatal(err)
	}
	input := indented(completion, completion) + "{\n    \"event\": \"done\",\n" + indented(completion, row{"event": "start"})
	imp := readString(t, input, m)
	want := Stats{Lines: 5, Completions: 3, Accepted: 3, Ignored: 1, Rejected: 1, Success: 3,
		PossibleOverlaps: 2, RejectedBy: map[string]int{ReasonInvalidJSON: 1}}
	if !reflect.DeepEqual(imp.Stats, want) {
		t.Fatalf("stats\n got %+v\nwant %+v", imp.Stats, want)
	}
	if !reflect.DeepEqual(imp.Problems, []Problem{{Line: 3, Code: ReasonInvalidJSON}}) {
		t.Errorf("problems %v, want object 3", imp.Problems)
	}
	scopes := map[string]bool{}
	for _, o := range imp.Observations {
		scopes[o.IDScope] = true
	}
	sum := sha256.Sum256([]byte(input))
	for _, i := range []string{"1", "2", "4"} {
		if !scopes[hex.EncodeToString(sum[:])+":"+i] {
			t.Errorf("no observation has the position of object %s: %v", i, scopes)
		}
	}
	if imp.ImportID != hex.EncodeToString(sum[:]) || imp.Format != "" {
		t.Errorf("import ID %s, format %q; want the hash of the raw bytes and no format", imp.ImportID, imp.Format)
	}
}
