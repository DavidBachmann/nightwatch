package offline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Dir reads a regular file inside its directory. It refuses a symlink on
// the way, a directory, a name that leaves the directory, a file over the
// limit of the read and a read past the total bound.
func TestDirReadsOnlyBoundedRegularFiles(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.json")
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "frames", "a.json"), "0123456789")
	write(filepath.Join(dir, "frames", "b.json"), "0123456789")
	write(outside, "zq private zq")
	if err := os.Symlink(outside, filepath.Join(dir, "frames", "link.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}

	d, err := Open(dir, 15)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if b, err := d.Read("frames/a.json", 10); err != nil || string(b) != "0123456789" {
		t.Fatalf("read = %q, %v", b, err)
	}
	for _, tt := range []struct {
		name  string
		limit int64
		want  string
	}{
		{"frames/link.json", 100, "is a symlink"},
		{"linked/secret.json", 100, "is a symlink"},
		{"frames", 100, "is not a regular file"},
		{"../" + filepath.Base(filepath.Dir(outside)) + "/secret.json", 100, ""},
		{"frames/none.json", 100, "does not exist"},
		// Five bytes are left of the total bound.
		{"frames/b.json", 100, "more than the 5 that this read allows"},
	} {
		b, err := d.Read(tt.name, tt.limit)
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("read %s = %q, %v, want an error with %q", tt.name, b, err, tt.want)
		}
		if err != nil && strings.Contains(err.Error(), "zq") {
			t.Errorf("read %s: the error repeats the file's data: %v", tt.name, err)
		}
	}
	if _, err := ReadPath(filepath.Join(dir, "frames", "a.json"), 9); err == nil || !strings.Contains(err.Error(), "more than the 9") {
		t.Errorf("ReadPath over the limit = %v", err)
	}
	if _, err := ReadPath(filepath.Join(dir, "frames", "link.json"), 100); err == nil {
		t.Error("ReadPath followed a symlink")
	}
}

// Decode reads one JSON value strictly. It refuses an unknown field, a key
// that repeats, also in another case or deeper down, and any data after
// the value. Its errors never quote the data.
func TestDecodeIsStrict(t *testing.T) {
	type inner struct {
		Name string `json:"name"`
	}
	type value struct {
		State string  `json:"state"`
		Items []inner `json:"items"`
	}
	var v value
	if err := Decode([]byte(" {\"state\": \"ok\", \"items\": [{\"name\": \"a\"}, {\"name\": \"b\"}]} \n"), &v); err != nil ||
		v.State != "ok" || len(v.Items) != 2 {
		t.Fatalf("decode = %+v, %v", v, err)
	}
	for _, in := range []string{
		`{"state": "zq1zq", "state": "zq2zq"}`,
		`{"state": "zq1zq", "STATE": "zq2zq"}`,
		`{"items": [{"name": "zq1zq", "name": "zq2zq"}]}`,
		`{"state": "zq"}}`,
		`{"state": "zq"} {"state": "zq"}`,
		`{"state": "zq", "zqfieldzq": 1}`,
		`{"state": 7}`,
		`{"state": "zq"`,
		``,
	} {
		var v value
		err := Decode([]byte(in), &v)
		if err == nil {
			t.Errorf("decode %s passed", in)
			continue
		}
		if strings.Contains(err.Error(), "zq") || strings.Contains(err.Error(), "STATE") {
			t.Errorf("decode %s: the error quotes the data: %v", in, err)
		}
	}
	// A key may repeat in other objects.
	if err := Decode([]byte(`{"items": [{"name": "a"}, {"name": "b"}], "state": "x"}`), &v); err != nil {
		t.Errorf("keys of sibling objects = %v", err)
	}
}
