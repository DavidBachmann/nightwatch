package detector

import (
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

// countFaceCases are tile values and their faces. A word in the face of a
// number looked like a broken number.
var countFaceCases = map[string]string{
	"complete": "word", "partial": "word", "unknown": "word", "None": "word",
	"847": "data", "2,844": "data", "3 of 4": "data", "-": "data", "": "data",
}

func TestCountFaceKeepsWordsOutOfTheNumberFace(t *testing.T) {
	for v, want := range countFaceCases {
		if got := countFace(v); got != want {
			t.Errorf("countFace(%q) = %q, want %q", v, got, want)
		}
	}
}

// The case page redraws its tiles in the browser, so case.js must give
// each value the face that the server gave it.
func TestCaseScriptGivesTheSameCountFace(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	fn := regexp.MustCompile(`(?s)function countFace\(v\) \{.*?\n  \}`).Find(caseScript)
	if fn == nil {
		t.Fatal("case.js has no countFace function")
	}
	values := make([]string, 0, len(countFaceCases))
	for v := range countFaceCases {
		values = append(values, v)
	}
	in, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	src := string(fn) + "\nconst out = {};\nfor (const v of " + string(in) + ") out[v] = countFace(v);\nprocess.stdout.write(JSON.stringify(out));\n"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, node, "-")
	cmd.Stdin = strings.NewReader(src)
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got map[string]string
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("node output %q: %v", b, err)
	}
	for v, want := range countFaceCases {
		if got[v] != want {
			t.Errorf("case.js countFace(%q) = %q, want %q", v, got[v], want)
		}
	}
}
