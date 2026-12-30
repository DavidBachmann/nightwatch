package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderFailsOnExampleValues(t *testing.T) {
	repo := testRepo(t)
	// An operator's copy that keeps a placeholder host.
	writeFile(t, filepath.Join(repo, "deploy", "demo-app.json"), []byte(`{"detector": {"url": "x"}, "note": "https://nightwatch.example/x"}`))
	v := renderValues{names: names{prefix: "acme", investigator: "acme-investigator", notifier: "acme-notifier"},
		notifierURL: "https://n.sprites.app", investigatorURL: "https://i.sprites.app",
		wake: wakeKey{ID: "detector-1", PublicKey: "k"}, email: "ops@nightwatch.test", from: DefaultFrom}
	_, err := renderConfigs(repo, v)
	if err == nil || !strings.Contains(err.Error(), "the rendered demo-app.json still holds an example value on line") {
		t.Errorf("err = %v", err)
	}

	// With a prefix, every derived name uses it.
	os.Remove(filepath.Join(repo, "deploy", "demo-app.json"))
	out, err := renderConfigs(repo, v)
	if err != nil {
		t.Fatal(err)
	}
	for role, want := range map[string]string{
		"detector":     `"url": "http://acme-evidence.internal:8080"`,
		"demo-app":     `"url": "http://acme-detector.internal:8080"`,
		"demo-sync":    `"target_url": "http://acme-demo.flycast"`,
		"investigator": `"evidence_base_url": "http://acme-evidence.internal:8080"`,
		"notifier":     `"from": "Nightwatch <onboarding@resend.dev>"`,
	} {
		if !strings.Contains(string(out[role]), want) {
			t.Errorf("%s lacks %s:\n%s", role, want, out[role])
		}
	}

	for _, want := range []string{`"sprite": "acme-investigator"`, `"sprite": "acme-notifier"`} {
		if !strings.Contains(string(out["detector"]), want) {
			t.Errorf("detector lacks %s", want)
		}
	}
	// Setup keeps the surge prompt that the base names.
	if want := `"activity_prompt": "expert.v5"`; !strings.Contains(string(out["investigator"]), want) {
		t.Errorf("investigator lacks %s:\n%s", want, out["investigator"])
	}
	writeFile(t, filepath.Join(repo, "deploy", "investigator.json"), []byte(`{"activity_prompt": "expert.v6", "model": {}}`))
	if out, err := renderConfigs(repo, v); err != nil || !strings.Contains(string(out["investigator"]), `"activity_prompt": "expert.v6"`) {
		t.Errorf("an operator's expert.v6 did not survive rendering: %v\n%s", err, out["investigator"])
	}
	os.Remove(filepath.Join(repo, "deploy", "investigator.json"))

	// A notifier base without a resend section is refused.
	writeFile(t, filepath.Join(repo, "deploy", "notifier.json"), []byte(`{"primary": "slack"}`))
	if _, err := renderConfigs(repo, v); err == nil || !strings.Contains(err.Error(), "has no resend section") {
		t.Errorf("err = %v", err)
	}
}

func TestWorldReadableCheck(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.json"), filepath.Join(dir, "bad.json")
	if err := writePublic(good, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(bad, []byte("{}"), 0o600)
	os.Chmod(bad, 0o600)
	if err := checkWorldReadable([]string{good}); err != nil {
		t.Errorf("good file: %v", err)
	}
	err := checkWorldReadable([]string{good, bad})
	if err == nil || !strings.Contains(err.Error(), "bad.json (mode 0600)") || strings.Contains(err.Error(), "good.json") {
		t.Errorf("err = %v", err)
	}
}

func TestOperatorTokenFile(t *testing.T) {
	env := map[string]string{"HOME": "/home/op"}
	getenv := func(k string) string { return env[k] }
	if p, _ := OperatorTokenPath(getenv, "acme"); p != "/home/op/.config/nightwatch/acme.operator-token" {
		t.Errorf("path without XDG_CONFIG_HOME = %s", p)
	}
	env["XDG_CONFIG_HOME"] = "/xdg"
	if p, _ := OperatorTokenPath(getenv, "acme"); p != "/xdg/nightwatch/acme.operator-token" {
		t.Errorf("path with XDG_CONFIG_HOME = %s", p)
	}
	if _, err := OperatorTokenPath(func(string) string { return "" }, "acme"); err == nil {
		t.Error("no error without HOME")
	}

	dir := filepath.Join(t.TempDir(), "nightwatch")
	os.MkdirAll(dir, 0o755)
	path := filepath.Join(dir, "acme.operator-token")
	if tok, err := readOperatorToken(path); tok != "" || err != nil {
		t.Errorf("missing file = %q, %v", tok, err)
	}
	if err := writePrivate(path, []byte("tok-123\n")); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	di, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Errorf("modes = %v and %v, want 0600 and 0700", fi.Mode().Perm(), di.Mode().Perm())
	}
	os.Chmod(path, 0o644)
	if tok, err := readOperatorToken(path); tok != "tok-123" || err != nil {
		t.Errorf("read = %q, %v", tok, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("a readable token file stays %v, want 0600", fi.Mode().Perm())
	}
	os.WriteFile(path, []byte("two words\n"), 0o600)
	if _, err := readOperatorToken(path); err == nil {
		t.Error("a file with two words was accepted")
	}
}

func TestNewSecretSet(t *testing.T) {
	set, err := newSecretSet("acme")
	if err != nil {
		t.Fatal(err)
	}
	defer set.wipe()
	for _, role := range appRoles(true) {
		if len(set.names["acme-"+role]) == 0 {
			t.Errorf("no secrets for acme-%s", role)
		}
	}
	if len(set.blocks) != 5 || set.wake.ID == "" || set.wake.PublicKey == "" {
		t.Errorf("blocks = %d, wake = %+v", len(set.blocks), set.wake)
	}
	op := set.value("acme-detector", envOperatorToken)
	if op == "" || set.value("acme-evidence", envOperatorToken) != "" {
		t.Error("the operator token must go to the detector only")
	}
	if set.value("acme-detector", "NIGHTWATCH_GRANT_KEY") != set.value("acme-evidence", "NIGHTWATCH_GRANT_KEY") {
		t.Error("a shared secret has two values")
	}
	block := string(set.withValue("acme-detector", envOperatorToken, "kept"))
	if !strings.Contains(block, envOperatorToken+"=kept\n") || strings.Contains(block, op) {
		t.Errorf("withValue did not replace the token")
	}
	for _, b := range set.blocks {
		if strings.Contains(string(b), "#") {
			t.Error("a block holds a comment line")
		}
	}
}
