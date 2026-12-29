package setup

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/demo"
)

// The secrets that setup handles outside the generated set. Only the demo
// app and the demo sync job share the booking token, so setup can add it to
// both without a change to any other secret.
const (
	envOperatorToken = "NIGHTWATCH_OPERATOR_TOKEN"
	envSpritesToken  = "NIGHTWATCH_SPRITES_TOKEN"
	envBookingToken  = "NIGHTWATCH_DEMO_BOOKING_TOKEN"
)

// secretSet is one fresh set of secrets, held only in memory. Each block
// is the input of fly secrets import for one app.
type secretSet struct {
	blocks map[string][]byte
	names  map[string][]string
	// The public half of the wake signing key, for the Sprite configs.
	wake wakeKey
}

type wakeKey struct {
	ID        string
	PublicKey string
}

// newSecretSet calls the key generator of nightwatch keys generate and
// renames each block from nightwatch-<role> to <prefix>-<role>.
func newSecretSet(prefix string) (secretSet, error) {
	var buf bytes.Buffer
	defer func() { clear(buf.Bytes()) }()
	if err := demo.GenerateKeys(&buf, ""); err != nil {
		return secretSet{}, fmt.Errorf("generate secrets: %w", err)
	}
	set := secretSet{blocks: map[string][]byte{}, names: map[string][]string{}}
	const (
		blockStart = "# fly secrets import -a nightwatch-"
		keyIDLine  = "wake_signing.key_id = "
		publicLine = "wake_signing.public_key = "
	)
	app := ""
	sc := bufio.NewScanner(bytes.NewReader(buf.Bytes()))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, blockStart):
			app = prefix + "-" + strings.TrimPrefix(line, blockStart)
		case strings.HasPrefix(line, "#") && strings.Contains(line, keyIDLine):
			set.wake.ID = strings.TrimSpace(line[strings.Index(line, keyIDLine)+len(keyIDLine):])
		case strings.HasPrefix(line, "#") && strings.Contains(line, publicLine):
			set.wake.PublicKey = strings.TrimSpace(line[strings.Index(line, publicLine)+len(publicLine):])
		case strings.HasPrefix(line, "#"), strings.TrimSpace(line) == "":
		case app != "":
			name, _, ok := strings.Cut(line, "=")
			if !ok {
				return secretSet{}, errors.New("generate secrets: a line has no NAME=VALUE form")
			}
			set.blocks[app] = append(append(set.blocks[app], line...), '\n')
			set.names[app] = append(set.names[app], name)
		}
	}
	if set.wake.ID == "" || set.wake.PublicKey == "" {
		return secretSet{}, errors.New("generate secrets: the generator printed no wake signing key ID or public key")
	}
	return set, nil
}

// value returns the value of one secret of an app.
func (s secretSet) value(app, name string) string {
	for line := range strings.Lines(string(s.blocks[app])) {
		if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), name+"="); ok {
			return v
		}
	}
	return ""
}

// withValue returns the app's block with one secret's value replaced.
func (s secretSet) withValue(app, name, value string) []byte {
	var out []byte
	for line := range strings.Lines(string(s.blocks[app])) {
		if strings.HasPrefix(line, name+"=") {
			line = name + "=" + value + "\n"
		}
		out = append(out, line...)
	}
	return out
}

// add gives the apps one more secret with one value.
func (s secretSet) add(name, value string, apps ...string) {
	for _, app := range apps {
		s.blocks[app] = fmt.Appendf(s.blocks[app], "%s=%s\n", name, value)
		s.names[app] = append(s.names[app], name)
	}
}

func (s secretSet) wipe() {
	for _, b := range s.blocks {
		clear(b)
	}
}

// demoPassword is the password variable of a demo account and the apps
// that read it.
type demoPassword struct {
	name string
	apps []string
}

// envNamePattern is a variable name that fly secrets import takes.
var envNamePattern = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// demoPasswords returns the password variables of the demo accounts, in
// the order of the demo app's accounts. The demo app reads each of them.
// The sync job reads the password of each of its sign-in accounts, but
// gets it only when the demo app has the same username with the same
// variable, so the client never signs in with a password that the app
// refuses. A variable may not name a secret that setup generates for
// another use.
func demoPasswords(repo string, v renderValues, generated secretSet) ([]demoPassword, error) {
	type account struct {
		Username    string `json:"username"`
		PasswordEnv string `json:"password_env"`
	}
	var app struct {
		Accounts []account `json:"accounts"`
	}
	var sync struct {
		Familiar []account `json:"sign_in_accounts"`
		Rare     []account `json:"rare_sign_in_accounts"`
	}
	for _, c := range []struct {
		role string
		dst  any
	}{{"demo-app", &app}, {"demo-sync", &sync}} {
		doc, path, err := renderDoc(repo, c.role, exampleOf(c.role), v)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, c.dst); err != nil {
			return nil, fmt.Errorf("read the demo accounts of %s: %w", path, err)
		}
	}
	demoApp, syncApp := v.names.app("demo"), v.names.app("demo-sync")
	signIns := slices.Concat(sync.Familiar, sync.Rare)
	var out []demoPassword
	for i, a := range app.Accounts {
		name := a.PasswordEnv
		switch {
		case name == "" || slices.ContainsFunc(out, func(p demoPassword) bool { return p.name == name }):
			continue
		case !envNamePattern.MatchString(name):
			return nil, fmt.Errorf("the demo app's accounts[%d].password_env must be upper-case letters, digits and '_'", i)
		case slices.Contains(generated.names[demoApp], name) || slices.Contains(generated.names[syncApp], name):
			return nil, fmt.Errorf("the demo app's accounts[%d].password_env names %s, which setup generates for another use", i, name)
		}
		p := demoPassword{name: name, apps: []string{demoApp}}
		if slices.ContainsFunc(signIns, func(s account) bool {
			return s.PasswordEnv == name && slices.Contains(app.Accounts, s)
		}) {
			p.apps = append(p.apps, syncApp)
		}
		out = append(out, p)
	}
	return out, nil
}

func wakeKeyPath(repo string) string { return filepath.Join(generatedDir(repo), "wake-key.env") }

// readWakeKey reads the public wake key that the last key generation left.
// It returns ok false when the file is missing or incomplete.
func readWakeKey(repo string) (wakeKey, bool, error) {
	b, err := readOptional(wakeKeyPath(repo))
	if err != nil || b == nil {
		return wakeKey{}, false, err
	}
	var k wakeKey
	for line := range strings.Lines(string(b)) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "WAKE_KEY_ID="); ok {
			k.ID = v
		}
		if v, ok := strings.CutPrefix(line, "WAKE_PUBLIC_KEY="); ok {
			k.PublicKey = v
		}
	}
	return k, k.ID != "" && k.PublicKey != "", nil
}

func writeWakeKey(repo string, k wakeKey) error {
	return writePublic(wakeKeyPath(repo), fmt.Appendf(nil, "WAKE_KEY_ID=%s\nWAKE_PUBLIC_KEY=%s\n", k.ID, k.PublicKey))
}

// OperatorTokenPath is where setup keeps the operator token:
// ${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/<prefix>.operator-token.
func OperatorTokenPath(getenv func(string) string, prefix string) (string, error) {
	base := getenv("XDG_CONFIG_HOME")
	if base == "" {
		home := getenv("HOME")
		if home == "" {
			return "", errors.New("neither XDG_CONFIG_HOME nor HOME is set, so setup has no place for the operator token")
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "nightwatch", prefix+".operator-token"), nil
}

// readOperatorToken returns "" when the file does not exist. It narrows a
// file that others may read to mode 0600.
func readOperatorToken(path string) (string, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return "", err
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(b))
	clear(b)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", fmt.Errorf("%s does not hold one token; delete it and run setup again", path)
	}
	return token, nil
}
