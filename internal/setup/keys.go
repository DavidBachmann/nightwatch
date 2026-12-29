package setup

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

func (s secretSet) wipe() {
	for _, b := range s.blocks {
		clear(b)
	}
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
