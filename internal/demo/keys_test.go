package demo

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/receipt"
)

type keysOutput struct {
	// apps maps each Fly app to its NAME=VALUE pairs.
	apps map[string]map[string]string
	// config holds the "key = value" comment lines.
	config map[string]string
}

// parseKeys reads the output the way fly secrets import does: comment and
// blank lines are skipped, every other line is NAME=VALUE.
func parseKeys(t *testing.T, out string) keysOutput {
	t.Helper()
	k := keysOutput{apps: map[string]map[string]string{}, config: map[string]string{}}
	app := ""
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "# fly secrets import -a "):
			app = strings.TrimPrefix(line, "# fly secrets import -a ")
			k.apps[app] = map[string]string{}
		case strings.HasPrefix(line, "#"):
			if _, after, ok := strings.Cut(line, ": "); ok {
				if key, value, ok := strings.Cut(after, " = "); ok {
					k.config[key] = value
				}
			}
		case line == "":
		default:
			name, value, ok := strings.Cut(line, "=")
			if !ok || app == "" || name == "" || value == "" {
				t.Fatalf("line %q is not NAME=VALUE inside an app block", line)
			}
			if _, dup := k.apps[app][name]; dup {
				t.Fatalf("%s sets %s twice", app, name)
			}
			k.apps[app][name] = value
		}
	}
	return k
}

func generate(t *testing.T) keysOutput {
	t.Helper()
	var buf bytes.Buffer
	if err := GenerateKeys(&buf, ""); err != nil {
		t.Fatal(err)
	}
	return parseKeys(t, buf.String())
}

func TestGenerateKeys(t *testing.T) {
	k := generate(t)
	wantApps := []string{"nightwatch-detector", "nightwatch-evidence", "nightwatch-demo", "nightwatch-demo-sync", "nightwatch-demo-crawl"}
	for _, app := range wantApps {
		if len(k.apps[app]) == 0 {
			t.Errorf("no secrets for %s", app)
		}
	}

	// One name is one secret: the same in every block, and different from
	// every other name's value.
	byName := map[string]string{}
	owners := map[string][]string{}
	for app, vars := range k.apps {
		for name, value := range vars {
			if prev, ok := byName[name]; ok && prev != value {
				t.Errorf("%s differs between apps", name)
			}
			byName[name] = value
			owners[name] = append(owners[name], app)
		}
	}
	seen := map[string]string{}
	for name, value := range byName {
		if other, ok := seen[value]; ok {
			t.Errorf("%s and %s share a value", name, other)
		}
		seen[value] = name
	}

	for name, app := range map[string]string{
		envSchedulerPrivateKey: "nightwatch-demo-sync",
		envWakeSigningKey:      "nightwatch-detector",
		envOperatorToken:       "nightwatch-detector",
	} {
		if !slices.Equal(owners[name], []string{app}) {
			t.Errorf("%s goes to %v, want only %s", name, owners[name], app)
		}
	}
	// The booking app's credential goes to the app that accepts it and to
	// the sync job that books with it.
	slices.Sort(owners[envDemoBookingToken])
	if want := []string{"nightwatch-demo", "nightwatch-demo-sync"}; !slices.Equal(owners[envDemoBookingToken], want) {
		t.Errorf("%s goes to %v, want %v", envDemoBookingToken, owners[envDemoBookingToken], want)
	}

	schedulerKey, err := receipt.ParsePrivateKey(byName[envSchedulerPrivateKey])
	if err != nil {
		t.Fatal(err)
	}
	schedulerPub, err := receipt.ParsePublicKey(byName[envSchedulerPublicKey])
	if err != nil {
		t.Fatal(err)
	}
	r := receipt.Receipt{JobID: "j", JobKind: receipt.KindBackfill, ApprovedBy: "a", CredentialRef: "c", DatasetScope: "s",
		WindowStart: appNow, WindowEnd: appNow.Add(time.Minute), CoverageThrough: appNow, SignedAt: appNow}
	env, err := receipt.SignEnvelope(schedulerKey, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receipt.VerifyEnvelope(schedulerPub, env); err != nil {
		t.Errorf("the scheduler key pair does not match: %v", err)
	}

	wakeSeed, err := base64.StdEncoding.DecodeString(byName[envWakeSigningKey])
	if err != nil || len(wakeSeed) != ed25519.SeedSize {
		t.Fatalf("wake signing key is not a base64 seed: %v", err)
	}
	wakePub := base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(wakeSeed).Public().(ed25519.PublicKey))
	if k.config["wake_signing.public_key"] != wakePub {
		t.Errorf("wake public key %q does not match the private key", k.config["wake_signing.public_key"])
	}
	if !strings.HasPrefix(k.config["wake_signing.key_id"], "detector-") {
		t.Errorf("wake key ID = %q", k.config["wake_signing.key_id"])
	}

	grant, err := base64.StdEncoding.DecodeString(byName[envGrantKey])
	if err != nil || len(grant) != 32 {
		t.Errorf("grant key is not base64 of 32 bytes: %v", err)
	}
	for _, name := range []string{envAccessAuditToken, envEvidenceDemoAppToken, envEvidenceSchedulerToken, envEvidenceDetectorToken, envDemoIntegrationToken,
		envDemoBookingToken, envOperatorToken} {
		if b, err := base64.RawURLEncoding.DecodeString(byName[name]); err != nil || len(b) != 32 {
			t.Errorf("%s is not a 256-bit token: %v", name, err)
		}
	}
}

func TestGenerateKeysIsFreshEachTime(t *testing.T) {
	a, b := generate(t), generate(t)
	for name, value := range a.apps["nightwatch-evidence"] {
		if b.apps["nightwatch-evidence"][name] == value {
			t.Errorf("%s repeats between runs", name)
		}
	}
}

func TestGenerateKeysForOneApp(t *testing.T) {
	var buf bytes.Buffer
	if err := GenerateKeys(&buf, "nightwatch-demo"); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "Never import the whole output into one app") {
		t.Error("the output has no warning against importing it into one app")
	}
	k := parseKeys(t, out)
	if len(k.apps) != 1 || len(k.apps["nightwatch-demo"]) != 4 {
		t.Errorf("blocks = %v, want only nightwatch-demo with 4 secrets", k.apps)
	}
	if len(k.config) != 0 {
		t.Errorf("config values %v printed for an app that does not use them", k.config)
	}
	if err := GenerateKeys(&buf, "nightwatch-nope"); err == nil || !strings.Contains(err.Error(), "nightwatch-demo-crawl") {
		t.Errorf("unknown app error = %v, want the list of apps", err)
	}
}
