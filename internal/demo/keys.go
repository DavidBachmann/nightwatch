package demo

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
)

// Environment variables that keys generate fills. The example configs name
// the same variables.
const (
	envAccessAuditToken       = "NIGHTWATCH_ACCESS_AUDIT_TOKEN"
	envEvidenceDemoAppToken   = "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN"
	envEvidenceSchedulerToken = "NIGHTWATCH_EVIDENCE_SCHEDULER_TOKEN"
	envEvidenceDetectorToken  = "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN"
	envGrantKey               = "NIGHTWATCH_GRANT_KEY"
	envSchedulerPublicKey     = "NIGHTWATCH_SCHEDULER_PUBLIC_KEY"
	envSchedulerPrivateKey    = "NIGHTWATCH_SCHEDULER_PRIVATE_KEY"
	envWakeSigningKey         = "NIGHTWATCH_WAKE_SIGNING_KEY"
	envDemoIntegrationToken   = "NIGHTWATCH_DEMO_INTEGRATION_TOKEN"
	envDemoBookingToken       = "NIGHTWATCH_DEMO_BOOKING_TOKEN"
	envOperatorToken          = "NIGHTWATCH_OPERATOR_TOKEN"
)

type appBlock struct {
	app  string
	vars []string
}

// appSecrets lists the variables each Fly app gets. A private key goes only
// to the app that signs with it, and the operator token only to the detector.
var appSecrets = []appBlock{
	{"nightwatch-detector", []string{envAccessAuditToken, envEvidenceDetectorToken, envGrantKey, envWakeSigningKey, envOperatorToken}},
	{"nightwatch-evidence", []string{envEvidenceDemoAppToken, envEvidenceSchedulerToken, envEvidenceDetectorToken, envGrantKey, envSchedulerPublicKey}},
	{"nightwatch-demo", []string{envDemoIntegrationToken, envDemoBookingToken, envAccessAuditToken, envEvidenceDemoAppToken}},
	{"nightwatch-demo-sync", []string{envDemoIntegrationToken, envDemoBookingToken, envEvidenceSchedulerToken, envSchedulerPrivateKey}},
	{"nightwatch-demo-crawl", []string{envDemoIntegrationToken}},
}

// GenerateKeys writes fresh secrets to w in the format of fly secrets
// import, one block per Fly app. A secret that two apps share has the same
// value in both blocks. Public values for config files follow as comments.
// When app is not empty, it writes only that app's block.
func GenerateKeys(w io.Writer, app string) error {
	if app != "" && !slices.ContainsFunc(appSecrets, func(a appBlock) bool { return a.app == app }) {
		names := make([]string, len(appSecrets))
		for i, a := range appSecrets {
			names[i] = a.app
		}
		return fmt.Errorf("unknown app %q, want one of %s", app, strings.Join(names, ", "))
	}
	schedulerPub, schedulerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate scheduler key: %w", err)
	}
	wakePub, wakePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate wake signing key: %w", err)
	}
	std := base64.StdEncoding.EncodeToString
	values := map[string]string{
		envAccessAuditToken:       newToken(),
		envEvidenceDemoAppToken:   newToken(),
		envEvidenceSchedulerToken: newToken(),
		envEvidenceDetectorToken:  newToken(),
		envDemoIntegrationToken:   newToken(),
		envDemoBookingToken:       newToken(),
		envOperatorToken:          newToken(),
		envGrantKey:               std(randomBytes(32)),
		envSchedulerPublicKey:     std(schedulerPub),
		envSchedulerPrivateKey:    std(schedulerPriv.Seed()),
		envWakeSigningKey:         std(wakePriv.Seed()),
	}
	keyDigest := sha256.Sum256(wakePub)
	wakeKeyID := "detector-" + hex.EncodeToString(keyDigest[:4])

	var b strings.Builder
	b.WriteString("# Fresh Nightwatch secrets. Pipe each block into the command above it.\n")
	b.WriteString("# Never import the whole output into one app: each app must get only its own block.\n")
	if app == "" {
		b.WriteString("# A value that appears in two blocks is one shared secret.\n")
	} else {
		b.WriteString("# These values are new. Apps that share a secret with this one need the same value.\n")
	}
	for _, a := range appSecrets {
		if app != "" && a.app != app {
			continue
		}
		fmt.Fprintf(&b, "\n# fly secrets import -a %s\n", a.app)
		for _, name := range a.vars {
			fmt.Fprintf(&b, "%s=%s\n", name, values[name])
		}
		switch a.app {
		case "nightwatch-detector":
			b.WriteString("# NIGHTWATCH_SPRITES_TOKEN comes from the Sprites API, not from this command.\n")
		case "nightwatch-demo-sync", "nightwatch-demo-crawl":
			b.WriteString("# Before each control run, import one nightwatch demo backfill-plan output\n")
			b.WriteString("# into both nightwatch-demo-sync and nightwatch-demo-crawl.\n")
		}
	}
	if app == "" || app == "nightwatch-detector" {
		b.WriteString("\n# Config values, not secrets.\n")
		fmt.Fprintf(&b, "# The detector, notifier and investigator: wake_signing.key_id = %s\n", wakeKeyID)
		fmt.Fprintf(&b, "# Notifier and investigator: wake_signing.public_key = %s\n", std(wakePub))
	}
	_, err = io.WriteString(w, b.String())
	return err
}

// newToken returns a bearer token with 256 random bits.
func newToken() string { return base64.RawURLEncoding.EncodeToString(randomBytes(32)) }

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
