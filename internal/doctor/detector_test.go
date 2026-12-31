package doctor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

const (
	notifierHost     = "nw-notifier-ab12.sprites.app"
	investigatorHost = "nw-investigator-ab12.sprites.app"
	apiHost          = "api.sprites.dev"
	spritesToken     = "sprites-token-secret-value"
	evidenceToken    = "evidence-token-secret-value"
)

type detectorWorld struct {
	cfg   map[string]any
	vars  map[string]string
	http  *fakeHTTP
	pub   ed25519.PublicKey
	clock *clock.Fake
	opts  Options
}

// sprite is a Sprite that checks signatures with the detector's key and takes
// 1.2 seconds to wake, as a cold Sprite does.
func (w *detectorWorld) sprite(audience, path string) fakeSprite {
	return fakeSprite{token: spritesToken, audience: audience, path: path, key: w.pub, clock: w.clock, wake: 1200 * time.Millisecond}
}

// newDetectorWorld is a healthy deployment: both Sprites check signatures
// with the detector's key, the token cannot exec, and evidence takes the token.
func newDetectorWorld(t *testing.T) *detectorWorld {
	t.Helper()
	pub, seed := newWakeKey(t)
	w := &detectorWorld{
		cfg: map[string]any{
			"listen_addr": ":8080",
			"notifier":    map[string]any{"url": "https://" + notifierHost, "token_env": "NIGHTWATCH_SPRITES_TOKEN"},
			"investigator": map[string]any{"url": "https://" + investigatorHost + "/",
				"token_env": "NIGHTWATCH_SPRITES_TOKEN"},
			"evidence":     map[string]any{"url": "http://" + evidenceAddr, "token_env": "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN"},
			"wake_signing": map[string]any{"key_id": "detector-1", "private_key_env": "NIGHTWATCH_WAKE_SIGNING_KEY"},
		},
		vars: map[string]string{
			"NIGHTWATCH_SPRITES_TOKEN":           spritesToken,
			"NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN": evidenceToken,
			"NIGHTWATCH_WAKE_SIGNING_KEY":        seed,
		},
		pub:   pub,
		clock: clock.NewFake(testNow),
		opts:  Options{Role: RoleDetector, AfterSleep: true},
	}
	w.http = &fakeHTTP{hosts: map[string]http.HandlerFunc{
		notifierHost:     w.sprite(wakesig.AudienceNotifier, "/v1/deliver").handler(t),
		investigatorHost: w.sprite(wakesig.AudienceInvestigator, "/v1/jobs/run").handler(t),
		apiHost:          apiStatus(http.StatusUnauthorized),
		evidenceAddr: func(rw http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path != "/v1/health":
				rw.WriteHeader(http.StatusNotFound)
			case r.Header.Get("Authorization") != "Bearer "+evidenceToken:
				writeJSON(rw, http.StatusUnauthorized, `{"status":"invalid","error_code":"unauthenticated"}`)
			default:
				writeJSON(rw, http.StatusOK, `{"status":"ok","latest_receipt_at":null,"coverage_through":null}`)
			}
		},
	}}
	return w
}

func apiStatus(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}
}

func (w *detectorWorld) run(t *testing.T) Report {
	t.Helper()
	opts := w.opts
	opts.ConfigPath = writeConfig(t, w.cfg)
	deps := testDeps(nil, w.http, fakeDialer{}, w.vars)
	deps.Clock = w.clock
	return Run(context.Background(), opts, deps)
}

// Each service answers an empty body that passed the signature check with
// its own code. The responder's codes count too.
func TestAfterSignatureCodes(t *testing.T) {
	for _, code := range []string{"invalid_idempotency_key", "invalid_json", "malformed_job", "invalid_job", "malformed", "bad_action"} {
		if !afterSignature(code) {
			t.Errorf("afterSignature(%q) = false, want true", code)
		}
	}
	for _, code := range []string{"unauthenticated", "state_unavailable", "expired", ""} {
		if afterSignature(code) {
			t.Errorf("afterSignature(%q) = true, want false", code)
		}
	}
}

var allDetectorChecks = []string{
	"wake key",
	"notifier wakes", "notifier checks signatures", "notifier knows the detector's key", "token cannot exec on nightwatch-notifier",
	"investigator wakes", "investigator checks signatures", "investigator knows the detector's key", "token cannot exec on nightwatch-investigator",
	"evidence answers",
}

func TestDetectorPass(t *testing.T) {
	w := newDetectorWorld(t)
	r := w.run(t)
	want := map[string]Status{}
	for _, name := range allDetectorChecks {
		want[name] = Pass
	}
	wantStatus(t, r, want)
	if r.Failed() || len(r.Checks) != len(allDetectorChecks) {
		t.Errorf("report = %+v", r.Checks)
	}

	var exec *http.Request
	for _, req := range w.http.requests() {
		if req.URL.Host == apiHost {
			exec = req
		}
	}
	if exec == nil || exec.Method != http.MethodPost || exec.URL.Path != "/v1/sprites/nightwatch-investigator/exec" ||
		exec.Header.Get("Sprites-Api-Version") != "2026-12-01" || exec.Header.Get("Authorization") != "Bearer "+spritesToken {
		t.Errorf("exec probe = %+v", exec)
	}
}

func TestDetectorNeverPrintsSecrets(t *testing.T) {
	w := newDetectorWorld(t)
	w.http.hosts[notifierHost] = apiStatus(http.StatusUnauthorized)
	w.http.hosts[apiHost] = apiStatus(http.StatusOK)
	w.http.hosts[evidenceAddr] = apiStatus(http.StatusUnauthorized)
	r := w.run(t)
	var out bytes.Buffer
	if err := r.WriteText(&out); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteJSON(&out); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{spritesToken, evidenceToken, w.vars["NIGHTWATCH_WAKE_SIGNING_KEY"]} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("report output holds a secret:\n%s", out.String())
		}
	}
}

func TestDetectorWithoutInvestigatorSection(t *testing.T) {
	w := newDetectorWorld(t)
	delete(w.cfg, "investigator")
	delete(w.cfg, "evidence")
	r := w.run(t)
	wantStatus(t, r, map[string]Status{
		"notifier wakes":     Pass,
		"investigator":       Fail,
		"investigator wakes": "",
		"evidence answers":   Pass,
	})
}

func TestDetectorColdWake(t *testing.T) {
	t.Run("a fast answer means a warm Sprite", func(t *testing.T) {
		w := newDetectorWorld(t)
		s := w.sprite(wakesig.AudienceNotifier, "/v1/deliver")
		s.wake = 120 * time.Millisecond
		w.http.hosts[notifierHost] = s.handler(t)
		r := w.run(t)
		c := byName(t, r)["notifier wakes"]
		if c.Status != Warn || !strings.Contains(c.Detail, "120ms") || !strings.Contains(c.Detail, "probably awake") {
			t.Errorf("notifier wakes = %+v", c)
		}
		wantStatus(t, r, map[string]Status{"investigator wakes": Pass})
	})
	t.Run("no quiet period first", func(t *testing.T) {
		w := newDetectorWorld(t)
		w.opts.AfterSleep = false
		r := w.run(t)
		c := byName(t, r)["investigator wakes"]
		if c.Status != Warn || !strings.Contains(c.Detail, "did not test a cold wake") || !strings.Contains(c.NextStep, "NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT") {
			t.Errorf("investigator wakes = %+v", c)
		}
		if r.Failed() {
			t.Errorf("report failed: %+v", r.Checks)
		}
	})
	t.Run("a cold wake names the time", func(t *testing.T) {
		w := newDetectorWorld(t)
		if c := byName(t, w.run(t))["notifier wakes"]; c.Status != Pass || !strings.Contains(c.Detail, "answered after a 45-second quiet period, in 1.2s") {
			t.Errorf("notifier wakes = %+v", c)
		}
	})
	t.Run("500 ms is too fast after a quiet period", func(t *testing.T) {
		w := newDetectorWorld(t)
		s := w.sprite(wakesig.AudienceNotifier, "/v1/deliver")
		s.wake = 500 * time.Millisecond
		w.http.hosts[notifierHost] = s.handler(t)
		if c := byName(t, w.run(t))["notifier wakes"]; c.Status != Warn || !strings.Contains(c.Detail, "probably awake") {
			t.Errorf("after sleep: notifier wakes = %+v", c)
		}
		w.opts.AfterSleep = false
		if c := byName(t, w.run(t))["notifier wakes"]; c.Status != Warn || !strings.Contains(c.Detail, "did not test a cold wake") {
			t.Errorf("without sleep: notifier wakes = %+v", c)
		}
	})
}

func TestDetectorWake(t *testing.T) {
	cases := map[string]struct {
		handler  http.HandlerFunc
		wantNext string
	}{
		"token refused": {apiStatus(http.StatusUnauthorized), `"nightwatch-notifier":["proxy","start"]`},
		"sign-in redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://sprites.dev/login", http.StatusFound)
		}, "nightwatch setup -rotate-sprites-token -sprites-token-actions proxy,start"},
		"service down": {apiStatus(http.StatusServiceUnavailable), "install the current release on nightwatch-notifier again with nightwatch setup -reinstall"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newDetectorWorld(t)
			w.http.hosts[notifierHost] = tc.handler
			r := w.run(t)
			c := byName(t, r)["notifier wakes"]
			if c.Status != Fail || !strings.Contains(c.NextStep, tc.wantNext) {
				t.Errorf("notifier wakes = %+v, want next step with %q", c, tc.wantNext)
			}
		})
	}
	t.Run("unreachable", func(t *testing.T) {
		w := newDetectorWorld(t)
		delete(w.http.hosts, notifierHost)
		r := w.run(t)
		wantStatus(t, r, map[string]Status{"notifier wakes": Fail})
	})
}

func TestDetectorSignatures(t *testing.T) {
	t.Run("sprite skips the check", func(t *testing.T) {
		w := newDetectorWorld(t)
		s := w.sprite(wakesig.AudienceNotifier, "/v1/deliver")
		s.noSignatureCheck = true
		w.http.hosts[notifierHost] = s.handler(t)
		r := w.run(t)
		wantStatus(t, r, map[string]Status{"notifier checks signatures": Fail, "notifier knows the detector's key": Pass})
	})
	t.Run("sprite holds another key", func(t *testing.T) {
		w := newDetectorWorld(t)
		other, _ := newWakeKey(t)
		s := w.sprite(wakesig.AudienceInvestigator, "/v1/jobs/run")
		s.key = other
		w.http.hosts[investigatorHost] = s.handler(t)
		r := w.run(t)
		wantStatus(t, r, map[string]Status{"investigator checks signatures": Pass, "investigator knows the detector's key": Fail})
		if c := byName(t, r)["investigator knows the detector's key"]; !strings.Contains(c.NextStep, "NIGHTWATCH_WAKE_SIGNING_KEY") {
			t.Errorf("next step = %q", c.NextStep)
		}
	})
	t.Run("proxy answers 401 without a body", func(t *testing.T) {
		w := newDetectorWorld(t)
		healthy := w.sprite(wakesig.AudienceNotifier, "/v1/deliver").handler(t)
		w.http.hosts[notifierHost] = func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				rw.WriteHeader(http.StatusUnauthorized)
				return
			}
			healthy(rw, r)
		}
		r := w.run(t)
		c := byName(t, r)["notifier checks signatures"]
		if c.Status != Fail || !strings.Contains(c.Detail, "proxy") {
			t.Errorf("checks signatures = %+v", c)
		}
	})
	t.Run("a rejection that may come before the signature check", func(t *testing.T) {
		w := newDetectorWorld(t)
		s := w.sprite(wakesig.AudienceNotifier, "/v1/deliver")
		s.rejectCode = "body_too_large"
		w.http.hosts[notifierHost] = s.handler(t)
		c := byName(t, w.run(t))["notifier knows the detector's key"]
		if c.Status != Fail || !strings.Contains(c.Detail, "body_too_large") {
			t.Errorf("knows the detector's key = %+v", c)
		}
	})
	t.Run("no signing key", func(t *testing.T) {
		w := newDetectorWorld(t)
		delete(w.vars, "NIGHTWATCH_WAKE_SIGNING_KEY")
		r := w.run(t)
		wantStatus(t, r, map[string]Status{
			"wake key":                   Fail,
			"notifier wakes":             Pass,
			"notifier checks signatures": "",
			"token cannot exec on nightwatch-notifier": Pass,
		})
	})
}

func TestDetectorExec(t *testing.T) {
	cases := map[int]Status{
		http.StatusUnauthorized:        Pass,
		http.StatusForbidden:           Pass,
		http.StatusOK:                  Fail,
		http.StatusNotFound:            Warn,
		http.StatusInternalServerError: Fail,
	}
	for status, want := range cases {
		t.Run(http.StatusText(status), func(t *testing.T) {
			w := newDetectorWorld(t)
			w.http.hosts[apiHost] = apiStatus(status)
			r := w.run(t)
			wantStatus(t, r, map[string]Status{"token cannot exec on nightwatch-notifier": want, "token cannot exec on nightwatch-investigator": want})
			if c := byName(t, r)["token cannot exec on nightwatch-notifier"]; status == http.StatusOK &&
				(!strings.Contains(c.Detail, "accepted exec") || !strings.Contains(c.NextStep, "nightwatch setup -rotate-sprites-token")) {
				t.Errorf("check = %+v, want the accepted exec and the token change", c)
			}
		})
	}
}

func TestDetectorTokens(t *testing.T) {
	t.Run("sprites token unset", func(t *testing.T) {
		w := newDetectorWorld(t)
		delete(w.vars, "NIGHTWATCH_SPRITES_TOKEN")
		r := w.run(t)
		wantStatus(t, r, map[string]Status{
			"notifier token":                           Fail,
			"investigator token":                       Fail,
			"notifier wakes":                           "",
			"token cannot exec on nightwatch-notifier": "",
		})
	})
	t.Run("no notifier url", func(t *testing.T) {
		w := newDetectorWorld(t)
		w.cfg["notifier"] = map[string]any{"token_env": "NIGHTWATCH_SPRITES_TOKEN"}
		r := w.run(t)
		wantStatus(t, r, map[string]Status{"notifier url": Fail, "notifier wakes": ""})
	})
	t.Run("bad sprite name", func(t *testing.T) {
		w := newDetectorWorld(t)
		path := writeConfig(t, w.cfg)
		r := Run(context.Background(), Options{Role: RoleDetector, ConfigPath: path, NotifierSprite: "../x", AfterSleep: true},
			testDeps(nil, w.http, fakeDialer{}, w.vars))
		wantStatus(t, r, map[string]Status{"token cannot exec on ../x": Fail})
	})
}

func TestDetectorEvidence(t *testing.T) {
	cases := map[string]struct {
		handler http.HandlerFunc
		want    Status
	}{
		"wrong token":   {apiStatus(http.StatusUnauthorized), Fail},
		"wrong caller":  {apiStatus(http.StatusForbidden), Fail},
		"unhealthy":     {apiStatus(http.StatusServiceUnavailable), Fail},
		"ok without ok": {func(w http.ResponseWriter, r *http.Request) { writeJSON(w, http.StatusOK, `{}`) }, Fail},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newDetectorWorld(t)
			w.http.hosts[evidenceAddr] = tc.handler
			wantStatus(t, w.run(t), map[string]Status{"evidence answers": tc.want})
		})
	}
	t.Run("token unset", func(t *testing.T) {
		w := newDetectorWorld(t)
		delete(w.vars, "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN")
		w.vars["FLY_APP_NAME"] = "acme-detector"
		w.cfg["evidence"] = map[string]any{"url": "http://acme-evidence.internal:8080", "token_env": "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN"}
		r := w.run(t)
		c := byName(t, r)["evidence answers"]
		if c.Status != Fail || !strings.Contains(c.NextStep, "into acme-detector and acme-evidence") {
			t.Errorf("evidence answers = %+v", c)
		}
	})
}
