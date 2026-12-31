package doctor

import (
	"cmp"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// Defaults for a detector config without an evidence section.
const (
	DefaultEvidenceURL      = "http://nightwatch-evidence.flycast:8080"
	DefaultEvidenceTokenEnv = "NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN"
)

const (
	// spriteTimeout covers a cold wake and a service that is still
	// starting, which the Sprite URL waits up to 60 seconds for.
	spriteTimeout = 90 * time.Second
	apiTimeout    = 20 * time.Second
	// An answer faster than these came from an awake Sprite: a wake takes
	// about a second. After a quiet period the bar is higher, because the
	// Sprite should be asleep and a fast answer is more suspicious.
	warmAnswer           = 300 * time.Millisecond
	warmAnswerAfterSleep = 700 * time.Millisecond
)

// detectorConfig is the part of the detector's config file that the checks
// read. The decoder ignores every other field, so the doctor keeps working
// while the detector's config grows.
type detectorConfig struct {
	Notifier     endpoint  `json:"notifier"`
	Investigator *endpoint `json:"investigator"`
	Evidence     *endpoint `json:"evidence"`
	Containment  *struct {
		Responder endpoint `json:"responder"`
	} `json:"containment"`
	WakeSigning struct {
		KeyID         string `json:"key_id"`
		PrivateKeyEnv string `json:"private_key_env"`
	} `json:"wake_signing"`
}

type endpoint struct {
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
}

func loadDetectorConfig(path string) (detectorConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return detectorConfig{}, fmt.Errorf("read config: %w", err)
	}
	var cfg detectorConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return detectorConfig{}, fmt.Errorf("config %s: decode: %w", path, err)
	}
	return cfg, nil
}

// spriteTarget is one Sprite that the detector wakes.
type spriteTarget struct {
	role     string
	sprite   string
	url      string
	tokenEnv string
	// path is a route that checks the wake signature.
	path     string
	audience string
	// wrong is the other Sprite's audience.
	wrong string
}

type signingKey struct {
	id  string
	key ed25519.PrivateKey
	env string
}

func (r *run) detector(cfg detectorConfig) {
	key := r.privateWakeKey(cfg.WakeSigning.KeyID, cfg.WakeSigning.PrivateKeyEnv)
	r.sprite(spriteTarget{
		role: "notifier", sprite: r.opts.NotifierSprite, url: cfg.Notifier.URL, tokenEnv: cfg.Notifier.TokenEnv,
		path: "/v1/deliver", audience: wakesig.AudienceNotifier, wrong: wakesig.AudienceInvestigator,
	}, key)
	if cfg.Investigator == nil {
		r.fail("investigator", "the config has no investigator section, so the detector cannot wake the investigator",
			"render the detector config again with nightwatch setup")
	} else {
		r.sprite(spriteTarget{
			role: "investigator", sprite: r.opts.InvestigatorSprite, url: cfg.Investigator.URL, tokenEnv: cfg.Investigator.TokenEnv,
			path: "/v1/jobs/run", audience: wakesig.AudienceInvestigator, wrong: wakesig.AudienceNotifier,
		}, key)
	}
	if c := cfg.Containment; c != nil && c.Responder.URL != "" {
		r.sprite(spriteTarget{
			role: "responder", sprite: r.opts.ResponderSprite, url: c.Responder.URL, tokenEnv: c.Responder.TokenEnv,
			path: "/v1/actions/run", audience: wakesig.AudienceResponder, wrong: wakesig.AudienceNotifier,
		}, key)
	}
	r.detectorEvidence(cfg.Evidence)
}

func (r *run) privateWakeKey(keyID, env string) *signingKey {
	const name = "wake key"
	next := "import the nightwatch-detector block of nightwatch keys generate into the detector app, and set wake_signing.key_id to its key ID"
	if err := wakesig.CheckKeyID(keyID); err != nil {
		r.fail(name, "wake_signing.key_id: "+err.Error(), next)
		return nil
	}
	if env == "" {
		r.fail(name, "wake_signing.private_key_env is empty", next)
		return nil
	}
	raw := r.deps.Getenv(env)
	if raw == "" {
		r.fail(name, fmt.Sprintf("environment variable %s is unset or empty", env), next)
		return nil
	}
	key, err := wakesig.ParsePrivateKey(raw)
	if err != nil {
		r.fail(name, fmt.Sprintf("environment variable %s: %v", env, err), next)
		return nil
	}
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	r.pass(name, fmt.Sprintf("key %s parses; the Sprites need public key %s", keyID, pub))
	return &signingKey{id: keyID, key: key, env: env}
}

func (r *run) sprite(t spriteTarget, key *signingKey) {
	if t.url == "" {
		r.fail(t.role+" url", fmt.Sprintf("the config has no %s.url", t.role), fmt.Sprintf("set %s.url to the URL of Sprite %s", t.role, t.sprite))
		return
	}
	if t.tokenEnv == "" {
		r.fail(t.role+" token", fmt.Sprintf("the config has no %s.token_env", t.role), fmt.Sprintf("set %s.token_env to NIGHTWATCH_SPRITES_TOKEN", t.role))
		return
	}
	token := r.deps.Getenv(t.tokenEnv)
	if token == "" {
		r.fail(t.role+" token", fmt.Sprintf("environment variable %s is unset or empty", t.tokenEnv), "store the Sprites token as a detector secret: run nightwatch setup")
		return
	}
	t.url = strings.TrimSuffix(t.url, "/")
	r.spriteWakes(t, token)
	if key != nil {
		r.refusesWrongAudience(t, token, key)
		r.acceptsWakeKey(t, token, key)
	}
	r.cannotExec(t.sprite, token)
}

// tokenChange is the next step when the Sprite URL does not answer with the
// token: mint one that may also start a cold Sprite.
func (r *run) tokenChange() string {
	return fmt.Sprintf(`run nightwatch setup -rotate-sprites-token -sprites-token-actions proxy,start, which mints a token with "sprites":{%q:["proxy","start"],%q:["proxy","start"]},"services":{"http":[8080]}`,
		r.opts.InvestigatorSprite, r.opts.NotifierSprite)
}

// spriteWakes checks that GET /healthz through the Sprite URL answers with
// the token. Only an answer from a cold Sprite proves that the token wakes
// it, so a fast answer or a run without a quiet period first is a warning.
func (r *run) spriteWakes(t spriteTarget, token string) {
	name := t.role + " wakes"
	u := t.url + "/healthz"
	start := r.deps.Clock.Now()
	rep, err := r.send(spriteTimeout, http.MethodGet, u, nil, maxBody, withHeaders(map[string]string{
		"Authorization": "Bearer " + token,
		"Accept":        "application/json",
	}))
	elapsed := r.deps.Clock.Now().Sub(start).Round(time.Millisecond)
	warm := warmAnswer
	if r.opts.AfterSleep {
		warm = warmAnswerAfterSleep
	}
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("GET %s: %v", u, err), r.tokenChange())
	case rep.status == http.StatusOK && statusOK(rep.body) && elapsed < warm:
		r.warn(name, fmt.Sprintf("GET %s answered in %s, so the Sprite was probably awake; this does not prove that the token wakes a cold Sprite", u, elapsed),
			"leave both Sprites without traffic for 45 seconds, then run the doctor again with -after-sleep")
	case rep.status == http.StatusOK && statusOK(rep.body) && !r.opts.AfterSleep:
		r.warn(name, fmt.Sprintf("GET %s answered in %s, but this run did not wait for the Sprite to sleep, so it did not test a cold wake", u, elapsed),
			"run scripts/doctor.sh without NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT")
	case rep.status == http.StatusOK && statusOK(rep.body):
		r.pass(name, fmt.Sprintf("GET %s with this token answered after a 45-second quiet period, in %s", u, elapsed))
	case rep.status == http.StatusBadGateway || rep.status == http.StatusServiceUnavailable:
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d: the service did not answer", u, rep.status),
			fmt.Sprintf("install the current release on %s again with nightwatch setup -reinstall; if that does not help, %s", t.sprite, r.tokenChange()))
	default:
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d with this token", u, rep.status), r.tokenChange())
	}
}

// probe sends POST {} to the target's signed route, signed for audience.
func (r *run) probe(t spriteTarget, token string, key *signingKey, audience string) (reply, error) {
	signer, err := wakesig.NewSigner(key.id, key.key, audience, r.deps.Clock)
	if err != nil {
		return reply{}, err
	}
	body := []byte("{}")
	return r.send(spriteTimeout, http.MethodPost, t.url+t.path, body, maxBody, func(req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		return signer.Sign(req, body)
	})
}

// refusesWrongAudience checks that the Sprite refuses a request signed for
// the other Sprite. The fixed rejection body proves that the 401 came from
// the service, not from the Sprites proxy.
func (r *run) refusesWrongAudience(t spriteTarget, token string, key *signingKey) {
	name := t.role + " checks signatures"
	rep, err := r.probe(t, token, key, t.wrong)
	code, rejected := rejection(rep.body)
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("POST %s%s: %v", t.url, t.path, err), "run the doctor again once the Sprite answers")
	case rep.status == http.StatusUnauthorized && rejected && code == "unauthenticated":
		r.pass(name, fmt.Sprintf("a request signed for the %s got 401 from the %s service", t.wrong, t.role))
	case rep.status == http.StatusUnauthorized:
		r.fail(name, "the 401 came from the Sprites proxy, not from the service, so the signature check is unproven", r.tokenChange())
	default:
		r.fail(name, fmt.Sprintf("a request signed for the %s got HTTP %d instead of 401", t.wrong, rep.status),
			fmt.Sprintf("install the current release on %s with nightwatch setup -reinstall", t.sprite))
	}
}

// acceptsWakeKey checks that a request signed for this Sprite passes the
// signature check and is then refused for its empty body. Without it, a 401
// in refusesWrongAudience could come from a key that does not match.
func (r *run) acceptsWakeKey(t spriteTarget, token string, key *signingKey) {
	name := t.role + " knows the detector's key"
	rep, err := r.probe(t, token, key, t.audience)
	code, rejected := rejection(rep.body)
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("POST %s%s: %v", t.url, t.path, err), "run the doctor again once the Sprite answers")
	case (rep.status == http.StatusBadRequest || rep.status == http.StatusUnprocessableEntity) && rejected && afterSignature(code):
		r.pass(name, fmt.Sprintf("a request signed for the %s passed the signature check and was refused as %s (HTTP %d)", t.audience, code, rep.status))
	case rep.status == http.StatusUnauthorized && rejected && code == "unauthenticated":
		r.fail(name, fmt.Sprintf("the %s service refused a request signed with %s", t.role, key.env),
			fmt.Sprintf("give the %s config the key ID and public key that match %s, then install it: run nightwatch setup again", t.role, key.env))
	default:
		r.fail(name, fmt.Sprintf("a request signed for the %s got HTTP %d with error code %q", t.audience, rep.status, code),
			fmt.Sprintf("read the service log with: fly sprites services logs --sprite %s http", t.sprite))
	}
}

// afterSignature reports whether a rejection code comes from a check that
// the services run only after the signature check passed. The responder
// answers malformed or bad_action for a body that is no signed action.
func afterSignature(code string) bool {
	switch code {
	case "invalid_idempotency_key", "invalid_json", "malformed_job", "invalid_job", "malformed", "bad_action":
		return true
	}
	return false
}

// cannotExec checks that the Sprites API refuses to run a command with the
// token. A refusal is the expected outcome.
func (r *run) cannotExec(sprite, token string) {
	name := "token cannot exec on " + sprite
	if !spriteNamePattern.MatchString(sprite) {
		r.fail(name, fmt.Sprintf("Sprite name %q is not valid", sprite), "pass the Sprite's name with -notifier-sprite or -investigator-sprite")
		return
	}
	u := fmt.Sprintf("%s/sprites/%s/exec", spritesAPI, url.PathEscape(sprite))
	rep, err := r.send(apiTimeout, http.MethodPost, u, []byte(`{"argv":["true"]}`), maxBody, withHeaders(map[string]string{
		"Authorization":       "Bearer " + token,
		"Sprites-Api-Version": spritesAPIVersion,
		"Content-Type":        "application/json",
		"Accept":              "application/json",
	}))
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("POST %s: %v", u, err), "run the doctor again once the Sprites API answers")
	case rep.status == http.StatusUnauthorized || rep.status == http.StatusForbidden:
		r.pass(name, fmt.Sprintf("the Sprites API refused exec with HTTP %d", rep.status))
	case rep.status >= 200 && rep.status < 300:
		r.fail(name, fmt.Sprintf("the Sprites API accepted exec on %s with this token (HTTP %d)", sprite, rep.status),
			"mint a token with only the proxy action: run nightwatch setup -rotate-sprites-token, then revoke the old token in the Sprites dashboard")
	case rep.status == http.StatusNotFound:
		r.warn(name, "the Sprites API answered 404, so the command did not run, but the refusal is not explicit",
			fmt.Sprintf("check that the Sprite is named %s, or pass its name with -notifier-sprite or -investigator-sprite", sprite))
	default:
		r.fail(name, fmt.Sprintf("the Sprites API answered HTTP %d, which proves nothing", rep.status), "run the doctor again later")
	}
}

// detectorEvidence checks that the evidence service accepts the detector's
// token over the Fly private network.
func (r *run) detectorEvidence(ep *endpoint) {
	const name = "evidence answers"
	base, tokenEnv := DefaultEvidenceURL, DefaultEvidenceTokenEnv
	if ep != nil && ep.URL != "" {
		base = strings.TrimSuffix(ep.URL, "/")
	}
	if ep != nil && ep.TokenEnv != "" {
		tokenEnv = ep.TokenEnv
	}
	host, _, err := hostPort(base)
	if err != nil {
		r.fail(name, "evidence.url: "+err.Error(), "set evidence.url to "+DefaultEvidenceURL)
		return
	}
	app := appName(host)
	// Fly sets FLY_APP_NAME on every Machine.
	detectorApp := cmp.Or(r.deps.Getenv("FLY_APP_NAME"), "the detector app")
	sameToken := fmt.Sprintf("import the same %s into %s and %s", tokenEnv, detectorApp, app)
	token := r.deps.Getenv(tokenEnv)
	if token == "" {
		r.fail(name, fmt.Sprintf("environment variable %s is unset or empty", tokenEnv), sameToken)
		return
	}
	u := base + "/v1/health"
	rep, err := r.send(evidenceTimeout, http.MethodGet, u, nil, maxBody, withHeaders(map[string]string{
		"Authorization": "Bearer " + token,
		"Accept":        "application/json",
	}))
	switch {
	case err != nil:
		r.fail(name, fmt.Sprintf("GET %s: %v", u, err), "check the evidence app with: fly status -a "+app)
	case rep.status == http.StatusOK && statusOK(rep.body):
		r.pass(name, fmt.Sprintf("GET %s accepted the token in %s", u, tokenEnv))
	case rep.status == http.StatusUnauthorized:
		r.fail(name, fmt.Sprintf("the evidence service does not know the token in %s", tokenEnv), sameToken)
	case rep.status == http.StatusForbidden:
		r.fail(name, fmt.Sprintf("the token in %s belongs to another evidence caller", tokenEnv), sameToken)
	default:
		r.fail(name, fmt.Sprintf("GET %s answered HTTP %d", u, rep.status), "read the evidence log with: fly logs -a "+app)
	}
}
