package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

// events is the shared log of every change that the fakes see, in order,
// so a test can check the order across fly and the Sprites API.
type events struct {
	mu   sync.Mutex
	list []string
}

func (e *events) add(format string, args ...any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.list = append(e.list, fmt.Sprintf(format, args...))
}

func (e *events) all() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.list)
}

// fakeFly is an in-memory fly CLI. It never starts a process.
type fakeFly struct {
	mu       sync.Mutex
	ev       *events
	version  string
	loggedIn bool
	orgs     []string
	apps     map[string]bool
	taken    map[string]bool
	volumes  map[string][]string
	secrets  map[string]map[string]string
	machines map[string]int
	// ips maps an app to its IP addresses.
	ips map[string][]doctor.IPAddress
	// args records the arguments of every call, to prove that no secret
	// reaches argv.
	args      []string
	orgTokens []string
	// find maps a Sprite to its sprite-env connectors find output.
	find map[string]string
	// doctor maps a role to the output of its doctor run.
	doctor    map[string]string
	proxyBase string
	stopped   int
	// failing, when set, says which changes fail. It gets the change as the
	// event log would show it, without the image.
	failing func(change string) bool
	// onBuild runs while BuildImage builds the image.
	onBuild func()
	// onOrgToken runs while CreateOrgToken mints the token.
	onOrgToken func()
	// files maps an app and a path to a file on its volume. cutFile breaks
	// off every copy in the middle.
	files   map[string][]byte
	cutFile bool
}

const readTokenForTests = "FlyV1 fm2_read-token-for-tests"

func newFakeFly(ev *events) *fakeFly {
	pass := func(role string) string {
		return "nightwatch doctor -role " + role + "\nPASS  check: fine\n1 passed, 0 warned, 0 failed\n"
	}
	return &fakeFly{
		ev: ev, version: "0.5.42", loggedIn: true, orgs: []string{"personal"},
		apps: map[string]bool{}, taken: map[string]bool{}, volumes: map[string][]string{},
		secrets: map[string]map[string]string{}, machines: map[string]int{},
		ips: map[string][]doctor.IPAddress{}, find: map[string]string{},
		doctor: map[string]string{"detector": pass("detector"), "investigator": pass("investigator"), "notifier": pass("notifier"),
			"responder": pass("responder")},
		proxyBase: "http://detector.test", files: map[string][]byte{},
	}
}

func (f *fakeFly) fails(change string) error {
	if f.failing != nil && f.failing(change) {
		return errors.New("fly failed: " + change)
	}
	return nil
}

func (f *fakeFly) record(args ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.args = append(f.args, strings.Join(args, " "))
}

func (f *fakeFly) Version(context.Context) (string, error) {
	f.record("version")
	return f.version, nil
}

func (f *fakeFly) WhoAmI(context.Context) error {
	f.record("auth whoami")
	if !f.loggedIn {
		return errors.New("not logged in")
	}
	return nil
}

func (f *fakeFly) Orgs(context.Context) ([]string, error) { f.record("orgs list"); return f.orgs, nil }

func (f *fakeFly) Apps(_ context.Context, org string) ([]string, error) {
	f.record("apps list", org)
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for a := range f.apps {
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeFly) CreateApp(_ context.Context, org, app string) error {
	f.record("apps create", app, org)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.taken[app] {
		return &NameTakenError{App: app}
	}
	f.apps[app] = true
	f.ev.add("fly apps create %s", app)
	return nil
}

func (f *fakeFly) Volumes(_ context.Context, app string) ([]string, error) {
	f.record("volumes list", app)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.volumes[app], nil
}

func (f *fakeFly) CreateVolume(_ context.Context, app, name, region string, size int) error {
	f.record("volumes create", name, app, region, fmt.Sprint(size))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.volumes[app] = append(f.volumes[app], name)
	f.ev.add("fly volumes create %s %s", app, name)
	return nil
}

func (f *fakeFly) SecretNames(_ context.Context, app string) ([]string, error) {
	f.record("secrets list", app)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.apps[app] {
		return nil, fmt.Errorf("app %s not found", app)
	}
	var names []string
	for n := range f.secrets[app] {
		names = append(names, n)
	}
	return names, nil
}

func (f *fakeFly) ImportSecrets(_ context.Context, app string, env []byte) error {
	f.record("secrets import --stage", app)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.apps[app] {
		return fmt.Errorf("app %s not found", app)
	}
	if f.secrets[app] == nil {
		f.secrets[app] = map[string]string{}
	}
	var names []string
	for line := range strings.Lines(string(env)) {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			return fmt.Errorf("bad line in secrets for %s", app)
		}
		f.secrets[app][name] = value
		names = append(names, name)
	}
	f.ev.add("fly secrets import %s %s", app, strings.Join(names, ","))
	return nil
}

func (f *fakeFly) CreateOrgToken(_ context.Context, org, name string) (string, error) {
	f.record("tokens create org", org, name)
	if f.onOrgToken != nil {
		f.onOrgToken()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tok := fmt.Sprintf("FlyV1 fm2_org-token-%d-for-tests", len(f.orgTokens)+1)
	f.orgTokens = append(f.orgTokens, tok)
	f.ev.add("fly tokens create org %s", org)
	return tok, nil
}

func (f *fakeFly) CreateReadToken(_ context.Context, org, name string, expiry time.Duration) (string, error) {
	f.record("tokens create readonly", org, name, expiry.String())
	if err := f.fails("tokens create readonly"); err != nil {
		return "", err
	}
	f.ev.add("fly tokens create readonly %s", org)
	return readTokenForTests, nil
}

func (f *fakeFly) PutFile(_ context.Context, app, local, remote string) error {
	f.record("ssh sftp put", app, remote)
	if err := f.fails("put " + remote); err != nil {
		return err
	}
	if _, ok := f.files[app+remote]; ok {
		return fmt.Errorf("remote file %s already exists", remote)
	}
	b, err := os.ReadFile(local)
	if f.cutFile {
		b = b[:len(b)/2]
	}
	f.files[app+remote] = b
	f.ev.add("fly sftp put %s %s", app, remote)
	return err
}

func (f *fakeFly) GetFile(_ context.Context, app, remote, local string) error {
	b, ok := f.files[app+remote]
	if !ok {
		return fmt.Errorf("remote path %s: file does not exist", remote)
	}
	return os.WriteFile(local, b, 0o600)
}

func (f *fakeFly) BuildImage(_ context.Context, r BuildRequest) (string, error) {
	f.record("deploy --build-only", r.App, r.Label)
	if f.onBuild != nil {
		f.onBuild()
	}
	f.ev.add("fly deploy --build-only --app %s", r.App)
	return "registry.fly.io/" + r.App + ":" + r.Label, nil
}

func (f *fakeFly) Deploy(_ context.Context, r DeployRequest) error {
	f.record("deploy", r.App, r.Image, r.Config)
	if err := f.fails("deploy " + r.App); err != nil {
		return err
	}
	toml, err := os.ReadFile(r.Config)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// CLI.Deploy passes --flycast. With it, fly gives an app a Flycast
	// address on its first deploy, when the app has a Fly service and no
	// address yet.
	if f.machines[r.App] == 0 && len(f.ips[r.App]) == 0 && bytes.Contains(toml, []byte("[http_service]")) {
		f.ips[r.App] = []doctor.IPAddress{{Address: "fdaa:0:1a2b:0:1::7", Type: "private_v6"}}
	}
	f.machines[r.App] = 1
	f.ev.add("fly deploy --app %s --image %s --config %s", r.App, r.Image, filepath.Base(r.Config))
	return nil
}

func (f *fakeFly) AppMachines(_ context.Context, app string) (int, error) {
	f.record("machine list", app)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.machines[app], nil
}

func (f *fakeFly) IPs(_ context.Context, app string) ([]doctor.IPAddress, error) {
	f.record("ips list", app)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.apps[app] {
		return nil, fmt.Errorf("app %s not found", app)
	}
	return slices.Clone(f.ips[app]), nil
}

func (f *fakeFly) AllocateFlycast(_ context.Context, org, app string) error {
	f.record("ips allocate-v6 --private", org, app)
	if err := f.fails("allocate " + app); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ips[app] = append(f.ips[app], doctor.IPAddress{Address: "fdaa:0:1a2b:0:1::8", Type: "private_v6"})
	f.ev.add("fly ips allocate-v6 %s", app)
	return nil
}

func (f *fakeFly) SpriteExec(_ context.Context, org, sprite string, argv ...string) ([]byte, error) {
	f.record(append([]string{"sprites exec", org, sprite}, argv...)...)
	switch {
	case len(argv) >= 3 && argv[0] == "sprite-env":
		f.ev.add("sprite-env connectors find %s in %s", argv[3], sprite)
		if out, ok := f.find[sprite]; ok {
			return []byte(out), nil
		}
		return []byte(`{"query":"x","match":"none","next_step":"Ask a person."}`), nil
	case len(argv) >= 3 && argv[1] == "doctor":
		f.ev.add("doctor %s in %s", argv[3], sprite)
		return []byte(f.doctor[argv[3]]), nil
	}
	f.ev.add("sprites exec %s %s", sprite, argv[0])
	return nil, nil
}

func (f *fakeFly) SpritePush(_ context.Context, org, sprite, local, remote string) error {
	f.record("sprites file push", org, sprite, local, remote)
	if err := f.fails("push " + sprite); err != nil {
		return err
	}
	if _, err := os.Stat(local); err != nil {
		return err
	}
	f.ev.add("sprites push %s %s", sprite, filepath.Base(remote))
	return nil
}

func (f *fakeFly) SpriteService(_ context.Context, r ServiceRequest) error {
	f.record(append([]string{"sprites services register", r.Org, r.Sprite, r.Name}, r.Argv...)...)
	f.ev.add("sprites service %s %s", r.Sprite, strings.Join(r.Argv, " "))
	return nil
}

func (f *fakeFly) SSH(_ context.Context, app, command string) ([]byte, error) {
	f.record("ssh console", app, command)
	f.ev.add("ssh %s %s", app, command)
	return []byte(f.doctor["detector"]), nil
}

func (f *fakeFly) Proxy(_ context.Context, app string, port int) (string, func(), error) {
	f.record("proxy", app, fmt.Sprint(port))
	f.ev.add("fly proxy %s %d", app, port)
	return f.proxyBase, func() {
		f.mu.Lock()
		f.stopped++
		f.mu.Unlock()
	}, nil
}

func (f *fakeFly) mutations() []string {
	var out []string
	for _, e := range f.ev.all() {
		if strings.HasPrefix(e, "fly ") || strings.HasPrefix(e, "sprites ") || strings.HasPrefix(e, "api ") {
			out = append(out, e)
		}
	}
	return out
}

// fakeSprites is the Sprites API.
type fakeSprites struct {
	t     *testing.T
	ev    *events
	token string

	mu      sync.Mutex
	sprites map[string]*Sprite
	conns   []map[string]any
	// custom is the last body that created a Custom API connector.
	custom map[string]any
	// extra holds top-level fields that the connection list adds, such as
	// a paging field.
	extra    map[string]any
	lists    int
	onList   func(n int, s *fakeSprites)
	tokens   []string
	versions map[string]string
	nextID   int
	// policies maps a Sprite to the rules of its egress policy.
	policies map[string][]any
	// storePolicy, when set, turns the rules of a policy write into the
	// rules that the fake stores, as an API that changes them would.
	storePolicy func(rules []any) []any
	// onPolicyRead runs before each read of a policy, with the count of
	// reads so far.
	onPolicyRead func(n int, s *fakeSprites)
	policyReads  int
	// policyStatus, when set, is the status of every policy read.
	policyStatus int
	// restartOnFirstRules makes a Sprite's first rules cold-restart it, as
	// the live API does: its policy reads answer 503 sprite_unavailable
	// until the next read of the Sprite finds it running again.
	restartOnFirstRules bool
	restarting          map[string]bool
	// failPut and failPatch fail the writes of a connection's destinations
	// and policy.
	failPut, failPatch bool
	// dests maps a Fly connection to its destinations. failDests, when it
	// matches them, fails a write of destinations.
	dests     map[string]string
	failDests string
}

func newFakeSprites(t *testing.T, ev *events, token string) *fakeSprites {
	return &fakeSprites{t: t, ev: ev, token: token, sprites: map[string]*Sprite{}, versions: map[string]string{}, policies: map[string][]any{},
		dests: map[string]string{}}
}

func (s *fakeSprites) addConn(id, provider string, policy map[string]any) {
	s.conns = append(s.conns, map[string]any{"id": id, "provider": provider, "access_policy": policy})
}

func labels(l ...string) map[string]any { return map[string]any{"sprite_labels": l} }

// spriteCount counts the fake Sprites that a policy admits.
func (s *fakeSprites) spriteCount(policy map[string]any) int {
	b, _ := json.Marshal(policy)
	var p AccessPolicy
	json.Unmarshal(b, &p)
	n := 0
	for _, sp := range s.sprites {
		if p.admits(sp.Name, sp.Labels) {
			n++
		}
	}
	return n
}

func (s *fakeSprites) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+s.token {
		s.t.Errorf("%s %s without the Sprites token", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.versions[r.Method+" "+r.URL.Path] = r.Header.Get("Sprites-Api-Version")
	var body map[string]any
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		if len(b) > 0 {
			if err := json.Unmarshal(b, &body); err != nil {
				s.t.Errorf("%s %s: body is not JSON", r.Method, r.URL.Path)
			}
		}
	}
	path := strings.TrimPrefix(r.URL.Path, "/v1")
	reply := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
	}
	policySprite, isPolicy := strings.CutSuffix(strings.TrimPrefix(path, "/sprites/"), "/policy/network")
	isPolicy = isPolicy && strings.HasPrefix(path, "/sprites/")
	if isPolicy && s.sprites[policySprite] == nil {
		reply(http.StatusNotFound, map[string]any{"error": "not_found"})
		return
	}
	switch {
	case r.Method == http.MethodGet && isPolicy:
		s.policyReads++
		if s.onPolicyRead != nil {
			s.onPolicyRead(s.policyReads, s)
		}
		if s.policyStatus != 0 {
			reply(s.policyStatus, map[string]any{"error": "unavailable"})
			return
		}
		if s.restarting[policySprite] {
			reply(http.StatusServiceUnavailable, map[string]any{"error": "sprite_unavailable"})
			return
		}
		rules := s.policies[policySprite]
		if rules == nil {
			rules = []any{}
		}
		reply(http.StatusOK, map[string]any{"rules": rules})
	case r.Method == http.MethodPost && isPolicy:
		rules, _ := body["rules"].([]any)
		b, _ := json.Marshal(rules)
		s.ev.add("api set egress policy %s %s", policySprite, b)
		if s.storePolicy != nil {
			rules = s.storePolicy(rules)
		}
		if s.restartOnFirstRules && len(s.policies[policySprite]) == 0 && len(rules) > 0 {
			if s.restarting == nil {
				s.restarting = map[string]bool{}
			}
			s.restarting[policySprite] = true
		}
		s.policies[policySprite] = rules
		reply(http.StatusOK, map[string]any{"rules": rules})
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/sprites/"):
		name := strings.TrimPrefix(path, "/sprites/")
		sp, ok := s.sprites[name]
		if !ok {
			reply(http.StatusNotFound, map[string]any{"error": "not_found"})
			return
		}
		delete(s.restarting, name)
		reply(http.StatusOK, sp)
	case r.Method == http.MethodPost && path == "/sprites":
		name, _ := body["name"].(string)
		var ls []string
		for _, l := range body["labels"].([]any) {
			ls = append(ls, l.(string))
		}
		sp := &Sprite{Name: name, URL: "https://" + name + "-abcd.sprites.app", Labels: ls, URLSettings: urlSettings{Auth: "sprite"}, Status: "running"}
		s.sprites[name] = sp
		s.ev.add("api create sprite %s %v", name, ls)
		reply(http.StatusCreated, sp)
	case r.Method == http.MethodPut && strings.HasPrefix(path, "/sprites/"):
		sp := s.sprites[strings.TrimPrefix(path, "/sprites/")]
		for _, l := range body["add_labels"].([]any) {
			sp.Labels = append(sp.Labels, l.(string))
		}
		s.ev.add("api label sprite %s %v", sp.Name, body["add_labels"])
		reply(http.StatusOK, sp)
	case r.Method == http.MethodPost && path == "/tokens":
		tok := fmt.Sprintf("sprites-child-token-%d-for-tests", len(s.tokens)+1)
		s.tokens = append(s.tokens, tok)
		b, _ := json.Marshal(body)
		s.ev.add("api create token %s", b)
		reply(http.StatusCreated, map[string]any{"id": fmt.Sprintf("tok_%d", len(s.tokens)), "token": tok, "expires_at": "2027-12-27T00:00:00Z"})
	case r.Method == http.MethodGet && path == "/oauth/connections":
		s.lists++
		if s.onList != nil {
			s.onList(s.lists, s)
		}
		list := []map[string]any{}
		for _, c := range s.conns {
			c = maps(c)
			if p, ok := c["access_policy"].(map[string]any); ok {
				c["sprite_count"] = s.spriteCount(p)
			}
			list = append(list, c)
		}
		out := map[string]any{"connections": list}
		for k, v := range s.extra {
			out[k] = v
		}
		reply(http.StatusOK, out)
	case r.Method == http.MethodPost && path == "/oauth/connections/fly":
		s.nextID++
		id := fmt.Sprintf("conn_fly_%d", s.nextID)
		dest, _ := json.Marshal(body["destinations"])
		pol, _ := json.Marshal(body["access_policy"])
		s.ev.add("api create fly connection policy=%s destinations=%s", pol, dest)
		if tok, _ := body["token"].(string); !strings.HasPrefix(tok, "FlyV1 ") {
			s.t.Errorf("fly connection token = %q, want a FlyV1 token", tok)
		}
		s.addConn(id, "fly", body["access_policy"].(map[string]any))
		s.dests[id] = string(dest)
		reply(http.StatusCreated, map[string]any{"connection": map[string]any{"id": id, "provider": "fly"}})
	case r.Method == http.MethodPost && path == "/oauth/connections/custom_api":
		s.custom = body
		name, _ := body["name"].(string)
		s.conns = slices.DeleteFunc(s.conns, func(c map[string]any) bool { return c["provider_account_name"] == name })
		s.nextID++
		s.addCustom(fmt.Sprintf("conn_custom_%d", s.nextID), name, body["access_policy"].(map[string]any))
		reply(http.StatusCreated, map[string]any{"connection": map[string]any{"provider": "custom_api"}})
	case r.Method == http.MethodPut && strings.HasPrefix(path, "/oauth/connections/") && strings.HasSuffix(path, "/fly"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/oauth/connections/"), "/fly")
		dest, _ := json.Marshal(body["destinations"])
		if tok, _ := body["token"].(string); !strings.HasPrefix(tok, "FlyV1 ") {
			s.t.Errorf("fly connection token = %q, want a FlyV1 token", tok)
		}
		if s.failPut || s.failDests == string(dest) {
			reply(http.StatusBadGateway, map[string]any{"error": "fly_unavailable"})
			return
		}
		s.dests[id] = string(dest)
		s.ev.add("api set fly destinations %s %s", id, dest)
		reply(http.StatusOK, map[string]any{})
	case r.Method == http.MethodPatch && strings.HasPrefix(path, "/oauth/connections/"):
		if s.failPatch {
			reply(http.StatusBadGateway, map[string]any{"error": "unavailable"})
			return
		}
		id := strings.TrimPrefix(path, "/oauth/connections/")
		for _, c := range s.conns {
			if c["id"] == id {
				c["access_policy"] = body["access_policy"]
			}
		}
		b, _ := json.Marshal(body)
		s.ev.add("api patch connection %s %s", id, b)
		reply(http.StatusOK, map[string]any{})
	default:
		s.t.Errorf("unexpected Sprites API call %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

func maps(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// openRouterList serves a model list with the default model, two dearer
// models and two that setup refuses.
func openRouterList(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/models" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	io.WriteString(w, `{"data": [
		{"id": "anthropic/claude-opus-5.5", "pricing": {"prompt": "0.000004", "completion": "0.00002"}, "supported_parameters": ["tools", "max_tokens"]},
		{"id": "anthropic/claude-haiku-5.5", "pricing": {"prompt": "0.0000001", "completion": "0.0000005"}, "supported_parameters": ["tools"]},
		{"id": "deepseek/deepseek-v4.1-flash-1214", "pricing": {"prompt": "0.00000015", "completion": "0.0000006"}, "supported_parameters": ["tools"]},
		{"id": "example/no-tools", "pricing": {"prompt": "0.000001", "completion": "0.000001"}, "supported_parameters": ["max_tokens"]},
		{"id": "openrouter/auto", "pricing": {"prompt": "-1", "completion": "-1"}, "supported_parameters": ["tools"]}
	]}`)
}

// fakeDetector serves the test page route.
type fakeDetector struct {
	// token returns the operator token that the detector holds.
	token func() string
	mu    sync.Mutex
	sent  int
	reads int
}

func (f *fakeDetector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if tok := f.token(); tok == "" || r.Header.Get("Authorization") != "Bearer "+tok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/test-page":
		f.sent++
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"delivery_id": 7, "status": "pending"}`)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/test-page/7":
		f.reads++
		if f.reads < 2 {
			io.WriteString(w, `{"delivery_id": 7, "status": "pending", "attempts": 1}`)
			return
		}
		io.WriteString(w, `{"delivery_id": 7, "status": "accepted", "provider": "resend", "provider_ref": "re_receipt_1", "attempts": 1}`)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// hostTransport serves each request with the handler for its host. It
// never opens a connection, so no test can reach a real service.
type hostTransport map[string]http.Handler

func (h hostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	handler, ok := h[req.URL.Host]
	if !ok {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: fmt.Errorf("no fake for host %s", req.URL.Host)}
	}
	// A server never hands a handler a nil body.
	if req.Body == nil {
		req = req.Clone(req.Context())
		req.Body = http.NoBody
	}
	done := make(chan *http.Response, 1)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		done <- rec.Result()
	}()
	select {
	case resp := <-done:
		return resp, nil
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}

func clientFor(h hostTransport) *http.Client {
	return &http.Client{Transport: h, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// fakePrompter answers from a script. A question that the script does not
// know fails the test.
type fakePrompter struct {
	t       *testing.T
	answers map[string]string
	confirm map[string]bool
	asked   []string
	// onConfirm runs at each confirmation.
	onConfirm func()
}

func (p *fakePrompter) Interactive() bool { return true }

func (p *fakePrompter) lookup(question string) (string, bool) {
	for k := range p.answers {
		if strings.Contains(question, k) {
			return k, true
		}
	}
	for k := range p.confirm {
		if strings.Contains(question, k) {
			return k, true
		}
	}
	return "", false
}

func (p *fakePrompter) Ask(_ context.Context, question, def string) (string, error) {
	p.asked = append(p.asked, question)
	k, ok := p.lookup(question)
	if !ok {
		p.t.Errorf("unexpected question %q", question)
		return "", errors.New("unexpected question")
	}
	if a := p.answers[k]; a != "" {
		return a, nil
	}
	return def, nil
}

func (p *fakePrompter) Confirm(_ context.Context, question string, def bool) (bool, error) {
	p.asked = append(p.asked, question)
	k, ok := p.lookup(question)
	if !ok {
		p.t.Errorf("unexpected confirmation %q", question)
		return false, errors.New("unexpected confirmation")
	}
	if p.onConfirm != nil {
		p.onConfirm()
	}
	return p.confirm[k], nil
}

func (p *fakePrompter) Secret(_ context.Context, question string) (string, error) {
	p.t.Errorf("unexpected secret question %q", question)
	return "", errors.New("unexpected secret question")
}

type fakeBuilder struct{ builds int }

func (b *fakeBuilder) BuildLinux(_ context.Context, _, out, _ string) error {
	b.builds++
	return os.WriteFile(out, []byte("binary"), 0o755)
}

// testRepo builds a minimal Nightwatch checkout from the real example
// configs, fly configs and Dockerfile.
func testRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	copyFile := func(src, dst string) {
		b, err := os.ReadFile(filepath.Join("..", "..", src))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(repo, dst), b)
	}
	for _, f := range []string{
		"Dockerfile", "deploy/detector.example.json", "deploy/demo-app.example.json", "deploy/demo-sync.example.json",
		"deploy/investigator.example.json", "deploy/notifier.example.json", "deploy/responder.example.json", "fixtures/evidence/evidence.example.json",
		"deploy/fly/detector.toml", "deploy/fly/evidence.toml", "deploy/fly/demo.toml", "deploy/fly/demo-sync.toml",
	} {
		copyFile(f, f)
	}
	writeFile(t, filepath.Join(repo, "go.mod"), []byte("module github.com/DavidBachmann/nightwatch\n"))
	writeFile(t, filepath.Join(repo, "cmd/nightwatch/main.go"), []byte("package main\n"))
	return repo
}

func writeFile(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// harness wires the fakes into Deps.
type harness struct {
	t        *testing.T
	repo     string
	config   string
	env      map[string]string
	ev       *events
	fly      *fakeFly
	api      *fakeSprites
	detector *fakeDetector
	builder  *fakeBuilder
	sleeps   []time.Duration
}

const testSpritesToken = "sprites-org-token-for-tests"

func newHarness(t *testing.T) *harness {
	ev := &events{}
	h := &harness{t: t, repo: testRepo(t), config: t.TempDir(), ev: ev, fly: newFakeFly(ev),
		api: newFakeSprites(t, ev, testSpritesToken), builder: &fakeBuilder{}}
	h.env = map[string]string{"SPRITES_TOKEN": testSpritesToken, "XDG_CONFIG_HOME": h.config, "HOME": t.TempDir()}
	return h
}

func (h *harness) deps(p Prompter) Deps {
	h.detector = &fakeDetector{token: func() string {
		h.fly.mu.Lock()
		defer h.fly.mu.Unlock()
		return h.fly.secrets["nightwatch-detector"][envOperatorToken]
	}}
	return Deps{
		Fly:      h.fly,
		Prompter: p,
		Builder:  h.builder,
		HTTP: clientFor(hostTransport{
			"api.sprites.dev": h.api,
			"openrouter.ai":   http.HandlerFunc(openRouterList),
			"detector.test":   h.detector,
		}),
		Getenv: func(k string) string { return h.env[k] },
		// The waits end at once. A wait that never ends fails the test
		// instead of hanging it.
		Sleep: func(ctx context.Context, d time.Duration) error {
			h.sleeps = append(h.sleeps, d)
			if len(h.sleeps) > 300 {
				h.t.Errorf("setup waited %d times; a wait never ends", len(h.sleeps))
				return context.Canceled
			}
			return ctx.Err()
		},
		Now: func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) },
	}
}

func (h *harness) run(ctx context.Context, opts Options, p Prompter) (string, error) {
	opts.Repo = h.repo
	var out bytes.Buffer
	err := Run(ctx, opts, h.deps(p), &out)
	return out.String(), err
}
