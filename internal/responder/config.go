package responder

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// Config is the responder configuration. It holds no secrets.
type Config struct {
	ListenAddr string `json:"listen_addr"`
	// StateDir holds the journal and the wake nonces. It must be on the
	// Sprite's disk, which keeps it while the Sprite sleeps.
	StateDir string `json:"state_dir"`
	// RequestTimeout bounds one call to an admin port.
	RequestTimeout Duration    `json:"request_timeout"`
	WakeSigning    WakeSigning `json:"wake_signing"`
	// Apps maps each application that a signed action may name to its
	// admin URL.
	Apps []App `json:"apps"`
}

// WakeSigning holds the detector's public key. It checks the wake signature
// and the action signature.
type WakeSigning struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

// App is one application with an admin port.
type App struct {
	App string `json:"app"`
	// AdminURL is the admin port on the Fly private network, such as
	// http://nightwatch-demo.internal:8081.
	AdminURL string `json:"admin_url"`
}

// Duration is a time.Duration written in JSON as a string such as "10s".
type Duration time.Duration

// UnmarshalJSON parses a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"10s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a string such as "10s".
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

const (
	defaultListenAddr     = "0.0.0.0:8080"
	defaultStateDir       = "/home/sprite/nightwatch/state"
	defaultRequestTimeout = Duration(10 * time.Second)
	maxRequestTimeout     = Duration(30 * time.Second)
	maxApps               = 16
)

// MaxRunTime bounds one run: two action requests and two state reads at the
// longest request timeout. The detector's timeout for the responder must exceed
// it.
const MaxRunTime = 4 * time.Duration(maxRequestTimeout)

// LoadConfig reads the config file at path, fills defaults and validates
// the result. The error lists every problem found.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func parseConfig(data []byte) (Config, error) {
	cfg := Config{ListenAddr: defaultListenAddr, StateDir: defaultStateDir, RequestTimeout: defaultRequestTimeout}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	if c.ListenAddr == "" {
		add("listen_addr is required")
	}
	if !filepath.IsAbs(c.StateDir) {
		add("state_dir must be an absolute path")
	}
	if c.RequestTimeout <= 0 || c.RequestTimeout > maxRequestTimeout {
		add("request_timeout must be above 0s and at most %s", time.Duration(maxRequestTimeout))
	}
	if err := wakesig.CheckKeyID(c.WakeSigning.KeyID); err != nil {
		add("wake_signing.key_id: %w", err)
	}
	if _, err := wakesig.ParsePublicKey(c.WakeSigning.PublicKey); err != nil {
		add("wake_signing.public_key: %w", err)
	}
	if len(c.Apps) == 0 || len(c.Apps) > maxApps {
		add("apps must list 1 to %d applications", maxApps)
	}
	seen := map[string]bool{}
	for i, a := range c.Apps {
		if !actionsig.ValidApp(a.App) {
			add("apps[%d].app must be a Fly app name", i)
		} else if seen[a.App] {
			add("apps[%d].app %q is a duplicate", i, a.App)
		}
		seen[a.App] = true
		if err := checkAdminURL(a.AdminURL); err != nil {
			add("apps[%d].admin_url %v", i, err)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("invalid config:\n%w", errors.Join(problems...))
	}
	return nil
}

// checkAdminURL accepts a plain http URL on the Fly private network, or on
// a loopback address for a local run, with no path, query or credentials.
// The admin port must never be a public host.
func checkAdminURL(raw string) error {
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Scheme != "http" || u.Host == "":
		return errors.New("must be an absolute http URL")
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return errors.New("must not hold credentials, a query or a fragment")
	case u.Path != "" && u.Path != "/":
		return errors.New("must not have a path")
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	if strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".flycast") {
		return nil
	}
	return errors.New("must name a host on the Fly private network, such as nightwatch-demo.internal")
}

// String returns the config as JSON. It holds no secret.
func (c Config) String() string {
	b, err := json.Marshal(c)
	if err != nil {
		return fmt.Sprintf("<config: %v>", err)
	}
	return string(b)
}

// GoString makes %#v print the same JSON as String.
func (c Config) GoString() string { return c.String() }
