package demo

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/receipt"
	"github.com/DavidBachmann/nightwatch/internal/wakesig"
)

// maxRefBytes matches the field limit of the detector and the evidence service.
const maxRefBytes = 256

// AppConfig is the configuration of the analytics API. Fields tagged
// `json:"-"` hold secrets that LoadAppConfig reads from the environment
// variables the file names.
type AppConfig struct {
	ListenAddr  string `json:"listen_addr"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	// Source is the collector name that the detector knows this app by.
	Source      string          `json:"source"`
	Credentials []AppCredential `json:"credentials"`
	// The detector receives access events at POST /v1/events. Nil sends none.
	// Leave it out when the detector reads this app's logs as a paired feed:
	// otherwise each input opens its own case for the same burst.
	Detector *Endpoint `json:"detector,omitempty"`
	// Evidence receives response receipts at POST /v1/receipts.
	Evidence Endpoint `json:"evidence"`
	// Admin serves the admin port, which revokes a credential on an action
	// that the detector signed. Nil serves no admin port.
	Admin *AdminConfig `json:"admin,omitempty"`
	// Accounts can sign in at POST /auth/login. Without accounts, every
	// sign-in fails.
	Accounts []AppAccount `json:"accounts,omitempty"`
}

// AppAccount is a synthetic account of the analytics API. An account whose
// password variable is unset or empty cannot sign in, and the app says so
// when it starts.
type AppAccount struct {
	Username    string `json:"username"`
	PasswordEnv string `json:"password_env"`
	AccountRef  string `json:"account_ref"`
	// CustomerRecords is the number of dataset records that the account
	// owns. Each account owns the records after those of the accounts
	// before it in the list, so an export lists the same refs every time.
	CustomerRecords int    `json:"customer_records"`
	Password        string `json:"-"`
}

// AdminConfig is the admin port. ListenAddr must be a port that no Fly
// service exposes, so only the private network reaches it. App is the name
// that a signed action must carry, and WakeSigning holds the detector's public
// key, which checks the signature. The port holds no secret.
type AdminConfig struct {
	ListenAddr  string           `json:"listen_addr"`
	App         string           `json:"app"`
	WakeSigning AdminWakeSigning `json:"wake_signing"`
}

// AdminWakeSigning is the detector's public wake key.
type AdminWakeSigning struct {
	KeyID string `json:"key_id"`
	// PublicKey is the standard base64 Ed25519 public key.
	PublicKey string `json:"public_key"`
}

// AppCredential is an integration credential that the API accepts, and the
// refs that its events and receipts carry.
type AppCredential struct {
	TokenEnv       string `json:"token_env"`
	CredentialRef  string `json:"credential_ref"`
	IntegrationRef string `json:"integration_ref"`
	// DisplayName is the client's name for people who read the config. The
	// app never logs it.
	DisplayName string `json:"display_name,omitempty"`
	Token       string `json:"-"`
}

// Endpoint is a service that the demo calls with a bearer token.
type Endpoint struct {
	// URL is the base URL, without the /v1 path.
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
	Token    string `json:"-"`
}

// SyncConfig is the configuration of the approved sync job. The
// backfill-receipt command reads it too, because it signs with the same
// scheduler key.
type SyncConfig struct {
	// TargetURL is the base URL of the analytics API. In a deploy, it is the
	// demo app's Flycast address, because the app has no public address.
	TargetURL     string `json:"target_url"`
	TokenEnv      string `json:"token_env"`
	CredentialRef string `json:"credential_ref"`
	DatasetScope  string `json:"dataset_scope"`
	// Evidence receives signed job receipts at POST /v1/scheduler/receipts.
	Evidence Endpoint `json:"evidence"`
	// SchedulerKeyEnv names the variable with the base64 Ed25519 key.
	SchedulerKeyEnv string `json:"scheduler_key_env"`
	// BookingTokenEnv names the variable with the booking app's credential.
	// With a token, the job also books once a minute as a second client.
	BookingTokenEnv string `json:"booking_token_env,omitempty"`
	// SignInAccounts are the familiar accounts of the sign-in client. With
	// at least one password, the job also signs in about 14 times a minute.
	SignInAccounts []SignInAccount `json:"sign_in_accounts,omitempty"`
	// RareSignInAccounts are the other accounts of the sign-in client. It
	// signs in as each of them about once per RareSignInInterval and reads
	// the account once, so every account has earlier sessions that only
	// read it.
	RareSignInAccounts []SignInAccount `json:"rare_sign_in_accounts,omitempty"`
	// RareSignInInterval is 25 minutes when it is zero.
	RareSignInInterval Duration `json:"rare_sign_in_interval,omitempty"`

	Token        string             `json:"-"`
	SchedulerKey ed25519.PrivateKey `json:"-"`
	BookingToken string             `json:"-"`
}

// SignInAccount is an account that the sign-in client signs in as. An
// account whose password variable is unset or empty is skipped.
type SignInAccount struct {
	Username    string `json:"username"`
	PasswordEnv string `json:"password_env"`
	Password    string `json:"-"`
}

// Duration is a time.Duration written in JSON as a string such as "25m".
type Duration time.Duration

// UnmarshalJSON parses a Go duration string.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"25m\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalJSON writes the duration as a string such as "25m0s".
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// LoadAppConfig reads the config file at path, reads secrets from the
// environment and validates the result. The error lists every problem found.
func LoadAppConfig(path string) (AppConfig, error) {
	return loadAppConfig(path, os.Getenv)
}

func loadAppConfig(path string, getenv func(string) string) (AppConfig, error) {
	cfg := AppConfig{ListenAddr: "0.0.0.0:8080"}
	if err := decodeFile(path, &cfg); err != nil {
		return AppConfig{}, err
	}
	for i := range cfg.Credentials {
		cfg.Credentials[i].Token = readEnv(getenv, cfg.Credentials[i].TokenEnv)
	}
	if cfg.Detector != nil {
		cfg.Detector.Token = readEnv(getenv, cfg.Detector.TokenEnv)
	}
	cfg.Evidence.Token = readEnv(getenv, cfg.Evidence.TokenEnv)
	for i := range cfg.Accounts {
		cfg.Accounts[i].Password = readEnv(getenv, cfg.Accounts[i].PasswordEnv)
	}
	if err := cfg.validate(); err != nil {
		return AppConfig{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// LoadSyncConfig reads the config file at path, reads secrets from the
// environment and validates the result. The error lists every problem found.
func LoadSyncConfig(path string) (SyncConfig, error) {
	return loadSyncConfig(path, os.Getenv, true)
}

// LoadSignerConfig reads the sync config file at path for a command that
// only signs and posts job receipts. It skips target_url and the
// integration credential, and leaves Token empty.
func LoadSignerConfig(path string) (SyncConfig, error) {
	return loadSyncConfig(path, os.Getenv, false)
}

func loadSyncConfig(path string, getenv func(string) string, calls bool) (SyncConfig, error) {
	var cfg SyncConfig
	if err := decodeFile(path, &cfg); err != nil {
		return SyncConfig{}, err
	}
	if calls {
		cfg.Token = readEnv(getenv, cfg.TokenEnv)
		cfg.BookingToken = readEnv(getenv, cfg.BookingTokenEnv)
		for i := range cfg.SignInAccounts {
			cfg.SignInAccounts[i].Password = readEnv(getenv, cfg.SignInAccounts[i].PasswordEnv)
		}
		for i := range cfg.RareSignInAccounts {
			cfg.RareSignInAccounts[i].Password = readEnv(getenv, cfg.RareSignInAccounts[i].PasswordEnv)
		}
	}
	cfg.Evidence.Token = readEnv(getenv, cfg.Evidence.TokenEnv)
	var keyErr error
	if encoded := readEnv(getenv, cfg.SchedulerKeyEnv); encoded != "" {
		cfg.SchedulerKey, keyErr = receipt.ParsePrivateKey(encoded)
	}
	if err := cfg.validate(calls, keyErr); err != nil {
		return SyncConfig{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func decodeFile(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("config %s: decode: %w", path, err)
	}
	return nil
}

func readEnv(getenv func(string) string, name string) string {
	if name == "" {
		return ""
	}
	return getenv(name)
}

// problems collects config errors. The messages name fields and
// environment variables, never secret values.
type problems []error

func (p *problems) add(format string, args ...any) {
	*p = append(*p, fmt.Errorf(format, args...))
}

// err joins the problems. what names the checked thing, such as "config".
func (p problems) err(what string) error {
	if len(p) == 0 {
		return nil
	}
	return fmt.Errorf("invalid %s:\n%w", what, errors.Join(p...))
}

func (p *problems) ref(field, value string) {
	switch {
	case value == "":
		p.add("%s is required", field)
	case len(value) > maxRefBytes:
		p.add("%s exceeds %d bytes", field, maxRefBytes)
	}
}

func (p *problems) secret(field, env, value string) {
	switch {
	case env == "":
		p.add("%s is required", field)
	case value == "":
		p.add("%s: environment variable %s is unset or empty", field, env)
	}
}

func (p *problems) endpoint(field string, e Endpoint) {
	if err := checkBaseURL(e.URL); err != nil {
		p.add("%s.url: %v", field, err)
	}
	p.secret(field+".token_env", e.TokenEnv, e.Token)
}

func checkBaseURL(raw string) error {
	if raw == "" {
		return errors.New("is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("is not a valid URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("must be an absolute http or https URL")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("must not have a query or fragment")
	}
	return nil
}

func (c AppConfig) validate() error {
	var p problems
	if c.ListenAddr == "" {
		p.add("listen_addr is required")
	}
	p.ref("service", c.Service)
	p.ref("environment", c.Environment)
	p.ref("source", c.Source)
	if len(c.Credentials) == 0 {
		p.add("credentials must list at least one credential")
	}
	owners := map[string]string{}
	for i, cr := range c.Credentials {
		field := fmt.Sprintf("credentials[%d]", i)
		p.ref(field+".credential_ref", cr.CredentialRef)
		p.ref(field+".integration_ref", cr.IntegrationRef)
		p.secret(field+".token_env", cr.TokenEnv, cr.Token)
		if cr.Token == "" {
			continue
		}
		if other, ok := owners[cr.Token]; ok {
			p.add("%s.token_env: the token in %s is also used by %s", field, cr.TokenEnv, other)
		}
		owners[cr.Token] = field
	}
	for i, cr := range c.Credentials {
		if len(cr.DisplayName) > maxRefBytes {
			p.add("credentials[%d].display_name exceeds %d bytes", i, maxRefBytes)
		}
		// The admin port takes a session ref where it takes a credential
		// ref, so the two must never look alike.
		if sessionRefPattern.MatchString(cr.CredentialRef) {
			p.add("credentials[%d].credential_ref has the form of a session ref", i)
		}
	}
	p.accounts(c.Accounts)
	if c.Detector != nil {
		p.endpoint("detector", *c.Detector)
	}
	p.endpoint("evidence", c.Evidence)
	if a := c.Admin; a != nil {
		switch {
		case a.ListenAddr == "":
			p.add("admin.listen_addr is required")
		case portOf(a.ListenAddr) == portOf(c.ListenAddr):
			p.add("admin.listen_addr must use another port than listen_addr, which the Fly proxy serves")
		}
		if !actionsig.ValidApp(a.App) {
			p.add("admin.app must be the app's Fly name: lower-case letters, digits and dashes")
		}
		if err := wakesig.CheckKeyID(a.WakeSigning.KeyID); err != nil {
			p.add("admin.wake_signing.key_id: %v", err)
		}
		if _, err := wakesig.ParsePublicKey(a.WakeSigning.PublicKey); err != nil {
			p.add("admin.wake_signing.public_key: %v", err)
		}
	}
	return p.err("config")
}

// accounts checks the accounts. A missing password is no error: the
// account then cannot sign in.
func (p *problems) accounts(accounts []AppAccount) {
	usernames, refs := map[string]string{}, map[string]string{}
	total := 0
	for i, a := range accounts {
		field := fmt.Sprintf("accounts[%d]", i)
		p.login(field, a.Username, a.PasswordEnv, a.Password)
		if other, ok := usernames[a.Username]; ok && a.Username != "" {
			p.add("%s.username is also the username of %s", field, other)
		}
		usernames[a.Username] = field
		p.ref(field+".account_ref", a.AccountRef)
		if other, ok := refs[a.AccountRef]; ok && a.AccountRef != "" {
			p.add("%s.account_ref is also the account_ref of %s", field, other)
		}
		refs[a.AccountRef] = field
		if a.CustomerRecords < 0 || a.CustomerRecords > maxCustomerRecords {
			p.add("%s.customer_records must be between 0 and %d", field, maxCustomerRecords)
		}
		total += a.CustomerRecords
	}
	if total > DatasetSize {
		p.add("accounts own %d customer records together, but the dataset holds %d", total, DatasetSize)
	}
}

// login checks a username and the variable that holds its password.
func (p *problems) login(field, username, passwordEnv, password string) {
	switch {
	case username == "":
		p.add("%s.username is required", field)
	case len(username) > maxLoginField:
		p.add("%s.username exceeds %d bytes", field, maxLoginField)
	}
	if passwordEnv == "" {
		p.add("%s.password_env is required", field)
	}
	if len(password) > maxLoginField {
		p.add("%s.password_env: the password in %s exceeds %d bytes", field, passwordEnv, maxLoginField)
	}
}

// portOf returns the port of a listen address such as ":8081" or
// "0.0.0.0:8080", or the whole address when it has none.
func portOf(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil {
		return port
	}
	return addr
}

// validate checks the config. calls says whether the caller sends requests
// to the analytics API, which needs target_url and the integration token.
// The sync job may leave out scheduler_key_env and evidence together: it
// then signs and posts no receipt. A command that only signs needs both.
// A missing booking token is no error: the job then sends no bookings. Nor
// is a missing password of a sign-in account: the job then skips it. An
// account is familiar or rare, never both.
func (c SyncConfig) validate(calls bool, keyErr error) error {
	var p problems
	if calls {
		if err := checkBaseURL(c.TargetURL); err != nil {
			p.add("target_url: %v", err)
		}
		p.secret("token_env", c.TokenEnv, c.Token)
		// A revoke of the sync job's key must leave the bookings working.
		if c.BookingToken != "" && c.BookingToken == c.Token {
			p.add("booking_token_env: the token in %s is also the sync job's token in %s; the booking app needs a credential of its own",
				c.BookingTokenEnv, c.TokenEnv)
		}
	}
	p.ref("credential_ref", c.CredentialRef)
	p.ref("dataset_scope", c.DatasetScope)
	usernames := map[string]string{}
	for _, list := range []struct {
		key      string
		accounts []SignInAccount
	}{{"sign_in_accounts", c.SignInAccounts}, {"rare_sign_in_accounts", c.RareSignInAccounts}} {
		for i, a := range list.accounts {
			field := fmt.Sprintf("%s[%d]", list.key, i)
			p.login(field, a.Username, a.PasswordEnv, a.Password)
			if other, ok := usernames[a.Username]; ok && a.Username != "" {
				p.add("%s.username is also the username of %s", field, other)
			}
			usernames[a.Username] = field
		}
	}
	if iv := time.Duration(c.RareSignInInterval); iv != 0 && (iv < minRareSignInInterval || iv > maxRareSignInInterval) {
		p.add("rare_sign_in_interval must be between %s and %s", minRareSignInInterval, maxRareSignInInterval)
	}
	if calls && c.SchedulerKeyEnv == "" {
		if c.Evidence != (Endpoint{}) {
			p.add("evidence is set, but scheduler_key_env is not: without a key the sync job posts no receipt")
		}
		return p.err("config")
	}
	p.endpoint("evidence", c.Evidence)
	switch {
	case c.SchedulerKeyEnv == "":
		p.add("scheduler_key_env is required")
	case keyErr != nil:
		p.add("scheduler_key_env: environment variable %s: %w", c.SchedulerKeyEnv, keyErr)
	case c.SchedulerKey == nil:
		p.add("scheduler_key_env: environment variable %s is unset or empty", c.SchedulerKeyEnv)
	}
	return p.err("config")
}
