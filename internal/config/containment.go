package config

import (
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/actionsig"
	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// Containment turns on assisted containment, in the "containment" section.
// A case may then offer one narrow action on an application listed here:
// the revoke of the integration credential that it names, or, for a
// sign-in failure case, the invalidation of the session that its checked
// report names. On an application with account_reset, a sign-in failure
// case offers the reset of that session's account instead. A person
// approves the action on the case page, and the responder Sprite carries
// it out. An empty section offers no action.
type Containment struct {
	Responder Responder        `json:"responder"`
	Apps      []ContainmentApp `json:"apps"`
}

// Enabled reports whether the section lists an application.
func (c Containment) Enabled() bool { return len(c.Apps) > 0 }

// Responder is the responder Sprite. The detector wakes it through its URL
// with the Sprites token and a request that the wake key signs.
type Responder struct {
	URL      string `json:"url"`
	TokenEnv string `json:"token_env"`
	Token    string `json:"-"`
	// Timeout bounds one run on the responder, from the wake to its
	// answer.
	Timeout Duration `json:"timeout"`
	// Sprite is the responder Sprite's name, which the case page shows. It
	// is optional.
	Sprite string `json:"sprite,omitempty"`
}

// ContainmentApp is one application with an admin port that revokes a
// credential, invalidates a session or resets an account on a signed
// action.
type ContainmentApp struct {
	// App is the application's Fly name. A signed action names it, and the
	// responder's config maps it to the admin URL.
	App string `json:"app"`
	// Name is the application as the case page names it.
	Name string `json:"name"`
	// Feed is the paired feed of the application's logs. The detector counts
	// the effect of a revoke there. Empty checks no effect.
	Feed string `json:"feed,omitempty"`
	// Reversal says how a person undoes the revoke, such as "Issue a new
	// key".
	Reversal string `json:"reversal"`
	// Credentials are the credentials that a case may offer to revoke. A
	// credential outside this list is never a target.
	Credentials []ContainmentCredential `json:"credentials"`
	// Sessions lets a sign-in failure case of Feed offer to invalidate one
	// session of the application. A session ref matches when it starts
	// with the session_prefix of the feed's sign_in section. Sessions are
	// dynamic, so the config lists none of them.
	Sessions bool `json:"sessions,omitempty"`
	// AccountReset says that the admin port also resets an account: it
	// ends every session of the account and refuses the old password until
	// the account sets a new one. A sign-in failure case then offers that
	// reset for the account of the session that its checked report names,
	// instead of ending the one session. It needs Sessions. The detector counts
	// its effect only when Feed's mapping trusts a tenant_ref field that
	// names the account.
	AccountReset bool `json:"account_reset,omitempty"`
}

// ContainmentCredential is one credential that a revoke may target, with
// the name that the case page shows for it.
type ContainmentCredential struct {
	CredentialRef string `json:"credential_ref"`
	Name          string `json:"name"`
}

// Bounds of the containment section.
const (
	DefaultResponderTimeout = Duration(150 * time.Second)
	minResponderTimeout     = Duration(30 * time.Second)
	maxResponderTimeout     = Duration(300 * time.Second)
	maxContainmentApps      = 16
	maxContainmentCreds     = 32
	maxReversalRunes        = 120
)

// App returns the application whose list holds credential, and false when
// none does.
func (c Containment) App(credential string) (ContainmentApp, ContainmentCredential, bool) {
	for _, a := range c.Apps {
		for _, cr := range a.Credentials {
			if cr.CredentialRef == credential {
				return a, cr, true
			}
		}
	}
	return ContainmentApp{}, ContainmentCredential{}, false
}

// AppNamed returns the application with the Fly name app, and false when
// the section lists none.
func (c Containment) AppNamed(app string) (ContainmentApp, bool) {
	for _, a := range c.Apps {
		if a.App == app {
			return a, true
		}
	}
	return ContainmentApp{}, false
}

// SessionApp returns the application whose sessions a case of feed may
// offer to invalidate, when sessionRef is one of them: the application
// lists sessions and names feed, and the ref starts with the session
// prefix of feed. feeds are the paired feeds of the config.
func (c Containment) SessionApp(feeds []Feed, feed, sessionRef string) (ContainmentApp, bool) {
	prefix := ""
	for _, f := range feeds {
		if f.Name == feed {
			prefix = f.SignIn.SessionPrefix
			break
		}
	}
	if feed == "" || prefix == "" || len(sessionRef) <= len(prefix) || !strings.HasPrefix(sessionRef, prefix) ||
		!observe.ValidRef(sessionRef) || !actionsig.ValidRef(sessionRef) {
		return ContainmentApp{}, false
	}
	for _, a := range c.Apps {
		if a.Sessions && a.Feed == feed {
			return a, true
		}
	}
	return ContainmentApp{}, false
}

func (c Config) containmentProblems() []error {
	ct := c.Containment
	if !ct.Enabled() {
		return nil
	}
	var problems []error
	add := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	r := ct.Responder
	if err := checkBaseURL(r.URL); err != nil {
		add("containment.responder.url %v", err)
	}
	switch {
	case r.TokenEnv == "":
		add("containment.responder.token_env is required")
	case r.Token == "":
		add("containment.responder: environment variable %s is unset or empty", r.TokenEnv)
	}
	if r.Timeout < minResponderTimeout || r.Timeout > maxResponderTimeout {
		add("containment.responder.timeout must be between %s and %s", time.Duration(minResponderTimeout), time.Duration(maxResponderTimeout))
	}
	if len(ct.Apps) > maxContainmentApps {
		add("containment.apps may list at most %d applications", maxContainmentApps)
	}
	feeds := map[string]bool{}
	prefixes := map[string]string{}
	for _, f := range c.Feeds {
		feeds[f.Name] = true
		prefixes[f.Name] = f.SignIn.SessionPrefix
	}
	apps, creds, sessionFeeds := map[string]bool{}, map[string]string{}, map[string]string{}
	for i, a := range ct.Apps {
		field := fmt.Sprintf("containment.apps[%d]", i)
		if !actionsig.ValidApp(a.App) {
			add("%s.app must be the application's Fly name", field)
		} else if apps[a.App] {
			add("%s.app %q is a duplicate", field, a.App)
		}
		apps[a.App] = true
		if a.Name == "" || !displayName(a.Name) {
			add("%s.name must be 1 to %d characters, without control or format characters", field, maxDisplayNameRunes)
		}
		if a.Feed != "" && !feeds[a.Feed] {
			add("%s.feed must name a paired feed in feeds", field)
		}
		if !plainText(a.Reversal, maxReversalRunes) {
			add("%s.reversal must be 1 to %d characters, without control or format characters", field, maxReversalRunes)
		}
		if a.AccountReset && !a.Sessions {
			add("%s.account_reset needs sessions set to true", field)
		}
		prefix := ""
		if a.Sessions {
			prefix = prefixes[a.Feed]
			switch other, dup := sessionFeeds[a.Feed]; {
			case a.Feed == "" || prefix == "":
				add("%s.sessions needs a feed whose sign_in section names a session_prefix", field)
			case dup:
				add("%s.sessions: the sessions of feed %q already belong to %s", field, a.Feed, other)
			default:
				sessionFeeds[a.Feed] = field
			}
		}
		// An application with sessions may list no credential.
		switch n := len(a.Credentials); {
		case a.Sessions && n > maxContainmentCreds:
			add("%s.credentials may list at most %d credentials", field, maxContainmentCreds)
		case !a.Sessions && (n == 0 || n > maxContainmentCreds):
			add("%s.credentials must list 1 to %d credentials", field, maxContainmentCreds)
		}
		for j, cr := range a.Credentials {
			cf := fmt.Sprintf("%s.credentials[%d]", field, j)
			switch other, dup := creds[cr.CredentialRef]; {
			case !observe.ValidRef(cr.CredentialRef) || !actionsig.ValidRef(cr.CredentialRef):
				add("%s.credential_ref must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'", cf)
			case dup:
				add("%s.credential_ref %q is also listed in %s; one credential belongs to one application", cf, cr.CredentialRef, other)
			case prefix != "" && strings.HasPrefix(cr.CredentialRef, prefix):
				add("%s.credential_ref %q starts with the session prefix %q of the application's sessions", cf, cr.CredentialRef, prefix)
			default:
				creds[cr.CredentialRef] = cf
			}
			if cr.Name == "" || !displayName(cr.Name) {
				add("%s.name must be 1 to %d characters, without control or format characters", cf, maxDisplayNameRunes)
			}
		}
	}
	return problems
}

// plainText reports whether s holds 1 to max characters that a page may
// show as they are.
func plainText(s string, max int) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > max {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// String returns the responder settings as JSON without the token.
func (r Responder) String() string { return redactedJSON(r) }

// GoString makes %#v print the redacted JSON too.
func (r Responder) GoString() string { return r.String() }

// LogValue keeps the token out of logs.
func (r Responder) LogValue() slog.Value { return slog.StringValue(r.String()) }
