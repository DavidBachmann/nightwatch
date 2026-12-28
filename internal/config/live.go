package config

import (
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/DavidBachmann/nightwatch/internal/observe"
)

// Live names the one credential that the operator's live view follows, in
// the "live" section: a paired feed, one operation and one credential. An
// empty section turns the view off, and the view then says how to set it.
// DisplayName is the name that the view shows for the credential. It
// defaults to the credential ref.
type Live struct {
	Feed          string `json:"feed"`
	Operation     string `json:"operation"`
	CredentialRef string `json:"credential_ref"`
	DisplayName   string `json:"display_name,omitempty"`
}

// Enabled reports whether the section names a credential to follow.
func (l Live) Enabled() bool { return l != Live{} }

// Name is the name that the live view shows for the credential.
func (l Live) Name() string {
	if l.DisplayName != "" {
		return l.DisplayName
	}
	return l.CredentialRef
}

const maxDisplayNameRunes = 64

func (c Config) liveProblems() []error {
	l := c.Live
	if !l.Enabled() {
		return nil
	}
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}
	found := false
	for _, f := range c.Feeds {
		found = found || f.Name == l.Feed
	}
	if !found {
		add("live.feed must name a paired feed in feeds")
	}
	if !observe.ValidOperation(l.Operation) {
		add("live.operation must be an upper-case method, one space and a route template, such as \"GET /items/:id\"")
	}
	if !observe.ValidRef(l.CredentialRef) {
		add("live.credential_ref must be 1 to 128 letters, digits, '.', ':', '/', '-' or '_'")
	}
	if !displayName(l.DisplayName) {
		add("live.display_name must be at most %d characters, without control or format characters", maxDisplayNameRunes)
	}
	return problems
}

// displayName reports whether s is a name that a page may show as it is.
func displayName(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxDisplayNameRunes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}
