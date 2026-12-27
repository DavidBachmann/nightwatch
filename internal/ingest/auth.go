package ingest

import (
	"crypto/sha256"
	"crypto/subtle"
	"strings"
)

// Source is an approved collector: its name, its bearer token and the event
// kinds it may send.
type Source struct {
	Name  string
	Token string
	Kinds []string
}

// Authenticator maps bearer tokens to sources. It keeps only token digests.
type Authenticator struct {
	entries []tokenEntry
}

type tokenEntry struct {
	digest [sha256.Size]byte
	source Source
}

// NewAuthenticator returns an Authenticator for sources. Each source needs a
// distinct, non-empty token.
func NewAuthenticator(sources []Source) *Authenticator {
	a := &Authenticator{}
	for _, s := range sources {
		digest := sha256.Sum256([]byte(s.Token))
		s.Token = ""
		a.entries = append(a.entries, tokenEntry{digest: digest, source: s})
	}
	return a
}

// Authenticate returns the source for an Authorization header value of the
// form "Bearer <token>". The returned Source has no token.
func (a *Authenticator) Authenticate(authorization string) (Source, bool) {
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return Source{}, false
	}
	// Comparing fixed-size digests in constant time keeps the token length
	// and content out of the response timing.
	digest := sha256.Sum256([]byte(token))
	var found Source
	matched := false
	for _, e := range a.entries {
		if subtle.ConstantTimeCompare(digest[:], e.digest[:]) == 1 {
			found = e.source
			matched = true
		}
	}
	return found, matched
}
