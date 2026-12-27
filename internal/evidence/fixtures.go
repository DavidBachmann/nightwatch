package evidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Fixture file names inside Config.FixturesDir.
const (
	identitiesFile  = "identities.json"
	deploymentsFile = "deployments.json"
)

// fixtures is the identity and deployment history loaded at startup. It is
// read-only after load. The zero value means that no source is configured.
type fixtures struct {
	identities map[string]identity
	// releases maps a service to its releases, oldest first.
	releases map[string][]release
}

// configured reports whether the service loaded a fixtures directory.
func (f fixtures) configured() bool { return f.identities != nil }

type identity struct {
	CredentialRef string
	Status        string
	CreatedAt     time.Time
	Scopes        []string
	ScopeChanges  []scopeChange
	LastRotatedAt *time.Time
}

type scopeChange struct {
	At      time.Time `json:"at"`
	Added   []string  `json:"added"`
	Removed []string  `json:"removed"`
}

type release struct {
	Ref         string
	DeployedAt  time.Time
	ImageDigest string
}

type identitiesJSON struct {
	Credentials []struct {
		CredentialRef  string   `json:"credential_ref"`
		Status         string   `json:"status"`
		CreatedDaysAgo int      `json:"created_days_ago"`
		Scopes         []string `json:"scopes"`
		ScopeChanges   []struct {
			At      fixtureTime `json:"at"`
			Added   []string    `json:"added"`
			Removed []string    `json:"removed"`
		} `json:"scope_changes"`
		LastRotatedDaysAgo *int `json:"last_rotated_days_ago"`
	} `json:"credentials"`
}

type deploymentsJSON struct {
	Services []struct {
		Service  string `json:"service"`
		Releases []struct {
			ReleaseRef  string      `json:"release_ref"`
			DeployedAt  fixtureTime `json:"deployed_at"`
			ImageDigest string      `json:"image_digest"`
		} `json:"releases"`
	} `json:"services"`
}

// fixtureTime is an RFC 3339 time or a negative Go duration such as "-72h",
// which means that long before the service loaded its fixtures. The relative
// form keeps demo fixtures current without editing them.
type fixtureTime string

func (f fixtureTime) resolve(loadedAt time.Time) (time.Time, error) {
	s := string(f)
	if strings.HasPrefix(s, "-") {
		d, err := time.ParseDuration(s)
		if err != nil {
			return time.Time{}, fmt.Errorf("%q is not a negative duration such as \"-72h\"", s)
		}
		return loadedAt.Add(d), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither an RFC 3339 time nor a negative duration", s)
	}
	return t.UTC(), nil
}

const day = 24 * time.Hour

// loadFixtures reads the fixture files in dir. Relative times resolve
// against loadedAt. The error lists every problem found.
func loadFixtures(dir string, loadedAt time.Time) (fixtures, error) {
	f := fixtures{identities: map[string]identity{}, releases: map[string][]release{}}
	var problems []error
	add := func(file, format string, args ...any) {
		problems = append(problems, fmt.Errorf("%s: %s", file, fmt.Sprintf(format, args...)))
	}

	var ids identitiesJSON
	if err := readFixture(filepath.Join(dir, identitiesFile), &ids); err != nil {
		problems = append(problems, err)
	}
	for i, c := range ids.Credentials {
		at := fmt.Sprintf("credentials[%d]", i)
		if c.CredentialRef == "" {
			add(identitiesFile, "%s.credential_ref is required", at)
			continue
		}
		if _, dup := f.identities[c.CredentialRef]; dup {
			add(identitiesFile, "%s.credential_ref %q is a duplicate", at, c.CredentialRef)
		}
		if c.Status == "" {
			add(identitiesFile, "%s.status is required", at)
		}
		if c.CreatedDaysAgo < 0 {
			add(identitiesFile, "%s.created_days_ago must not be negative", at)
		}
		id := identity{
			CredentialRef: c.CredentialRef,
			Status:        c.Status,
			CreatedAt:     loadedAt.Add(-time.Duration(c.CreatedDaysAgo) * day),
			Scopes:        c.Scopes,
		}
		if c.LastRotatedDaysAgo != nil {
			if *c.LastRotatedDaysAgo < 0 {
				add(identitiesFile, "%s.last_rotated_days_ago must not be negative", at)
			}
			t := loadedAt.Add(-time.Duration(*c.LastRotatedDaysAgo) * day)
			id.LastRotatedAt = &t
		}
		for j, sc := range c.ScopeChanges {
			t, err := sc.At.resolve(loadedAt)
			if err != nil {
				add(identitiesFile, "%s.scope_changes[%d].at: %v", at, j, err)
				continue
			}
			id.ScopeChanges = append(id.ScopeChanges, scopeChange{At: t, Added: sc.Added, Removed: sc.Removed})
		}
		f.identities[c.CredentialRef] = id
	}

	var deps deploymentsJSON
	if err := readFixture(filepath.Join(dir, deploymentsFile), &deps); err != nil {
		problems = append(problems, err)
	}
	for i, s := range deps.Services {
		at := fmt.Sprintf("services[%d]", i)
		if s.Service == "" {
			add(deploymentsFile, "%s.service is required", at)
			continue
		}
		if _, dup := f.releases[s.Service]; dup {
			add(deploymentsFile, "%s.service %q is a duplicate", at, s.Service)
		}
		refs := map[string]bool{}
		rels := []release{}
		for j, r := range s.Releases {
			rat := fmt.Sprintf("%s.releases[%d]", at, j)
			if r.ReleaseRef == "" {
				add(deploymentsFile, "%s.release_ref is required", rat)
			} else if refs[r.ReleaseRef] {
				add(deploymentsFile, "%s.release_ref %q is a duplicate", rat, r.ReleaseRef)
			}
			refs[r.ReleaseRef] = true
			if r.ImageDigest == "" {
				add(deploymentsFile, "%s.image_digest is required", rat)
			}
			t, err := r.DeployedAt.resolve(loadedAt)
			if err != nil {
				add(deploymentsFile, "%s.deployed_at: %v", rat, err)
				continue
			}
			rels = append(rels, release{Ref: r.ReleaseRef, DeployedAt: t, ImageDigest: r.ImageDigest})
		}
		slices.SortStableFunc(rels, func(a, b release) int { return a.DeployedAt.Compare(b.DeployedAt) })
		f.releases[s.Service] = rels
	}

	if len(problems) > 0 {
		return fixtures{}, fmt.Errorf("invalid fixtures in %s:\n%w", dir, errors.Join(problems...))
	}
	return f, nil
}

func readFixture(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%s: decode: %w", filepath.Base(path), err)
	}
	return nil
}
