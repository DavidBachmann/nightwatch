package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// readTokenTTL is how long a new log token works.
const readTokenTTL = 365 * 24 * time.Hour

// Feed is an app that one setup run connects beside its own work. Its steps
// stand in setup's plan, so one question covers everything. Each step checks
// what exists, so a run after a failure continues.
type Feed struct {
	App string
	// DetectorConfig is the new deploy/detector.json. Setup renders from it,
	// and writes the file only when the detector can load the result. OldConfig
	// is what the file held when the command read it, or nil without a file.
	DetectorConfig, OldConfig []byte
	// Mapping is the approved mapping, and MappingPath its place on the
	// detector's volume. MappingThere says that FindMapping saw it there.
	Mapping      []byte
	MappingPath  string
	MappingThere bool
	// TokenEnv names the secret with the log token. Setup creates one only
	// when the detector has none.
	TokenEnv string
	// Digest identifies the feed's entry, and Binding its mapping, app,
	// environment and routes.
	Digest, Binding string
	// History sends the app's earlier requests, which HistoryText describes.
	// Nil means that there are none to send.
	History     func(ctx context.Context) error
	HistoryText string
	// Added are the routes that the entry adds to an old one. When there are
	// any, the history of the old entry still counts.
	Added []string
	// NoHistory records whether the run ended without the app's logs. Nil
	// keeps the record of an earlier run.
	NoHistory *bool
	// Deployed says that this run deployed the detector. Setup sets it.
	Deployed bool
}

// FeedState says how far nightwatch connect came with one app.
type FeedState struct {
	// Done is the digest of the entry that a complete run deployed. It is
	// empty after a run that stopped.
	Done string `json:"done,omitempty"`
	// History is the binding for which the detector has the history.
	History string `json:"history,omitempty"`
	// Added are the routes of a run that only adds routes and stopped.
	Added []string `json:"added,omitempty"`
	// NoHistory says that the last run that wanted the app's logs got none.
	NoHistory bool `json:"no_history,omitempty"`
}

// LastRun returns options that repeat the last setup run of a checkout
// without its questions, and how far each connected app came.
func LastRun(repo string) (Options, map[string]FeedState, error) {
	if err := checkRepo(repo); err != nil {
		return Options{}, nil, err
	}
	s, err := loadState(repo)
	if err != nil {
		return Options{}, nil, err
	}
	if s.Prefix == "" || s.Org == "" {
		return Options{}, nil, fmt.Errorf("no setup ran in %s; run nightwatch setup there first, or go to the checkout that set up Nightwatch", repo)
	}
	routes, err := readRoutes(repo)
	if err != nil {
		return Options{}, nil, err
	}
	o := Options{Repo: repo, Org: s.Org, Prefix: s.Prefix, Demo: s.Demo, Containment: s.Containment}
	if routes.resend != "" {
		o.Email, o.From = s.Email, s.From
	}
	return o, s.Feeds, nil
}

var appFile = regexp.MustCompile(`^[a-z0-9-]+$`)

// ErrBrokenCopy means that the detector's volume holds a mapping that broke
// off. fly never replaces a file.
var ErrBrokenCopy = errors.New(`the copy of the mapping on the detector is broken, and fly cannot replace it. ` +
	`Copy the mapping under another name and pair the app by hand, as "Pair a live feed" in docs/deploy.md shows`)

// FindMapping returns the place of a mapping on the detector's volume, and
// whether it is there already. The name holds a part of the mapping's hash,
// so the running detector keeps the file that it reads.
func FindMapping(ctx context.Context, fly Fly, detector, app string, mapping []byte) (path string, there bool, err error) {
	if !appFile.MatchString(app) {
		return "", false, errors.New("the app name cannot be a part of a file name")
	}
	sum := sha256.Sum256(mapping)
	path = "/data/" + app + "-mapping-" + hex.EncodeToString(sum[:6]) + ".json"
	data, err := ReadRemote(ctx, fly, detector, path)
	switch {
	case ctx.Err() != nil:
		return "", false, ctx.Err()
	case err != nil:
		// Any failure counts as a missing file. When the cause is another
		// one, the copy fails too and names it.
		return path, false, nil
	case !bytes.Equal(data, mapping):
		return "", false, fmt.Errorf("%s: %w", path, ErrBrokenCopy)
	}
	return path, true, nil
}

// ReadRemote returns a small file from an app's Machine.
func ReadRemote(ctx context.Context, fly Fly, app, path string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "nightwatch-file-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	local := filepath.Join(dir, "file")
	if err := fly.GetFile(ctx, app, path, local); err != nil {
		return nil, err
	}
	return os.ReadFile(local)
}

func (r *run) mappingStep(f *Feed) *step {
	detector := r.n.detector()
	return &step{
		name: "log mapping of " + f.App,
		check: func(context.Context) (Status, string) {
			if f.MappingThere {
				return Exists, ""
			}
			return Create, "copy it to " + f.MappingPath + " on " + detector
		},
		apply: func(ctx context.Context) error {
			dir, err := r.tempDir()
			if err != nil {
				return err
			}
			local := filepath.Join(dir, "mapping.json")
			if err := os.WriteFile(local, f.Mapping, 0o600); err != nil {
				return err
			}
			if err := r.deps.Fly.PutFile(ctx, detector, local, f.MappingPath); err != nil {
				return err
			}
			got, err := ReadRemote(ctx, r.deps.Fly, detector, f.MappingPath)
			if err != nil {
				return fmt.Errorf("read the copy back: %w", err)
			}
			if !bytes.Equal(got, f.Mapping) {
				return fmt.Errorf("%s: %w", f.MappingPath, ErrBrokenCopy)
			}
			r.say("copied the mapping to %s and read it back", f.MappingPath)
			return nil
		},
	}
}

func (r *run) logTokenName() string { return "log token for " + r.n.detector() }

func (r *run) logTokenStep(f *Feed) *step {
	detector := r.n.detector()
	return &step{
		name: r.logTokenName(),
		check: func(context.Context) (Status, string) {
			if slices.Contains(r.secretNames[detector], f.TokenEnv) {
				return Exists, ""
			}
			return Create, fmt.Sprintf("a read-only Fly token that can read the logs of every app in %s, valid one year;\nstored as the %s secret %s",
				r.org, detector, f.TokenEnv)
		},
		apply: func(ctx context.Context) error {
			if err := r.configUnchanged(f); err != nil {
				return err
			}
			token, err := r.deps.Fly.CreateReadToken(ctx, r.org, detector+"-logs", readTokenTTL)
			if err != nil {
				return err
			}
			// Only a deploy brings a staged secret to the Machine, also when
			// this run stops right after it.
			delete(r.state.Deployed, detector)
			if err := r.saveState(); err != nil {
				return err
			}
			line := []byte(f.TokenEnv + "=" + token + "\n")
			defer clear(line)
			if err := r.deps.Fly.ImportSecrets(ctx, detector, line); err != nil {
				return fmt.Errorf("%w; the Fly token %s-logs exists but is not stored; fly tokens list shows it, so that you can revoke it", err, detector)
			}
			r.say("stored a read-only token, valid until %s, as the %s secret %s",
				r.deps.Now().Add(readTokenTTL).UTC().Format(time.DateOnly), detector, f.TokenEnv)
			return nil
		},
	}
}

var errConfigChanged = errors.New("deploy/detector.json changed while this command ran; run it again")

// configUnchanged refuses to lose an edit, or the work of another run.
func (r *run) configUnchanged(f *Feed) error {
	disk, err := readOptional(OperatorConfigPath(r.opts.Repo, "detector"))
	if err == nil && ((disk == nil) != (f.OldConfig == nil) || !bytes.Equal(disk, f.OldConfig)) {
		err = errConfigChanged
	}
	return err
}

func (r *run) detectorConfigStep(f *Feed) *step {
	path := OperatorConfigPath(r.opts.Repo, "detector")
	return &step{
		name: "feed of " + f.App,
		check: func(context.Context) (Status, string) {
			if err := r.configUnchanged(f); err != nil {
				return Stop, err.Error()
			}
			switch {
			case f.OldConfig == nil:
				return Create, "write it to a new deploy/detector.json, from the example"
			case !bytes.Equal(f.OldConfig, f.DetectorConfig):
				return Change, "write it to deploy/detector.json"
			}
			return Exists, ""
		},
		apply: func(context.Context) error {
			if err := r.configUnchanged(f); err != nil {
				return err
			}
			// From here on, the config pairs the app, and only this record says
			// that the run did not finish.
			err := r.saveFeed(f.App, func(s *FeedState) {
				s.Done, s.Added = "", f.Added
				if len(f.Added) > 0 && s.History != "" {
					s.History = f.Binding
				}
			})
			if err != nil {
				return err
			}
			info, statErr := os.Stat(path)
			if err := writePublic(path, f.DetectorConfig); err != nil {
				return err
			}
			if statErr == nil {
				if err := os.Chmod(path, info.Mode().Perm()); err != nil {
					return err
				}
			}
			r.say("wrote deploy/detector.json")
			return nil
		},
	}
}

func (r *run) historyStep(f *Feed) *step {
	return &step{
		name: "history of " + f.App,
		check: func(context.Context) (Status, string) {
			if r.state.Feeds[f.App].History == f.Binding {
				return Exists, ""
			}
			return Create, f.HistoryText
		},
		apply: func(ctx context.Context) error {
			if err := f.History(ctx); err != nil {
				return err
			}
			return r.saveFeed(f.App, func(s *FeedState) { s.History, s.NoHistory = f.Binding, false })
		},
	}
}

func (r *run) feedDone() error {
	f := r.opts.Feed
	return r.saveFeed(f.App, func(s *FeedState) {
		s.Done, s.Added = f.Digest, nil
		if f.NoHistory != nil {
			s.NoHistory = *f.NoHistory
		}
	})
}

func (r *run) saveFeed(app string, change func(*FeedState)) error {
	if r.state.Feeds == nil {
		r.state.Feeds = map[string]FeedState{}
	}
	s := r.state.Feeds[app]
	change(&s)
	r.state.Feeds[app] = s
	return r.saveState()
}
