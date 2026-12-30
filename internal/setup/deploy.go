package setup

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// sourceDigest hashes the inputs of the image and the Sprite binary: the
// Go sources without tests, the module files, the Dockerfile and the
// evidence fixtures. A change to any of them makes setup deploy and
// install again.
func sourceDigest(repo string) (string, error) {
	var files []string
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(repo, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type().IsRegular() && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("hash the sources: %w", err)
		}
	}
	for _, f := range []string{"go.mod", "go.sum", "Dockerfile", "fixtures/evidence/identities.json", "fixtures/evidence/deployments.json"} {
		if _, err := os.Stat(filepath.Join(repo, f)); err == nil {
			files = append(files, filepath.Join(repo, f))
		}
	}
	slices.Sort(files)
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", fmt.Errorf("hash the sources: %w", err)
		}
		rel, _ := filepath.Rel(repo, f)
		fmt.Fprintf(h, "%s\x00%d\x00", filepath.ToSlash(rel), len(b))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func digest(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d\x00", len(p))
		h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// imageDigest covers everything in the image: the sources and the four
// configs that the Dockerfile copies.
func (r *run) imageDigest() string {
	parts := [][]byte{[]byte(r.source)}
	for _, role := range imageRoles {
		parts = append(parts, r.rendered[role])
	}
	return digest(parts...)
}

func (r *run) flyConfig(role string) string {
	return filepath.Join(r.opts.Repo, "deploy", "fly", role+".toml")
}

// deployDigest is the fingerprint of one app's deploy: its image and its
// fly config.
func (r *run) deployDigest(role string) (string, error) {
	toml, err := os.ReadFile(r.flyConfig(role))
	if err != nil {
		return "", err
	}
	return digest([]byte(r.imageDigest()), []byte(r.n.app(role)), toml), nil
}

// stagesSecretsTo reports whether this run stages a secret for app, which
// only a deploy brings to the running Machine.
func (r *run) stagesSecretsTo(app string) bool {
	if r.statusOf("secrets") != Exists {
		switch {
		case r.secrets.all,
			r.secrets.operator && app == r.n.detector(),
			r.secrets.booking && slices.Contains(r.bookingApps(), app),
			r.secrets.stagesPasswordTo(app):
			return true
		}
	}
	return app == r.n.detector() && r.statusOf("Sprites token for "+app) != Exists
}

func (r *run) deployStep(role string) *step {
	app := r.n.app(role)
	return &step{
		name: "deploy " + app,
		check: func(ctx context.Context) (Status, string) {
			detail := fmt.Sprintf("one Machine from deploy/fly/%s.toml, with fly deploy --app %s", role, app)
			if !r.apps[app] {
				return Create, detail
			}
			fp, err := r.deployDigest(role)
			if err != nil {
				return Stop, err.Error()
			}
			n, err := r.deps.Fly.AppMachines(ctx, app)
			if err != nil {
				return Stop, fmt.Sprintf("cannot list the Machines of %s: %v", app, err)
			}
			switch {
			case n == 0:
				return Create, detail
			case n == 1 && r.state.Deployed[app] == fp && !r.stagesSecretsTo(app):
				return Exists, ""
			case n > 1:
				return Change, detail + fmt.Sprintf("; it runs %d Machines now, so destroy the extra ones with fly machine destroy", n)
			}
			return Change, detail
		},
		apply: func(ctx context.Context) error {
			image, err := r.ensureImage(ctx)
			if err != nil {
				return err
			}
			r.say("deploying %s to %s", image, app)
			if err := r.deps.Fly.Deploy(ctx, DeployRequest{Repo: r.opts.Repo, App: app, Config: r.flyConfig(role), Image: image}); err != nil {
				return err
			}
			n, err := r.deps.Fly.AppMachines(ctx, app)
			if err != nil {
				return err
			}
			if n != 1 {
				return fmt.Errorf("%s runs %d Machines but must run exactly one, because its SQLite file or its signing job allows one writer; destroy the extra ones with fly machine destroy", app, n)
			}
			fp, err := r.deployDigest(role)
			if err != nil {
				return err
			}
			r.state.Deployed[app] = fp
			r.say("%s runs one Machine", app)
			return r.saveState()
		},
	}
}

// ensureImage builds the image once per run, in the registry of the
// detector app, and every app deploys it.
func (r *run) ensureImage(ctx context.Context) (string, error) {
	if r.image != "" {
		return r.image, nil
	}
	label := "nightwatch-" + r.imageDigest()[:16]
	r.say("building the image once, as %s", label)
	image, err := r.deps.Fly.BuildImage(ctx, BuildRequest{
		Repo: r.opts.Repo, App: r.n.detector(), Config: r.flyConfig("detector"),
		Dockerfile: filepath.Join(r.opts.Repo, "Dockerfile"), Label: label, Version: r.version(),
	})
	if err != nil {
		return "", err
	}
	r.image = image
	return image, nil
}

func (r *run) version() string { return cmp.Or(r.opts.SourceVersion, "dev") }

// installDigest is the fingerprint of one Sprite's install: the sources
// and the role's config.
func (r *run) installDigest(sp spriteRole) string {
	return digest([]byte(r.source), []byte(sp.role), r.rendered[sp.role])
}

func (r *run) installStep(sp spriteRole) *step {
	return &step{
		name: "install on " + sp.name,
		check: func(context.Context) (Status, string) {
			detail := fmt.Sprintf("the nightwatch binary and %s.json as the Sprite's http service on port %d", sp.role, servicePort)
			if _, ok := r.spriteInfo[sp.name]; !ok {
				return Create, detail
			}
			if r.opts.Reinstall {
				return Change, "install again (-reinstall): " + detail
			}
			if r.state.Installed[sp.name] == r.installDigest(sp) {
				return Exists, ""
			}
			return Change, detail
		},
		apply: func(ctx context.Context) error { return r.install(ctx, sp) },
	}
}

// install puts a new release on the Sprite and switches one symlink to it,
// so the binary and the config change together. It keeps the three newest
// releases.
func (r *run) install(ctx context.Context, sp spriteRole) error {
	s, ok, err := r.sprites.Sprite(ctx, sp.name)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the Sprite %s does not exist", sp.name)
	}
	if !s.Private() {
		return fmt.Errorf("refusing to install: the URL of %s is public; make it private with: fly sprites config update %s --url-auth sprite", sp.name, sp.name)
	}
	binary, err := r.ensureBinary(ctx)
	if err != nil {
		return err
	}
	release := r.deps.Now().UTC().Format("20060102T150405Z")
	dir := spriteHome + "/releases/" + release
	config := configPath(r.opts.Repo, sp.role)
	r.say("copying release %s to %s", release, sp.name)
	if err := r.deps.Fly.SpritePush(ctx, r.org, sp.name, binary, dir+"/nightwatch"); err != nil {
		return err
	}
	if err := r.deps.Fly.SpritePush(ctx, r.org, sp.name, config, dir+"/"+sp.role+".json"); err != nil {
		return err
	}
	script := fmt.Sprintf(`set -e
chown root:root %[4]s
chown -R root:root %[4]s/releases
install -d -o sprite -g sprite -m 0700 %[4]s/state
chmod 0755 %[1]s/nightwatch
chmod 0644 %[1]s/%[2]s.json
ln -sfn releases/%[3]s %[4]s/current.new
mv -Tf %[4]s/current.new %[4]s/current
cd %[4]s/releases && ls -1 | sort -r | tail -n +4 | xargs -r rm -rf --`, dir, sp.role, release, spriteHome)
	// fly sprites file push writes as root, and fly sprites exec runs as the
	// user sprite, so the switch needs sudo. The release tree stays owned
	// by root: the service runs as sprite and cannot change its own binary.
	// Only the state directory, which holds wake nonces and results, belongs
	// to sprite.
	if _, err := r.deps.Fly.SpriteExec(ctx, r.org, sp.name, "sudo", "-n", "sh", "-c", script); err != nil {
		return err
	}
	err = r.deps.Fly.SpriteService(ctx, ServiceRequest{
		Org: r.org, Sprite: sp.name, Name: "http", Port: servicePort,
		Description: "Nightwatch " + sp.role,
		Argv:        []string{spriteHome + "/current/nightwatch", sp.role, "-config", spriteHome + "/current/" + sp.role + ".json"},
	})
	if err != nil {
		return err
	}
	r.state.Installed[sp.name] = r.installDigest(sp)
	r.say("%s runs Nightwatch %s as its http service", sp.name, sp.role)
	return r.saveState()
}

// ensureBinary builds the Linux binary once per run, into the private
// temporary directory.
func (r *run) ensureBinary(ctx context.Context) (string, error) {
	if r.binary != "" {
		return r.binary, nil
	}
	dir, err := r.tempDir()
	if err != nil {
		return "", err
	}
	out := filepath.Join(dir, "nightwatch")
	r.say("building nightwatch for linux/amd64")
	if err := r.deps.Builder.BuildLinux(ctx, r.opts.Repo, out, r.version()); err != nil {
		return "", err
	}
	r.binary = out
	return out, nil
}
