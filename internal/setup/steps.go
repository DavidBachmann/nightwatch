package setup

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/DavidBachmann/nightwatch/internal/investigator"
	"github.com/DavidBachmann/nightwatch/internal/notifier"
	"github.com/DavidBachmann/nightwatch/internal/responder"
)

// Status is the outcome of one step's check.
type Status string

// The outcomes. Only Exists needs no apply. Stop ends setup before the
// confirmation.
const (
	Exists      Status = "exists"
	Create      Status = "create"
	Change      Status = "change"
	Manual      Status = "manual"
	CheckStatus Status = "check"
	Stop        Status = "stop"
)

// step is one idempotent piece of setup.
type step struct {
	name  string
	check func(ctx context.Context) (Status, string)
	apply func(ctx context.Context) error

	status Status
	detail string
}

// Check reports what the step would do, without changing anything.
func (s *step) Check(ctx context.Context) (Status, string) { return s.check(ctx) }

// Apply does what the check reported.
func (s *step) Apply(ctx context.Context) error { return s.apply(ctx) }

func (r *run) buildSteps() []*step {
	var steps []*step
	for _, role := range appRoles(r.demo) {
		steps = append(steps, r.appStep(r.n.app(role)))
	}
	steps = append(steps,
		r.volumeStep(r.n.detector(), "detector_data"),
		r.volumeStep(r.n.evidence(), "evidence_data"),
		r.secretsStep())
	for _, sp := range r.n.sprites() {
		steps = append(steps, r.spriteStep(sp))
	}
	// The first rules restart a Sprite. On a first run, nothing runs on it
	// yet; on a later run, the restart interrupts the running service, and
	// the step waits until the Sprite runs again.
	for _, sp := range r.n.sprites() {
		steps = append(steps, r.egressStep(sp))
	}
	steps = append(steps, r.spritesTokenStep(), r.connectionStep())
	// The detector refuses a config whose mapping or log token is missing, so
	// both come before the config.
	if f := r.opts.Feed; f != nil {
		steps = append(steps, r.mappingStep(f), r.logTokenStep(f), r.detectorConfigStep(f))
	}
	steps = append(steps, r.configsStep())
	// The evidence service updates first: it accepts what an older
	// investigator or the detector sends, and an older evidence service refuses
	// the origin that a new investigator sends with each tool call. The
	// Sprites update next: a new detector can expect fields from the
	// notifier, and an old detector ignores what a new notifier adds.
	roles := deployRoles(r.demo)
	steps = append(steps, r.flycastStep(r.n.evidence()), r.deployStep(roles[0]))
	for _, sp := range r.n.sprites() {
		steps = append(steps, r.installStep(sp))
	}
	if r.movesEvidence() {
		steps = append(steps, r.oldRouteStep(r.n.sprites()[0]))
	}
	for _, role := range roles[1:] {
		steps = append(steps, r.deployStep(role))
	}
	if f := r.opts.Feed; f != nil && f.History != nil {
		steps = append(steps, r.historyStep(f))
	}
	for _, c := range r.connectorRoles() {
		steps = append(steps, r.connectorStep(c))
	}
	return append(steps, r.doctorStep())
}

// statusOf returns the checked status of the step with this name.
func (r *run) statusOf(name string) Status {
	for _, s := range r.steps {
		if s.name == name {
			return s.status
		}
	}
	return ""
}

func (r *run) appStep(app string) *step {
	return &step{
		name: "app " + app,
		check: func(ctx context.Context) (Status, string) {
			if err := r.listApps(ctx); err != nil {
				return Stop, err.Error()
			}
			if r.apps[app] {
				return Exists, ""
			}
			return Create, "in " + r.org
		},
		apply: func(ctx context.Context) error {
			if err := r.deps.Fly.CreateApp(ctx, r.org, app); err != nil {
				return err
			}
			r.apps[app] = true
			r.say("created %s in %s", app, r.org)
			return nil
		},
	}
}

func (r *run) listApps(ctx context.Context) error {
	if len(r.apps) > 0 {
		return nil
	}
	apps, err := r.deps.Fly.Apps(ctx, r.org)
	if err != nil {
		return fmt.Errorf("cannot list the apps of %s: %v", r.org, err)
	}
	for _, a := range apps {
		r.apps[a] = true
	}
	return nil
}

func (r *run) volumeStep(app, volume string) *step {
	return &step{
		name: "volume " + volume + " on " + app,
		check: func(ctx context.Context) (Status, string) {
			detail := fmt.Sprintf("%d GB in %s", volumeSizeGB, region)
			if !r.apps[app] {
				return Create, detail
			}
			vols, err := r.deps.Fly.Volumes(ctx, app)
			if err != nil {
				return Stop, fmt.Sprintf("cannot list the volumes of %s: %v", app, err)
			}
			if slices.Contains(vols, volume) {
				return Exists, ""
			}
			return Create, detail
		},
		apply: func(ctx context.Context) error {
			if err := r.deps.Fly.CreateVolume(ctx, app, volume, region, volumeSizeGB); err != nil {
				return err
			}
			r.say("created volume %s (%d GB in %s) for %s", volume, volumeSizeGB, region, app)
			return nil
		},
	}
}

// secretsPlan says what the secrets step does: stage a whole new set, add
// only the operator token, the booking token or the account passwords that
// an app lacks, or nothing.
type secretsPlan struct {
	all       bool
	operator  bool
	booking   bool
	passwords []demoPassword
}

// stagesPasswordTo reports whether the plan stages a password for app.
func (p secretsPlan) stagesPasswordTo(app string) bool {
	return slices.ContainsFunc(p.passwords, func(d demoPassword) bool { return slices.Contains(d.apps, app) })
}

func (r *run) secretsStep() *step {
	return &step{
		name:  "secrets",
		check: r.checkSecrets,
		apply: r.applySecrets,
	}
}

func (r *run) checkSecrets(ctx context.Context) (Status, string) {
	var err error
	if r.fresh, err = newSecretSet(r.n.prefix); err != nil {
		return Stop, err.Error()
	}
	// The account passwords come from the demo configs, not from the
	// generator, so the demo app and the sync job read the same ones.
	r.passwords = nil
	if r.demo {
		if r.passwords, err = demoPasswords(r.opts.Repo, r.renderValues(), r.fresh); err != nil {
			return Stop, err.Error()
		}
		for _, p := range r.passwords {
			r.fresh.add(p.name, rand.Text(), p.apps...)
		}
	}
	present, missing := 0, map[string][]string{}
	for _, role := range appRoles(r.demo) {
		app := r.n.app(role)
		var have []string
		if r.apps[app] {
			if have, err = r.deps.Fly.SecretNames(ctx, app); err != nil {
				return Stop, fmt.Sprintf("cannot list the secrets of %s: %v", app, err)
			}
		}
		r.secretNames[app] = have
		for _, name := range r.fresh.names[app] {
			switch {
			case name == envOperatorToken, name == envBookingToken,
				slices.ContainsFunc(r.passwords, func(p demoPassword) bool { return p.name == name }):
			case slices.Contains(have, name):
				present++
			default:
				missing[app] = append(missing[app], name)
			}
		}
	}
	token, err := readOperatorToken(r.tokenPath)
	if err != nil {
		return Stop, err.Error()
	}
	all := func(st Status, why string) (Status, string) {
		r.secrets = secretsPlan{all: true}
		r.wake = r.fresh.wake
		return st, why + "\n" + r.secretList() + "\noperator token in " + r.tokenPath + " (mode 0600)"
	}
	switch {
	case r.opts.RotateKeys:
		return all(Change, "replace every generated secret (-rotate-keys), staged with fly secrets import")
	case r.state.SecretsPending:
		return all(Change, "the last secret change did not finish, so setup replaces every secret again")
	case present == 0:
		return all(Create, "generate in memory and stage with fly secrets import")
	case len(missing) > 0:
		var lines []string
		for _, role := range appRoles(r.demo) {
			if m := missing[r.n.app(role)]; len(m) > 0 {
				lines = append(lines, fmt.Sprintf("%s lacks %s", r.n.app(role), strings.Join(m, ", ")))
			}
		}
		return Stop, fmt.Sprintf("%d generated secrets exist and %d are missing (%s). Apps that share a secret need the same value,\n"+
			"so setup cannot add only the missing ones. Run setup again with -rotate-keys to replace them all.",
			present, countAll(missing), strings.Join(lines, "; "))
	}
	k, ok, err := readWakeKey(r.opts.Repo)
	if err != nil {
		return Stop, err.Error()
	}
	if !ok {
		return Stop, fmt.Sprintf("every app has its secrets, but %s with the public wake key is gone.\nRun setup again with -rotate-keys to replace every secret.", wakeKeyPath(r.opts.Repo))
	}
	r.wake = k
	var changes []string
	hasOperator := slices.Contains(r.secretNames[r.n.detector()], envOperatorToken)
	switch {
	case !hasOperator && token != "":
		changes = append(changes, fmt.Sprintf("add %s to %s from %s", envOperatorToken, r.n.detector(), r.tokenPath))
	case !hasOperator:
		changes = append(changes, fmt.Sprintf("add a new %s to %s and keep it in %s", envOperatorToken, r.n.detector(), r.tokenPath))
	case token == "":
		changes = append(changes, fmt.Sprintf("%s is gone, so a new %s replaces the one on %s", r.tokenPath, envOperatorToken, r.n.detector()))
	}
	r.secrets = secretsPlan{operator: len(changes) > 0}
	if change := r.checkBookingToken(); change != "" {
		r.secrets.booking = true
		changes = append(changes, change)
	}
	if change := r.checkPasswords(); change != "" {
		changes = append(changes, change)
	}
	if len(changes) == 0 {
		return Exists, ""
	}
	return Change, strings.Join(changes, "; ") + "; keep every other secret"
}

// checkBookingToken says how setup adds the booking token, or returns ""
// when both demo apps have it. Fly shows no secret values, so when only one
// app has it, a new token replaces it on both.
func (r *run) checkBookingToken() string {
	if !r.demo {
		return ""
	}
	apps := r.bookingApps()
	var lack []string
	for _, app := range apps {
		if !slices.Contains(r.secretNames[app], envBookingToken) {
			lack = append(lack, app)
		}
	}
	switch len(lack) {
	case 0:
		return ""
	case len(apps):
		return fmt.Sprintf("add a new %s to %s and %s", envBookingToken, apps[0], apps[1])
	}
	return fmt.Sprintf("%s lacks %s, so a new one goes to %s and %s", lack[0], envBookingToken, apps[0], apps[1])
}

// bookingApps are the apps that hold the booking token: the demo app, which
// accepts it, and the sync job, which books with it.
func (r *run) bookingApps() []string { return []string{r.n.app("demo"), r.n.app("demo-sync")} }

// checkPasswords plans the demo account passwords that an app lacks, and
// says how setup adds them, or returns "" when every app has the passwords
// that it reads. Fly shows no secret values, so a password that one app
// lacks gets a new value on every app that reads it.
func (r *run) checkPasswords() string {
	r.secrets.passwords = nil
	names := map[string][]string{}
	for _, p := range r.passwords {
		if slices.ContainsFunc(p.apps, func(app string) bool { return !slices.Contains(r.secretNames[app], p.name) }) {
			r.secrets.passwords = append(r.secrets.passwords, p)
			for _, app := range p.apps {
				names[app] = append(names[app], p.name)
			}
		}
	}
	demo, sync := r.n.app("demo"), r.n.app("demo-sync")
	switch {
	case len(r.secrets.passwords) == 0:
		return ""
	case slices.Equal(names[demo], names[sync]):
		return fmt.Sprintf("add new account passwords %s to %s and %s", strings.Join(names[demo], ", "), demo, sync)
	case len(names[sync]) == 0:
		return fmt.Sprintf("add new account passwords %s to %s", strings.Join(names[demo], ", "), demo)
	}
	return fmt.Sprintf("add new account passwords %s to %s, and %s to %s",
		strings.Join(names[demo], ", "), demo, strings.Join(names[sync], ", "), sync)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func countAll(m map[string][]string) int {
	n := 0
	for _, v := range m {
		n += len(v)
	}
	return n
}

// secretList names the secrets of each app, never their values.
func (r *run) secretList() string {
	var lines []string
	for _, role := range appRoles(r.demo) {
		app := r.n.app(role)
		lines = append(lines, fmt.Sprintf("%s: %s", app, strings.Join(r.fresh.names[app], ", ")))
	}
	return strings.Join(lines, "\n")
}

func (r *run) applySecrets(ctx context.Context) error {
	detector := r.n.detector()
	token, err := readOperatorToken(r.tokenPath)
	if err != nil {
		return err
	}
	if r.secrets.operator {
		if token == "" {
			token = r.fresh.value(detector, envOperatorToken)
			if err := writePrivate(r.tokenPath, []byte(token+"\n")); err != nil {
				return fmt.Errorf("write the operator token: %w", err)
			}
			r.say("wrote a new operator token to %s (mode 0600)", r.tokenPath)
		}
		delete(r.state.Deployed, detector)
		if err := r.saveState(); err != nil {
			return err
		}
		if err := r.deps.Fly.ImportSecrets(ctx, detector, []byte(envOperatorToken+"="+token+"\n")); err != nil {
			return err
		}
		r.say("staged %s for %s", envOperatorToken, detector)
	}
	if r.secrets.booking {
		if err := r.stageBookingToken(ctx); err != nil {
			return err
		}
	}
	if len(r.secrets.passwords) > 0 {
		if err := r.stagePasswords(ctx); err != nil {
			return err
		}
	}
	if !r.secrets.all {
		return nil
	}

	r.state.SecretsPending = true
	for _, role := range appRoles(r.demo) {
		delete(r.state.Deployed, r.n.app(role))
	}
	if err := r.saveState(); err != nil {
		return err
	}
	if err := writeWakeKey(r.opts.Repo, r.fresh.wake); err != nil {
		return fmt.Errorf("write the public wake key: %w", err)
	}
	if token == "" || r.opts.RotateKeys {
		token = r.fresh.value(detector, envOperatorToken)
		// The file comes first: if staging fails, the next run reuses it.
		if err := writePrivate(r.tokenPath, []byte(token+"\n")); err != nil {
			return fmt.Errorf("write the operator token: %w", err)
		}
		r.say("wrote the operator token to %s (mode 0600)", r.tokenPath)
	}
	for _, role := range appRoles(r.demo) {
		app := r.n.app(role)
		block := r.fresh.blocks[app]
		if app == detector {
			block = r.fresh.withValue(app, envOperatorToken, token)
		}
		err := r.deps.Fly.ImportSecrets(ctx, app, block)
		if app == detector {
			clear(block)
		}
		if err != nil {
			return err
		}
		r.say("staged %s for %s", plural(len(r.fresh.names[app]), "secret"), app)
	}
	r.state.SecretsPending = false
	return r.saveState()
}

// stageBookingToken stages one new booking token on both apps that hold
// it. A run that stops between the two imports leaves one app without it,
// and the next run replaces it on both.
func (r *run) stageBookingToken(ctx context.Context) error {
	apps := r.bookingApps()
	value := r.fresh.value(apps[0], envBookingToken)
	if value == "" {
		return fmt.Errorf("the generated secrets hold no %s", envBookingToken)
	}
	for _, app := range apps {
		delete(r.state.Deployed, app)
	}
	if err := r.saveState(); err != nil {
		return err
	}
	line := []byte(envBookingToken + "=" + value + "\n")
	defer clear(line)
	for _, app := range apps {
		if err := r.deps.Fly.ImportSecrets(ctx, app, line); err != nil {
			return err
		}
		r.say("staged %s for %s", envBookingToken, app)
	}
	return nil
}

// stagePasswords stages the planned passwords with one import for each
// app that reads one of them. A run that stops between the two imports
// leaves an app without a password, and the next run gives that password
// a new value on both apps.
func (r *run) stagePasswords(ctx context.Context) error {
	blocks, counts := map[string][]byte{}, map[string]int{}
	defer func() {
		for _, b := range blocks {
			clear(b)
		}
	}()
	for _, p := range r.secrets.passwords {
		value := r.fresh.value(p.apps[0], p.name)
		if value == "" {
			return fmt.Errorf("the generated secrets hold no %s", p.name)
		}
		for _, app := range p.apps {
			blocks[app] = fmt.Appendf(blocks[app], "%s=%s\n", p.name, value)
			counts[app]++
		}
	}
	var apps []string
	for _, app := range []string{r.n.app("demo"), r.n.app("demo-sync")} {
		if counts[app] > 0 {
			apps = append(apps, app)
			delete(r.state.Deployed, app)
		}
	}
	if err := r.saveState(); err != nil {
		return err
	}
	for _, app := range apps {
		if err := r.deps.Fly.ImportSecrets(ctx, app, blocks[app]); err != nil {
			return err
		}
		r.say("staged %s for %s", plural(counts[app], "account password"), app)
	}
	return nil
}

func (r *run) spriteStep(sp spriteRole) *step {
	want := r.n.labels(sp)
	return &step{
		name: "sprite " + sp.name,
		check: func(ctx context.Context) (Status, string) {
			s, ok, err := r.sprites.Sprite(ctx, sp.name)
			if err != nil {
				return Stop, fmt.Sprintf("cannot read the Sprite %s: %v", sp.name, err)
			}
			if !ok {
				return Create, "with the " + labelText(want)
			}
			r.spriteInfo[sp.name] = s
			switch {
			case s.URLSettings.Auth == "":
				return Stop, fmt.Sprintf("the Sprites API does not say who may reach the URL of the Sprite %s.\n"+
					"Check it with: fly sprites url %s. Setup installs only on a Sprite whose URL needs a login.", sp.name, sp.name)
			case !s.Private():
				return Stop, fmt.Sprintf("the URL of the Sprite %s is public, so anyone could wake it.\n"+
					"Make it private with: fly sprites config update %s --url-auth sprite, then run setup again.", sp.name, sp.name)
			}
			if missing := missingLabels(s.Labels, want); len(missing) > 0 {
				return Change, "add the " + labelText(missing)
			}
			return Exists, labelText(want)
		},
		apply: func(ctx context.Context) error {
			if s, ok := r.spriteInfo[sp.name]; ok {
				missing := missingLabels(s.Labels, want)
				if err := r.sprites.AddLabels(ctx, sp.name, missing); err != nil {
					return err
				}
				s.Labels = append(s.Labels, missing...)
				r.spriteInfo[sp.name] = s
				r.say("labelled %s %s", sp.name, strings.Join(missing, " and "))
				return nil
			}
			s, err := r.sprites.CreateSprite(ctx, sp.name, want)
			if err != nil {
				return fmt.Errorf("%w; if your plan allows no more Sprites, pass existing ones with -investigator-sprite, -notifier-sprite and -responder-sprite", err)
			}
			if s.URL == "" {
				var ok bool
				if s, ok, err = r.sprites.Sprite(ctx, sp.name); err != nil || !ok {
					return fmt.Errorf("read the new Sprite %s: %v", sp.name, err)
				}
			}
			r.spriteInfo[sp.name] = s
			r.say("created the Sprite %s with the %s", sp.name, labelText(want))
			return nil
		},
	}
}

// labelText names labels, such as "label a" or "labels a and b".
func labelText(labels []string) string {
	if len(labels) == 1 {
		return "label " + labels[0]
	}
	return "labels " + strings.Join(labels, " and ")
}

// missingLabels returns the labels of want that are not in have.
func missingLabels(have, want []string) []string {
	var out []string
	for _, l := range want {
		if !slices.Contains(have, l) {
			out = append(out, l)
		}
	}
	return out
}

// tokenSprites names the Sprites that the detector's Sprites token must cover.
func (r *run) tokenSprites() []string {
	var out []string
	for _, sp := range r.n.sprites() {
		out = append(out, sp.name)
	}
	return out
}

func (r *run) spritesTokenStep() *step {
	detector := r.n.detector()
	return &step{
		name: "Sprites token for " + detector,
		check: func(context.Context) (Status, string) {
			names := r.tokenSprites()
			detail := fmt.Sprintf("actions [%s] on %s, service port %d only, valid one year; stored as the %s secret %s",
				strings.Join(r.actions, ", "), strings.Join(names, " and "), servicePort, detector, envSpritesToken)
			has := slices.Contains(r.secretNames[detector], envSpritesToken)
			switch {
			case has && r.opts.RotateSpritesToken:
				return Change, "mint a new token (-rotate-sprites-token): " + detail
			case has && r.containment && !slices.Contains(r.state.TokenSprites, r.n.responder):
				return Change, fmt.Sprintf("mint a new token that also covers the responder %s: %s; revoke the old one afterwards", r.n.responder, detail)
			case has && len(r.opts.TokenActions) > 0:
				return Exists, "warning: the token keeps its actions; -sprites-token-actions takes effect only with -rotate-sprites-token"
			case has:
				return Exists, ""
			}
			return Create, detail
		},
		apply: func(ctx context.Context) error {
			sprites := map[string][]string{}
			for _, name := range r.tokenSprites() {
				sprites[name] = r.actions
			}
			tok, err := r.sprites.CreateToken(ctx, TokenRequest{
				Description: detector,
				TTL:         tokenTTL,
				Sprites:     sprites,
				Services:    map[string][]int{"http": {servicePort}},
			})
			if err != nil {
				return err
			}
			delete(r.state.Deployed, detector)
			if err := r.saveState(); err != nil {
				return err
			}
			if err := r.deps.Fly.ImportSecrets(ctx, detector, []byte(envSpritesToken+"="+tok.Value+"\n")); err != nil {
				return fmt.Errorf("%w; the Sprites token %s exists but is not stored, so revoke it in the Sprites dashboard", err, tok.ID)
			}
			r.say("stored the Sprites token %s, valid until %s, as the %s secret %s", printable(tok.ID, false), printable(tok.ExpiresAt, false), detector, envSpritesToken)
			if r.statusOf("Sprites token for "+detector) == Change {
				r.say("revoke the old %s token in the Sprites dashboard", detector)
			}
			r.state.TokenSprites = r.tokenSprites()
			return r.saveState()
		},
	}
}

func (r *run) configsStep() *step {
	return &step{
		name: "configs in deploy/generated",
		check: func(context.Context) (Status, string) {
			v := r.renderValues()
			rendered, err := renderConfigs(r.opts.Repo, v)
			if err != nil {
				return Stop, err.Error()
			}
			r.rendered = rendered
			var created, changed []string
			var note string
			for _, c := range configRoles {
				disk, err := readOptional(configPath(r.opts.Repo, c.role))
				if err != nil {
					return Stop, err.Error()
				}
				switch {
				case disk == nil:
					created = append(created, c.role+".json")
				case string(disk) != string(rendered[c.role]):
					changed = append(changed, c.role+".json")
				}
				if c.role == "detector" && r.demo {
					note = demoFeedNote(disk, rendered[c.role], r.n.app("demo"))
				}
			}
			switch {
			case len(created) == len(configRoles):
				return Create, joinLines(fmt.Sprintf("render all %d from the examples, with no secrets in them", len(configRoles)), note)
			case len(created)+len(changed) > 0:
				return Change, joinLines("render "+strings.Join(append(created, changed...), ", "), note)
			case !v.complete():
				return Change, "render again with the values that the steps above create"
			}
			return Exists, ""
		},
		apply: r.applyConfigs,
	}
}

// joinLines joins the lines that are not empty.
func joinLines(lines ...string) string {
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return l == "" }), "\n")
}

func (r *run) renderValues() renderValues {
	v := renderValues{names: r.n, wake: r.wake, email: r.email, from: r.from,
		expertModel: r.expertModel, guardModel: r.guardModel, prices: r.prices, demo: r.demo, jobReceipts: r.jobReceipts}
	if f := r.opts.Feed; f != nil {
		v.detectorConfig = f.DetectorConfig
	}
	v.notifierURL = r.spriteInfo[r.n.notifier].URL
	v.investigatorURL = r.spriteInfo[r.n.investigator].URL
	if r.containment {
		v.responderURL = r.spriteInfo[r.n.responder].URL
	}
	return v
}

func (r *run) applyConfigs(context.Context) error {
	v := r.renderValues()
	if !v.complete() {
		return errors.New("a Sprite URL or the public wake key is still unknown, so the configs cannot be rendered")
	}
	rendered, err := renderConfigs(r.opts.Repo, v)
	if err != nil {
		return err
	}
	var paths []string
	for _, c := range configRoles {
		path := configPath(r.opts.Repo, c.role)
		paths = append(paths, path)
		disk, err := readOptional(path)
		if err != nil {
			return err
		}
		if string(disk) == string(rendered[c.role]) {
			continue
		}
		if err := writePublic(path, rendered[c.role]); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
		r.say("wrote deploy/generated/%s.json", c.role)
	}
	if err := checkWorldReadable(append(paths, wakeKeyPath(r.opts.Repo))); err != nil {
		return err
	}
	if _, err := investigator.LoadConfig(configPath(r.opts.Repo, "investigator")); err != nil {
		return err
	}
	if _, err := notifier.LoadConfig(configPath(r.opts.Repo, "notifier")); err != nil {
		return err
	}
	if r.containment {
		if _, err := responder.LoadConfig(configPath(r.opts.Repo, "responder")); err != nil {
			return err
		}
	}
	r.rendered = rendered
	r.say("the Sprite configs are valid")
	return nil
}

func (r *run) doctorStep() *step {
	return &step{
		name: "doctor",
		check: func(context.Context) (Status, string) {
			for _, s := range r.steps {
				if s.name != "doctor" && s.status != Exists {
					return CheckStatus, "run every role after the changes above: " + r.doctorRoles()
				}
			}
			if r.state.DoctorPassed {
				return Exists, "passed on the last run"
			}
			return CheckStatus, "run every role: " + r.doctorRoles()
		},
		apply: r.runDoctor,
	}
}
