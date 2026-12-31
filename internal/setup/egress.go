package setup

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

const (
	// maxEgressRecords bounds the rule sets that the state keeps for one
	// Sprite.
	maxEgressRecords = 4
	// wakeTries and wakePause bound the wait for a Sprite after a policy
	// write, about 90 seconds in all.
	wakeTries = 30
	wakePause = 3 * time.Second
)

// egressRules returns the rules that setup gives the Sprite.
func (r *run) egressRules(sp spriteRole) []doctor.EgressRule {
	switch sp.role {
	case "investigator":
		if r.movesEvidence() {
			// The installed config still names the old host.
			return doctor.EgressRules(r.n.evidenceHost(), r.n.directEvidenceHost())
		}
		return doctor.EgressRules(r.n.evidenceHost())
	case "responder":
		return doctor.ResponderEgressRules(r.n.demoHost())
	}
	return doctor.EgressRules("")
}

func egressPlan(want []doctor.EgressRule) string {
	return "deny every domain except " + strings.Join(doctor.AllowedDomains(want), " and ")
}

// checkEgress decides about a Sprite's egress policy. The API has one
// policy per Sprite, and a write replaces it whole. So setup writes only
// where the Sprite has no rules, or where its rules are a set in ours: one
// that setup sent, or that the API showed after a write of setup's. Any
// other policy belongs to someone else.
func checkEgress(sprite, org string, current, want []doctor.EgressRule, ours [][]doctor.EgressRule) (Status, string) {
	switch {
	case doctor.SameEgressRules(current, want):
		return Exists, "only " + strings.Join(doctor.AllowedDomains(want), " and ")
	case len(current) == 0:
		return Create, egressPlan(want) + "; the first rules restart the Sprite"
	case slices.ContainsFunc(ours, func(o []doctor.EgressRule) bool { return doctor.SameEgressRules(current, o) }):
		return Change, "replace the rules that setup wrote before: " + egressPlan(want)
	}
	return Stop, fmt.Sprintf("the Sprite %s already has an egress policy that setup did not write: %s.\n"+
		"A new policy would replace it whole, and something else may need those rules, so setup never changes it.\n"+
		"If nothing needs them, remove them with: fly sprites network-policy reset -o %s %s\n"+
		"That restarts the Sprite from its files, ends its sessions and asks first. Then run setup again, and it will %s.",
		sprite, printable(doctor.FormatEgressRules(current), false), org, sprite, egressPlan(want))
}

// noteEgress adds rules to the Sprite's record unless they are in it. It
// keeps the newest sets.
func (r *run) noteEgress(sprite string, rules []doctor.EgressRule) bool {
	ours := r.state.Egress[sprite]
	if slices.ContainsFunc(ours, func(o []doctor.EgressRule) bool { return doctor.SameEgressRules(rules, o) }) {
		return false
	}
	if r.state.Egress == nil {
		r.state.Egress = map[string][][]doctor.EgressRule{}
	}
	ours = append(ours, rules)
	if len(ours) > maxEgressRecords {
		ours = ours[len(ours)-maxEgressRecords:]
	}
	r.state.Egress[sprite] = ours
	return true
}

func (r *run) egressStep(sp spriteRole) *step {
	want := r.egressRules(sp)
	return &step{
		name: "egress policy on " + sp.name,
		check: func(ctx context.Context) (Status, string) {
			if _, ok := r.spriteInfo[sp.name]; !ok {
				return Create, egressPlan(want)
			}
			current, err := r.sprites.EgressPolicy(ctx, sp.name)
			if err != nil {
				return Stop, fmt.Sprintf("cannot read the egress policy of the Sprite %s: %v.\n"+
					"Setup writes a policy only when it can see what the Sprite has now.", sp.name, err)
			}
			st, detail := checkEgress(sp.name, r.org, current, want, r.state.Egress[sp.name])
			// A lost state file or a failed read-back leaves the record
			// empty, and a later change of the rules would then stop on
			// setup's own policy. The record is local bookkeeping, not a
			// change to the deployment, so the check may write it.
			if st == Exists && r.noteEgress(sp.name, current) {
				if err := r.saveState(); err != nil {
					return Stop, err.Error()
				}
			}
			return st, detail
		},
		apply: func(ctx context.Context) error { return r.setEgress(ctx, sp, want) },
	}
}

// setEgress writes the egress policy, reads it back, and waits for the
// Sprite. It records what it sends and what it reads back before it acts on
// either, so a failure leaves a policy that the next run knows as its own.
func (r *run) setEgress(ctx context.Context, sp spriteRole, want []doctor.EgressRule) error {
	// The write replaces any policy, and a person or another run may have
	// set one since the plan, so the policy is read again right before it.
	current, err := r.sprites.EgressPolicy(ctx, sp.name)
	if err != nil {
		return err
	}
	switch st, detail := checkEgress(sp.name, r.org, current, want, r.state.Egress[sp.name]); st {
	case Create, Change:
	case Exists:
		r.say("the egress policy of %s is already the one that setup writes", sp.name)
		r.noteEgress(sp.name, current)
		return r.saveState()
	default:
		return errors.New(detail)
	}
	r.noteEgress(sp.name, want)
	if err := r.saveState(); err != nil {
		return err
	}
	if err := r.sprites.SetEgressPolicy(ctx, sp.name, want); err != nil {
		return err
	}
	// The first rules cold-restart the Sprite, and the policy route answers
	// 503 sprite_unavailable until it runs again, so the read-back waits.
	if err := r.awaitSprite(ctx, sp.name); err != nil {
		return err
	}
	got, err := r.sprites.EgressPolicy(ctx, sp.name)
	if err != nil {
		return fmt.Errorf("the Sprites API accepted the egress policy of %s, but setup cannot read it back: %w", sp.name, err)
	}
	if !doctor.SameEgressRules(got, want) {
		if r.noteEgress(sp.name, got) {
			if err := r.saveState(); err != nil {
				return err
			}
		}
		return fmt.Errorf("the Sprites API accepted the egress policy of %s, but it now holds %s, not %s; check it with fly sprites network-policy show -o %s %s",
			sp.name, printable(doctor.FormatEgressRules(got), false), doctor.FormatEgressRules(want), r.org, sp.name)
	}
	r.say("set the egress policy of %s: %s", sp.name, egressPlan(want))
	return nil
}

// awaitSprite waits until the Sprite runs again after a policy write, which
// can cold-restart it. The API shows no restart in progress, and a Sprite
// that slept before the write may stay cold. So each round wakes the
// Sprite with a command, then asks the API for its status. A command can
// still land just before a late restart; the API offers nothing to rule
// that out.
func (r *run) awaitSprite(ctx context.Context, name string) error {
	var last string
	for range wakeTries {
		if _, err := r.deps.Fly.SpriteExec(ctx, r.org, name, "true"); err != nil {
			last = "fly sprites exec: " + printable(err.Error(), false)
		} else if s, ok, err := r.sprites.Sprite(ctx, name); err != nil {
			last = fmt.Sprintf("cannot read the Sprite: %v", err)
		} else if !ok {
			last = "the Sprites API does not know the Sprite"
		} else if s.Status == "running" {
			return nil
		} else {
			last = "its status is " + printable(cmp.Or(s.Status, "empty"), false)
		}
		if err := r.deps.Sleep(ctx, wakePause); err != nil {
			return err
		}
	}
	return fmt.Errorf("the Sprite %s did not run again within %s after its egress policy changed (%s); check it with fly sprites list -o %s, then run setup again",
		name, time.Duration(wakeTries)*wakePause, last, r.org)
}
