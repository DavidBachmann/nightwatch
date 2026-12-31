package setup

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/clock"
	"github.com/DavidBachmann/nightwatch/internal/doctor"
)

// coldWait gives both Sprites time to sleep, so the detector doctor's
// first request to each one must wake it.
const coldWait = 45 * time.Second

var doctorSummary = regexp.MustCompile(`(?m)^[0-9]+ passed, [0-9]+ warned, [0-9]+ failed$`)

// doctorRoles names the doctor roles in the order that runDoctor runs them.
func (r *run) doctorRoles() string {
	if r.containment {
		return "org, a 45-second wait, detector, investigator, notifier, responder"
	}
	return "org, a 45-second wait, detector, investigator, notifier"
}

// runDoctor runs the doctor roles in this order: org on this computer, a
// wait so that the Sprites sleep, detector on its Machine, then each
// Sprite. With containment, the investigator must still reach the evidence
// service and get no action from the admin port, the notifier must reach
// neither, and the responder must reach the admin port and get nothing
// from the evidence service.
func (r *run) runDoctor(ctx context.Context) error {
	var failed []string
	sprites := []string{"-investigator-sprite", r.n.investigator, "-notifier-sprite", r.n.notifier}
	evidenceAddr := fmt.Sprintf("%s:%d", r.n.evidenceHost(), servicePort)
	adminAddr, responderSprite := "", ""
	if r.containment {
		adminAddr, responderSprite = fmt.Sprintf("%s:%d", r.n.demoHost(), adminPort), r.n.responder
		sprites = append(sprites, "-responder-sprite", r.n.responder)
	}

	demoApp := ""
	if r.demo {
		demoApp = r.n.app("demo")
	}
	r.say("\n-- org")
	report := doctor.Run(ctx, doctor.Options{
		Role:               doctor.RoleOrg,
		ConfigPath:         configPath(r.opts.Repo, "notifier"),
		NotifierSprite:     r.n.notifier,
		InvestigatorSprite: r.n.investigator,
		EvidenceAddr:       evidenceAddr,
		ResponderSprite:    responderSprite,
		AdminAddr:          adminAddr,
		EvidenceApp:        r.n.evidence(),
		DemoApp:            demoApp,
	}, doctor.Deps{
		HTTP: r.deps.HTTP,
		IPs:  r.deps.Fly,
		// The org checks read the Sprites token from here, and setup may
		// have it from a hidden prompt instead of the environment.
		Getenv: func(k string) string {
			if k == "SPRITES_TOKEN" {
				return r.spritesKey
			}
			return r.deps.Getenv(k)
		},
		Clock: clock.System{},
	})
	if err := report.WriteText(r.out); err != nil {
		return err
	}
	if report.Failed() {
		failed = append(failed, "org")
	}

	afterSleep := ""
	if r.deps.Getenv("NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT") == "1" {
		r.say("\nskipping the 45-second wait; the wake checks will not test a cold wake")
	} else {
		r.say("\nwaiting 45 seconds so the Sprites go to sleep; the wake check needs a cold Sprite")
		if err := r.deps.Sleep(ctx, coldWait); err != nil {
			return err
		}
		afterSleep = " -after-sleep"
	}

	remote := func(role string, out []byte, err error) {
		r.say("\n-- %s", role)
		text := printable(string(out), true)
		r.say("%s", strings.TrimRight(text, "\n"))
		if err != nil || strings.Contains("\n"+text, "\nFAIL ") || !doctorSummary.MatchString(text) {
			if err != nil {
				r.say("(%s)", printable(err.Error(), false))
			}
			failed = append(failed, role)
		}
	}
	out, err := r.deps.Fly.SSH(ctx, r.n.detector(), detectorBin+" doctor -role detector "+strings.Join(sprites, " ")+afterSleep)
	remote("detector ("+r.n.detector()+")", out, err)
	remoteBin := spriteHome + "/current/nightwatch"
	args := []string{remoteBin, "doctor", "-role", "investigator"}
	if adminAddr != "" {
		args = append(args, "-admin-addr", adminAddr)
	}
	out, err = r.deps.Fly.SpriteExec(ctx, r.org, r.n.investigator, args...)
	remote("investigator", out, err)
	args = []string{remoteBin, "doctor", "-role", "notifier", "-evidence-addr", evidenceAddr}
	if adminAddr != "" {
		args = append(args, "-admin-addr", adminAddr)
	}
	out, err = r.deps.Fly.SpriteExec(ctx, r.org, r.n.notifier, args...)
	remote("notifier", out, err)
	if r.containment {
		out, err = r.deps.Fly.SpriteExec(ctx, r.org, r.n.responder, remoteBin, "doctor", "-role", "responder",
			"-responder-sprite", r.n.responder, "-evidence-addr", evidenceAddr)
		remote("responder", out, err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if len(failed) > 0 {
		return fmt.Errorf("the doctor failed for %s; fix each FAIL with its next step, then run nightwatch setup again", strings.Join(failed, ", "))
	}
	r.say("\nevery doctor role passed")
	r.state.DoctorPassed = true
	return r.saveState()
}
