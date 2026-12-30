package watchman

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DavidBachmann/nightwatch/internal/cases"
	"github.com/DavidBachmann/nightwatch/internal/config"
)

// The fixed texts of the card of an account reset.
const (
	accountAction   = "End all sessions and require a password reset"
	accountAffects  = "Every session of this account, and its password."
	accountReversal = "The account owner sets a new password."
	// effectUncounted starts the effect of a reset on a feed that names no
	// account or no sign-in operation, so the detector counted nothing.
	effectUncounted = "Effect unverified: the paired feed names no "
)

var accountWords = actionWords{target: "account", noun: "instruction to end all sessions and require a password reset",
	approval: "ending all sessions and requiring a password reset", applied: "reset", others: "Other sessions and keys",
	another: "another session or key", approve: accountAction,
	noRequest: "Effect unverified: no request or sign-in of this account since the application reset it"}

// accountEffect counts the effect of a done account reset on the paired
// feed of the application, or else of the case. The feed's mapping must
// trust a tenant_ref field, which names the account of a sign-in and of a
// session request. The account's requests on the sign-in operation are its
// sign-ins, and its requests on every other operation use its sessions.
func (w *Watchman) accountEffect(ctx context.Context, rec cases.CaseRecord, v *ContainmentView, since, now time.Time) error {
	c := rec.Containment
	feed := rec.Incident.Fingerprint.BaselineFeed
	if app, ok := w.containment.AppNamed(c.App); ok && app.Feed != "" {
		feed = app.Feed
	}
	i := slices.IndexFunc(w.feeds, func(f config.Feed) bool { return f.Name == feed })
	switch {
	case feed == "" || i < 0:
		v.Effect.State = EffectUnverified
		v.Effect.Text = "Effect unverified: the detector reads no paired feed of this application, so it cannot count requests and " +
			"sign-ins after the reset."
		return nil
	case !w.feeds[i].NamesAccounts():
		v.Effect.State = EffectUnverified
		v.Effect.Text = fmt.Sprintf("%saccount, so the detector cannot count the requests and sign-ins of this account. The mapping of "+
			"feed %s needs a trusted tenant_ref field with the account.", effectUncounted, feed)
		return nil
	case w.feeds[i].SignIn.Operation == "":
		v.Effect.State = EffectUnverified
		v.Effect.Text = fmt.Sprintf("%ssign-in operation, so the detector cannot tell the sign-ins of this account from its other "+
			"requests. The sign_in section of feed %s needs the operation.", effectUncounted, feed)
		return nil
	case now.Before(since):
		v.Effect.Text = fmt.Sprintf("The detector counts the requests and sign-ins of this account from %s UTC on.", clockSecond(since))
		return nil
	}
	e, err := w.store.CountAccountEffect(ctx, feed, c.CredentialRef, w.feeds[i].SignIn.Operation, since, now)
	if err != nil {
		return err
	}
	v.Effect = accountEffectOf(e, since)
	return nil
}

// accountEffectOf words the counts of an account reset. Refused and
// SucceededAfter hold the session requests and the sign-ins together.
func accountEffectOf(e cases.AccountEffect, since time.Time) ContainmentEffect {
	out := ContainmentEffect{Refused: e.SessionRefused + e.SignInRefused, SucceededAfter: e.SessionSucceeded + e.SignInSucceeded,
		SignInsRefused: e.SignInRefused, SignInsSucceeded: e.SignInSucceeded, OthersOK: e.OthersOK, Since: &since}
	others := " No request by " + accountWords.another + " since then."
	if e.OthersOK > 0 {
		others = fmt.Sprintf(" %s: %s succeeded.", accountWords.others, countOf(int(e.OthersOK), "request"))
	}
	switch {
	case out.SucceededAfter > 0:
		at := e.FirstSucceeded
		out.State, out.At = EffectFailed, &at
		out.Text = fmt.Sprintf("Effect failed: %s still succeeded after %s UTC.",
			accountCounts(e.SessionSucceeded, e.SignInSucceeded, "this account's", " to this account"), clockSecond(since))
	case out.Refused > 0:
		at := e.FirstRefused
		out.State, out.At = EffectVerified, &at
		out.Text = fmt.Sprintf("Effect verified: %s refused since %s UTC, and none succeeded.%s",
			accountCounts(e.SessionRefused, e.SignInRefused, "this account's", " with the old password"), clockSecond(since), others)
	default:
		out.State, out.Text = EffectUnverified, accountWords.noRequest+"."+others
	}
	return out
}

// accountCounts names the session requests and the sign-ins of an account,
// such as "2 requests with this account's sessions and 1 sign-in with the
// old password". owner says whose sessions they are, and signIn follows
// the sign-ins. A zero count is left out.
func accountCounts(sessionRequests, signIns int64, owner, signIn string) string {
	var parts []string
	if sessionRequests > 0 {
		parts = append(parts, countOf(int(sessionRequests), "request")+" with "+owner+" sessions")
	}
	if signIns > 0 {
		parts = append(parts, countOf(int(signIns), "sign-in")+signIn)
	}
	return strings.Join(parts, " and ")
}

// accountCheckStep is the check step of a done account reset: its state,
// its label and its text. ok is false while the effect shows neither a
// refusal nor a success.
func accountCheckStep(e ContainmentEffect) (state, label, text string, ok bool) {
	switch e.State {
	case EffectVerified:
		return StepDone, "This account refused", fmt.Sprintf("The first request or sign-in of this account was refused at %s UTC. "+
			"Since then %s got refused, and none succeeded.", clockSecond(*e.At),
			accountCounts(e.Refused-e.SignInsRefused, e.SignInsRefused, "its", " with the old password")), true
	case EffectFailed:
		return StepFailed, "This account still works", fmt.Sprintf("A request or sign-in of this account still succeeded at %s UTC.",
			clockSecond(*e.At)), true
	}
	return "", "", "", false
}

// accountThreadText is the thread's follow-up after a reset that the
// application accepted, as containedThreadText words it for the other
// kinds.
func accountThreadText(c *ContainmentView, appliedAt time.Time) string {
	text := fmt.Sprintf("The application ended all sessions of %s and required a password reset at %s UTC", c.AccountRef,
		clockSecond(appliedAt))
	if c.ApprovedBy != nil {
		text += ", on the approval of " + *c.ApprovedBy
	}
	text += "."
	e := c.Effect
	if e.Since == nil {
		return text
	}
	from := clockSecond(*e.Since)
	switch e.State {
	case EffectPending:
		return text + fmt.Sprintf(" I count the requests and sign-ins of that account from %s UTC on.", from)
	case EffectFailed:
		return text + fmt.Sprintf(" But %s still succeeded after %s UTC, so the reset failed.",
			accountCounts(e.SucceededAfter-e.SignInsSucceeded, e.SignInsSucceeded, "that account's", " to that account"), from)
	case EffectVerified:
		text += fmt.Sprintf(" From %s UTC, %s got refused, and none succeeded.", from,
			accountCounts(e.Refused-e.SignInsRefused, e.SignInsRefused, "that account's", " with the old password"))
	case EffectUnverified:
		if e.Refused == 0 && e.OthersOK == 0 && !strings.HasPrefix(e.Text, accountWords.noRequest) {
			// The detector counted nothing.
			return text + " " + e.Text
		}
		text += fmt.Sprintf(" No request or sign-in of that account since %s UTC, so the effect is not verified yet.", from)
	}
	if e.OthersOK > 0 {
		return text + fmt.Sprintf(" Requests with %s still succeed: %s since then.", strings.ToLower(accountWords.others),
			countOf(int(e.OthersOK), "request"))
	}
	return text + " No request with " + accountWords.another + " since then, so I cannot say yet whether other clients still succeed."
}
