# End a session or revoke a key

Nightwatch can stop a caller in your app after you approve it: revoke one key, end one session or reset one account. This page explains what a case can offer, what happens after your approval, and what your app must provide.

It is off by default. **Today it works only with the demo app**, because setup connects only the demo's admin port. No AI can approve or run an action.

## Turn it on

```sh
nightwatch setup -demo -containment
```

Later runs keep the choice, and `-containment=false` turns it off. Setup creates a third Sprite, the **responder**, which carries out approved actions. It holds no API key and reaches only the demo's admin port and the evidence service. Setup may create a new Sprites token for the Detector. Revoke the old one when it asks you to.

Actions on sessions and the check of the effect need the demo's logs. [Pair the demo app as a feed](deploy.md#let-nightwatch-see-the-demos-sign-ins) and run setup again.

## What a case can offer

| Action | When | What it affects | How to undo it |
| --- | --- | --- | --- |
| Revoke a key | The case names one key, and the config lists that key | Every client that uses the key | Issue a new key |
| End one session | A failed sign-in case, whose checked report names a session for review | Every request with that session's token | The account can sign in again |
| End all sessions and require a password reset | The same case, on an app that supports it | Every session of the account, and its password | The account owner sets a new password |

A case offers one action. On an app that supports account resets, it offers the reset in place of ending one session. The demo supports them.

**Ending one session leaves the password working.** Whoever knows it can sign in again. The reset closes that way too. No action undoes what somebody already read.

The report only decides whether a case offers an action. The Detector builds the revoke from the case and its config. For a session, it accepts the name from the report only after its own check. The session must come from the app's own session records.

## Approve an action

Open the case page. The card "Action to approve" names the action, the target, the app, what it affects and how to undo it. It says whether the AI or the rule-based report proposed it. Read the target, then approve or cancel. After a cancel, the case does not offer the action again.

Scripts can use the API, after you [connect by hand](operate.md#connect-by-hand). The approval must name the target that you reviewed: the key, the session or the account.

```sh
curl -H "Authorization: Bearer $NIGHTWATCH_TOKEN" -d '{"credential_ref": "cred-17"}' \
  http://localhost:18081/v1/incidents/NW-44/containment/approval
curl -H "Authorization: Bearer $NIGHTWATCH_TOKEN" -X POST \
  http://localhost:18081/v1/incidents/NW-44/containment/cancellation
```

**Whoever holds the operator token can approve an action.** The approval is for one action, and it expires after 5 minutes. The audit log records each proposal, approval, cancellation, result and failure.

After the approval:

1. The Detector checks again that the case is open and that the target still fits it.
2. It signs the action, which is then valid for 2 minutes, and wakes the responder.
3. The responder sends the action to the app's admin port. The app checks the signature and acts.
4. The Detector watches your app's logs for the effect.

## How Nightwatch checks the effect

The app's answer shows only that it accepted the action. So the Detector counts the app's requests itself, starting 5 seconds after that answer:

| Effect | Meaning |
| --- | --- |
| Pending | The first 5 seconds are not over. |
| Verified | The app refused at least one request of the target, and none succeeded. |
| Unverified | The target made no request, or no paired feed shows its requests. The action may still have worked. |
| Failed | A request of the target succeeded after the action. **Act in your app yourself.** |

A refusal is status 401 or 403. The card also counts the successful requests of other callers, so you can see that they still work:

> Effect verified: 2 requests with this key refused since 14:05:06 UTC, and none succeeded. Other keys: 1 request succeeded.

After a password reset, this check has three limits:

- It needs the account in your logs. Map your account field as `tenant_ref` and list it under `trusted_fields`. For the demo, that is `account_ref`. Copy the changed mapping to the Detector and pair the feed again, which [starts the comparison with earlier days again](usual.md#what-starts-the-learning-again). Without the field, the effect stays unverified.
- It cannot tell the new password from the old one. When the owner signs in with the new password, the effect shows as failed.
- A session that expired before the reset also gets 401, and counts as refused.

## When something goes wrong

| What you see | What it means and what to do |
| --- | --- |
| The case offers no action | The case is resolved, the config does not list the key, or no checked report asks for a review. For a session, the feed also needs a `sign_in` section with a `session_prefix`. |
| The unknown `session_app_mismatch` on the case | The session records come from another app or environment than the case. Compare the `sessions` block with the feed, as in [Follow the sessions](usual.md#follow-the-sessions). |
| Action failed, because the app refused it | The app changed nothing. Read the reason on the card. You can approve again. |
| Action failed, with an unknown result | The app may have acted. The responder reads the target's state before it repeats anything, and could not read it. Check the target in your app, then approve again if needed. |
| The approval expired | Nothing happened. Approve again. |
| A revoked demo key works again | The demo keeps its changes in memory. A restart restores every key and old password, and ends every session. |

The demo has no route that sets a new password. After a reset, its own client gets 403 for that account until `nightwatch-demo` restarts.

When you need to act at once and Nightwatch cannot, revoke the key or end the session in your app. No step here replaces that.

## What an app must provide

An app needs a private admin port that takes signed actions. Setup, the responder's egress policy and its network connection cover only the demo app today. Another app needs changes there too. The demo's port is the working example, in [`internal/demo/admin.go`](../internal/demo/admin.go). The [action format](../internal/actionsig/doc.go) describes the signature.

| Route | Action |
| --- | --- |
| `POST /v1/actions/revoke` | Revoke one key |
| `POST /v1/actions/invalidate` | End one session |
| `POST /v1/actions/reset` | End every session of an account, and refuse its old password |
| `POST /v1/actions/state` | Read the state of a target, and change nothing |

The app must:

- Keep the port off the public internet.
- Check the Detector's signature with its public key on every request, also for a read.
- Refuse an expired action, an action for another app, and a second use of the same approval.
- Refuse a target that it does not know.
- Refuse a kind of action that does not belong to the route.
- Answer later requests of the target with 401 or 403, and log them with the same reference. The effect check counts these lines.

The Detector config lists the app in its `containment` section. Setup writes this for the demo:

```json
"apps": [{"app": "nightwatch-demo", "name": "Demo analytics API", "feed": "nightwatch-demo", "reversal": "Issue a new key",
          "sessions": true, "account_reset": true,
          "credentials": [{"credential_ref": "cred-17", "name": "analytics-sync"}]}]
```

A case can offer to revoke only a key under `credentials`. `sessions` needs a feed with a `session_prefix`, and `account_reset` needs `sessions`. The [threat model](threat-model.md) says what a stolen token or a taken-over Sprite could do here.
