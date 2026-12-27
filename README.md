# Nightwatch

**Your app returned 84,291 records in one minute. Was that your scheduled sync?**

Nightwatch is a proposed open-source security agent for developers who run their own services. It investigates suspicious activity inside your Fly.io organization and brings you the evidence behind each recommendation.

We're designing Nightwatch for [Fly.io Hack-mas](https://fly.io/hackmas/), December 26, 2026 through January 1, 2027. The example below describes the planned demo. The software is still in design.

## The page you want at 3 AM

Your application is healthy. Every request authenticated successfully. The integration has used the same credential and permissions for 183 days.

Then the provider reports a security incident. You need to know whether someone used your connection and what the application returned.

In this fictional demo, Nightwatch spots a surge before anyone reads the advisory. The private report brings the evidence together.

```text
NW-42   Suspected integration credential misuse         HUMAN REVIEW

03:42   analytics-sync       847 requests in one minute, usually 12
        Watchman             Paged the owner and woke the Expert
                             3 source regions, usually 1
03:43   Access ledger        84,291 records returned, usually 240
        Identity audit       Same credential, unchanged permissions
        Deployment history   No release change during the spike
03:44   Provider notice      Incident window overlaps this activity
        Scheduler            No matching sync or approved backfill

Unknown    Who used the credential and whether they kept the data.
Decision   Review suspension and rotation with the integration owner.
Impact     Pausing the connection will delay analytics updates.
```

The provider notice makes misuse plausible. It cannot identify who sent those requests. Nightwatch shows exactly which records support its assessment and where the evidence ends.

## Why Nightwatch

A small team may already have excellent alerts. Someone still has to connect events across systems and decide which action is justified.

Nightwatch gives that work to a personal agent with access to your own security policies and audit history. You choose the evidence it can read, the models it can call and the amount it can spend. You can review each investigation recipe in version control.

The design requires no central Nightwatch service. Existing monitoring and paging tools can stay in place. You retain authority over access changes, traffic blocks, shutdowns and deployments.

## How it works

1. **Watchman** checks events against approved permissions and normal activity. Fixed rules can page you without waiting for a model.
2. **Guard** wakes on a Sprite to triage ambiguous signals using a small model. Critical cases go directly to the Expert.
3. **Expert** selects evidence checks, considers legitimate explanations and identifies gaps. Each finding links to a record you can inspect.

The investigator sleeps between cases. A private evidence service keeps source maps and infrastructure details under your control. Strict mode sends only approved structured fields to external models. The private case can show details that never enter a model prompt.

| Sprites connector | Job |
| --- | --- |
| Fly private network | Reach the owner's authenticated evidence service. |
| OpenRouter | Run triage and investigation with separate model budgets. |
| Resend (email) or Slack (Bot) | Send a short alert through a separate notifier, even during a model outage. |

## What we'll prove during Hack-mas

We replay the same synthetic spike twice. In the first run, no approved job explains the activity. In the second, a signed backfill receipt accounts for every request. The provider notice applies to both runs.

The first case calls for urgent containment review. The second calls for checking the provider's credential guidance without mislabeling the backfill as a breach. A human reviews both cases.

| Hackathon build | Beyond the hackathon |
| --- | --- |
| One service and one suspected third-party credential incident | More identity, configuration and deployment integrity recipes |
| Synthetic logs, a fixed baseline and a sample advisory | Live audit feeds, learned baselines and verified advisory sources |
| One investigator and one notification channel | Specialized workers and team escalation policies |
| Read-only investigation and human containment | Optional approval workflows and isolated release comparisons |

A later release could test whether a deployment explains suspicious behavior. A passing test alone cannot settle a security incident.

The [design document](docs/design.md) describes the evidence contract, disclosure rules, failure modes and release tests.
