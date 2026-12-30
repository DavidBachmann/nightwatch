# Website notes

This file holds ideas for the Nightwatch website. It is a working document, and we remove it once the site exists.

## Who the site is for

**The judges of Fly.io Hack-mas.** They see many entries and give each one a minute or two. In that time they must see three things: what Nightwatch catches, that it runs on Sprites with connectors, and why its answers deserve trust.

**The first user.** A developer or a small team runs services on Fly.io. They have handed credentials to third parties: an analytics sync, a CRM export, an AI vendor that reads records. Their question is plain: "If one of those vendors is breached, would I find out, and how fast?"

## The message

In one sentence: Nightwatch notices when an integration's credential starts to act strangely, checks the evidence, and wakes you when the evidence cannot explain it.

Three beats, always in this order:

1. **It notices.** It watches how credentials are used, not your code.
2. **It wakes you only when it must.** The detector holds a critical page for at most two minutes while it checks. It drops the page only when its own check finds a signed receipt for every request. A model outage, an unsure investigator or the deadline all page you.
3. **It shows its evidence.** Every claim cites an evidence ID, the detector checks the counts and citations, and the report says where the evidence ends.

The punchline is the pair of runs. The same spike happens twice. In the first run, nothing explains it, and Nightwatch wakes you with suspected misuse. In the second, a signed receipt from an approved backfill explains every request, and Nightwatch lets you sleep. No other picture shows judgment as clearly.

The site also says plainly what Nightwatch never does. It needs no access to your repositories, changes nothing, opens no pull requests, and no Sprite holds a key.

## Language

- Use numbers instead of adjectives: "859 requests in one minute, usually 12."
- Use plain verbs: notices, pages, checks, shows, recommends.
- Use the product's own words: case, evidence, receipt, page, baseline, verdict.
- Avoid "AI-powered", "autonomous", "self-healing" and "next-generation". Avoid military metaphors and fear.
- Write like a calm colleague at 3 AM: short sentences, no exclamation marks.
- State what Nightwatch does not do as plainly as what it does.

## Design language

The direction is minimal and friendly to hackers. It points at the terminal without copying it.

- **Type.** A monospace face only for data: numbers, case IDs such as NW-42, evidence IDs such as E5, and commands. A quiet sans serif for prose. Tabular numerals everywhere, so columns line up.
- **Color carries meaning and nothing else.** The page is mostly monochrome:
  - one calm neutral for normal activity;
  - one warm signal color for activity that nothing explains;
  - one cool color for activity that evidence explains.

  The colors come from Fly.io's own palette (see "Color" below), so a Fly.io user sees at once that the site is for them.
- **Structure.** Thin rules, a visible grid, and aligned columns like a well-formatted log. Evidence IDs appear as small chips that link to their evidence.
- **Commands are real.** Every command on the page can be copied and runs as written.
- **Motion is slow and has a purpose.** It respects the reduced-motion setting.
- **What to avoid:**
  - fake terminal windows, blinking cursors, green on black, falling code, glitch effects;
  - padlocks, shields, hooded figures;
  - stock dashboards with random charts.

The name suggests a night theme. A dark background fits, as long as it reads as calm, not as a costume.

### Color

The site samples Fly.io's colors so that Fly.io users recognize it as theirs. Two sources:
- Exact values from Fly.io's stylesheet (read on 2026-12-27).
- Tones sampled by eye from Fly.io's illustrations: a lavender sky, pink and sky-blue clouds, a mint horizon, violet characters and dark ink outlines over a grainy texture. Confirm these with a color picker before use.

| Role | Color | Source |
| --- | --- | --- |
| Night background | `#191034`, deeper `#0f0a20` | Fly.io's dark indigo, from the stylesheet |
| Light background | `#f5f3ff` to `#eef2ff` | Fly.io's pale lavender gradient, from the stylesheet |
| Calm activity (bubbles, pulses) | `#a78bfa`, lighter `#c4b5fd` | Fly.io's violet scale, from the stylesheet |
| Unexplained activity (the signal) | `#f86d60`, pressed `#ec5a4c` | Fly.io's coral button color, from the stylesheet |
| Explained by evidence | about `#9cc3ea` | the sky-blue clouds, sampled by eye |
| Accent, used rarely | `#7c3aed` | Fly.io's brand violet, from the stylesheet |
| Text on dark | `#ede9fe` | Fly.io's violet-100, from the stylesheet |
| Ink and lines on light | about `#1c1830` | the illustration outlines, sampled by eye |

Coral works well as the signal: it is warm and urgent, but not a harsh alarm red. It is also Fly.io's own button color. A faint grain over the backgrounds nods to the illustrations without copying them.

### Affiliation

Nightwatch is for Fly.io users, but it is not a Fly.io product.
- Use Fly.io's colors and a grain texture only. Never use its logo, its balloon, its characters or its illustrations, because they are Fly.io's work.
- The footer says: "Nightwatch is an independent open-source project. It is not affiliated with or endorsed by Fly.io."
- Before launch, read Fly.io's brand or trademark guidance, if it publishes one, and follow it.

## The hero: a living service map

The first idea is a bubble map of services. The map shows the life of a case. Here it is as a storyboard.

1. **Calm.** Each bubble is a service and its integration credential. A bubble's size shows its normal volume. Each request makes a faint pulse, and all bubbles are neutral.
2. **Drift.** One bubble, `analytics-sync`, starts to pulse faster. Small dots for three new regions appear around it. Its color warms as its volume moves away from its baseline.
3. **Threshold.** The bubble turns to the signal color. A case card slides in: "NW-42 - page held at 03:42". A two-minute timer starts on the card: the page goes out when it runs down, unless signed receipts explain every request first.
4. **Investigation.** A small Sprite wakes up and draws a thin line to the evidence service. Evidence chips appear one by one:
   - E1: the credential and its permissions are unchanged;
   - E5: 12 requests match the approved sync, 847 match nothing;
   - E6: 84,291 records returned.
5. **Verdict.** "Suspected misuse. Human review needed." The bubble stays in the signal color until a person acknowledges the case.
6. **The second run.** The same spike plays again. This time a chip for a signed receipt appears first: "Approved backfill, signed by the data team". The bubble turns the cool color, not the signal color. The verdict reads: "Explained by an approved job." The caption: "The same 84,291 records. Only this crawl had a signed receipt."
7. **Calm again.** The map settles, and the loop starts over.

**Real numbers only.** The animation replays a real `nightwatch simulate -json` run, so every number on screen comes from the software. The caption says so.

A small map works best: about six services, so that one anomaly stands out among calm neighbours.

## Page outline

1. **Hero.** The map, the hook ("Your app returned 84,291 records in one minute. Was that your scheduled sync?"), one sentence, and two links: "Try it on your laptop" and "Read the code".
2. **What happens.** Five short steps, in time with the map.
3. **Two runs, two answers.** The attack run and the approved backfill, side by side.
4. **What it never does.** No repository access, no changes, no pull requests, no keys in any Sprite.
5. **How it runs on Fly.io.** The detector on a Machine, two Sprites that sleep between cases, and three connectors (a model provider, email, and a one-way route to the evidence service). One small diagram.
6. **Try it.** `nightwatch simulate` needs no account. `nightwatch setup` installs it in your own organization.
7. **What comes next.** Notify-only is the default. Opt-in response modes may come later, and a person always approves a change.
8. **Footer.** The code, the design document, the security policy and the roadmap.

## Build notes

- Static, fast, with no tracking and no third-party scripts. A security tool's site should behave the way it asks others to.
- Hosted on Fly.io.
- The animation runs from a JSON timeline, in SVG or canvas. Without JavaScript, the page shows the storyboard as still frames.
- Color is never the only signal. Labels and shapes change too.

## Open questions

- Dark by default, or light with a dark variant?
- Which domain name?
- Does the case page appear as a real screenshot or as a styled excerpt?
- Does the site embed the demo video, or does the animation carry the story alone?
