# Dashboard

```bash
ssh-ai-honeypot dashboard          # http://127.0.0.1:8787
ssh-ai-honeypot dashboard --demo   # the same, on invented visitors
```

`--demo` uses a database of its own, `demo.db`, beside the real one, which is not opened. To mix invented visitors into your
database, run `ssh-ai-honeypot demo`; `demo --remove` takes them out.

## Four entries

Each one answers a question.

| Entry | Question | Content |
|---|---|---|
| Watch | Is somebody here? What should I look at? | the visitors inside, with the end of their screen; the visits of the last 24 hours that stand out, and why |
| Visits | Who was it, and what did they want? | every visit, with its rhythm; moves from decoy to decoy; campaigns; files received |
| Trends | What keeps coming back? | activity, origins, commands, credentials tried, comparison of models |
| Decoy | Is the decoy well? | things to check, spending, AI answers, VM pass-through, [backstage](director.md), data and erasure |

One rule holds everywhere: **amber is what the visitor typed, grey is what the decoy answered.** The only other use of amber
marks the current page or item.

The typeface says the same: fixed-width for what the machine or the visitor wrote (commands, output, addresses, accounts,
dates), ordinary for the dashboard's own words.

"In the decoy" means signed in, or reading the site. Those who are still trying passwords are counted apart.

"No alert" covers spending, model calls and remote decoys. The dashboard is a separate program: it cannot see whether the decoy of
the same machine has stopped. The *Decoy* page gives the date of its last visit.
A remote decoy that should be running and stays silent raises an alert; one that you disabled does not.

## What deserves a look

The watch page chooses by fixed rules, without a model. A visit appears there from 2 points:

| Sign | Points |
|---|---|
| high severity, file sent, planted account used, decor prepared for it, instruction for AI agents obeyed | 3 |
| medium severity, probably an AI agent | 2 |
| probably a person, longer than ten minutes | 1 |

A visit in progress is not there: it is above, with its screen. Visits of one campaign count as one. A visit missing from this list is still in *Visits*: a discreet attack can escape it.
Beyond 1,000 visits with commands in a day, the oldest are not examined, and the page says so.

## The story of a session

The page of a session tells the visit: the arrival, what the visitor did in order, what the director prepared for them, then
the departure. Pick a command: the screen goes back to that moment. A session in progress grows by itself.

*Files received* lists what visitors sent, with its fingerprint and what became of it, never its content: see
[files received](captures.md).

The titles of the story come from the most telling command of each step. They describe what it tries to do, not whether it
worked. The evidence, below, gives every command with its output.

The replay opens on the most telling command, already selected in the story. "Play from the start" replays the whole visit.
It shortens pauses longer than two seconds. *From decoy to decoy*, *Campaigns*, *Comparison* and the "Who is it?"
estimate are explained in [attackers and experiments](attackers.md).

The theme, light or dark, follows the system. At the bottom of every page you can force one, and choose French or English.

## Screens

Real screenshots of the dashboard in French, filled with demo data: the visitors are invented, and so are
the model figures.

![Watch: demo data](../images/overview-desktop.jpg)

![A session: demo data](../images/session-desktop.jpg)

| Page | Computer | Phone |
|---|---|---|
| Watch | [computer](../images/overview-desktop.jpg) | [phone](../images/overview-mobile.jpg) |
| All visits | [computer](../images/sessions-desktop.jpg) | [phone](../images/sessions-mobile.jpg) |
| A session | [computer](../images/session-desktop.jpg) | [phone](../images/session-mobile.jpg) |
| A session in progress | [computer](../images/live-desktop.jpg) | [phone](../images/live-mobile.jpg) |
| From decoy to decoy | [computer](../images/journeys-desktop.jpg) | [phone](../images/journeys-mobile.jpg) |
| Campaigns | [computer](../images/campaigns-desktop.jpg) | [phone](../images/campaigns-mobile.jpg) |
| A campaign | [computer](../images/campaign-desktop.jpg) | [phone](../images/campaign-mobile.jpg) |
| Files received | [computer](../images/files-desktop.jpg) | [phone](../images/files-mobile.jpg) |
| Trends | [computer](../images/trends-desktop.jpg) | [phone](../images/trends-mobile.jpg) |
| Credentials | [computer](../images/credentials-desktop.jpg) | [phone](../images/credentials-mobile.jpg) |
| Comparison | [computer](../images/comparison-desktop.jpg) | [phone](../images/comparison-mobile.jpg) |
| Status of the decoy | [computer](../images/decoy-desktop.jpg) | [phone](../images/decoy-mobile.jpg) |
| AI answers | [computer](../images/answers-desktop.jpg) | [phone](../images/answers-mobile.jpg) |
| VM pass-through | [computer](../images/vm-desktop.jpg) | [phone](../images/vm-mobile.jpg) |
| Backstage | [computer](../images/director-desktop.jpg) | [phone](../images/director-mobile.jpg) |
| A preparation | [computer](../images/preparation-desktop.jpg) | [phone](../images/preparation-mobile.jpg) |
| A stopped version | [computer](../images/stopped-desktop.jpg) | [phone](../images/stopped-mobile.jpg) |
| Data | [computer](../images/data-desktop.jpg) | [phone](../images/data-mobile.jpg) |

In English: [files received](../images/files-english.jpg). Light theme: [watch](../images/overview-light.jpg), [a session](../images/session-light.jpg).

## Session report

It is computed by fixed rules, without a model: same session, same report, no cost, and a visitor cannot
influence it with well-chosen words. It gives the likely intent, the
[MITRE ATT&CK](https://attack.mitre.org) techniques with the command that proves each one, and the
indicators: addresses, domains, URLs, file hashes, SSH keys, wallets, client fingerprint (HASSH).

The names follow the site as read on 25 December 2026: *Stealth* and *Defense Impairment* have replaced
*Defense Evasion*, and T1562 has become T1685 and T1686.

Rules recognise known patterns. A discreet or original command can go unnoticed: read the replay.

Exports: JSON for a tool, Markdown for a person. Addresses in the Markdown file are defanged
(`hxxp://evil[.]example`).

## Map

Positions come from a file on your disk, never from an online service. Download a free database, such as
[DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite), in `.mmdb` format, set
`HONEY_GEOIP_DB`, and install the extra: `pip install ".[geoip]"`. Only new sessions get a position. A
position is approximate, and an attacker often comes through someone else's machine.

## Protections

- Listens on localhost. Another address requires `HONEY_DASH_ALLOW_REMOTE=1` and a chosen password.
- Password stored as an scrypt hash; five failures block an address for five minutes.
- Sessions of 8 hours, kept in memory; restarting signs everyone out.
- Every change carries an anti-forgery token, and requests from another site are refused.
- Host names are checked, against DNS rebinding.
- Text from visitors is escaped, control and invisible characters are shown as `<ESC>` or `<U+202E>`, and
  the browser only runs the dashboard's own script file. Tests place hostile text in every field.
