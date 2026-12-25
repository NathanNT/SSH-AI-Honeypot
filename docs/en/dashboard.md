# Dashboard

```bash
ssh-ai-honeypot demo          # optional: invented sessions
ssh-ai-honeypot dashboard     # http://127.0.0.1:8787
```

## Pages

| Page | Content |
|---|---|
| Overview | sessions in progress, activity over 24 hours, who answered the commands, map, most typed commands |
| Sessions | search by address, account or command |
| A session | replay, techniques, indicators, commands with their output, login attempts, VM decisions, export |
| Journeys | visitors followed from one decoy to another |
| Campaigns | groups of similar sessions, timeline, exports |
| Credentials | most tried passwords, accounts and pairs |
| AI answers | latency (p50, p95), tokens and cost per model, caps, latest failures |
| Comparison | model groups compared on real visitors |
| VM pass-through | every decision and its reason |
| Backstage | what [the director](director.md) prepared, its actions, the checks, withdrawal of a version |
| Data | sensors, retention, erasure of an address, deletion of the demo |

A session in progress is followed live. The replay shortens pauses longer than two seconds.
The language button switches between French and English.

The pages *Journeys*, *Campaigns* and *Comparison*, and the "Who is it?" estimate, are explained in
[attackers and experiments](attackers.md).

## Screens

Real screenshots of the dashboard in French, filled with demo data: the visitors are invented, and so are
the model figures.

![Journeys: demo data](../images/journeys-desktop.jpg)

![A campaign: demo data](../images/campaign-desktop.jpg)

| Page | Computer | Phone |
|---|---|---|
| Overview | [computer](../images/overview-desktop.jpg) | [phone](../images/overview-mobile.jpg) |
| Sessions | [computer](../images/sessions-desktop.jpg) | [phone](../images/sessions-mobile.jpg) |
| A session | [computer](../images/session-desktop.jpg) | [phone](../images/session-mobile.jpg) |
| Journeys | [computer](../images/journeys-desktop.jpg) | [phone](../images/journeys-mobile.jpg) |
| Campaigns | [computer](../images/campaigns-desktop.jpg) | [phone](../images/campaigns-mobile.jpg) |
| A campaign | [computer](../images/campaign-desktop.jpg) | [phone](../images/campaign-mobile.jpg) |
| Credentials | [computer](../images/credentials-desktop.jpg) | [phone](../images/credentials-mobile.jpg) |
| AI answers | [computer](../images/answers-desktop.jpg) | [phone](../images/answers-mobile.jpg) |
| Comparison | [computer](../images/comparison-desktop.jpg) | [phone](../images/comparison-mobile.jpg) |
| VM pass-through | [computer](../images/vm-desktop.jpg) | [phone](../images/vm-mobile.jpg) |
| Backstage | [computer](../images/director-desktop.jpg) | [phone](../images/director-mobile.jpg) |
| A preparation | [computer](../images/preparation-desktop.jpg) | [phone](../images/preparation-mobile.jpg) |
| A stopped version | [computer](../images/stopped-desktop.jpg) | [phone](../images/stopped-mobile.jpg) |
| Data | [computer](../images/data-desktop.jpg) | [phone](../images/data-mobile.jpg) |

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
