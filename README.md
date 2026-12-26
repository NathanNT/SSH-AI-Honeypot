# SSH AI Honeypot

*[Version française](README.fr.md)*

A decoy SSH server. It looks like a small Debian web server, lets attackers in after a few
passwords, answers their commands, and records everything for you to study.

> **Experimental: do not expose it to the Internet yet.** It has only run on localhost, with simulated visitors. The part
> that keeps visitors' commands apart in separate processes has automated tests, but no independent review. No real
> model, agent or virtual machine has been tried. See [known limits](docs/en/decisions.md#known-limits).

- **Fast and believable.** A real shell grammar and some 180 local commands answer most lines in
  milliseconds. A language model only handles the rest, streamed, with a strict deadline.
- **Any model.** OpenAI, Anthropic, Google, fast hosts (Groq, Cerebras...) or a local server.
  Hard spending caps per address, per day and per month.
- **Nothing runs for real.** Commands act on an in-memory machine. Downloads are recorded, never made.
  Files sent with `scp` or `sftp` are kept sealed, for you to study: nothing opens or runs them.
  An optional pass-through to a disposable VM exists, off by default, behind a fixed policy.
- **Private dashboard.** Live sessions, terminal replay, credentials, map, costs, and a report per
  session: intent, MITRE ATT&CK techniques, indicators of compromise.
- **Alerts.** Optional: a few messages to Discord or Telegram, when a file arrives or a visit deserves a look.
- **Several decoys, one story.** SSH, Telnet and web decoys share a fictional company. Decoy accounts found on
  one work on another, so a visitor's path can be followed. Telnet and web rely on
  [Cowrie](https://github.com/cowrie/cowrie) and [Beelzebub](https://github.com/beelzebub-labs/beelzebub).
- **A director behind the scenes.** Optional: an agent reads what the visitor does and prepares the next room, such
  as the database that a settings file mentions. Drafts are checked before anyone sees them. Tried with a scripted
  stand-in only: no real agent has run yet.
- **Who and what.** An estimate of script, person or AI agent, with its evidence. Campaigns, exported as
  STIX 2.1 and Sigma.

![Watch page of the dashboard, with demo data](docs/images/overview-desktop.jpg)

## Try it in five minutes, without exposing anything

Python 3.11 or later.

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install ".[intel]"           # intel: STIX export of campaigns
cp .env.example .env             # HONEY_DASH_LANG=en for a dashboard in English
ssh-ai-honeypot dashboard --demo   # invented visitors, http://127.0.0.1:8787, password printed at start
```

In a second terminal, start the decoy and attack it yourself:

```bash
ssh-ai-honeypot serve
ssh -p 2222 root@127.0.0.1      # any password, accepted at the third try
```

Everything listens on localhost by default. Read [security and legal notes](docs/en/security-legal.md)
before making the honeypot reachable from the Internet.

## Documentation

| English | Français |
|---|---|
| [Overview](docs/en/overview.md) | [Présentation](docs/fr/overview.md) |
| [Installation](docs/en/install.md) | [Installation](docs/fr/install.md) |
| [Lab](docs/en/lab.md) | [Labo](docs/fr/lab.md) |
| [Production](docs/en/production.md) | [Production](docs/fr/production.md) |
| [Configuration](docs/en/configuration.md) | [Configuration](docs/fr/configuration.md) |
| [Architecture](docs/en/architecture.md) | [Architecture](docs/fr/architecture.md) |
| [Model study](docs/en/model-study.md) | [Étude des modèles](docs/fr/model-study.md) |
| [VM isolation](docs/en/vm-isolation.md) | [Isolation de la VM](docs/fr/vm-isolation.md) |
| [Several decoys, one console](docs/en/platform.md) | [Plusieurs leurres, une console](docs/fr/platform.md) |
| [The director](docs/en/director.md) | [Le directeur](docs/fr/director.md) |
| [Attackers and experiments](docs/en/attackers.md) | [Attaquants et comparaisons](docs/fr/attackers.md) |
| [Files received and alerts](docs/en/captures.md) | [Fichiers reçus et alertes](docs/fr/captures.md) |
| [Dashboard](docs/en/dashboard.md) | [Tableau de bord](docs/fr/dashboard.md) |
| [Security and legal notes](docs/en/security-legal.md) | [Sécurité et droit](docs/fr/security-legal.md) |
| [Reuse and credits](docs/en/reuse.md) | [Réutilisation et crédits](docs/fr/reuse.md) |
| [Design choices and limits](docs/en/decisions.md) | [Choix et limites](docs/fr/decisions.md) |

## Development

```bash
pip install -e ".[dev]"
pytest                          # includes a real SSH client, on 127.0.0.1 only
python tools/run_tests.py       # the same tests, in parallel
ruff check . && ruff format --check .
python -m bench.run --simulate  # exercises the benchmark without any call
python -m bench.injections      # how far injections go, without any call
```
