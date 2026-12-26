# Several decoys, one console

A single SSH decoy sees one door. The platform opens three, which tell the same story, and brings what they
see into one dashboard.

| Decoy | Protocol | Engine | Internet access |
|---|---|---|---|
| `web01`, web site | HTTP | [Beelzebub](https://github.com/beelzebub-labs/beelzebub) 3.10.3, unmodified | none |
| `files01`, file server | SSH and Telnet | [Cowrie](https://github.com/cowrie/cowrie) 3.1.13, unmodified | none |
| `web01`, administration | SSH | this project | none |

Cowrie and Beelzebub run as separate programs, from their official images. This project writes their
configuration, reads their logs, and changes nothing in them.

## The fictional company

*Quervalis Fret*, a small freight forwarder, does not exist. Its domain ends in `.example`, reserved for this
use, and its addresses are private. Hosts, accounts, files and command histories agree from one decoy to
another.

Three decoy accounts are planted:

| Account | Found on | Works on |
|---|---|---|
| backup | web site, `/.env` file | `files01` |
| deployment | `files01`, backup script | `web01`, SSH |
| portal supervision | `files01`, a colleague's notes | nowhere: its use is recorded |

Their passwords derive from `HONEY_WORLD_SEED`, a secret unique to your installation. They exist nowhere
else, so using one elsewhere proves that it was read there: see [following a visitor](attackers.md).

A `LISEZMOI.txt` file also carries a harmless instruction for AI agents. Set `HONEY_WORLD_AGENT_MARKER=0` to
remove it, then write the engines' files again and restart: research on other decoys found that such texts make them
[easier to recognise](https://arxiv.org/abs/2605.29963).

## Starting everything

With Docker, from the project folder, after `cp .env.example .env`:

```bash
docker build -t ssh-ai-honeypot:3 .
docker run --rm ssh-ai-honeypot:3 world seed              # copy the line into .env
docker run --rm -it ssh-ai-honeypot:3 hash-password       # copy the line into .env
```

Add three secrets of your own to `.env`, 24 characters or more each: `HONEY_FILES_SECRET`,
`HONEY_WEB_SECRET` and `HONEY_SSH_SECRET`. Then write the engines' files and start:

```bash
pip install . && ssh-ai-honeypot world render deploy/generated
docker compose -f deploy/docker-compose.yml --env-file .env up -d
```

Everything is published on localhost: web on 8080, Telnet on 2323, SSH on 2221 (`files01`) and 2222
(`web01`), dashboard on 8787. Set `HONEY_PUBLISH=0.0.0.0` to expose the decoys, after reading
[security and legal notes](security-legal.md). The dashboard stays on localhost.

`deploy/generated` contains the decoy passwords. Git ignores it.

## Settings that reach the platform

Only the settings of this table go from `.env` to the containers, each to the services that need it: the exposed
decoy must not know the console's secrets. The others keep their default value there. To change one, add it to the
service in `deploy/docker-compose.yml`.

| Setting | Services | For |
|---|---|---|
| `HONEY_WORLD_SEED` | `web01-ssh`, `director`, `collector`, `dashboard` | same company everywhere |
| `HONEY_RETENTION_DAYS`, `HONEY_STORE_PASSWORDS`, `HONEY_ANONYMIZE_IP` | `web01-ssh`, `director`, `collector`, `dashboard`, `alerts` | same rules for personal data |
| `HONEY_WORLD_AGENT_MARKER` | `web01-ssh`, `director` | `files01` receives it through `world render` |
| `HONEY_AI_MODELS`, `HONEY_EXPERIMENT`, `HONEY_BUDGET_GLOBAL_USD_PER_DAY`, `HONEY_BUDGET_GLOBAL_USD_PER_MONTH`, `HONEY_BUDGET_IP_USD_PER_DAY` | `web01-ssh`, `models` | the models that answer, and their caps |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `CEREBRAS_API_KEY` | `models` | keys of these models, start them with `--profile models` |
| `HONEY_MODELS_CALLS_PER_HOUR` | `models` | calls per hour, for all visitors |
| `HONEY_MODELS_SECRET` | `web01-ssh`, `models` | password between the two |
| `HONEY_CAPTURE_FILES` | `web01-ssh`, `dashboard` | [files that visitors send](captures.md); the dashboard says when they are refused |
| `HONEY_CAPTURE_MAX_FILE_MB`, `HONEY_CAPTURE_MAX_TOTAL_MB` | `web01-ssh` | their limits; the others keep their default |
| `HONEY_ALERTS_DISCORD_WEBHOOK`, `HONEY_ALERTS_TELEGRAM_TOKEN`, `HONEY_ALERTS_TELEGRAM_CHAT`, `HONEY_ALERTS_ON`, `HONEY_ALERTS_LONG_MINUTES`, `HONEY_ALERTS_PER_HOUR`, `HONEY_ALERTS_LANG` | `alerts` | [messages](captures.md#alerts) about every decoy, started with `--profile alerts` |
| `HONEY_AI_PRICES` | `web01-ssh`, `models`, `director`, `director-relay` | prices that are not in the catalogue |
| `HONEY_DASH_USER`, `HONEY_DASH_PASSWORD_HASH`, `HONEY_DASH_LANG` | `dashboard` | access to the dashboard |
| `HONEY_DIRECTOR` | `web01-ssh`, `director`, `director-relay` | [the director](director.md) |
| `HONEY_DIRECTOR_MODEL`, `HONEY_DIRECTOR_SECRET`, `HONEY_DIRECTOR_USD_PER_RUN`, `HONEY_DIRECTOR_USD_PER_DAY` | `director`, `director-relay` | its model and its caps |
| `HONEY_DIRECTOR_SHELL`, `HONEY_DIRECTOR_USD_PER_SESSION` | `director` | its rights and its cap by session |
| `HONEY_DIRECTOR_BOX_TOKEN` | `director`, `director-box` | the box's door |
| `HONEY_DIRECTOR_API_KEY` | `director-relay` | its own key |

The ports and addresses of the host are `HONEY_PUBLISH`, `HONEY_HTTP_PORT`, `HONEY_TELNET_PORT`,
`HONEY_FILES_SSH_PORT`, `HONEY_PORT` and `HONEY_DASH_PORT`.

## Personal data on each decoy

The console receives a copy. Each decoy keeps its own, and **erasing on the console erases nothing elsewhere**.

| Where | What it keeps | Password and address settings | Retention |
|---|---|---|---|
| console (`collector`, `dashboard`) | everything received | followed | automatic |
| `web01-ssh` | sessions, passwords, replay, what the director prepared, files received, sealed in the `quarantine` volume | followed | automatic |
| `files01` (Cowrie) | logs, terminal recordings, files sent by visitors | **not followed**: clear passwords, whole addresses | **none**: see below |
| `web01-http` (Beelzebub) | log of requests | **not followed** | **none**: see below |
| container output (`docker compose logs`) | addresses, and passwords for Cowrie | **not followed** | 30 MB per service, gone with the container |

With `HONEY_STORE_PASSWORDS=none` or `HONEY_ANONYMIZE_IP=1`, `web01-ssh` sends neither passwords nor whole addresses; it
still tells which planted account was used. For Cowrie and Beelzebub, the console applies the setting on arrival, but
their own logs stay as they are: clean them.

### Erase an address everywhere

Decoys first, console last. In these commands, `dc` stands for
`docker compose -f deploy/docker-compose.yml --env-file .env`, followed by `-f deploy/director.yml` if you use the director.

```bash
dc exec web01-ssh ssh-ai-honeypot forget 203.0.113.9
dc stop cowrie beelzebub forward-files01 forward-web01-http
dc run --rm clean --ip 203.0.113.9
dc up -d --force-recreate front cowrie beelzebub forward-files01 forward-web01-http
dc exec collector ssh-ai-honeypot forget 203.0.113.9
```

The `clean` line removes, from the logs of both engines, the lines of that address and of its sessions, and the terminal
recordings. A recording that another visitor shares stays: Cowrie names them after their content. `--force-recreate` drops the containers' output. Files that the visitor sent to Cowrie are kept under the name of
their fingerprint, without an address: delete them from the `cowrie` volume if you must. Those sent to `web01-ssh` go with
`forget`.

On another machine, run the same there: `ssh-ai-honeypot forget` next to our engine, and
`ssh-ai-honeypot clean-logs <folder> --ip <address>` next to Cowrie or Beelzebub, stopped.

### Apply the retention to the other engines

Nothing deletes the logs of Cowrie and Beelzebub by itself. Run this regularly, once a week for example, with the period that
you chose for `HONEY_RETENTION_DAYS`:

```bash
dc stop cowrie beelzebub
dc run --rm clean --days 30
dc up -d
```

## Separate networks

```mermaid
flowchart LR
  V[Visitor] --> H[HAProxy]
  V --> S[web01 SSH]
  subgraph closed[Network without exit]
    C[Cowrie]
    B[Beelzebub]
  end
  H --> C
  H --> B
  S -. closed network .-> M[models, optional] -.-> P[Model provider]
  C -. log .-> F1[Forwarder]
  B -. log .-> F2[Forwarder]
  S -. database .-> F3[Forwarder]
  subgraph console[Closed network]
    F1 --> K[Collector]
    F2 --> K
    F3 --> K
  end
  K --> D[(Database)]
  D --> W[Dashboard, localhost]
  D --> A[Alerts, optional] -.-> T[Discord, Telegram]
```

Cowrie downloads the files that attackers ask for when it can. Here it cannot: its network has no exit.
The host has no address on the closed networks, which takes Docker 28 or later. `web01-ssh` opens no connection either, once
`deploy/firewall.sh` is on: lay it first, and at each boot, as [production](production.md) explains.

## A decoy on another machine

On the console, `ssh-ai-honeypot sensor add paris-1` prints a name and a secret. On the remote machine, put
them in `.env` with the engine, the log file and the address of the console, then run
`ssh-ai-honeypot forward`. On the console, run `ssh-ai-honeypot collect`.

- Each batch is signed with the sensor's secret (HMAC-SHA256) with a time and a random number, so it cannot be
  forged or replayed. A stolen sensor can only add events under its own name.
- Signing does not encrypt. Between two machines, put the collector behind HTTPS, a VPN or an SSH tunnel; the
  forwarder refuses plain HTTP unless you allow it.
- After an outage, sending resumes where it stopped. An event received twice is stored once.
- `ssh-ai-honeypot sensor list` shows the last message of each; `sensor disable <name>` cuts one off.

## Event format

Every engine is translated into one format, described by a JSON schema,
[`events.schema.json`](../../ssh_ai_honeypot/events.schema.json), version 1:

```json
{"v": 1, "id": "9f2c…", "ts": 1766689200.5, "sensor": "files01", "engine": "cowrie",
 "protocol": "telnet", "session": "72c03cd0af6d", "src": {"ip": "203.0.113.40", "port": 38984},
 "type": "command", "data": {"line": "uname -a", "answer": "local"}}
```

The console refuses anything that does not match, is dated outside the retention period, or bears another
sensor's name. To add an engine, write a reader in `ssh_ai_honeypot/sensors/`: the two existing ones have
fewer than 70 lines each.

## Limits

- Cowrie's terminal recordings stay on the sensor: no replay in the dashboard for `files01`.
- Beelzebub records requests one by one. They are grouped into visits by address, with a 15-minute gap; two
  people behind one address are merged.
- `files01` answers without a model: a program that Cowrie does not know gets `command not found`.
