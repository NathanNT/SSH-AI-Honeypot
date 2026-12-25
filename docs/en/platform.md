# Several decoys, one console

A single SSH decoy sees one door. The platform opens three, which tell the same story, and brings what they
see into one dashboard.

| Decoy | Protocol | Engine | Internet access |
|---|---|---|---|
| `web01`, web site | HTTP | [Beelzebub](https://github.com/beelzebub-labs/beelzebub) 3.10.3, unmodified | none |
| `files01`, file server | SSH and Telnet | [Cowrie](https://github.com/cowrie/cowrie) 3.1.13, unmodified | none |
| `web01`, administration | SSH | this project | model provider only |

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
remove it: research on other decoys found that such texts make them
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
  S -.-> M[Model provider]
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
```

Cowrie downloads the files that attackers ask for when it can. Here it cannot: its network has no exit.
Attempts from Cowrie to the Internet, to the host and to the console were tested and failed.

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
