# Installation

## Requirements

- Python 3.11 or later, or Docker with Compose.
- No key is needed to start. A model key improves the answers.

## With Python

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1
pip install .                   # with extras: pip install ".[intel,geoip]", see below
cp .env.example .env
ssh-ai-honeypot check-config    # validates .env and lists the usable models
```

| Extra | Adds |
|---|---|
| `intel` | the STIX 2.1 export of campaigns |
| `geoip` | locations, from a database that you supply |
| `director` | [the director](director.md) |

The Docker image holds all three. The dashboard opens in French: set `HONEY_DASH_LANG=en` in `.env` for English.

The honeypot and the dashboard are two separate processes that share one database:

```bash
ssh-ai-honeypot serve
ssh-ai-honeypot dashboard
```

Without `HONEY_DASH_PASSWORD_HASH`, the dashboard prints a random password at each start. To choose
yours, run `ssh-ai-honeypot hash-password` and copy the line it prints into `.env`.

## With Docker

```bash
cp .env.example .env
docker build -t ssh-ai-honeypot:3 .
docker run --rm -it ssh-ai-honeypot:3 hash-password   # copy the line it prints into .env
docker compose up -d
```

`docker compose` refuses to start while `HONEY_DASH_PASSWORD_HASH` is empty.

The containers run as an unprivileged user, with a read-only system and no capability. The image holds
no `.env` file and no key. The dashboard container does not receive the provider keys.

Files sent by visitors go to a volume of their own, `quarantine`, that the dashboard does not see. Alerts run in a container
of their own, started with `docker compose --profile alerts up -d`.

## Commands

| Command | Use |
|---|---|
| `serve` | run the honeypot |
| `dashboard` | run the dashboard |
| `check-config` | validate the settings |
| `models` | run the model broker, the only process with the provider keys: see [below](#keeping-the-keys-apart) |
| `check-prod` | check that this place is fit to go online, then stop; the exit status is 0 only if every point holds |
| `director run` | prepare the decor behind the scenes (`relay`, `box`, `check-box`, `list`, `withdraw`) |
| `check-isolation` | test the isolation of the VM, then stop |
| `hash-password` | create the dashboard password |
| `demo` / `demo --remove` | add or delete invented sessions |
| `report <session>` | print a report (`--format text`, `json` or `md`) |
| `forget <ip>` | erase every session of an address, in this database only |
| `clean-logs <folder>` | erase an address (`--ip`) or old lines (`--days`) from Cowrie's and Beelzebub's logs |
| `purge` | apply the retention period now |
| `files list` | list the files that visitors sent (`extract <SHA-256> --to <file>`: see [files received](captures.md)) |
| `alerts run` | send alerts to Discord or Telegram (`test`: one test message) |
| `collect` | receive the events of remote sensors |
| `forward` | send this sensor's events |
| `sensor add <name>` | declare a sensor (`list`, `disable`) |
| `world seed` | create the company's secret (`show`, `render`) |
| `campaign <id>` | export a campaign (`--format md`, `stix` or `sigma`) |
| `simulate actors` | measure the analyses on invented visitors (or `models`) |

## Keeping the keys apart

Online, the process that receives strangers must not know your provider keys. Run a second one, the broker, that does:

1. Give it `HONEY_AI_MODELS`, the keys, the spending caps and the identity of the machine (`HONEY_HOSTNAME`,
   `HONEY_DOMAIN`, `HONEY_SYSTEM_PROMPT`, and `HONEY_WORLD_HOST` if you changed it; never `HONEY_WORLD_SEED`). Start it with `ssh-ai-honeypot models`.
2. Give the honeypot the same settings without the keys, plus `HONEY_MODELS_URL`. It refuses to start if it finds a key.
3. Give both the same `HONEY_MODELS_SECRET`, long and random.

The broker needs a way out to the providers; the honeypot then needs none. It keeps its accounts in `models.db`, beside
`HONEY_DB_PATH`. If the two describe different machines, the broker refuses and the visitor sees ordinary errors.

## Exposing the honeypot

Everything listens on localhost by default. Before changing that, read
[security and legal notes](security-legal.md), then follow [production](production.md), which goes further than this summary:

1. Use a machine that holds nothing else, on a network that cannot reach yours.
2. Move your own SSH server to another port and restrict it to your address.
3. Allow outgoing traffic only to your model provider, and to Discord or Telegram if you use [alerts](captures.md#alerts).
4. Send port 22 to the honeypot's port 2222 with a firewall rule, so that it never runs as root. For
   example, with nftables:
   `nft add rule ip nat prerouting tcp dport 22 redirect to :2222`
5. Set `HONEY_HOST=0.0.0.0` (Python) or `HONEY_PUBLISH=0.0.0.0` (Docker).
6. Never expose the dashboard. Reach it through a tunnel:
   `ssh -p <admin port> -L 8787:127.0.0.1:8787 you@server`

## Upgrading from version 1

The code was rewritten. `HONEY_HOST` now defaults to localhost, the `logs/*.log` files are replaced by
the database, and `HONEY_HOSTKEY`, `HONEY_LOG_DIR`, `HONEY_LOG_PATH` and `HONEY_LOG_AUTH_PATH` no longer
exist. `OPENAI_MODEL` still works; `HONEY_AI_MODELS` replaces it. New host keys are created in
`data/hostkeys`.
