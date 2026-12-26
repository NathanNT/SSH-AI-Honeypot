# Production

How to put the honeypot on the Internet with as little to lose as possible. Read the
[security and legal notes](security-legal.md) first, and try the [lab](lab.md).

## The idea

Assume that one day somebody takes over the exposed process. What they find then decides how bad it is:

| They look for | What there is |
|---|---|
| a way out, to attack others | none: the firewall drops every connection it opens, and names are not resolved |
| the key of the model | none: it is in `models`, on a closed network, with its own caps |
| your machine | no privilege, a read-only disk, nothing of the host inside |
| your data | the database of the decoy, and the files other intruders sent, sealed |
| your other machines | none, if the server holds nothing else |

## The server

1. Rent a small server for this alone: Linux, 2 GB of memory, Docker 28 or later. No other service, no key, no reused
   password. Check that the host allows honeypots.
2. In the host's own firewall, outside the server, allow in: port 22 for everybody, your administration port for your
   address. Allow out: 443 and DNS while you install, then only if you use models or alerts.
3. Move your SSH server to another port, with keys only, and check that you can get in before going on.
4. Turn on automatic security updates.

## Install

```bash
git clone https://github.com/NathanNT/SSH-AI-Honeypot.git && cd SSH-AI-Honeypot
sudo cp deploy/firewall.sh /usr/local/sbin/honeypot-firewall
sudo cp deploy/honeypot-firewall.service /etc/systemd/system/
sudo systemctl enable --now honeypot-firewall
cp .env.example .env && chmod 600 .env
sudo docker compose build
sudo docker run --rm -it ssh-ai-honeypot:3 hash-password   # copy the line it prints into .env
```

The firewall must come first: Docker does not start without it, on this machine made for that. Docker opens published ports
by itself, whatever `ufw` says.

In `.env`, choose at least:

| Setting | Why |
|---|---|
| `HONEY_HOSTNAME`, `HONEY_DOMAIN`, `HONEY_FAKE_PRIVATE_IP` | the default identity of a public project gives it away |
| `HONEY_STORE_PASSWORDS=hash` | many of the passwords tried belong to victims |
| `HONEY_RETENTION_DAYS` | keep no longer than you need |
| `HONEY_CAPTURE_FILES=0` | if you are not ready to hold what strangers send |
| `HONEY_PUBLISH` | leave it empty until everything below is green |

## Check, then open

```bash
sudo docker compose up -d
sudo docker compose exec honeypot ssh-ai-honeypot check-prod
sudo sh deploy/firewall.sh status
```

1. Every line of `check-prod` says `ok`. Otherwise it says what to do.
2. Stop here for a few days, with the port open to your own address only. Look at the dashboard and the logs.
3. Then set `HONEY_PUBLISH=0.0.0.0` and `HONEY_PORT=22` in `.env`, and run `sudo docker compose up -d`.

The dashboard is never public: `ssh -p <admin port> -L 8787:127.0.0.1:8787 you@server`.

## With a model

Start without one. Then create a key for this use alone, **with a spending limit at the provider**, and set
`HONEY_AI_MODELS`, the key, and a random `HONEY_MODELS_SECRET` in `.env`:

```bash
sudo docker compose --profile models up -d
```

The key goes to `models`, never to the honeypot. The visitor's text goes to the provider: see
[personal data](security-legal.md#personal-data-gdpr).

## Every day, every week

- **Alerts** tell you what deserves a look: see [alerts](captures.md#alerts).
- **Update** every week: `git pull`, `sudo docker compose build --pull`, `sudo docker compose up -d`, then `check-prod` again.
- **Watch what the firewall stopped.** `sudo sh deploy/firewall.sh status` counts it. On `hp-front`, `DROP` should stay near
  zero: the honeypot has no reason to open a connection. If it climbs, stop everything and look.

## If something looks wrong

```bash
sudo docker compose stop honeypot        # nobody gets in any more
sudo docker compose logs honeypot > honeypot.log
```

Do not clean the machine: copy what you need, erase it, and install a new one. Replace the key of the model, and the
password of the dashboard.
