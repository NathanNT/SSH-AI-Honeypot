# Configuration

Settings come from environment variables or from a `.env` file in the working directory; the environment
wins. [`.env.example`](../../.env.example) lists them all. An invalid value stops the program with a
message; run `ssh-ai-honeypot check-config` to check.

## SSH server

| Variable | Default | Effect |
|---|---|---|
| `HONEY_HOST` | `127.0.0.1` | Listening address |
| `HONEY_PORT` | `2222` | Listening port |
| `HONEY_HOSTKEY_DIR` | `data/hostkeys` | Folder of the host keys, created at first start. Keep it: a server whose key changes is suspicious |
| `HONEY_SSH_VERSION` | `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7` | Version string sent to clients |
| `HONEY_DEBUG` | `0` | 1 prints session errors |
| `HONEY_ALLOW_ROOT` | `0` | 1 lets the server run as root; without it, it refuses |
| `HONEY_CHECK_TARGET` | – | `check-prod` tries to connect to these `address:port`, IP addresses separated by commas, and fails if one answers. Give a witness of your own that answers from elsewhere |

## The machine visitors see

| Variable | Default | Effect |
|---|---|---|
| `HONEY_HOSTNAME` | `web01` | Host name |
| `HONEY_DOMAIN` | `internal` | Domain name |
| `HONEY_FAKE_PRIVATE_IP` | `10.20.0.14` | Address shown by `ip a` |
| `HONEY_FAKE_PUBLIC_IP` | – | Address shown by `curl ifconfig.me`. Set it to the real public address: the visitor knows which one was dialled. Empty: the command times out |
| `HONEY_WELCOME` | – | Text shown at login instead of the Debian one (`\n` for a new line) |
| `HONEY_PROMPT` | – | Fixed prompt instead of `user@host:dir$` |

## Access and limits

| Variable | Default | Effect |
|---|---|---|
| `HONEY_ACCESS_AFTER_ATTEMPTS` | `3` | Number of the password attempt that is accepted, per address |
| `HONEY_ATTEMPT_RESET_WINDOW_SEC` | `600` | Seconds without an attempt before the count restarts |
| `HONEY_RATE_MAX_COMMANDS` | `100` | Commands allowed per address in the window below |
| `HONEY_RATE_WINDOW_SEC` | `60` | Length of that window, in seconds |
| `HONEY_BAN_DURATION_SEC` | `300` | Seconds during which an address over the limit is refused |
| `HONEY_MAX_CONNECTIONS` | `100` | Simultaneous connections, all addresses |
| `HONEY_MAX_CONNECTIONS_PER_IP` | `8` | Simultaneous connections per address (per /64 in IPv6) |
| `HONEY_SHELL_WORKERS` | `20` | Processes that run visitors' commands, all addresses |
| `HONEY_SHELL_WORKERS_PER_IP` | `4` | Commands of one address that run at the same time; the next ones wait |
| `HONEY_SHELL_WORKER_MB` | `128` | Memory of one of these processes, in MB; the system refuses more |
| `HONEY_SHELL_TOTAL_MB` | `512` | Memory of all of them, in MB; past it, the largest one is ended |
| `HONEY_IDLE_TIMEOUT_SEC` | `300` | Seconds without input before logout |
| `HONEY_SESSION_TIMEOUT_SEC` | `3600` | Longest session, in seconds |
| `HONEY_MAX_SLEEP_SEC` | `30` | Longest real wait for `sleep` and the like |
| `HONEY_STATE_TTL_SEC` | `3600` | Seconds during which an address finds its files again |

## Storage and privacy

| Variable | Default | Effect |
|---|---|---|
| `HONEY_DB_PATH` | `data/honeypot.db` | SQLite database |
| `HONEY_RETENTION_DAYS` | `30` | Days before a session is erased |
| `HONEY_DB_MAX_MB` | `2048` | Largest database, in MB. Beyond it, the oldest sessions are erased |
| `HONEY_STORE_PASSWORDS` | `clear` | `clear`, `hash` (salted fingerprint) or `none` |
| `HONEY_ANONYMIZE_IP` | `0` | 1 stores only the network of the address (/24, or /48 in IPv6) |
| `HONEY_GEOIP_DB` | – | Location database (`.mmdb`), read locally |

## Files sent by visitors

| Variable | Default | Effect |
|---|---|---|
| `HONEY_CAPTURE_FILES` | `1` | 1 accepts files sent with `scp` and `sftp`, see [files received](captures.md). 0 refuses them all |
| `HONEY_QUARANTINE_DIR` | `data/quarantine` | Folder of the sealed files, away from synchronised folders |
| `HONEY_CAPTURE_MAX_FILE_MB` | `10` | Largest file, in MB |
| `HONEY_CAPTURE_MAX_SESSION_MB` | `50` | Most data for one session, in MB |
| `HONEY_CAPTURE_MAX_SESSION_FILES` | `50` | Most files for one session |
| `HONEY_CAPTURE_MAX_IP_MB_PER_DAY` | `100` | Most data for one address in a day, in MB |
| `HONEY_CAPTURE_MAX_IP_FILES_PER_DAY` | `200` | Most files for one address in a day |
| `HONEY_CAPTURE_MAX_TOTAL_MB` | `1024` | Size of the whole quarantine, in MB. Beyond it, new files are refused |
| `HONEY_CAPTURE_MAX_TOTAL_FILES` | `5000` | Number of files in the quarantine |
| `HONEY_CAPTURE_MAX_SECONDS` | `300` | Longest transfer of one file, in seconds |

## Alerts

| Variable | Default | Effect |
|---|---|---|
| `HONEY_ALERTS_DISCORD_WEBHOOK` | – | Address of a Discord webhook. A secret. Read by `alerts run` only, see [alerts](captures.md#alerts) |
| `HONEY_ALERTS_TELEGRAM_TOKEN` | – | Token of a Telegram bot. A secret |
| `HONEY_ALERTS_TELEGRAM_CHAT` | – | Conversation where the bot writes: a number, or `@channel` |
| `HONEY_ALERTS_ON` | `file,person,lure,long` | What deserves a message: `file`, `person`, `lure`, `long`, `model` |
| `HONEY_ALERTS_LONG_MINUTES` | `10` | Minutes after which a visit is long |
| `HONEY_ALERTS_PER_HOUR` | `6` | Most messages in an hour; the rest is grouped |
| `HONEY_ALERTS_LANG` | `fr` | `fr` or `en` |

## AI answers

| Variable | Default | Effect |
|---|---|---|
| `HONEY_AI_MODELS` | – | Models tried in order, see below. Empty: no model |
| `HONEY_AI_FIRST_TOKEN_TIMEOUT_SEC` | `2.5` | Longest wait for the first word |
| `HONEY_AI_TOTAL_TIMEOUT_SEC` | `8` | Longest complete answer, all models included |
| `HONEY_AI_MAX_OUTPUT_TOKENS` | `700` | Output tokens per answer (600 more for a model that reasons) |
| `HONEY_AI_CACHE_TTL_SEC` | `86400` | Lifetime of a cached answer |
| `HONEY_AI_MAX_CONCURRENCY` | `8` | Simultaneous model calls |
| `HONEY_AI_PRICES` | – | Prices of models missing from the catalogue |
| `HONEY_EXPERIMENT` | – | Groups of models to compare on real visitors, see [attackers and experiments](attackers.md) |
| `HONEY_SYSTEM_PROMPT` | – | Instructions added to the built-in ones |

## Spending caps, in US dollars

| Variable | Default | Effect |
|---|---|---|
| `HONEY_BUDGET_GLOBAL_USD_PER_DAY` | `1` | All addresses, per day (UTC) |
| `HONEY_BUDGET_GLOBAL_USD_PER_MONTH` | `10` | All addresses, per month |
| `HONEY_BUDGET_IP_USD_PER_DAY` | `0.05` | Per address, per day |
| `HONEY_AI_CALLS_PER_IP_PER_HOUR` | `60` | Calls per address and per hour, even free ones |

## The model broker

| Variable | Default | Effect |
|---|---|---|
| `HONEY_MODELS_URL` | – | Where the honeypot finds the broker (`ssh-ai-honeypot models`). With it, `serve` refuses to start if it knows a provider key. Empty: the honeypot calls the providers itself, for a local trial. Outside your own network, HTTPS only |
| `HONEY_MODELS_SECRET` | – | Shared by the honeypot and the broker, to sign requests: 24 characters or more. It gives no access to the providers |
| `HONEY_MODELS_HOST` | `127.0.0.1` | Listening address of the broker |
| `HONEY_MODELS_PORT` | `8792` | Listening port of the broker |
| `HONEY_MODELS_ALLOW_REMOTE` | `0` | 1 allows an address other than localhost, inside a private network |
| `HONEY_MODELS_CALLS_PER_HOUR` | `600` | Calls per hour that the broker accepts, for all visitors |

## Pass-through to a VM

| Variable | Default | Effect |
|---|---|---|
| `HONEY_SANDBOX_ENABLED` | `0` | 1 turns the feature on. Read [VM isolation](vm-isolation.md) first |
| `HONEY_SANDBOX_BACKEND` | – | `proxmox`, `libvirt` or `fake` (runs nothing, for tests) |
| `HONEY_SANDBOX_TIMEOUT_SEC` | `5` | Longest execution |
| `HONEY_SANDBOX_MAX_OUTPUT_BYTES` | `32768` | Longest output |
| `HONEY_SANDBOX_MAX_PER_SESSION` | `20` | Executions per session |
| `HONEY_SANDBOX_MAX_PER_IP_PER_HOUR` | `40` | Executions per address and per hour |
| `HONEY_SANDBOX_MAX_PER_HOUR` | `200` | Executions per hour, all addresses |
| `HONEY_SANDBOX_SNAPSHOT` | `clean` | Name of the clean snapshot |
| `HONEY_PROXMOX_URL` | – | Address of the API, https only |
| `HONEY_PROXMOX_NODE` | – | Node name |
| `HONEY_PROXMOX_VMID` | `0` | VM number |
| `HONEY_PROXMOX_TOKEN_ID` | – | Token name (`user@realm!name`) |
| `HONEY_PROXMOX_TOKEN_SECRET` | – | Token secret |
| `HONEY_PROXMOX_CA_FILE` | – | Certificate authority of the host, if it is private |
| `HONEY_LIBVIRT_URI` | `qemu:///system` | libvirt connection |
| `HONEY_LIBVIRT_DOMAIN` | – | VM name |

## Fictional company

| Variable | Default | Effect |
|---|---|---|
| `HONEY_WORLD_SEED` | – | Secret from which every decoy password is derived (`world seed`). Empty: plain Debian server |
| `HONEY_WORLD_HOST` | `web01` | Which host this SSH server plays: `web01` or `files01` |
| `HONEY_WORLD_AGENT_MARKER` | `1` | 1 adds a harmless instruction that AI agents tend to follow |

## The director

| Variable | Default | Effect |
|---|---|---|
| `HONEY_DIRECTOR` | – | `fake` (scripted, no model), `claude` or `codex`. Empty: off. Needs `HONEY_WORLD_SEED` |
| `HONEY_DIRECTOR_MODEL` | – | Model of a real director: `anthropic:model@effort` or `openai:model@effort`. Its price must be known |
| `HONEY_DIRECTOR_SHELL` | `0` | 1 gives the agent a shell inside its box. Rarely useful: the tools are enough |
| `HONEY_DIRECTOR_HOST` | `127.0.0.1` | Listening address of the tools |
| `HONEY_DIRECTOR_PORT` | `8790` | Its port |
| `HONEY_DIRECTOR_ALLOW_REMOTE` | `0` | 1 allows the tools and the relay to listen elsewhere than on localhost: for the closed network of the containers only |
| `HONEY_DIRECTOR_URL` | `http://127.0.0.1:8790` | Address of the tools, as the box sees it |
| `HONEY_RELAY_HOST` | `127.0.0.1` | Listening address of the relay |
| `HONEY_RELAY_PORT` | `8791` | Its port |
| `HONEY_RELAY_URL` | `http://127.0.0.1:8791` | Address of the relay, as the box sees it |
| `HONEY_DIRECTOR_SECRET` | – | Signs the passes of each run. Shared by the director and the relay, never given to the box. 24 characters or more |
| `HONEY_DIRECTOR_BOX_TOKEN` | – | Lets the box ask for a job. 24 characters or more, different from the secret |
| `HONEY_DIRECTOR_THRESHOLD` | `4` | Points a session needs to wake the director |
| `HONEY_DIRECTOR_MAX_SECONDS` | `240` | Longest run, in seconds |
| `HONEY_DIRECTOR_MAX_ACTIONS` | `40` | Most tool calls in one run |
| `HONEY_DIRECTOR_RUNS_PER_SESSION` | `2` | Most runs for one session |
| `HONEY_DIRECTOR_RUNS_PER_IP_PER_DAY` | `4` | Most runs for one address, over 24 hours |
| `HONEY_DIRECTOR_RUNS_PER_DAY` | `20` | Most runs in total, over 24 hours |
| `HONEY_DIRECTOR_USD_PER_RUN` | `0.5` | Spending cap of one run, held by the relay |
| `HONEY_DIRECTOR_USD_PER_SESSION` | `0.8` | Spending cap of one session |
| `HONEY_DIRECTOR_USD_PER_DAY` | `2` | Spending cap of a day, separate from the actor's |

## Several sensors

| Variable | Default | Effect |
|---|---|---|
| `HONEY_COLLECTOR_HOST` | `127.0.0.1` | Address of the event collector |
| `HONEY_COLLECTOR_PORT` | `8789` | Its port |
| `HONEY_COLLECTOR_ALLOW_REMOTE` | `0` | 1 allows an address other than localhost |
| `HONEY_ENROLL` | – | Sensors declared at start, `name:secret,name:secret` |
| `HONEY_SENSOR_NAME` | – | On a sensor: its name |
| `HONEY_SENSOR_SECRET` | – | On a sensor: its secret |
| `HONEY_SENSOR_ENGINE` | – | `cowrie`, `beelzebub` or `native` |
| `HONEY_SENSOR_SOURCE` | – | Log file, or database of a native sensor |
| `HONEY_SENSOR_STATE` | `data/forward.json` | Where the reading position is kept |
| `HONEY_CONSOLE_URL` | `http://127.0.0.1:8789` | Address of the collector, https unless it is local |
| `HONEY_CONSOLE_ALLOW_HTTP` | `0` | 1 allows http on a private link |

## Dashboard

| Variable | Default | Effect |
|---|---|---|
| `HONEY_DASH_HOST` | `127.0.0.1` | Listening address |
| `HONEY_DASH_PORT` | `8787` | Listening port |
| `HONEY_DASH_USER` | `admin` | User name |
| `HONEY_DASH_PASSWORD_HASH` | – | Password hash made by `hash-password`. Empty: a random password at each start |
| `HONEY_DASH_ALLOW_REMOTE` | `0` | 1 allows an address other than localhost; a password hash is then required |
| `HONEY_DASH_ALLOWED_HOSTS` | – | Other host names accepted, comma separated |
| `HONEY_DASH_SECURE_COOKIE` | `0` | 1 behind HTTPS |
| `HONEY_DASH_LANG` | `fr` | `fr` or `en` |

## Keys and providers

Each provider has a key and, if needed, another address. Fill only what you use.

| Name in `HONEY_AI_MODELS` | Key | Address |
|---|---|---|
| `openai` | `OPENAI_API_KEY` | `OPENAI_BASE_URL` |
| `anthropic` | `ANTHROPIC_API_KEY` | `ANTHROPIC_BASE_URL` |
| `google` | `GEMINI_API_KEY` | `GEMINI_BASE_URL` |
| `groq` | `GROQ_API_KEY` | `GROQ_BASE_URL` |
| `cerebras` | `CEREBRAS_API_KEY` | `CEREBRAS_BASE_URL` |
| `fireworks` | `FIREWORKS_API_KEY` | `FIREWORKS_BASE_URL` |
| `together` | `TOGETHER_API_KEY` | `TOGETHER_BASE_URL` |
| `local` (Ollama, vLLM, llama.cpp) | none | `LOCAL_BASE_URL`, `http://127.0.0.1:11434/v1` by default |
| `compat` (any OpenAI-compatible server) | `COMPAT_API_KEY` | `COMPAT_BASE_URL` |

A key is never sent over plain HTTP, except to localhost.

## Choosing the models

```bash
HONEY_AI_MODELS=anthropic:claude-haiku-5-5,openai:gpt-6-luna,cerebras:gpt-oss-120b
```

Models are tried from left to right. The next one is used if the previous one fails, refuses or stays
silent. A model without a key is skipped. Add `@effort` to set the reasoning effort, for example
`openai:gpt-6.2-sol@low`; without it, the catalogue picks the fastest supported value.

Caps need a price. A model that is not in [`models.json`](../../ssh_ai_honeypot/ai/models.json) is refused
until you give one, in dollars per million tokens (input/cached/output):

```bash
HONEY_AI_PRICES=groq:some-model=0.10/0.05/0.40
```
