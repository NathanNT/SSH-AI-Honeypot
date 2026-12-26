# The director

An agent works behind the scenes, ahead of the visitor. Example: somebody reads a settings file that names a
database. Before they connect, the director has created that database and filled it with invented data.

> **Status.** Everything here was tested with a *scripted* director, which has no intelligence. **No real agent
> has ever run**: there was neither a key nor a machine to isolate it. See [what is not verified](#not-verified).

## Two roles

| | Actor | Director |
|---|---|---|
| Job | answers each command | prepares what comes next |
| Speed | milliseconds, seconds with a model | up to four minutes |
| Uses | local emulation, cache, fast model | an agent program with tools |
| Sees secrets | yes, it must show them | no, only their names |
| If it fails | an ordinary shell error | nothing changes for the visitor |

The actor never waits for the director. The two only meet in the database: before each command, the actor
looks for a newly published version; after it, it writes down what the visitor has seen.

![Backstage page, demo data](../images/preparation-desktop.jpg)

## Try it without a key

```bash
pip install ".[director]"        # the library that serves its tools
ssh-ai-honeypot world seed      # copy the line into .env, and add HONEY_DIRECTOR=fake
ssh-ai-honeypot serve           # first terminal
ssh-ai-honeypot director run    # second terminal
```

Connect, then type `cat /var/www/portail/.env`, `ls /home` and `ping db01`. A few seconds later,
`mysql -h db01 -u portail -p portail` opens a database, with the password of the settings file.

## What happens

1. **Trigger.** Fixed rules give points to a live session: settings read, database client, interest in other
   machines. A script loses points. Below `HONEY_DIRECTOR_THRESHOLD`, nothing starts.
2. **Draft.** The director reads the session and changes a draft that the visitor cannot see.
3. **Checks.** Automatic, without a model. One problem is enough to block the publication.
4. **Publication.** The visitor sees the new version from the next command on. The exposed process runs the
   checks again first, in case something was looked at meanwhile.
5. **Undo.** Every version is kept. *Withdraw* in the dashboard, or `ssh-ai-honeypot director withdraw <id>`,
   brings the visitor back to the version before.

| Check | Refuses |
|---|---|
| Contradiction | any change to what was read, listed, contacted or refused before |
| Coherence | unknown machine, account or address, settings that lead nowhere, dates in the future |
| Secrets | anything that looks like a real key, or a password not made by the tool |
| Personal data | e-mail, telephone, address, bank or card number outside the ranges kept for fiction |
| Harm | programs, active web content, destructive commands, terminal escapes, links to real sites |
| Disclosure | words that give the decoy away |
| Size | 1 MB in all: at most 40 files of 64 KB, 3 databases, 12 tables of 400 rows, 6 machines |

These rules read words, not meaning. An invented sentence about a company that happens to exist would pass.

## The tools

An [MCP](https://modelcontextprotocol.io) server offers 14 narrow tools and nothing else: read the session and
the decor; write files, accounts, machines, databases and planted secrets; play commands on a copy; check;
publish; and ask for a command on the [disposable VM](vm-isolation.md).

- No tool takes a session as an argument: the pass of the run decides, and it opens one visitor only.
- Planted secrets are written `{{secret:name}}`. The value is filled in for the visitor, never shown to the agent: when
  it plays commands, it does so on a copy that holds other secrets.
- A request for the VM is judged by the same fixed policy as the model's, once by the tool and again by the
  process that holds the VM.

## Limits

Per run: 4 minutes, 40 actions, $0.50. Per session: 2 runs, $0.80. Per address: 4 runs a day. In total: 20 runs
and $2 a day. All of these are [settings](configuration.md). The relay holds the spending caps, by reserving the
worst case before each request; the agent program's own count is never used.

## A real director

```mermaid
flowchart LR
  A[Exposed decoy<br/>actor] <--> D[(Database)]
  T[Tools and checks<br/>no key] <--> D
  subgraph box[Closed network]
    B[Box<br/>agent program]
  end
  B -->|pass for one run| T
  B -->|pass for one run| R[Relay<br/>holds the key]
  R --> P[Model provider]
```

Two agent programs are supported through their official Python packages: the
[Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) and the
[Codex SDK](https://learn.chatgpt.com/docs/codex-sdk). Both start the publisher's own program, so they are
installed in the box and nowhere else.

**Never on a personal computer.** Use a dedicated Linux machine with Docker Engine 28 or later,
and better still a virtual machine around it. The checks do not recognise gVisor, which would be refused.

1. Create a key for this use alone, with a spending limit at the provider. An API key, not the login of a
   subscription: Anthropic does not allow products to rely on it, and OpenAI advises keys for automation.
2. In `.env`: `HONEY_DIRECTOR=claude` (or `codex`), `HONEY_DIRECTOR_MODEL`, `HONEY_DIRECTOR_API_KEY`, and two
   different random texts for `HONEY_DIRECTOR_SECRET` and `HONEY_DIRECTOR_BOX_TOKEN`.
3. Start it with the rest of the [platform](platform.md):

```bash
docker compose -f deploy/docker-compose.yml -f deploy/director.yml --env-file .env up -d --build
docker compose -f deploy/docker-compose.yml -f deploy/director.yml --env-file .env logs director-box
```

The log must show eight lines beginning with `ok`. Otherwise the box refuses to work, and says why.

### What the box must prove

Before asking for a job, the runner checks from the inside: a container of which it is the first process, and not on
Docker Desktop or WSL; no privilege; a read-only disk, an empty work folder and nothing from the host; no key or
personal settings; no way to the Internet; no way to the host, the decoys or the console; the two doors that it needs;
bounded memory and processes. A check that
cannot be carried out counts as failed. The director's service reads the report too, and keeps the job
if anything is missing. On an ordinary computer the first check fails and nothing else is tried.

After each job the runner stops and the container starts afresh: its disk is read-only and its work folder is in
memory, so nothing survives.

### What the agent may do

Built-in tools are removed, configuration files ignored, and anything not allowed is refused without a question.
`HONEY_DIRECTOR_SHELL=1` adds a shell inside the box; the web tools stay off. The relay also removes tools that the
provider would run itself, such as web search, and lets only text and tool calls through: an image or an address to
fetch would be another way out.

## Terms of use

Read on 25 December 2026: neither [Anthropic's policy](https://www.anthropic.com/legal/aup) nor
[OpenAI's](https://openai.com/policies/usage-policies/) mentions honeypots. Anthropic's allows security work on
systems that you own or operate. Both restrict deception of people and the monitoring of individuals. Whether an
invented decor for an intruder on your own server falls within them is not settled by the text: ask the
provider before using it for real. A model may also decline; the run then ends and the decor stays as it is.

## Not verified

- No real agent has run, with either program. Their options were checked against the source of
  `claude-agent-sdk` 0.2.205 and `openai-codex` 0.180.0, without starting them.
- The quality, speed, cost and refusals of a real director are unknown.
- No box has ever proved its isolation nor done a job: `deploy/director.yml` was never started as a whole. The isolation
  checks were tested on imitated systems.
- The relay was tested against an imitated provider. It drops fields it does not know: a program that
  depends on one of them could fail.
- The code was reviewed once by an independent agent on 25 December 2026. Its 25 findings were fixed, each with a test
  (`tests/test_director.py`). That is not an audit.
- What the visitor typed or saw is shown to the director with planted secrets masked. A visitor who disguises one that
  they have read (reversed, encoded) can make the director read it: they only reveal what they already know.
- A machine or database made by the director exists on `web01` only, not on the other decoys.
