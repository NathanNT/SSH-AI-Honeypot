# Architecture

```mermaid
flowchart LR
  V[Visitor] -->|SSH| S[server.py]
  S --> L[Local shell<br/>shell/, vfs.py, persona.py]
  L -->|installed program<br/>not emulated| E[Answer engine<br/>ai/engine.py]
  E --> C[(Cache)]
  E --> M[Models]
  E -.->|the model asks| P[Fixed policy<br/>sandbox/policy.py]
  P -.->|allowed| B[Disposable VM<br/>no network]
  S --> D[(SQLite)]
  E --> D
  P --> D
  D --> W[Dashboard<br/>separate process]
  D <-.-> G[Director's tools and checks<br/>separate process, optional]
  G <-.-> X[Agent program<br/>in an isolated box]
```

## Modules

| File | Role |
|---|---|
| `server.py`, `terminal.py` | connections, authentication, line editing, recording |
| `limits.py` | attempts, command rate, bans, simultaneous connections |
| `persona.py`, `vfs.py` | the invented machine: facts and files |
| `shell/` | grammar, interpreter, local commands |
| `ai/providers.py` | four streaming protocols: OpenAI Responses, Anthropic Messages, Google Interactions, OpenAI-compatible chat |
| `ai/prompt.py`, `ai/guard.py` | what the model receives, and the filter on what it returns |
| `ai/budget.py`, `ai/pricing.py` | spending caps and prices |
| `ai/engine.py` | cache, choice of model, deadlines, fallback |
| `sandbox/` | policy, limits, isolation checks, Proxmox and libvirt |
| `director/scene.py`, `director/checks.py` | what the director prepares, and the checks before anyone sees it |
| `director/toolbox.py`, `director/tools.py` | its tools, offered over MCP |
| `director/service.py`, `director/trigger.py` | choice of sessions, runs, limits |
| `director/actor.py`, `director/ledger.py` | the exposed side, and the tables that link the two |
| `director/relay.py`, `director/box.py`, `director/runner.py`, `director/harness.py` | key relay, isolation checks, agent programs |
| `store.py` | SQLite, retention, erasure |
| `sanitize.py`, `analysis.py` | safe display, session report |
| `dashboard/` | web interface |
| `bench/` | model benchmark |

## The life of a command

1. The line is parsed. A syntax error or an unknown program ends here.
2. A covered command runs on the in-memory machine. Each visitor has their own changes on top of a shared,
   read-only base, limited to 2 MB and 2,000 files.
3. Otherwise the engine looks in the cache. The key covers the command, its input, the user, the directory,
   the visitor's file changes and the lines typed before: one visitor cannot write another's answers.
4. Otherwise it reserves the worst possible cost of the call, then queries the first model. If the first
   word does not come in time (2.5 s), the next model gets its turn, within 8 s in total.
5. The filter holds back the last 48 characters while the text streams, enough to recognise a refusal, a
   leaked instruction or the exit marker before it is shown.
6. The real cost replaces the reservation. If the provider sends no usage, the reservation is kept.

The model writes text and nothing else. It never changes the session's files, users or history: when a
command such as `apt install` has an effect, code applies it.

## The layers of the decor

The visitor's machine is made of three layers: the common base, the version [the director](director.md) published for
this visitor, and the visitor's own changes on top. The exposed process records every file read, folder listed,
machine contacted and login refused. Nothing in that list can change any more. Lookups made by the program itself
count too: the record errs on the side of "already seen".

## Resisting the visitor

- **Resources.** Steps, loops, nesting, output, memory, line length, connections and session length are
  bounded. Patterns typed by visitors run in [RE2](https://github.com/google/re2), whose time is linear.
  On top of these, `meter.py` gives each line a budget: 1.5 seconds of processor and 4 million characters read,
  expanded or written, counted before the text is built. Past it, the line ends with `fork: retry: Resource
  temporarily unavailable`. Each address also has a share of the processor; whoever uses it up waits, alone.
- **Instructions hidden in a command.** The visitor's text is sent as JSON data, never mixed with the
  instructions. The filter blocks a random marker and any extract of the rules of 32 letters, whatever its case or spacing.
- **Failing model.** After three failures in a row, a model is set aside for one minute. Refusals do not
  count: a visitor could otherwise switch a model off for everyone. A visitor holds at most a quarter of
  the simultaneous calls.
- **Defects.** An unexpected error in one command shows an ordinary message and prints a `[defect]` line for
  the operator; the session goes on.

## Data

One SQLite file in WAL mode, written by the honeypot and read by the dashboard. Tables: `sessions`,
`auth`, `commands`, `answers`, `frames` (replay), `events` (addresses, tunnels, persistence),
`decisions` (VM), `spend`, `ai_cache`, `meta`, and `director_*` (runs, actions, versions, what was seen, requests for
the VM). Deleting a session deletes everything attached to it.
