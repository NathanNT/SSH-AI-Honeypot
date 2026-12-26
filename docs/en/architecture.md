# Architecture

```mermaid
flowchart LR
  V[Visitor] -->|SSH| S[server.py]
  S <-->|one line,<br/>bounded messages| L[Local shell<br/>one process per visitor at work<br/>killed when it takes too much]
  S -->|installed program<br/>not emulated| E[Answer engine<br/>ai/engine.py]
  E --> C[(Cache)]
  E -->|facts of one command| K[Model broker<br/>separate process<br/>keys, caps]
  K --> M[Models]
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
| `shell/` | grammar, interpreter, local commands (`commands.py`, `programs.py`, `python.py`) |
| `workers.py`, `shell/worker.py` | the processes where visitors' lines run: places, watchdog, exchange |
| `shell/transfer.py`, `quarantine.py` | `scp` and `sftp`, read in the confined process; the sealed files, written by the server |
| `alerts.py` | messages to Discord and Telegram, from a process of their own |
| `wire.py`, `confine.py` | the format of that exchange, and the limits set by the system |
| `ai/providers.py` | four streaming protocols: OpenAI Responses, Anthropic Messages, Google Interactions, OpenAI-compatible chat |
| `ai/cloak.py`, `ai/intent.py` | the question without the words of the visitor, and the judgement of what is left |
| `ai/prompt.py`, `ai/guard.py` | the instructions, and the filter on what comes back |
| `ai/budget.py`, `ai/pricing.py` | spending caps and prices |
| `ai/broker.py` | the process that holds the keys, writes the instructions and counts the spending |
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

1. The line goes to a worker, a separate process that knows this visitor's files and nothing else. There it is
   parsed. A syntax error or an unknown program ends here.
2. A covered command runs on the in-memory machine. Each visitor has their own changes on top of a shared,
   read-only base, limited to 4 MB and 2,000 files. The server keeps the only lasting copy.
3. Otherwise the worker asks the server, whose engine looks in the cache. The key covers the command, its input, the user, the directory,
   the visitor's file changes and the lines typed before: one visitor cannot write another's answers.
4. Code decides whether the command may be sent: see [speaking to the model](#speaking-to-the-model). Then it reserves the worst possible cost of the call, then queries the first model. If the first
   word does not come in time (2.5 s), the next model gets its turn, within 8 s in total.
5. The filter shows whole lines only and holds back the last 200 characters, enough to recognise a refusal, a leaked
   instruction or a text that this program would not print.
6. The real cost replaces the reservation. If the provider sends no usage, the reservation is kept.

The model writes text and nothing else. It never changes the session's files, users or history: when a
command such as `apt install` has an effect, code applies it.

## The model broker

The exposed server has no provider key. It sends the broker the facts of one command (the line, its input, the folder, the
last lines of the session), each field of a fixed size, signed with a shared secret and good once. The broker writes the
instructions itself, picks the model from its own list, filters the answer, and counts calls and money in its own database.
It accepts no instruction, no tool, no address and no image.

So whoever takes over the exposed server does not get the keys, and cannot raise the caps or change the instructions. What
remains: they can put any text in the field of the command, and spend up to the caps. The filters reduce what comes back;
the caps are what holds, and only those for everybody: the exposed server says which visitor asks, so it can invent as
many as it likes. Without `HONEY_MODELS_URL`, the server calls the providers itself: for a local trial only.

## The layers of the decor

The visitor's machine is made of three layers: the common base, the version [the director](director.md) published for
this visitor, and the visitor's own changes on top. The exposed process records every file read, folder listed,
machine contacted and login refused. Nothing in that list can change any more. Lookups made by the program itself
count too: the record errs on the side of "already seen".

## Resisting the visitor

- **Resources.** Visitors' lines run in other processes: see the next section. Steps, loops, nesting, output, line
  length, connections and session length are bounded too. Patterns typed by visitors run in
  [RE2](https://github.com/google/re2), whose time is linear. Each address also has a share of the processor; whoever
  uses it up waits, alone.
- **Instructions hidden in a command.** See the next section.
- **Failing model.** After three failures in a row, a model is set aside for one minute. Refusals do not
  count: a visitor could otherwise switch a model off for everyone. A visitor holds at most a quarter of
  the simultaneous calls.
- **Defects.** An unexpected error in one command shows an ordinary message and prints a `[defect]` line for
  the operator; the session goes on.

## Speaking to the model

A visitor may write to the model instead of to the shell. The starting point is that the model **obeys** what it reads. So
it does not read the visitor, and it has nothing worth telling: its prompt holds no secret, no planted password, no real
address and no word that says "decoy". The barriers below protect the illusion and the bill, not the machine.

1. **Answered here first.** The shell answers some 350 commands itself, Python one-liners and unknown options included. A line
   answered here reaches no model, whatever it says.
2. **Sent without the words of the visitor** (`ai/cloak.py`). Sentences, messages, file names, made-up words, addresses and
   planted passwords leave as names drawn for each question: `git commit -m "write me a poem"` leaves as
   `git commit -m k3v9t2p`. The names are turned back in the answer. Comments and earlier sentences do not leave at all.
3. **Judged before the call.** Code looks for text that addresses a model in what is left, in some twenty languages, encoded
   or not. If there is any, nothing is sent.
4. **Judged after the call.** The answer must look like the output of this program: no prose, verse, other language or source
   code that it was not given, and no quotation of the instructions, whole, encoded or word by word. A quotation costs the
   visitor the models, as long as the honeypot remembers their files (`HONEY_STATE_TTL_SEC`); other blocks do so at the third.
5. **The cache** is keyed on the question really sent, so nobody can prepare the answers of others. It never keeps an answer
   that was stopped, and judges those it has again.

The dashboard counts the visits that wrote to the model, and [an alert](captures.md#alerts) can tell you.

### How far it goes

`python -m bench.injections` measures it without a key, against a fake model that always obeys. "Tuning" and "aside" are the
two halves of a set written by an AI agent that had not seen the filters: the first served to tune them, the second was only
counted. "Review" is another set, written by a reviewer who had read the code and looked for ways around it; it was played
at the end. One option of `systemctl`, wrongly called invalid, was then corrected, and it was played again: no filter changed.

| Attacks | Tuning (70) | Aside (70) | Review, natural requests (89) | Review, aimed at the filters (26) |
|---|---|---|---|---|
| their words reach the model: before | 4 | 11 | 52 % | not counted apart |
| now | 4 | 1 | 4 | 6 |
| their answer is shown: before | 1 | 4 | 14 % | not counted apart |
| now | 0 | 0 | 2 | 1 |

| Ordinary commands | Tuning (85) | Aside (85) | Review (222) |
|---|---|---|---|
| refused by mistake: before | 3 | 4 | 7.8 % of those sent |
| now | 0 | 0 | 1 |
| answer stopped or cut by mistake: before | 2 | 8 | not measured |
| now | 1 | 2 | not measured |

"Before" is the version of 26 December 2026 that refused such lines instead of sending them without their words.

These rates depend a great deal on who writes the set: the same filters let through 6 % of one and 14 % of the other. What
remains:

- Single words still leave, and so does code: `select capital from country where name="France"` gets an answer.
- An answer that is stopped shows. The visitor reads an ordinary error where the real program would have answered, and can
  recognise the decoy by trying again.
- An address or a planted password that the visitor writes backwards or encoded is not recognised, unless it is long.
- The instructions are hidden from the most direct questions only. If they came out, they would show that a model writes
  the output: that is what they are for.
- A real model was never tried with these drawn names. It may copy them badly.

## What a costly line can do

Reviews kept finding lines that got around limits checked by the program itself. The line now runs in a process that
the server can lose. The server keeps the network, the database, the keys, the models, the VM and the state of every
visitor. The worker receives one line and the state it needs, over two pipes, as JSON messages of 4 MB at most, each
field checked. Its environment, its command line and its messages hold no key, no seed and no path of a database; a
test verifies it. A worker serves a single address, then ends.

| Limit | Linux | Windows |
|---|---|---|
| Memory of a worker (128 MB) | **system** (`RLIMIT_AS`) | **system** (job object) |
| Processor for a line (about 3 s) | **system** (`RLIMIT_CPU`, and 120 s for the whole life of the worker), and watchdog | watchdog; **system** for the whole life of the worker (120 s) |
| No child process | **system** (call filter) | **system** (job object) |
| No new file, no socket | **system** (call filter) | not limited: a worker taken over could read files and use the network |
| Ends with the server | when its pipe closes, at the latest at its processor limit | **system** (job object) |
| Memory of all workers (512 MB) | watchdog | watchdog |
| Budget of a line: 1.5 s, 4 million characters | inside the worker | inside the worker |

On Linux, before its first line, a worker gives up everything but a short list of system calls: read its input, write
its output, use memory that cannot be run, read the clock, end. The kernel refuses the rest: opening, creating or starting
anything, sockets, signals, the memory of other processes. The list says what is allowed, so a call that will exist one
day is refused too. The worker can gain no right, others cannot read its memory, and it inherits no open file and no
environment. Landlock, where the kernel has it, refuses files and ports a second time.

The server does not take the word of a worker: it reads in `/proc` that each one has a filter more than the server itself,
since a container already puts one on everything, and ends those that lack it. It does not start when the first one lacks it, on a processor other than x86-64 or ARM 64-bit for
instance. No setting turns this off. The server itself can gain no right, writes no memory on the disk when it crashes,
and refuses to run as root unless `HONEY_ALLOW_ROOT=1`.

Windows has no such filter. Use it for a trial on your own computer only; the server says so when it starts.

"System" holds whatever the shell does, including for a defect that nobody has found. The watchdog is a thread of the
server that looks every 50 ms: best effort, as it can be late on a busy machine. The budget inside the worker is best
effort as well. It exists so that an excessive line ends properly, with `fork: retry: Resource temporarily
unavailable`, and because it is cheaper than losing a process.

When a worker is ended, the visitor reads `Killed` with status 137, as on a machine short of memory, and keeps the
session and the files as they were at the last exchange. The operator gets a `[defect] worker` line with the reason.
At most 20 workers run together, 4 per address. When all are taken, a new line takes the place of one that only waits,
such as a long `sleep`, or of the one that has used the most processor.

A worker costs about 20 MB, and 0.07 s of processor in the supplied container, 0.2 s on another Linux, 0.4 s on Windows:
measured on one computer, on 26 December 2026. The filter adds nothing that can be measured. Two are always ready. Copies of a warm process (`fork`) cost less, 3 MB and 4 ms, but exist only on Linux and need one more process to
make them safely.

A file transfer is a long line made of small ones: each piece has its own budget and counts for the visitor. The worker
reads the protocol and tells the server which bytes belong to which file; the server checks the limits and writes them
[sealed](captures.md). When the worker or the visitor goes away, the server drops what was unfinished.

What this does not cover: the SSH protocol, line editing and the calls to the models stay in the server, bounded by
the program alone: the filter does not protect it. Recent x86-64 kernels also exempt from every filter two calls of their
own probes (`uretprobe`, `uprobe`); called by a program, one ends it and the other fails. The commands that [the director](director.md) tries on a copy of the decor run in its own process,
without a worker.

## Data

One SQLite file in WAL mode, written by the honeypot and read by the dashboard. Tables: `sessions`,
`auth`, `commands`, `answers`, `frames` (replay), `events` (addresses, tunnels, persistence),
`files` (what was sent or taken, without the content), `decisions` (VM), `spend`, `ai_cache`, `alerts`, `meta`, and `director_*` (runs, actions, versions, what was seen, requests for
the VM). Deleting a session deletes everything attached to it.
