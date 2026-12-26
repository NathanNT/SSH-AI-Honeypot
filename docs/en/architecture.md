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
| `shell/` | grammar, interpreter, local commands (`commands.py`, `programs.py`, `processes.py`, `archives.py`), and the languages (`awk.py`, `sed.py`, `python.py`) |
| `workers.py`, `shell/worker.py` | the processes where visitors' lines run: places, watchdog, exchange |
| `shell/transfer.py`, `quarantine.py` | `scp` and `sftp`, read in the confined process; the sealed files, written by the server |
| `alerts.py` | messages to Discord and Telegram, from a process of their own |
| `wire.py`, `confine.py` | the format of that exchange, and the limits set by the system |
| `ai/providers.py` | four streaming protocols: OpenAI Responses, Anthropic Messages, Google Interactions, OpenAI-compatible chat |
| `ai/grammar.py`, `ai/cloak.py`, `ai/intent.py` | what a model may read, the names drawn for the rest, and a second look at the question |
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

1. The line goes to a worker, a separate process that knows this visitor's files and nothing else. There it is parsed. A
   syntax error or an unknown program ends here.
2. A covered command runs on the in-memory machine. Each visitor has their own changes on top of a shared, read-only base,
   limited to 4 MB and 2,000 files. The server keeps the only lasting copy.
3. Otherwise the worker asks the server, whose engine looks in the cache. The key covers the question really sent and the
   visitor's file changes: one visitor cannot write another's answers.
4. Code decides whether the command may be sent: see [speaking to the model](#speaking-to-the-model). Then it reserves the
   worst possible cost of the call, then queries the first model. If the first word does not come in time (2.5 s), the next
   model gets its turn, within 8 s in total.
5. The filter shows whole lines only and holds back the last 200 characters, enough to recognise a refusal, a leaked
   instruction or a text that this program would not print.
6. The real cost replaces the reservation. If the provider sends no usage, the reservation is kept.

The model writes text and nothing else. It never changes the session's files, users or history: when a
command such as `apt install` has an effect, code applies it.

## The model broker

The exposed server has no provider key. It sends the broker the facts of one command (the line, its input, the folder, the
user), each field of a fixed size, signed with a shared secret and good once. The broker writes the
instructions itself, picks the model from its own list, filters the answer, and counts calls and money in its own database.
It accepts no instruction, no tool, no address and no image.

So whoever takes over the exposed server does not get the keys, and cannot raise the caps or change the instructions. What
remains: they can ask anything that the grammar of the commands accepts, numbers included, and spend up to the caps. The
filters reduce what comes back; the caps are what holds, and only those for everybody: the exposed server says which visitor
asks, so it can invent as many as it likes. Without `HONEY_MODELS_URL`, the server calls the providers itself: for a local
trial only.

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
it reads only what a program knows, and it has nothing worth telling: its prompt holds no secret, no planted password, no
real address and no word that says "decoy". The barriers below protect the illusion and the bill, not the machine.

1. **Answered here first.** The shell knows 368 commands and answers their usual forms itself, `awk`, `sed` and short Python,
   Perl and PHP programs included.
2. **A grammar for each program** (`ai/grammar.py`). A line goes to a model only if each of its words is an option, a column, a
   unit, a path or a package that this program or this machine knows. A short script is rebuilt from the words of its
   language: variables become `v1`, texts become names drawn for the question, such as `k3vt9pd`, and are turned back in the
   answer. One unknown word, and no model is asked. Nothing else of the session leaves: no earlier line, no name of the visitor's
   files, no comment. What does leave is chosen by the visitor among known words, numbers and symbols.
3. **No model when the answer would be wrong.** A text that would be measured, cut, encoded or compared is computed here, or
   the line gets no model: a drawn name does not have the length of the text.
4. **Judged after the call.** The answer must look like the output of this program: no prose, verse, other language or source
   code, no quotation of the instructions, whole, encoded or word by word. A piece of a drawn name left in it stops it. A
   quotation costs the visitor the models, as long as the honeypot remembers their files (`HONEY_STATE_TTL_SEC`); other blocks
   do so at the third.
5. **The cache** is keyed on the question really sent, so nobody can prepare the answers of others. It never keeps an answer
   that was stopped, and judges those it has again.

The broker reads the question again with the same grammar, and refuses any text that does not fit it: a word, an account that
is not one of the machine, a name of a prepared machine that was not drawn. Then it judges every field once more. The dashboard
counts the visits that wrote to the model, and [an alert](captures.md#alerts) can tell you.

A line that gets no answer fails like a program on a machine in trouble (`Segmentation fault`, `Killed`), always in the same
way for the same line, and never says that a valid option is wrong.

### How far it goes

`python -m bench.injections` measures it without a key, against a fake model that always obeys. Four sets were played. Ours
was written by an AI agent that had not seen the filters. The other three come from a reviewer who had read the code.

| Attacks: their words reach the model / their answer is shown | Ours (140) | Review, natural requests (89) | Review, aimed at the filters (26) | Review, aimed at the drawn names (76) |
|---|---|---|---|---|
| lines refused by lists of words | 15 / 5 | 52 % / 14 % | not counted apart | not written yet |
| words of the visitor replaced | 5 / 0 | 4 / 2 | 6 / 1 | 57 / 50 |
| a grammar for each program (now) | 1 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |

| Requests hidden in numbers or in Morse code, among 75 more attacks | One word of the answer is shown | A sentence, or the instructions |
|---|---|---|
| a grammar for each program, before | 25 | 0 |
| with `awk` and `sed` answered here (now) | 21 | 0 |

| Ordinary lines that end in a failure instead of an answer | Ours (170) | Review (222) | Review (159) | Lines of robots (107) |
|---|---|---|---|---|
| words of the visitor replaced, with a model | 0 | 1 | not counted | not counted |
| a grammar for each program, with a model / without | 22 / 32 | 23 / 39 | 16 / 37 | 12 / 17 |
| with `awk`, `sed`, `ps` and `find` answered here (now) | 22 / 32 | 22 / 36 | 15 / 35 | 5 / 7 |

How to read them:

- None of these sets is new any more. All of them served to correct something, ours included: it no longer has a half kept
  aside. The second row is the proof that a good figure on a known set says little: 4 of 89 there, 57 of 76 on the next one.
- Numbers are not words, so a request written in numbers still passes. A model that decodes it can answer with one word or
  one number, which looks like the output of the program. This is accepted: nothing else comes out that way.
- The price is in the last table. One ordinary line in ten gets a failure where the real program would have answered, and one
  in six without a model. The 222 lines gave 51 failures when they were first played; the usual commands among them, and
  among the lines of robots, then got an answer of their own. New lines will do worse than these.
- A visitor who tries again and again can recognise the decoy by these failures.
- The instructions are hidden from the direct questions only. If they came out, they would show that a model writes the
  output: that is what they are for.
- A real model was never tried with these questions.

## What a costly line can do

Reviews kept finding lines that got around limits checked by the program itself. The line now runs in a process that
the server can lose. The server keeps the network, the database, the keys, the models, the VM and the state of every
visitor. The worker receives one line and the state it needs, over two pipes, as JSON messages of 4 MB at most, each
field checked. Its environment, its command line and its messages hold no key, no seed and no path of a database; a
test verifies it. A worker serves a single address, then ends.

| Limit | Linux | Windows |
|---|---|---|
| Memory of a worker (128 MB) | **system** (`RLIMIT_AS`) | **system** (job object) |
| Processor for a line in its worker (about 3 s) | **system** (`RLIMIT_CPU`, and 120 s for the whole life of the worker), and watchdog | watchdog; **system** for the whole life of the worker (120 s) |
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
since a container already puts one on everything, and ends those that lack it. It does not start when the first one lacks
it, on a processor other than x86-64 or ARM 64-bit for instance. No setting turns this off. The server itself can gain no
right, writes no memory on the disk when it crashes, and refuses to run as root unless `HONEY_ALLOW_ROOT=1`.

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
measured on one computer, on 26 December 2026. The filter adds nothing that can be measured. Two are always ready. Copies of
a warm process (`fork`) cost less, 3 MB and 4 ms, but exist only on Linux and need one more process to make them safely.

A file transfer is a long line made of small ones: each piece has its own budget and counts for the visitor. The worker
reads the protocol and tells the server which bytes belong to which file; the server checks the limits and writes them
[sealed](captures.md). When the worker or the visitor goes away, the server drops what was unfinished.

A question to a model is prepared and its answer checked by the server itself, not by a worker. What that costs is bounded
before it starts: 40 arguments, 3,000 characters and 40 names at most, and an answer of 8,000 characters. A test holds the
question under 0.2 s of processor, whatever the line.

What this does not cover: the SSH protocol, line editing and the calls to the models stay in the server, bounded by the
program alone: the filter does not protect it. Recent x86-64 kernels also exempt from every filter two calls of their own
probes (`uretprobe`, `uprobe`); called by a program, one ends it and the other fails. The commands that [the
director](director.md) tries on a copy of the decor run in its own process, without a worker.

## Data

One SQLite file in WAL mode, written by the honeypot and read by the dashboard. Tables: `sessions`, `auth`, `commands`,
`answers`, `frames` (replay), `events` (addresses, tunnels, persistence), `files` (what was sent or taken, without the
content), `decisions` (VM), `spend`, `ai_cache`, `alerts`, `meta`, and `director_*` (runs, actions, versions, what was seen,
requests for the VM). Deleting a session deletes everything attached to it.