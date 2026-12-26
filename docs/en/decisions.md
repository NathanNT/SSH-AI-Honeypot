# Design choices and limits

## Choices

| Choice | Reason |
|---|---|
| Rewrite rather than patch | The first version recognised commands from the start of the raw text: pipes, `;` and redirections could not work. |
| Everything on localhost by default | Exposing a honeypot must be a decision, not an oversight. |
| Unknown program: `command not found` without a model | That is what a real machine does, it is free, and it stops sentences addressed to the model. |
| Plain HTTP requests rather than three vendor libraries | One rule for deadlines, no hidden retry, less code on an exposed machine. In exchange, a protocol change must be followed by hand. |
| Third password accepted, then remembered | Accepting the first one is a well-known tell. Remembering it lets a robot come back. |
| Models that reason: lowest effort | Latency gives a honeypot away more surely than a small mistake. |
| Cache shared between visitors | The key includes the machine state: two robots playing the same script get the same answer, as on a real server. |
| No price, no call | A cap that cannot be computed is not a cap. |
| The model's request contains no command | Nothing to validate, nothing to divert. |
| VM without a network card | Easier to prove than a firewall. |
| Refuse to start if isolation is not proven | A warning in a log goes unread. |
| Report by fixed rules, without a model | Repeatable, free, and out of the visitor's reach. |
| Visitors' lines in separate processes | Limits checked inside the program were got around at each review; the system can end a process, not a thread. |
| Files received: encoded on disk, never opened | A sample cannot be run by mistake, and an antivirus does not remove it. |
| A full quarantine refuses new files | Dropping the oldest would let an intruder erase what others left. |
| Alerts from a process of their own | The exposed server holds no secret of yours for them, and never waits. |
| A list of allowed system calls, not of forbidden ones | What nobody has thought of is refused too. Without the filter, the server does not start. |
| Provider keys in a broker of its own | The process that receives strangers cannot give away what it does not know. The broker takes facts, never a prompt. |
| Code, not a second model, decides what speaks to a model | A model that judges can be talked round as well, costs money and time, and cannot be tested line by line. |
| A model reads only what a program knows | A list of forbidden words is never complete, and one word left is enough to ask for something. Lines that do not fit get a failure: some ordinary ones pay for it. |
| Common programs answered by code | Most decoys start without a model. `git status` must not fail there, and what stays here cannot be diverted. |
| No link to an online antivirus in the dashboard | No page points outside. The fingerprint can be copied. |
| SQLite, two processes | Enough for this traffic; the dashboard is not in the exposed process. |
| No online location service | Visitors' addresses stay with you. |
| JSON log files removed | Two copies would have made erasure unreliable. `report --format json` and the database replace them. |
| 30-day retention | Enough to study a campaign. Extend it if you can justify it. |

The choices of phase 2 (several decoys, fictional company, estimates, campaigns):

| Choice | Reason |
|---|---|
| HAProxy between visitors and engines | It alone has an exit. Cowrie and Beelzebub stay on a closed network and still see real addresses. |
| Signed batches rather than a message broker | One process less to run and protect; the volume does not need it. |
| Passwords derived from a seed | The decoys agree without talking to each other, and nothing secret is in the repository. |
| Hand-set weights rather than a trained model | There is no labelled real data. Rules can be read and argued with. |
| "Undetermined" as a possible answer | A wrong label is worse than none. |
| Director and actor linked by the database only | The visitor never waits, and either can fail alone. |
| The director names secrets, it never sees them | What an agent does not know cannot be talked out of it. |
| The container restarts after each job, rather than being started by the director | Starting it would need the container engine, which amounts to full rights on the machine. |
| Three processes: tools, relay, box | None holds the visitors' data, the key and the agent together. |
| A home-made reader of SQL over lists | A real database engine would be one more program exposed to attackers. |

## Known limits

**What can give the honeypot away.** The SSH library does not offer the same algorithms as OpenSSH 9.2:
a fingerprinting tool sees it. Processes, load and logs barely move. A file downloaded with `wget` is
accepted but empty. `vi`, `top` and other full-screen programs are not interactive. The shell does not know
arrays or `select`: such a line ends in a failure. So does an ordinary program that neither the shell nor the grammar of the
models knows. Wrong arithmetic gives 0 instead of an error, `reboot` in a
pipe lets the rest of the line run first, and a line that costs too much ends sooner than on a real machine.

**What is not recorded.** The content of a file piped through `cat >`: only its fingerprint (SHA-256) and size. Files sent
with `scp` or `sftp` are [kept in quarantine](captures.md), except past the limits, when the transfer stops halfway, or
with `HONEY_CAPTURE_FILES=0`: only the attempt is noted then. Walking through folders with `sftp` leaves no trace,
apart from the files taken away.

**What file transfers can give away.** A file of more than 256 KB shows its real beginning, then filler, although its
size and its fingerprint are right. A script that was sent does nothing when it is run. The invented disk of a
visitor holds 4 MB.

**What the caps do not cover.** They rely on published prices, entered by hand on 25 December 2026. Set a
limit at the provider as well.

**Scale.** One server process with one thread per connection, 100 connections at most by default, and up to 20 worker
processes for the lines being run. When more addresses than that keep heavy lines running, new visitors wait a few seconds
and some lines end with `Killed`.

## Not verified

- No call to a real model: no key was provided.
- No real Proxmox or libvirt host: the code was tested against simulations.
- No exposure to the Internet: all tests ran on localhost.
- The analyses of phase 2 on real attackers: only on simulated visitors.
- The director with a real agent, its box and its relay: see [the director](director.md#not-verified).
- The container files as a whole: the platform ran once by hand on 25 December 2026, without the director and before the
  settings for personal data and the `clean` service were added.
- The confinement of the workers was tried on x86-64 with one kernel (6.18), Landlock included. Not on ARM 64-bit.
- `check-prod` passed in full on 26 December 2026, in containers on one personal computer: never on a rented server.
- The figures on injections come from a fake model and invented cases, not from real visitors or a real model.
