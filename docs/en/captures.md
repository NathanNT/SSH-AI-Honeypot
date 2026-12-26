# Files received and alerts

## Files that visitors send

The decoy accepts files sent with `scp`, old or new, and `sftp`. The visitor finds them again in the invented machine: `ls`,
`cat` and `sha256sum` agree. Running one is a fiction: nothing happens, and nothing is shown.

| What | Where it happens |
|---|---|
| Reading the SFTP or scp protocol | in the visitor's own confined process, like any command |
| Walking through folders, renaming, deleting, downloading | on the invented files, in memory; no real path is ever opened |
| Writing the content | in the server, which moves bytes without looking at what they mean |
| Describing the file: name, path, size, SHA-256, outcome | in the database, the dashboard, the reports and the console |

The server writes the content itself because the confined process cannot open a file, and must not. It is the only new
thing it does: no parser was added to it.

### The quarantine

- **Nothing opens the content.** Not this program, not the VM, not a model, not the director's agent, not an online
  service. It never leaves the machine: a console receives the description only.
- **Encoded from the first byte.** A file on disk starts with a sentence that says what it is, then a random key, then
  the content encoded with it (AES-256, counter mode). The aim is not secrecy: no system can run it by mistake, and an
  antivirus finds nothing to delete.
- **Our name, not theirs.** `<SHA-256>.quarantine`, computed by the server. The same content sent twice is kept once.
- **Few rights.** The folder is private to the account of the server, the files are read-only on Linux and never
  executable. The folder tells git to ignore it.
- **All or nothing.** A transfer that stops leaves nothing on disk. A crash leaves an unreadable `.part` file, erased
  within minutes.
- **A file sent again is a new file.** Written over, continued with `reput`, or cut: what is kept is the file as it ends,
  with its own fingerprint. What remains of the old content is copied inside the server, and counts as sent again.
- **One folder, one database.** `.owner` names the database that the files belong to. With another one, the server refuses
  to start and `purge` stops, without erasing anything. A database put back from a backup keeps its files: those it does
  not know stay until their own age passes `HONEY_RETENTION_DAYS`. If the backup is older than the quarantine itself, it
  does not carry its name yet: the server refuses it too, and the message says how to attach the files to it.
- **Same end as the session.** Erasing a session, an address, or passing `HONEY_RETENTION_DAYS` erases its files, unless
  another session brought the same content. The server does it within a minute; `purge` and `forget` do it at once.

### Limits

Each one is a [setting](configuration.md): size of a file, of a session, of an address in a day, number of files,
duration of a transfer, and size of the whole quarantine. Past a limit, the visitor sees a full disk and the refusal is
noted. A full quarantine refuses new files and keeps the old ones: otherwise, an intruder could push out what others
left.

`HONEY_CAPTURE_FILES=0` turns everything off: `scp` and `sftp` are refused, as before. It is on by default. Files are
what intruders bring that is most worth studying, a server that refuses `sftp` looks odd, and the limits, the encoding
and the localhost default bound the risk. Turn it off if you are not ready to hold what strangers send: see
[security and legal notes](security-legal.md#files-sent-by-intruders).

### The model and the files

A model receives the visitor's recent commands and their output. If the visitor displays a file they sent, with `cat`
for example, their session could then quote it. From that moment on, no model, VM or director's agent is asked anything
for this visitor: only the local emulation answers, until the visitor's files are forgotten
(`HONEY_STATE_TTL_SEC`). Fingerprints, sizes and names do not count as content. The output shown to the visitor is
still recorded, and forwarded to the console, like any screen.

Events never quote such a file: when a line reads one, what it tells, such as a schedule given to `crontab`, a password
given to `chpasswd` or an address given to `wget`, is replaced with a fingerprint. The rest of the visit could still quote
it through a variable: schedules and passwords are replaced too, and so are the addresses and account names that the
visitor did not type as they are.

### Studying a file

```bash
ssh-ai-honeypot files list
ssh-ai-honeypot files extract <SHA-256> --to sample.bin
```

`extract` writes the real content, after a warning and a question. Do it on an isolated machine only: carry the sealed
file there, not the real one. It needs neither the database nor the rest of the folder.

```bash
cp data/quarantine/<SHA-256>.quarantine /media/usb/                         # with Python
docker compose cp honeypot:/quarantine/<SHA-256>.quarantine .               # with Docker
ssh-ai-honeypot files extract <SHA-256>.quarantine --to sample.bin          # on the isolated machine
```

Do not extract inside the container: its system is read-only, and what is written in `/tmp` cannot be copied out. The
dashboard never offers the content. To find out whether a file is already known, search for its fingerprint: sending the file itself to an
online service may warn its author, and may share somebody's data.

## Alerts

A separate process reads the database and writes to Discord, Telegram or both. The exposed server does not wait for
it and does not need its secrets.

```bash
ssh-ai-honeypot alerts test   # one test message, now
ssh-ai-honeypot alerts run    # keep it running
```

| `HONEY_ALERTS_ON` | A message when... |
|---|---|
| `file` | a visitor sent a file, or had one refused |
| `person` | the visitor is probably a real person, see [attackers](attackers.md) |
| `lure` | a planted account was used |
| `long` | a visit lasts `HONEY_ALERTS_LONG_MINUTES`, even without a command, or counts 40 commands |
| `model` | the visitor spoke to the language model: poems, role play, questions about its instructions. Off by default |

Nothing is sent for a password attempt. Each file is told once, and each other reason once per visit: somebody who sends
files all along an hour can be the subject of several messages. What happens within 20 seconds goes into one
message, with five visits at most and "and N more visits" for the others. `HONEY_ALERTS_PER_HOUR` caps the messages; what waits goes into the
next one. A restart loses nothing of what waits, and repeats nothing.

**Discord.** Server settings, Integrations, Webhooks: create one and put its address in
`HONEY_ALERTS_DISCORD_WEBHOOK`.

**Telegram.** Create a bot with BotFather, put its token in `HONEY_ALERTS_TELEGRAM_TOKEN` and the number of your
conversation in `HONEY_ALERTS_TELEGRAM_CHAT`. Write to the bot once, or it cannot answer.

Both values are secrets: whoever has them can write in your name. They are never printed, stored or shown. The hosts are
fixed (`discord.com`, `api.telegram.org`), over HTTPS, without following a redirection.

What a visitor wrote is hostile in a message too. Little of it is quoted: file names and fingerprints, cleaned, cut,
inside a code span, so that they call nobody, format nothing and open nothing. A message holds no password. It holds the
visitor's address, truncated if `HONEY_ANONYMIZE_IP=1`: Discord and Telegram then receive personal data.

If a service is slow, full or gone, the process waits as the service asks, 15 minutes at most, tries five times, then drops
the message. A message already written is lost if the process stops before it leaves. Visits are not affected.

## Not verified

- An independent automated review looked at correctness, privacy and loss of data, and its findings are fixed. Resistance
  to attacks was not part of it.
- No message was ever sent to the real Discord or Telegram: the tests use a local server that plays them.
- No real malware was received: all the files of the tests are harmless, and made by the tests.
- The containers were not started with the new volume and the `alerts` service.
- `scp` and `sftp` were tried on Windows with OpenSSH 9.5 (Microsoft) and 10.5 (Git), with the OpenSSH of Ubuntu 24.04, and
  with paramiko. No other client.
