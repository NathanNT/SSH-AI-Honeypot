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
- **All or nothing.** A transfer that stops leaves nothing on disk. A crash leaves an unreadable `.part` file, erased at
  the next start or within minutes.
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

### Studying a file

```bash
ssh-ai-honeypot files list
ssh-ai-honeypot files extract <SHA-256> --to sample.bin
```

`extract` writes the real content, after a warning and a question. Do it on an isolated machine only. The dashboard never
offers the content. To find out whether a file is already known, search for its fingerprint: sending the file itself to an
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
| `long` | a visit lasts, or counts 40 commands or more |

Nothing is sent for a password attempt. Each reason is told once per visit. What happens within 20 seconds goes into one
message, with five visits at most and "and N more visits" for the others. `HONEY_ALERTS_PER_HOUR` caps the messages, even
after a restart; what waits goes into the next one.

**Discord.** Server settings, Integrations, Webhooks: create one and put its address in
`HONEY_ALERTS_DISCORD_WEBHOOK`.

**Telegram.** Create a bot with BotFather, put its token in `HONEY_ALERTS_TELEGRAM_TOKEN` and the number of your
conversation in `HONEY_ALERTS_TELEGRAM_CHAT`. Write to the bot once, or it cannot answer.

Both values are secrets: whoever has them can write in your name. They are never printed, stored or shown. The hosts are
fixed (`discord.com`, `api.telegram.org`), over HTTPS, without following a redirection.

What a visitor wrote is hostile in a message too. Little of it is quoted: file names and fingerprints, cleaned, cut,
inside a code span, so that they call nobody, format nothing and open nothing. A message holds no password. It holds the
visitor's address, truncated if `HONEY_ANONYMIZE_IP=1`: Discord and Telegram then receive personal data.

If a service is slow, full or gone, the process waits as it is told, tries five times, then drops the message. Visits
are not affected.

## Not verified

- This part has automated tests, but no independent review yet.
- No message was ever sent to the real Discord or Telegram: the tests use a local server that plays them.
- No real malware was received: all the files of the tests are harmless, and made by the tests.
- The containers were not started with the new volume and the `alerts` service.
- `scp` and `sftp` were tried with OpenSSH 10.5 on Windows, the OpenSSH of Ubuntu 24.04, and paramiko. No other client.
