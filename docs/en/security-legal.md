# Security and legal notes

*These notes help you ask the right questions. They are not legal advice.*

## Before exposing the honeypot

- [ ] The machine holds nothing else: no personal file, no key, no access to another system.
- [ ] It cannot reach your home or company network. Check it from the machine itself.
- [ ] Outgoing traffic is limited to the model provider, DNS, updates, and `discord.com` or `api.telegram.org` if you want alerts.
- [ ] Your own SSH access uses another port, keys only, restricted to your address.
- [ ] The honeypot runs on Linux without root rights, or in the supplied container. Never on Windows: visitors are not
  kept from files and network there.
- [ ] The dashboard is reachable only through a tunnel.
- [ ] The provider key is known to [the broker](install.md#keeping-the-keys-apart) alone, and belongs to a separate project, with its own spending limit at the provider.
- [ ] Your host allows honeypots. Some forbid them, or react to abuse reports.
- [ ] `ssh-ai-honeypot check-prod`, run where the honeypot will run, says `ok` on every line.
- [ ] You know how to stop everything quickly.

## What remains at risk

- **A flaw in a library.** The SSH protocol is handled by paramiko, exposed to hostile input. Update it, and
  rely on the machine being expendable.
- **Your address becomes known.** Attackers share lists of honeypots, and may retaliate by flooding.
- **The VM**, if you turn it on: see [VM isolation](vm-isolation.md).
- **The model talks.** Filters stop most attempts to make it speak as itself, not all: see
  [the figures](architecture.md#speaking-to-the-model). The visitor then recognises the decoy, and can spend up to the caps.
- **The SSH server process.** It has no system call filter of its own: only the workers do. A flaw in paramiko gives an
  attacker what this process can reach, hence the container, the closed network and `check-prod`.
- **What the exposed process holds.** Whoever takes control of it gets the recorded data and the planted secrets, and can
  spend up to the caps of the model broker. The provider keys are out of reach only if the broker runs apart.

- **This project's own code.** It was reviewed several times by independent agents, on 25 and 26 December 2026, and
  their findings fixed (`tests/test_hostile.py`, `tests/test_budget.py`, `tests/test_workers.py`). Each review found
  something new: expect that more remains. The last change, which runs visitors' lines in separate processes,
  has automated tests but no independent review. Nor do the system call filter, the broker and the injection barriers. On Windows, a worker taken over is less confined than on Linux: see
  [what a costly line can do](architecture.md#what-a-costly-line-can-do). That is not a professional audit.

## Files sent by intruders

The decoy [keeps what visitors send](captures.md), encoded, in `HONEY_QUARANTINE_DIR`. Nothing opens it, but you hold it.

- **It may be malware.** Extract a file only on an isolated machine, never on yours, and delete it afterwards. Holding or
  passing on attack tools without a legitimate reason is an offence in several countries, France included
  (article 323-3-1 of the criminal code).
- **It may be illegal to hold**, such as images of abuse. Do not open, copy or share it. Stop, and report it: see below.
- **It may be somebody's data**, stolen elsewhere. The retention period and `forget` apply to it as to the rest.
- **It takes space.** The limits hold for the quarantine alone: give it its own volume.
- Exclude `HONEY_QUARANTINE_DIR` from synchronised folders and from backups you do not control.

If you do not want this, set `HONEY_CAPTURE_FILES=0`.

## Threat model of the director

[The director](director.md) is an agent that reads text written by an attacker. The rule: assume that it obeys them.

| If the attacker makes it... | What stops it |
|---|---|
| tell a planted secret or a key | it knows none: placeholders for secrets, a pass instead of a key |
| read another visitor's session | the pass opens one visitor; no tool takes a session |
| leave its box | closed network, no privilege, read-only disk; no isolation, no start |
| send data out through the provider | the relay removes the provider's own tools and any address to fetch |
| spend money | caps held by the relay: run, day; number of runs per session, address and day |
| run something on the VM | the same fixed policy as for the model, judged twice |
| show harmful content, or admit to being a decoy | checks before publication, repeated by the exposed process |
| act on the visitor's systems | no tool does, and nothing it writes may be a program or a live link |

What remains: a flaw in the container engine or the kernel would let a manipulated agent with a shell reach the
machine that hosts it, hence a dedicated one. Whoever takes over the exposed process could write false versions into
the shared database; they would only change what visitors of that decoy see. The word lists of the checks can be
worked around by a determined writer. The session sent to the provider may hold personal data.

## What the program guarantees by construction

Commands act on memory only. No download, no relay, no interpreter. A file that was sent is sealed and never read. These properties have automated tests,
including one that forbids any network access during `wget`, `curl` and the like.

## Personal data (GDPR)

An IP address is personal data, and so may be a password, a user name or a typed command. If you are in the
European Union, or you observe people who are, the GDPR probably applies. It does not apply to a purely
personal or household activity, but a server open to the whole Internet hardly fits that exception.

| Subject | What to consider |
|---|---|
| Legal basis | Legitimate interest (article 6.1.f). Recital 49 names network security. Write down your reasoning. |
| Minimisation | `HONEY_STORE_PASSWORDS=hash` or `none`, `HONEY_ANONYMIZE_IP=1` if you do not need the details. |
| Retention | 30 days by default. In France, the CNIL [recommends six months to one year](https://www.cnil.fr/fr/la-cnil-publie-une-recommandation-relative-aux-mesures-de-journalisation) for security logs in general. |
| Rights | `ssh-ai-honeypot forget <ip>` erases an address, in the file as well (overwritten data). With truncated addresses, it erases the whole network. With several decoys, [each one keeps its own data](platform.md#personal-data-on-each-decoy): erase there too. Your backups remain your responsibility. |
| Record | Add the honeypot to your record of processing activities (article 30). |
| Processor | A model provider receives the commands typed, files present and recent output. The visitor's address is replaced before sending, but a command may itself contain personal data. Check the contract, retention and transfers outside the EU. A local model avoids the question. |
| Alerts | Discord or Telegram receive the address of the visitor and the names of the files sent. `HONEY_ANONYMIZE_IP=1` truncates the address. |
| Security | Database readable by its owner only, private dashboard. Encrypt the disk. |

The program asks OpenAI and Google not to keep requests (`store: false`). Each provider may still keep them
for a time to detect abuse, according to its terms.

## Criminal law

- Recording attacks on your own machine is generally accepted. Attacking back is not: do not connect to an
  attacker's machine, and do not test a password found here on another system.
- Do not advertise the honeypot in order to incite an offence.
- Do not open the recorded addresses from your own computer. They may serve malware or illegal content.
- If you find illegal content or signs that a third party has been compromised, report it: in France,
  [PHAROS](https://www.internet-signalement.gouv.fr) for content and
  [CERT-FR](https://www.cert.ssi.gouv.fr/contact/) for incidents.
- Before publishing data, remove addresses and passwords: many come from victims.

If the honeypot serves a company, involve its data protection officer and its network team first.
