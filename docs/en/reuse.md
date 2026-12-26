# What already exists, and what is reused

*Checked in the projects' own code and documentation on 25 December 2026.*

The rule: use an existing project wherever it does the job, and write only what is specific to this one.

## Projects examined

| Project | Licence | Last release | What it covers |
|---|---|---|---|
| [Cowrie](https://github.com/cowrie/cowrie) | BSD-3-Clause | 3.1.13, 21 December 2026 | SSH and Telnet, emulated shell, SFTP, JSON events, terminal recordings, proxy to a [pool of VMs](https://github.com/cowrie/cowrie/blob/main/docs/BACKEND_POOL.rst), experimental [LLM backend](https://github.com/cowrie/cowrie/blob/main/docs/LLM.rst) |
| [Beelzebub](https://github.com/beelzebub-labs/beelzebub) | GPL-3.0 | 3.10.3, 23 December 2026 | SSH, HTTP, TCP, Telnet and MCP decoys described in YAML, answers fixed or from a model (OpenAI, Ollama) |
| [T-Pot](https://github.com/telekom-security/tpotce) | GPL-3.0 | 24.04.1, December 2024 | more than twenty honeypots with Elastic dashboards; asks for 8 to 16 GB of memory and 128 GB of disk |
| [Galah](https://github.com/0x4D31/galah) | Apache-2.0 | 1.1.1, July 2025 | web decoy answered by a model |
| [SNARE and Tanner](https://github.com/mushorg/snare) | GPL-3.0 | 2018 and 2020 | web decoy; no longer active |
| [LiteLLM](https://github.com/BerriAI/litellm) | MIT, except its `enterprise` folder | 1.115.1, 25 December 2026 | one interface to many model providers |
| [asciinema player](https://github.com/asciinema/asciinema-player) | Apache-2.0 | 3.19.0, November 2026 | terminal replay in a browser |

## Decisions

| Need | Decision |
|---|---|
| Telnet, and SSH for wide exposure | **Reuse Cowrie**, as a separate sensor. Ten years of field use, SFTP and Telnet that this project does not have. |
| HTTP and other services | **Reuse Beelzebub**, as a separate sensor. It runs as its own program, unmodified, so its GPL licence does not extend to this code. |
| SSH answered by a model | **Keep this project's engine**, see below. |
| VM pass-through | **Keep this project's gate**, see below. |
| Model access | **Keep four small clients.** LiteLLM stays usable as a separate service, through the `compat` provider. |
| Terminal replay | **Keep the small player.** |
| Dashboard and session report | **Written here**: no project examined shows model cost, pass-through decisions and a report per session together. |

Both sensors are connected: see [several decoys, one console](platform.md). [HAProxy](https://www.haproxy.org)
stands in front of them, and passes on the visitor's real address.

Campaign exports also reuse existing libraries: `stix2` (OASIS, BSD-3-Clause) to write, `stix2-validator` and
`pySigma` (LGPL-2.1) to check. Event validation uses `jsonschema` (MIT).

For a wide exposure, prefer Cowrie: its code has met many more attackers. This project's shell has been examined
several times on 25 and 26 December 2026, and each time new lines were found that blocked or exhausted it, among them a
short one that took a gigabyte of memory. Counting inside the program did not hold. The lines now run in separate
processes whose memory, and on Linux processor, are limited by the system: a line of a kind that nobody has found yet should
cost its author a `Killed`, not the service. [What is guaranteed, and by whom](architecture.md#what-a-costly-line-can-do),
differs between Linux and Windows. The SSH layer has no such net: assume that defects remain, and keep the memory limit
of the supplied containers.

[The director](director.md) relies on the official `mcp` package (MIT) for its tools, and drives the Claude Agent SDK
(MIT, under Anthropic's commercial terms) or the Codex SDK (Apache-2.0) rather than a loop of its own. The last two bring
the publisher's program with them: they were assessed from their source and documentation, and never run here.

## Why some code stays

**The SSH engine.** Cowrie runs either its emulated shell or its LLM backend, not both: with the second,
every command is a paid call to a single model, received in one block, without a spending cap, cache or
second model. The heart of this project is precisely the chain *local, then cache, then model* inside one
session. It also needs to know whether a line is one plain command, which only the shell's own parser can
say. Beelzebub chooses its answers by regular expression on the whole line, without files or pipes.

**The VM gate.** Cowrie's proxy gives the visitor a whole VM: every command runs. That is an excellent tool
for another purpose. Here, the decision was that a fixed policy accepts a few commands and refuses the
rest, on a VM without a network card, whereas Cowrie's pool relies on a filtered network.

**The model clients.** They amount to some 300 lines. LiteLLM is a package of about 57 MB with 27 direct
dependencies, for a program exposed to attackers that holds keys. Its published packages were
[compromised in March 2026](https://docs.litellm.ai/blog/security-update-march-2026) to steal exactly that
kind of secret.

**The player.** asciinema's player interprets every escape sequence, which is its purpose, and needs
WebAssembly. Here the recordings are written by attackers: the sequences are removed on the server, and
the page only receives text. Its strict security policy allows no WebAssembly.

## Credits

The local emulation was written for this project, without code from Cowrie or Beelzebub. The idea of
fingerprinting clients comes from [HASSH](https://github.com/salesforce/hassh). The map outline comes from
[Natural Earth](https://www.naturalearthdata.com), in the public domain, through
[world-atlas](https://github.com/topojson/world-atlas) (ISC, notice in `ssh_ai_honeypot/dashboard/world.LICENSE.txt`). The dashboard's typefaces,
IBM Plex Sans and IBM Plex Mono, come from [IBM Plex](https://github.com/IBM/plex) (OFL 1.1). They are shipped with their
licence and never requested from another site. Technique names belong to
[MITRE ATT&CK](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
