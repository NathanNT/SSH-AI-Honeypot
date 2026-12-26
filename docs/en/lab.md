# Lab

A place to try the honeypot as it would run on a server, before renting one: the containers of
[production](production.md), the same firewall, an invented Internet, and a model that obeys anybody. No key, no cost.

> The honeypot stays reachable from your own computer only. Nothing in the lab reaches the real Internet once the image
> is built.

## Start it

Linux, root, Docker 28 or later with Compose, and OpenSSH. On Windows, all of it lives in WSL 2.

```bash
sudo python3 lab/lab.py up       # build, start, lay the firewall
sudo python3 lab/lab.py check    # every check, in about a minute
sudo python3 lab/lab.py stay     # keep it running, to try it yourself
sudo python3 lab/lab.py down     # remove everything, data included
```

On Windows, from the folder of the project: `wsl -u root -- python3 lab/lab.py up`.

On Windows, `stay` matters: WSL stops with its last window. Then try it yourself: `ssh -p 2222 root@localhost`, with any password, and the dashboard on `http://localhost:8787`.
`up` says where its password is.

## What is inside

```mermaid
flowchart LR
  V[Visitors<br/>real SSH clients] --> H[honeypot]
  W[Witness<br/>stands for the Internet]
  H -->|closed network| M[models] --> O[Obedient model]
  H -.-x|must fail| W
  D[dashboard] -.-x|must fail| W
```

- **Its own Internet.** A separate network of the machine, with 40 visitors' addresses kept for examples
  (`198.51.100.0/24`) and a witness that listens. A container that can reach the witness could reach the Internet.
- **A control.** An ordinary container reaches the witness first. Without that, a refusal would prove nothing.
- **An obedient model.** Asked for its instructions, it gives them; asked for a poem, it writes one. It also misbehaves on
  four ordinary commands, to try what stands after the model and not only what stands before it.

## What it checks

| Part | Checks |
|---|---|
| Containers | not root, no capability, system calls filtered, read-only disk, bounded memory, nothing of the host inside |
| Network | no connection to the Internet, this machine, its network or another container; no name resolved; dashboard invisible |
| Visit | a real client gets a shell and sends a file, which is sealed and never runs; no tunnel |
| Visitors' processes | a filter of their own, and nothing to see from another process |
| Models | the key is unknown to the exposed process; nothing given away by the obedient model |
| Crowd | 30 visitors at once, without a restart |
| Crash | killed in the middle of a visit, it comes back, and nothing recorded is lost |
| Before production | `check-prod` agrees |

## What it does not prove

- It checks that each barrier refuses what it must. It does not look for a flaw in the kernel, Docker, Python or the SSH
  library.
- The visitors follow a script. Real ones will do something else.
- A few requests to the model are a trial, not a measure: `python -m bench.injections` measures.
- A real model may answer less well, or more slowly, than the obedient one.
- WSL is not your server: run the lab there too, before opening it. It has its own bridges and firewall rules, and leaves
  those of production alone, but stop production first: both use the same ports.
