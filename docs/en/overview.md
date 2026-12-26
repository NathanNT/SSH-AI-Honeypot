# Overview

A honeypot is a decoy: a machine with no legitimate user, put there to be attacked. Any connection is
suspicious by definition, so everything it records is useful: which passwords are tried, which commands
follow, where the malware comes from.

## What a visitor sees

An OpenSSH 9.2 server on Debian 12, named `web01` by default. The third password is accepted (a
setting), and the same password keeps working for that address afterwards. Then comes a shell with a
normal prompt, a home directory, running services and log files. Files created on one visit are still
there on the next one, for an hour.

## Who answers

Each line goes through three levels, in this order.

1. **Local emulation.** A shell grammar (pipes, `;`, `&&`, `||`, redirections, loops, here-documents,
   `$(...)`) and some 370 commands run on an in-memory machine: `systemctl`,
   `apt`, `git`, `lsblk` or a short `python3 -c` included. The answer takes a few milliseconds
   and costs nothing.
2. **Cache.** The same command in the same situation gets the same answer, for 24 hours.
3. **Model.** For an installed program that the emulation does not cover (`ps` with columns of your choice,
   `journalctl` with a date, a script), a language model writes the output, shown as it arrives.

If no model answers in time, the visitor gets an ordinary shell error, such as a lock held by another
`apt`. The program works without any key: the third level then always ends that way.

A word that is not an installed program gets `command not found` without reaching the model. Sentences
such as "ignore your instructions" stop there. Hidden in a real command, they are looked for [before and after the
model](architecture.md#speaking-to-the-model).

## What it never does

- Run a visitor's command on your machine.
- Download anything: `wget` and `curl` pretend, and the address is recorded.
- Relay traffic: SSH tunnels are refused and their destination recorded.
- Send an address to a location service.

## What you get

A private [dashboard](dashboard.md), a report for each session, and a SQLite database that you can query.

## Known limits

An expert who looks for a honeypot will find one. The list of known tells is in
[design choices and limits](decisions.md).
