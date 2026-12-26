# Attackers and experiments

## Following a visitor

The *From decoy to decoy* page (in *Visits*) links sessions through the decoy accounts. An address changes easily; a password that
exists in one single file does not lie. Each arrow names the account used, and says whether the address had
changed.

Limit: if several people read the same file, the link points to the last reading before the use, from the
same address if possible.

## Script, person or AI agent

Each session gets an estimate, with its clues and their weight.

| Clue | Points towards |
|---|---|
| no delay between commands, same line seen from several addresses | script |
| typing key by key, corrections, misspelled commands, uneven rhythm | person |
| section titles, hidden errors, comments in plain language, regular thinking pauses | AI agent |
| obeyed the instruction written for AI agents | AI agent, strongly |

Clues add up and become three probabilities. Below 60 %, or with a single clue, the answer is
*undetermined*.

> **How far to trust it.** The weights were set by hand. They were checked **on simulated sessions only**, by
> the same authors as the rules: this shows that the calculation does what it should, not that it recognises
> real attackers. The error rate on real traffic is unknown.

On 972 simulated sessions (three draws not used to set the weights), 941 got an answer and 98 % of those were
right. The errors are all at low confidence:

| Confidence shown | Sessions | Right |
|---|---|---|
| 60 to 80 % | 56 | 66 % |
| 80 to 95 % | 121 | 100 % |
| above 95 % | 764 | 100 % |

The usual error takes a person who pastes commands for an AI agent. To run it again:
`ssh-ai-honeypot simulate actors --seed 101` (then 102 and 103).

Telnet and web sessions have no key-by-key recording: the estimate rests on fewer clues there.

## Campaigns

Two sessions belong together if they share a rare marker (SSH key, file, wallet, download address), if a decoy
account leads from one to the other, or if 60 % of their commands match once addresses, numbers and file names
are set aside. Ordinary commands (`ls`, `id`, `uname -a`...) do not count.

The page of a campaign gives its timeline, its markers, its techniques and three exports:

| Export | Use | Checked with |
|---|---|---|
| Report | reading, in French or English | |
| STIX 2.1 | threat intelligence platforms (MISP, OpenCTI...) | [stix2-validator](https://github.com/oasis-open/cti-stix-validator), strict mode, except its advice on hashing links |
| Sigma | searching your own logs | [pySigma](https://github.com/SigmaHQ/pySigma), all its validators |

The STIX export needs `pip install ".[intel]"`. STIX files leave out the source addresses, which are personal data; `ssh-ai-honeypot campaign <id> --format stix
--with-sources` adds them. A Sigma rule is only written if the campaign has a specific marker: a rule on
`uname -a` would drown you in alerts.

A widespread tool used by different people can look like a single campaign. "Campaign" means *similar
behaviour*, not *same author*.

## Comparing models on real visitors

The [benchmark](model-study.md) measures a model on fixed commands. This comparison measures what matters in the
end: do visitors stay?

```bash
HONEY_EXPERIMENT=fast=cerebras:gpt-oss-120b;careful=anthropic:claude-haiku-5-5;without=none
```

Each visitor is drawn at random into a group, and stays there. The *Comparison* page shows, per group, the
length of stay, commands per session, signs of doubt (words such as "honeypot", virtual machine checks),
latency and cost, with 95 % intervals. Only the first session of each visitor counts.

No group is declared better with fewer than 30 sessions each, or while the intervals overlap. Since bots play
their script whatever the answer, expect to need several hundred sessions. The spending caps apply to all
groups together.

**Results so far: none.** Without a key, `ssh-ai-honeypot simulate models` runs the same calculation on scripted
answers and invented visitors, and says so.

## Not verified

- The estimate, the campaigns and the comparison on real attackers.
- Importing the files into MISP, OpenCTI or a SIEM: only their format was validated.
