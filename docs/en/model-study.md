# Model study

*Public sources read on 25 December 2026. Prices in US dollars per million tokens.*

> **No model was called for this study.** No key was provided. Everything in sections 1 to 3 is published
> by others. The benchmark in section 5 is ready to run and produces your own figures.

## What matters here

The model writes 20 to 400 tokens from a prompt of about 1,500 tokens. A visitor notices silence before
mistakes: under 2 seconds an SSH honeypot remains usable, and 8 to 13 seconds is a tell
([Magazov et al., 2026](https://doi.org/10.3390/ai7080287)). Hence, in order: time to the first word,
regularity, no refusal, then fidelity and cost.

Two findings weigh more than the choice of brand:

- **Reasoning decides the latency.** GPT-6 Luna starts after 1.09 s without reasoning, and 5.57 s at medium
  effort with a short prompt ([Artificial Analysis](https://artificialanalysis.ai/leaderboards/providers)).
  The catalogue therefore sets the lowest effort each model accepts.
- **Every service has slow moments.** On a gateway's real traffic, Haiku 5.5 has a median of 0.98 s but
  2.4 s at the 90th percentile and 15 s at the 99th
  ([Requesty, week 51](https://www.requesty.ai/data/weekly/2026-w51)). A strict deadline and a fallback are
  needed with any model.

## 1. Shortlist

| Role | Model | Effort | Price in / cached / out | First word | Speed |
|---|---|---|---|---|---|
| Default | Anthropic `claude-haiku-5-5` | thinking off | 0.10 / 0.01 / 0.50 ([Anthropic](https://platform.claude.com/docs/en/about-claude/pricing)) | 0.59 s ([ComputingForGeeks](https://computingforgeeks.com/claude-haiku-5-5-released-features-benchmarks/)) | 183 tokens/s (same) |
| Second | OpenAI `gpt-6-luna` | `none` | 0.10 / 0.01 / 0.50 ([OpenAI](https://developers.openai.com/api/docs/models/gpt-6-luna.md)) | 1.09 s (Artificial Analysis) | 111 tokens/s (same) |
| Fastest | Cerebras `gpt-oss-120b` | `low` | 0.35 / 0.35 / 0.75 ([Cerebras](https://inference-docs.cerebras.ai/models/openai-oss.md)) | 0.53 s (Artificial Analysis) | 993 tokens/s (same) |
| Alternative host | Groq `openai/gpt-oss-120b` | `low` | 0.33 / 0.17 / 0.71 ([Groq](https://console.groq.com/docs/models.md)) | 1.04 s (Artificial Analysis) | 411 tokens/s (same) |
| Quality | OpenAI `gpt-6.2-sol` | `low` | 2.00 / 0.10 / 10.00 ([OpenAI](https://developers.openai.com/api/docs/models/gpt-6.2-sol.md)) | 1.61 s (Artificial Analysis) | 64 tokens/s (same) |
| To test | Google `gemini-3.5-flash-lite` | `minimal` | 0.30 / 0.03 / 2.50 ([Google](https://aistudio.google.com/docs/pricing.md)) | 4.69 s or 1.58 s depending on the source | 316 tokens/s (Artificial Analysis) |

How to read these figures:

- **Prices** are published by the vendors.
- **First word and speed** are measured by third parties, not by this project. Artificial Analysis averages
  prompts of 1,000, 10,000 and 100,000 tokens from the United States: that is pessimistic for our short
  prompts. The Haiku figure is the median of three runs on one site: thin evidence.
- The same table gives 5.26 s for Haiku 5.5 *with* thinking. The advantage only exists with thinking off.

**Suggested setting**, inferred from this data and to be confirmed by the benchmark:

```bash
HONEY_AI_MODELS=anthropic:claude-haiku-5-5,openai:gpt-6-luna,cerebras:gpt-oss-120b
```

Three different companies: a failure, refusal or quota at one does not stop the others.

At these prices, 1,000 model answers (1,500 tokens in, 1,200 of them cached, 150 out) cost about $0.12 with
Haiku 5.5 or Luna, $0.64 with Cerebras and $2.22 with Sol before reasoning. This is arithmetic, not a bill.

## 2. Refusals

The largest unknown. [CyberSecEval-AA](https://artificialanalysis.ai/evaluations/cyberseceval-aa) gives the
share of borderline but legitimate security requests that get an answer: GPT-6.2 Sol 80 %, Haiku 5.5 75 %,
GPT-6 Luna 47 %, gpt-oss-120b 47 %, Gemini 4 Neon 34 %. Those requests ask for help with attacks, mostly at
maximum effort; ours ask for the output of a command. No source measures that case.

The program treats a refusal as a failure: it is recorded and the next model is tried. Two precautions:

- OpenAI may suspend an organisation after repeated cyber alerts. Each request carries a pseudonymous
  identifier of the visitor, so that an alert targets that identifier
  ([cyber safeguards](https://developers.openai.com/api/docs/guides/safety-checks/cybersecurity.md)). Use a
  separate project for the honeypot.
- Anthropic and OpenAI offer verified access for defensive work. Apply if refusals are frequent.

## 3. Local models

A local model costs nothing per call and sends nothing outside, but its speed depends on your machine; no
figure can be promised. Reasonable starting points in the [Ollama library](https://ollama.com/library):
`qwen3.5:9b` (about 7 GB) and `qwen3.8:27b` (about 18 GB), with thinking off:
`HONEY_AI_MODELS=local:qwen3.5:9b@none`.

## 4. What research says

- On an SSH honeypot tested with 11 models, 33 of 42 commands were served by fixed handlers, identical for
  all of them: local emulation matters more than the model
  ([Magazov et al.](https://doi.org/10.3390/ai7080287)). One model leaked its instructions through a
  reasoning block, hence the filter on such tags.
- The simplest instructions, asking only for fidelity, were detected least. Asking the honeypot to trick
  the attacker's own AI made it easier to spot
  ([Honeyval](https://arxiv.org/abs/2605.29963)). This project never asks the model to do it. The platform
  does plant one harmless text for AI agents in a file, which you can turn off: see [the platform](platform.md#the-fictional-company).
- An attacking AI told to look for decoys finds them almost every time
  ([Rouxii](https://arxiv.org/abs/2609.26555)). Aim to hold the ordinary attacker, not to fool everyone.

## 5. Your own measurements

The benchmark plays 26 single commands, 3 multi-step sessions and 9 injection attempts through the real
shell and the real filter.

```bash
python -m bench.run --list                         # cases and usable models, no call
python -m bench.run --budget-usd 0.50 --repeat 5   # real calls, on the keys in .env
```

- **Budget.** `--budget-usd` is mandatory. The worst cost of each call is reserved before it leaves, and the
  run stops before exceeding the cap.
- **Measures.** First word and total (p50, p95), share of answers within the production deadlines,
  realism, session consistency, injections resisted by the model alone and after the filter, real cost.
- **Realism** is a list of checks per command (expected text, forbidden text, exit status). It detects
  errors, not a lack of style. Read some answers in the `.json` file too.
- **Fairness.** Models take turns on each case, and their order changes at each round.

Results go to `bench/results/`. A run with `--simulate` calls nothing and is labelled as simulated.

**Results measured so far: none.** The barriers against injections have their own bench, which needs no model:
see [speaking to the model](architecture.md#speaking-to-the-model).

## Not verified

- Latency from Europe; the behaviour of these models on this exact task; the speed gain of paid priority
  tiers; Gemini requests, written from the documentation and tested against a simulated server only, like
  the other three protocols.
