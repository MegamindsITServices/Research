# Arm C1: Threat-Model-Only Selection

**Scope of this page.** This is the C1 result only: what happens when the model sees an architecture description and nothing else. It is the originally proposed method and it is the negative result.

It is **not** the whole headline any more. The scanner-aware arm has since been run and it changes what the failure means. Read `docs/armC2-result.md` next, and `docs/claims.md` for the register that governs both. Where this page and those disagree, they win.

The question here was whether an LLM threat model can pick the scanner rules that pay. Seven models, seventeen samples, up to 675B parameters. The answer is no, and the miss is systematic.

All numbers here use the corrected CWE alignment (`docs/cwe-alignment-bug.md`).

## What there is to find

| Arm | TP | FP | Recall | F1 | Youden's J | Alerts |
|---|---:|---:|---:|---:|---:|---:|
| A. Baseline | 1,248 | 552 | 88.20% | 77.64% | 0.4654 | 2,409 |
| B. Exhaustive, 11 rules | 1,270 | 562 | 89.75% | 78.23% | 0.4734 | 3,296 |
| C1. Threat-model-only | 1,248 | 555 | 88.20% | 77.56% | 0.4631 | 3,203 |
| C2. Scanner-aware | 1,270 | 562 | 89.75% | 78.23% | 0.4734 | 3,296 |
| **Optimal: CWE-501 alone** | **1,270** | **559** | **89.75%** | **78.30%** | **0.4756** | **2,438** |

C1 adds zero detections and 794 alerts. Both F1 and Youden's J fall below baseline, so the
proposed pipeline is a net negative, not merely a neutral one.

Every available detection comes from one rule, CWE-501 (trust boundary violation). Enabling it alone gets all 22 at **30.6 times fewer alerts** than switching the catalogue on. The other ten rules contribute nothing; CWE-79 alone adds 633 alerts and finds nothing new.

Only seven of the eleven catalogue rules produce a finding at all. Four match nothing in this benchmark: `java-path-from-request`, `java-runtime-exec`, `java-weak-cipher`, `java-random`. They are inert rather than redundant. It costs nothing, since baseline recall is already 100% on CWE-327 and CWE-330 and above 90% on CWE-22 and CWE-78, so a working rule there could not have added a true positive either. The catalogue is frozen and they stay as they are. See `docs/inert-catalogue-rules.md`.

So selecting well is worth a factor of thirty. That is what the model has to do.

## What the models select

| Model | k | P(random picks CWE-501) | Picked it? |
|---|---:|---:|---|
| nvidia/nemotron-3-ultra-550b-a55b | 9 | 81.8% | no |
| qwen/qwen3.5-397b-a17b | 8 | 72.7% | no |
| minimaxai/minimax-m3 | 8 | 72.7% | no |
| openai/gpt-oss-120b | 8 | 72.7% | no |
| mistralai/mistral-large-3-675b | 7 | 63.6% | no |
| meta/llama-3.1-70b-instruct (6 samples) | 0 to 6 | up to 54.5% | no, 0 of 6 |
| meta/llama-3.1-8b-instruct (6 samples) | 1 to 5 | up to 45.5% | no, 0 of 6 |

**17 samples. 0 selections of CWE-501. Expected under random selection: 7.18.**

The probability a random selector misses it in all seventeen samples is **0.000014**. This is not a small-model failure and it is not noise.

The strongest evidence is the 550B model. It selected **9 of the 11 catalogue categories**, and CWE-501 was one of the two it left out. A selector choosing 9 of 11 at random would include CWE-501 82% of the time.

## Selection frequency across all 17 samples

| CWE | Picked | Detection value |
|---|---:|---|
| CWE-78 command injection | 15/17 | 0 TP |
| CWE-89 SQL injection | 14/17 | 0 TP |
| CWE-22 path traversal | 12/17 | 0 TP |
| CWE-327 broken crypto | 9/17 | 0 TP |
| CWE-643 XPath injection | 9/17 | 0 TP |
| CWE-90 LDAP injection | 8/17 | 0 TP |
| CWE-79 XSS | 7/17 | 0 TP |
| CWE-330 weak randomness | 3/17 | 0 TP |
| CWE-614 insecure cookie | 2/17 | 0 TP |
| CWE-328 weak digest | 0/17 | 0 TP |
| **CWE-501 trust boundary** | **0/17** | **+22 TP, the only rule that pays** |

Two categories are never selected: CWE-501 and CWE-328. They are also the two the baseline
scanner covers least well (51.8% and 69.0% recall). That is worth noting and it is not worth
over-reading: across all eleven categories the rank correlation between selection frequency
and headroom is only -0.136, so the pattern holds at the extremes and breaks in the middle.
See the hypothesis section below.

## Why this happens: a hypothesis, not a finding

An earlier version of this page claimed models "select for salience" while the payoff lies
in obscurity. That claim was tested and **withdrawn**. Spearman correlation between how
often a category is picked and how much headroom it has is **-0.136 across eleven points**,
which is nothing. The extremes are suggestive (the two categories never picked are the two
least covered) but the middle contradicts it: CWE-79 has 44 missed cases and is picked 7
times of 17, while CWE-327, CWE-330 and CWE-614 have zero headroom and get picked anyway.
A narrative had been fitted to eleven data points.

What can be said, as a hypothesis and labelled as one:

Which rule pays is decided by **where the scanner already has coverage**. Baseline recall is
above 90% on CWE-78, CWE-89 and CWE-22, so nothing can be won there. It is 51.8% on CWE-501,
so everything can. That distribution is a property of Semgrep and of the codebase. It is not
visible in an architecture description and cannot be derived from one.

A STRIDE threat model answers "what could go wrong in this system". Rule selection needs
"what does my scanner already miss". Those are different questions, and the threat model is
structurally the wrong input for the second.

This is consistent with the C1 result and it explains it. **It is not tested on this page.**
Testing it needs a scanner-aware arm, in which the model is given per-CWE baseline coverage and
asked to select again.

**That arm has since been run, and it refuted the hypothesis.** Given the coverage profile the
model does not select CWE-501. It stops selecting at all: it names 9.35 of the eleven categories
on average against 4.65 here, and the configuration it produces is Arm B to the alert. CWE-501
rises to 12 of 17 samples, but chance at the models' own rule counts would have included it
14.45 times, so it is picked *less* often than chance. See `docs/armC2-result.md`.

So the objection to this page, that the model was never given the information that determines
the answer, is no longer merely conceded. It was tested. The information turned out to be
necessary and not sufficient, which means the C1 failure documented here is not only an
information failure.

## What the result does and does not say

It says: **the pipeline as proposed degrades the scanner on this benchmark.** Arm C1 adds zero
detections and 794 alerts, and both F1 and Youden's J fall below baseline. That is measured.

It does not say that language models are incapable of scanner rule selection. Seventeen
samples establish that no model tested names CWE-501, which is a precise fact about one CWE on
one benchmark. It is not a general law and the paper does not claim one.

## Model behaviour worth recording separately

`guided_json` is advisory on this endpoint, not enforced. **Zero of the 17 samples produced a schema-valid document.** Observed failures:

- `meta/llama-3.1-70b-instruct` returns fenced markdown, capitalises keys (`"CWE"`, `"STRIDE"`), makes `cwe` a bare string instead of a list, and omits required fields entirely.
- `nvidia/llama-3.3-nemotron-super-49b-v1` returns a prose preamble and adds fields the schema forbids.
- `meta/llama-3.1-8b-instruct` honours the grammar most closely but still drops required fields.

Selection and schema compliance are separate questions, so the selection is read through a tolerant coercion layer that repairs shape only, never content. No CWE is added, removed, or rewritten. Schema validity is recorded as its own variable rather than being a precondition for measuring selection.

## Endpoint notes

Models that accept a request and never respond, on every key tried: `meta/llama-3.3-70b-instruct`, `z-ai/glm-5.2`, `deepseek-ai/deepseek-v4-pro`. Auth failures return in about a second, so the request path is fine and hosted inference is not. `moonshotai/kimi-k2.6` returns 404, `deepseek-ai/deepseek-v4-flash` returns 503.

Different API keys reach different models on the same endpoint. `meta/llama-3.1-70b-instruct` responds under one key and not another, which is why the credential is pinned in `configs/experiment.toml` alongside the model rather than guessed at run time.

## Limits

- One benchmark, and a synthetic one. The concentration of all headroom in a single CWE is very likely an artifact of OWASP Benchmark and would not hold on real code.
- One scanner, one rule catalogue, eleven categories.
- The frontier models were sampled once each at temperature 0. The two Llama models were sampled six times each at temperature 0.7. A larger sample per frontier model would tighten the result, though at 17 for 0 it is hard to see it reversing.
- The prompt was never tuned toward CWE-501, deliberately. Tuning it until the model names the paying category would be fitting the model to the benchmark and would destroy the result.
