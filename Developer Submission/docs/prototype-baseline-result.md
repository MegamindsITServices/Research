# Prototype Baseline Result

> **Superseded numbers. Do not quote this page.**
> Written before the CWE alignment fix, so every detection figure here is stale.
> Baseline recall reads 79.01% and is actually 88.20%; 134 of 297 recorded false
> negatives were CWE label mismatches, not detection failures. See
> `docs/cwe-alignment-bug.md` for the correction and `docs/claims.md` for the
> figures the paper is allowed to use. The method and the dated record below are
> kept as history; the numbers are not.

## Status

I completed the baseline Semgrep scan on the pinned OWASP Benchmark for Java source. The benchmark has 2,740 labelled cases.

The second scan finished normally in 645.51 seconds. It produced the baseline result below. The first scan wrote the same valid JSON findings, but the outer command reached its ten-minute limit before returning. I keep the second scan as the timing result.

## Baseline Metrics

| Metric | Result |
| --- | ---: |
| True positives | 1,118 |
| False positives | 552 |
| True negatives | 773 |
| False negatives | 297 |
| Precision | 66.95% |
| Recall | 79.01% |
| F1 | 72.48% |
| False-positive rate | 41.66% |
| Youden's J | 0.3735 |
| Raw alerts | 2,409 |
| Unmapped alerts | 5 |
| Runtime | 645.51 seconds |

The two saved baseline reports produced the same detection counts. This is expected because the source, image and baseline rules are fixed.

The later all-CWE catalogue diagnostic is recorded in `docs/catalog-improvement-result.md`. It is a development check rather than an LLM-selected treatment.

## Treatment Status

I cannot report detection uplift yet. The live NVIDIA generation did not receive an HTTP response before the request timeout. The small API probe also stayed pending past its deadline. The configured endpoint and model name match NVIDIA's published API reference, so the remaining block is the hosted response path rather than the local request format.

No treatment model, treatment Semgrep configuration, treatment scans or comparison metric has been created. Reporting an uplift now would be made up.

## Next Valid Result

1. Get one successful NVIDIA response and save the validated threat model with provenance.
2. Compile the saved model into `build/treatment/semgrep.yml`.
3. Run three baseline scans and three treatment scans with the same pinned inputs.
4. Score each report and compare recall, precision, F1, Youden's J, alert volume and runtime.
