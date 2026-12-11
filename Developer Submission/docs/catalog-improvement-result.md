# Catalog Improvement Diagnostic

> **Superseded numbers. Do not quote this page.**
> Written before the CWE alignment fix, so every detection figure here is stale.
> Baseline recall reads 79.01% and is actually 88.20%; 134 of 297 recorded false
> negatives were CWE label mismatches, not detection failures. See
> `docs/cwe-alignment-bug.md` for the correction and `docs/claims.md` for the
> figures the paper is allowed to use. The method and the dated record below are
> kept as history; the numbers are not.

## Purpose

I ran one development diagnostic with all eleven catalogue rules enabled. This was not an LLM-selected treatment. I used the fixed baseline plus the full catalogue to check whether the new rules can move the benchmark result at all.

## Aggregate Change

| Metric | Baseline | Full catalogue | Change |
| --- | ---: | ---: | ---: |
| True positives | 1,118 | 1,140 | +22 |
| False positives | 552 | 562 | +10 |
| False negatives | 297 | 275 | -22 |
| Precision | 66.95% | 66.98% | +0.03 points |
| Recall | 79.01% | 80.57% | +1.55 points |
| F1 | 72.48% | 73.15% | +0.67 points |
| Youden's J | 0.3735 | 0.3815 | +0.0080 |
| Raw alerts | 2,409 | 3,296 | +887 |
| Runtime | 645.51 s | 890.13 s | +244.62 s |

The result moves recall and F1, but alert volume and runtime rise sharply. Precision is almost unchanged.

## Category Finding

The useful change came from CWE-501. Its true positives moved from 43 to 65. False positives moved from 18 to 25. Recall rose from 51.81% to 78.31%, and F1 rose from 59.72% to 75.14%.

CWE-614 was already perfect in the baseline, so the new rule added no scored benefit. The added XSS rule produced no new true positives and three new false positives. Other catalogue rules did not change the confusion matrix because the pinned baseline already found the same labelled cases.

## Interpretation

I cannot call this the final treatment result. The fixture deliberately selects every CWE and does not come from NVIDIA. It only proves that the catalogue can add detections, mainly for trust-boundary handling.

I will not tune more rules against the same full benchmark and then present the number as held-out evidence. The next valid comparison needs the saved LLM threat model, frozen rule catalogue and a separate held-out check.
