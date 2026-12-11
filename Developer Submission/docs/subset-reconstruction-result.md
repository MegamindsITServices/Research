# Arm D and the Selection Result

> **Historical record. Do not quote figures from this page.** It was written before the
> CWE alignment fix, so its recall and alert numbers are the old understated ones
> (79.01% baseline recall, +783 alerts). The method described here still stands and the
> corrected figures are in `claims.md`, which is the register. Where the two disagree,
> the register wins.

This records the first complete answer to the research question. It also replaces the plan to run Arm D as a series of scans, because that turned out to be unnecessary.

## The method: one scan, every subset

Semgrep evaluates rules independently, and every finding carries a `check_id`. So the findings produced by baseline plus a set of catalogue rules are just a union:

    findings(baseline + S) = findings(baseline) union of findings(r) for each r in S

That means a single full-catalogue scan can be partitioned by rule, and any subset re-scored without scanning again. I ran one Arm B scan (445.89 s), partitioned its 3,296 findings by rule, and reconstructed every possible subset.

**Validation.** The reconstruction reproduces both recorded scans exactly. Not approximately, exactly, on every count.

| | Reconstructed | Recorded | |
|---|---:|---:|---|
| Baseline true positives | 1,118 | 1,118 | match |
| Baseline false positives | 552 | 552 | match |
| Baseline true negatives | 773 | 773 | match |
| Baseline false negatives | 297 | 297 | match |
| Baseline alerts | 2,409 | 2,409 | match |
| Full-catalogue true positives | 1,140 | 1,140 | match |
| Full-catalogue false positives | 562 | 562 | match |
| Full-catalogue alerts | 3,296 | 3,296 | match |

All 2,048 subsets scored in **0.53 seconds**. The scanning approach would have taken about four hours to sample twenty seeds, and it would have sampled rather than enumerated. This is exhaustive.

Detection metrics reconstruct exactly. Runtime does not, because runtime is a property of the scan and not of the findings. Runtime still has to be measured or modelled.

## Finding 1: one rule does all the work

Of the eleven catalogue rules, only seven produce any findings at all. CWE-22, CWE-78, CWE-327, and CWE-330 fire zero times on this benchmark.

Of the seven that fire, **exactly one contributes a true positive.**

| CWE added to baseline | Extra true positives | Extra alerts | Alerts per detection |
|---|---:|---:|---:|
| **CWE-501** (trust boundary) | **+22** | **+29** | **1.3** |
| CWE-328 (weak digest) | 0 | +28 | none |
| CWE-614 (insecure cookie) | 0 | +36 | none |
| CWE-643 (XPath) | 0 | +11 | none |
| CWE-79 (XSS) | 0 | +633 | none |
| CWE-89 (SQL injection) | 0 | +113 | none |
| CWE-90 (LDAP injection) | 0 | +37 | none |

CWE-79 adds 633 alerts and finds nothing the baseline had not already found.

## Finding 2: the optimal configuration is a single rule

| Arm | Extra TP | Extra alerts | Alerts per detection | Recall |
|---|---:|---:|---:|---:|
| A. Baseline | 0 | 0 | n/a | 79.01% |
| B. Exhaustive, all 11 | +22 | +887 | 40.3 | 80.57% |
| **Optimal, CWE-501 alone** | **+22** | **+29** | **1.3** | **80.57%** |

Enabling CWE-501 alone captures **100% of the available detection gain at 30.6 times fewer alerts** than turning the catalogue on. Identical recall, identical true positives, 29 alerts instead of 887.

This is the strongest possible case for the research question. Selection is not a marginal optimisation here. It is worth a factor of thirty.

## Finding 3: the model does not select it

Eight samples from `meta/llama-3.1-8b-instruct` at temperature 0.7, given the anonymised architecture and no benchmark labels:

| Run | k | Picked CWE-501? | In-catalogue selection |
|---|---:|---|---|
| 1 | 4 | no | 78, 89, 90, 327 |
| 2 | 4 | no | 22, 78, 89, 327 |
| 3 | 4 | no | 78, 89, 327, 330 |
| 4 | 4 | no | 22, 78, 89, 327 |
| 5 | 1 | no | 330 |
| 6 | 2 | no | 78, 330 |
| 7 | 4 | no | 78, 79, 89, 90 |
| 8 | 3 | no | 78, 89, 327 |

**CWE-501 selected in 0 of 8 runs.**

What it picks instead is remarkably stable: CWE-78 (command injection) in 7 of 8 runs, CWE-89 (SQL injection) in 6, CWE-327 (weak crypto) in 5. These are the textbook injection categories. CWE-78 fires zero findings on this benchmark.

## Finding 4: the model is worse than chance

A random selector drawing k rules from 11 picks CWE-501 with probability k/11. Across the eight observed k values, the expected number of hits is **2.36**. The model scored **0**.

The probability that a random selector would miss CWE-501 on all eight runs is **5.6%** (p = 0.056). So the model's miss is not quite significant at the conventional threshold on this sample, but it is directionally clear and it is certainly not better than chance.

Scoring the model's most common selection as an actual treatment arm:

| Arm | Extra TP | Extra alerts | Recall |
|---|---:|---:|---:|
| Baseline | 0 | 0 | 79.01% |
| **Arm C, as the model selects** | **0** | **+783** | **79.01%** |
| Random selector at k=7, mean over 330 subsets | +14 | +564.5 | mid |
| Optimal | +22 | +29 | 80.57% |

**Arm C is strictly worse than doing nothing.** It finds no additional vulnerabilities and adds 783 alerts.

## What this means

The honest reading is that the threat model is being asked to do something it has no basis to do. It is given an architecture description and asked which vulnerability classes matter. It answers with the categories that are salient in security training data, which are the OWASP Top 10 injection families. It has no way to know which categories the downstream scanner is already covering, and no way to know where that scanner has headroom. Those are properties of the scanner and the codebase, not of the architecture.

CWE-501, trust boundary violation, is exactly the kind of threat that a STRIDE analysis of an architecture *should* surface, since it is a structural property of how data crosses a boundary. The model does not surface it. It reaches for the familiar instead.

This is a real result and it is publishable. It says: compiling LLM threat models into scanner configuration does not work, in the specific and useful sense that the model selects the wrong rules and pays for it in alert volume. The mechanism is sound, the compiler works, and the selection is the part that fails.

It also says something sharper about the value of the artifact. Because the optimal selection is known and is a single rule, the gap between what the model does and what it could do is enormous and measurable. That gap is the contribution.

## Limits on this result, stated plainly

- **One model.** `meta/llama-3.1-8b-instruct` is an 8B model, which is small. `meta/llama-3.3-70b-instruct` hangs on the hosted endpoint, as do `meta/llama-3.1-70b-instruct` and `qwen/qwen3-next-80b-a3b-instruct`. A larger model may well do better and the claim cannot generalise until one is tested.
- **Schema compliance is poor.** `guided_json` is advisory on this endpoint. Nemotron-49B returned prose with extra fields. The 8B model produced a threat missing a required field. Responses have to be validated, not trusted, and some fail. The eight samples above come from a lenient parse that extracts the JSON and reads the CWE lists; they are not all fully schema-valid documents.
- **One benchmark.** OWASP Benchmark is synthetic and public. Both facts limit what can be concluded. The concentration of all detection headroom in a single CWE is very likely an artifact of this benchmark, and would not hold on real code.
- **The ceiling is small.** 22 true positives out of 1,415. The whole effect lives in a 1.55-point recall band.

The single-model limit is the one that matters most. Until a strong model is tested, the correct claim is "a small model fails at this task", not "LLMs fail at this task".

## What changed in the plan

- Arm D no longer needs scans. It is exhaustive enumeration over one Arm B scan, and it takes under a second.
- The random control is no longer a sampled baseline. It is the full distribution over all C(11,k) subsets.
- The next real experiment is a strong model, not more scanning. Everything else is in place.
