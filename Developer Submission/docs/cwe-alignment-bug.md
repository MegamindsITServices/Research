# The CWE Alignment Bug

Found while auditing why four catalogue rules produce zero findings. It invalidates every metric currently recorded. The reconstruction method survives; the scoring does not.

## What is wrong

`scoring.py` aligns a finding to a labelled case by matching the pair `(test_name, cwe)`. A finding counts as a true positive only if the CWE in the rule's metadata is character-for-character the CWE in the OWASP label.

Scanners and benchmarks do not agree on CWE numbers. They are a taxonomy, not an identifier, and neighbouring classes overlap.

The clearest case: OWASP Benchmark labels 130 crypto tests **CWE-327** (use of a broken or risky cryptographic algorithm). Semgrep detects every one of them, through `des-is-deprecated` and `desede-is-deprecated`, and tags its findings **CWE-326** (inadequate encryption strength). Two sibling classes under the same parent. The scorer sees 326 against 327, calls it a miss, and records 130 false negatives on vulnerabilities the scanner actually found.

## How much it distorts

| | Count |
|---|---:|
| Scored false negatives | 297 |
| Of those, flagged by the scanner under a different CWE | **134** |
| Genuinely undetected | 141 |

Breakdown of the mismatches:

| Benchmark label | Scanner reported | Cases |
|---|---|---:|
| CWE-327 | CWE-326 | 130 |
| CWE-501 | CWE-79 | 4 |

Only the CWE-327 row is accepted as the same weakness. The 4 CWE-501 cases are rejected, because Semgrep's XSS rule is reporting a sink that happens to sit in the same file and not the trust boundary defect under test, so those stay scored as misses.

So **130 of 297 recorded misses, 43.8%, are label mismatches** that the correction recovers. Baseline recall is measured at 79.01% and is understated; corrected it is 88.20%, which is exactly +130 true positives on 1,415 positives. Quote 43.8% and not 45%: the larger figure counts the 4 rejected cases, which were deliberately not corrected, so it overstates the fix by its own policy.

## What this breaks

Everything numeric that is currently written down.

- Baseline recall, precision, F1, and Youden's J.
- The measured ceiling of 22 true positives.
- The per-CWE contribution table, and with it the claim that only CWE-501 matters. Four of CWE-501's 22 detections were already flagged under CWE-79, so even its contribution needs recomputing.
- The conclusion that the model selects worse than chance. The model picks CWE-327 in five of eight runs. CWE-327 is the category with the largest apparent headroom, 130 undetected cases, and that headroom is an illusion created by this bug. The model may be selecting more sensibly than the current scoring suggests.

What survives untouched is the subset reconstruction method itself. Partitioning findings by `check_id` and taking unions is sound regardless of how findings are scored. Rescoring re-runs in under a second and needs no new scan.

## Why the catalogue rules looked broken

They are not all broken. `java-weak-cipher` (CWE-327) genuinely fires zero alerts and should be investigated. But the appearance that the benchmark had 607 unreachable vulnerabilities across four silent categories was mostly this bug: the baseline already detects most of them, under labels the scorer refused to accept.

Baseline coverage per category, as currently scored:

| CWE | Real vulns | Scored recall | Reality |
|---|---:|---:|---|
| CWE-330 | 218 | 100.0% | fine |
| CWE-78 | 126 | 92.9% | fine |
| CWE-22 | 133 | 90.2% | fine |
| CWE-327 | 130 | **0.0%** | all 130 detected, mislabelled as CWE-326 |

Only CWE-327 was ever anomalous, and it was a scoring artifact.

## The fix

Introduce an explicit CWE equivalence map and apply it during alignment. It must be a declared, auditable artifact, not a silent normalisation buried in the scorer, because the choice of which classes count as equivalent is a research decision that changes the results.

Starting point:

- CWE-326 and CWE-327: both crypto strength and algorithm weakness. OWASP's own scorer treats these as the same category.
- CWE-501 and CWE-79: trust boundary violation overlapping with the XSS sink that carries it. Less obviously equivalent, and worth reporting separately rather than merging.

OWASP publishes a scoring tool for this benchmark that already normalises CWE classes. It should be read before inventing a map by hand, and any divergence from it should be stated.

Every number in `docs/prototype-baseline-result.md`, `docs/catalog-improvement-result.md`, and `docs/subset-reconstruction-result.md` is provisional until this is fixed and the scans are rescored.

## The upside

This is not merely a bug to be quietly fixed. Any paper that compares scanner output against benchmark labels and does not handle it is silently wrong. That is worth a paragraph in the write-up and possibly a contribution in its own right.

It also connects to the literature more precisely than it first looked. Fu et al. list "incomplete CWE tree" as challenge C7 in their DevSecOps landscape, and what they mean by it is that models walk the CWE hierarchy by parent-child links alone and ignore the sideways relations between classes that sit at the same level. That is this bug exactly. CWE-326 and CWE-327 are neighbours, not ancestor and descendant, so no amount of walking up the tree finds the match. Their C7 is stated about vulnerability classification models and this is a scoring problem, so it is the same root cause in a different task rather than the same finding. Worth citing carefully and not stretching: they named the taxonomy trap, and this is an independent instance of it with a measured cost of 130 detections.
