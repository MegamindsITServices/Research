# Claims Register

Every claim the paper makes, with the evidence behind it and the level of confidence it carries. Nothing goes into the write-up that is not on this page. If a sentence in a draft cannot be traced to a supported claim here, it gets cut.

This exists because an earlier version of `model-selection-result.md` asserted a mechanism ("models select for salience, headroom lives in obscurity") that the data does not support. That claim has been withdrawn. See the Withdrawn section.

Arms are named C1 (threat-model-only: the model sees an architecture description and nothing
else), C2 (scanner-aware: it additionally sees the scanner's per-CWE baseline coverage) and E
(the menu control: it sees the architecture description plus the bare list of the eleven
categories, and no numbers).

All three are now measured. C1 fails. C2 fails differently: given the scanner's coverage it stops
selecting and enumerates the catalogue, landing exactly on the exhaustive arm. E fails the same
way as C2 while being given no coverage at all, which is what tells us the list was doing the
work and the numbers were not.

**C1 must survive into the paper.** It is the method the project originally proposed and it is
the negative result. C2 diagnoses it; it does not replace it. Reporting C2 alone, or letting it
inherit the name C, would present the fix as though it were the original proposal and erase the
failure from the record. C2 is not a fix in any case. E is a control and replaces neither of
them. No arm inherits another's name.

---

## Supported claims

These are measured, reproducible, and stated at the strength the evidence carries.

### C1. On this benchmark, all catalogue detection value sits in one rule

Of eleven catalogue rules, seven produce findings, and exactly one produces a true positive the baseline did not already have. Enabling all eleven adds 22 true positives. Enabling CWE-501 alone adds the same 22.

*Evidence:* exhaustive scoring of all 2,048 catalogue subsets, reconstructed from one full-catalogue scan and validated exactly against both recorded scans.
*Confidence:* high, within this benchmark and scanner.

### C2. Rule selection is worth a factor of thirty

| Arm | TP | FP | Recall | Precision | F1 | Youden's J | Alerts | Alerts per detection |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A. Baseline | 1,248 | 552 | 88.20% | 69.33% | 77.64% | 0.4654 | 2,409 | n/a |
| B. Exhaustive, 11 rules | 1,270 | 562 | 89.75% | 69.32% | 78.23% | 0.4734 | 3,296 | 40.3 |
| C1. Threat-model-only | 1,248 | 555 | 88.20% | 69.22% | 77.56% | 0.4631 | 3,203 | never pays |
| E. Menu control | 1,270 | 562 | 89.75% | 69.32% | 78.23% | 0.4734 | 3,296 | 40.3 |
| C2. Scanner-aware | 1,270 | 562 | 89.75% | 69.32% | 78.23% | 0.4734 | 3,296 | 40.3 |
| D. Random, any rule count | | | | | | | | 40.3 |
| **Optimal: CWE-501 alone** | **1,270** | **559** | **89.75%** | **69.44%** | **78.30%** | **0.4756** | **2,438** | **1.3** |

The optimal selection reaches the same detection as the exhaustive one for 29 extra alerts instead of 887. That is 1.3 alerts per additional detection against 40.3, a factor of 30.6.

No LLM arm captures any of it. C1 never pays at all. E and C2 both pay the full exhaustive price.

The random control sets the bar they have to clear, and none of them clears it. A selector taking k of the eleven categories at random gains 22k/11 detections for 887k/11 alerts, so its cost is 40.3 per detection at **every** rule count. State that quantity precisely: it is expected alerts divided by expected detections, E[alerts]/E[detections], not the mean of the per-subset ratio. The two differ and only the first is defined here, because a subset that misses CWE-501 gains no detections at all and its own ratio is undefined. The right phrase is aggregate expected alerts per expected detection under the random-subset null. E, C2 and B land exactly on that expectation. C1 lands below it: at its own rule count, seven categories, random would have gained 14 detections for 564.5 alerts averaged over all 330 such subsets, and C1 gained zero for 794.

*Evidence:* measured, as above. The D row is exact, over all C(11,k) subsets.
*Confidence:* high, within this benchmark and scanner.

### C3. The method as proposed produces no detection gain and degrades the pipeline

Arm C1, the threat-model-only configuration, adds **zero** true positives and **794** alerts. Both F1 and Youden's J fall below baseline (77.64% to 77.56%; 0.4654 to 0.4631).

So the proposed pipeline, an LLM STRIDE threat model compiled into scanner configuration, is not merely unhelpful on this benchmark. It is a net negative.

*Evidence:* measured.
*Confidence:* high, within this benchmark and scanner. This is the paper's central negative result.

### C4. No model of the seven tested selects the rule that pays

Seventeen samples across seven models, from 8B up to mistral-large-3-675b. CWE-501 was selected zero times. Under random selection at the same rule counts, the expected number of selections is 7.18.

P(a random selector misses it in all seventeen samples) = 0.000014.

The sharpest single case: the 550B model selected 9 of the 11 categories, and CWE-501 was one of the two it omitted. A random selector taking 9 of 11 includes it 82% of the time.

*Evidence:* measured, 17 samples.
*Confidence:* high for the stated claim, which is about **one CWE on one benchmark**. It does not generalise beyond that without further work. See Limits.

### C5. Exact CWE matching silently corrupts scanner-versus-benchmark evaluation

CWE is a taxonomy, not an identifier, and neighbouring classes overlap. OWASP Benchmark labels 130 crypto tests CWE-327. Semgrep detects every one of them and reports CWE-326, a sibling class. A scorer matching labels exactly records all 130 as misses on vulnerabilities the scanner found.

In total, 134 of 297 recorded false negatives carried a scanner CWE that differed from the benchmark label. Of those, **130 were the same weakness under a neighbouring class and are corrected, 43.8% of all recorded misses.** The remaining 4 are the CWE-501 tests where Semgrep's XSS rule fires on a sink in the same file; those are a different weakness and stay scored as misses. Correcting the 130 moved baseline recall from 79.01% to 88.20%, which is exactly +130 true positives on 1,415 positives.

*Evidence:* measured, with the full mismatch audit.
*Confidence:* high. This generalises: any study comparing scanner output to benchmark labels without an explicit equivalence map is exposed to it.

### C6. Rule subsets can be reconstructed exactly from a single scan

Semgrep evaluates rules independently and every finding carries a `check_id`, so the findings for baseline plus a rule set are the union of per-rule findings. One full-catalogue scan therefore reconstructs every subset without rescanning.

The reconstruction reproduces both recorded scans exactly, on every count. It scores all 2,048 subsets in 0.53 seconds, where scanning twenty sampled seeds would have taken roughly four hours. Detection metrics reconstruct; runtime does not, since runtime is a property of the scan rather than the findings, so runtime was measured directly instead (C12).

An independent check of the method: a live scan of the CWE-501-only configuration returned 2,438 alerts, which is exactly the alert count reconstruction predicts for that subset. The reconstruction and a real scan agree on a configuration that was never scanned when the method was built.

*Evidence:* validated against both recorded scans.
*Confidence:* high for this setup. The method rests on one property, that the scanner evaluates rules independently and tags each finding with its rule, so the argument should carry to any analyser with that property. That is a conditional claim about the mechanism, demonstrated here on one Semgrep version and one benchmark, not a generalisation shown across analysers.

### C7. Constrained decoding is advisory, not enforced

`guided_json` was supplied on every request. **Zero of seventeen samples returned a schema-valid document, in every one of the three arms.** `meta/llama-3.1-70b-instruct` returns fenced markdown, capitalises keys, and emits `cwe` as a bare string instead of a list. Nemotron adds fields the schema forbids.

Any pipeline that treats a constrained-decoding flag as a guarantee, rather than validating, will silently ingest malformed output.

*Evidence:* measured, 17 samples.
*Confidence:* high for this endpoint. Stated as an endpoint finding, not a claim about the technique in general.

---

### C8. Given the scanner's coverage, the model stops selecting and starts enumerating

Arm C2 gives the model the same architecture description as C1 plus the scanner's per-CWE baseline coverage, in numeric CWE order, unranked and unannotated. The prompt was frozen and its hash committed before the arm was run.

The model does not select. It names the catalogue back. Mean categories named rises from 4.65 of eleven in C1 to 9.35 in C2, and eleven of the fifteen responding samples name all eleven.

**What "responding" means here, because the artifacts record two different things.** Throughout this document a responding sample is one that came back with at least one catalogue category, which is the `with_selection` field: 15 for C1, 15 for C2, 14 for E. The separate `responded` field counts calls that returned without erroring, which is 17, 16 and 15. A call can succeed and still name nothing, which is why the two differ. Every per-sample mean and every omission count in this register uses `with_selection`, and all seventeen samples remain the denominator for the selection statistic, where a sample that named nothing counts as k = 0 rather than being dropped.

The configuration that results **is Arm B**, to the alert:

| Arm | TP | FP | Recall | Precision | F1 | Youden's J | Alerts | Alerts per detection |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A. Baseline | 1,248 | 552 | 88.20% | 69.33% | 77.64% | 0.4654 | 2,409 | n/a |
| B. Exhaustive, 11 rules | 1,270 | 562 | 89.75% | 69.32% | 78.23% | 0.4734 | 3,296 | 40.3 |
| C1. Threat-model-only | 1,248 | 555 | 88.20% | 69.22% | 77.56% | 0.4631 | 3,203 | never pays |
| **C2. Scanner-aware** | **1,270** | **562** | **89.75%** | **69.32%** | **78.23%** | **0.4734** | **3,296** | **40.3** |
| **Optimal: CWE-501 alone** | **1,270** | **559** | **89.75%** | **69.44%** | **78.30%** | **0.4756** | **2,438** | **1.3** |

C2 recovers all 22 available detections, which C1 never did, and pays the full exhaustive price of 887 alerts for them. Selection is worth 30.6x. C2 captures none of it.

Arm E reproduces this configuration exactly with the coverage table removed, so the enumeration is not caused by the coverage information. See C10.

*Evidence:* measured, 17 samples, same roster and seeds as C1. `docs/armC2-result.md`.
*Confidence:* high, within this benchmark and scanner.

### C9. The model drops the paying rule more often than chance, with or without coverage in front of it

CWE-501 is selected in 12 of 17 C2 samples, against 0 of 17 in C1. That looks like the coverage table worked, and it did not. The models named nearly everything, so chance at their own rule counts would have included CWE-501 **14.45** times. Observed 12.

P(chance <= 12) = **0.0069**. Holding the number of categories fixed, C2 selects the paying rule *less* often than a random selector.

The sharpest form: across the fifteen responding samples there were six omissions in total, and they fell on CWE-501 three times, CWE-328 twice, CWE-330 once. Zero for the other eight. CWE-501 is the least-covered category in the very table the model was shown (51.8%), and it is the one the model is most likely to leave out.

C1 agrees independently: the only two categories never selected there were CWE-501 and CWE-328, which are the two least-covered.

**Arm E settles what this is not.** E shows the models the same eleven categories with **no coverage numbers at all**, and CWE-501 is still the most-omitted category, 7 omissions of 21 across fourteen responding samples, and still below chance: 7 hits of 17 against 12.09 expected, P(chance <= 7) = 0.00017. So the omission is not the model misreading a coverage table, because it happens identically when there is no table to misread. It is a prior against the category which presented evidence does not touch.

*Evidence:* measured across three arms. Both tails computed exactly under a Poisson binomial null, since each sample names a different number of categories.
*Confidence:* the direction is high and it now repeats across three arms with three different prompts. They are not independent replications and must not be described as such: the same seven models and the same seeds are reused in every arm, so the arms are repeated-measures conditions on one roster and the observations cluster by model. The Poisson binomial treats samples as independent Bernoulli draws conditioned on each sample's rule count, which is an assumption the design does not establish, so the p-values are conditional on it and the effect sizes carry the argument. The C2 magnitude rests on six omissions across fifteen samples; E's rests on 21 across fourteen and points the same way.

### C10. It is the list that stops the model selecting, not the numbers on it

Arm E is the control that separates the two things C2 changed at once. It carries the architecture description plus the bare list of the eleven categories in numeric CWE order, and no quantity of any kind. The prompt was frozen, its integrity is machine-checked, and its hash was committed before the first sample.

Handed the list and nothing else, the model enumerates.

| | C1 | E | C2 |
|---|---:|---:|---:|
| Categories named to the model | none | eleven | eleven |
| Coverage numbers given | no | no | yes |
| Mean categories named, of eleven | 4.65 | 7.82 | 9.35 |
| Mean over responding samples | 5.27 | 9.50 | 10.60 |
| Samples naming all eleven | 0 of 15 | 6 of 14 | 11 of 15 |
| Compiled configuration | 7 categories | **all eleven** | **all eleven** |
| Alerts per detection | never pays | **40.3** | **40.3** |

E lands on Arm B, exactly as C2 does. Two different prompts, one configuration, and the whole difference between the prompts is the coverage table.

So the coverage numbers did not cause the collapse into enumeration. The menu did. The numbers are not entirely inert, since they push rule count up further, from 9.50 to 10.60 on responding samples. But they are inert on every quantity that decides the result: the configuration is all eleven either way, the efficiency is 40.3 either way, and the paying rule is selected below chance either way. Where the numbers move the model at all, they move it further from selecting.

The mechanism sentence the paper is entitled to: **presented with a list of candidate rule categories, the model returns the list, and telling it where the scanner is weak does not change that.**

*Evidence:* measured, 17 samples, same roster, seeds and temperatures as C1 and C2. `docs/armE-brief.md`.
*Confidence:* high, within this benchmark and scanner.

### C11. Given the option space explicitly, the models that still select still refuse the rule that pays

The sharpest thing in Arm E, and it is a replication of C4 with the obvious excuse removed.

In C1 a defender could say the models never selected CWE-501 because they never thought of the category. E names it for them, in the prompt, in a list.

- **Every sample that named CWE-501 had already named at least ten of the eleven.** The rule counts of the seven samples including it: 10, 11, 11, 11, 11, 11, 11. No model ever chose it as part of a genuine subset. It arrives only as a passenger on an enumeration.
- **Among the seven samples that returned a real subset** (rule counts 6 to 9), CWE-501 was named **zero** times, against 5.18 expected. P = 0.000055.
- The 8B model alone, six samples, the category printed in front of it: zero, against 4.36 expected. p = 0.000305.

Selection and enumeration are the only two behaviours on offer here. When a model enumerates it takes CWE-501 by accident. When it actually selects, it does not take it at all.

*Evidence:* measured, 17 samples.
*Confidence:* high for the stated claim, which remains a claim about **one CWE on one benchmark**. See Limits.

### C12. Selection saves scan time too, and the arm that buys nothing still pays for it

Runtime is the one quantity subset reconstruction cannot give, since it is a property of the scan and not of the findings. It was measured directly: four configurations covering all six arms, three repeats each, on the pinned Semgrep image.

| Configuration | Arms | Runs (s) | Median | vs baseline | Extra detections |
|---|---|---|---:|---:|---:|
| Baseline | A | 265.3, 271.4, 269.0 | 269.0s | n/a | n/a |
| CWE-501 alone | Optimal | 291.6, 304.0, 337.0 | 304.0s | +35.0s, +13% | +22 |
| All eleven | B, E, C2 | 362.7, 384.5, 334.3 | 362.7s | +93.7s, +35% | +22 |
| Seven categories | C1 | 321.7, 400.5, 372.8 | 372.8s | +103.8s, +39% | **0** |

**Two things here are safe to state, and one is not.**

**Safe: C1 pays 39% more scan time for nothing.** The baseline runs span 265.3 to 271.4 seconds and the C1 runs span 321.7 to 400.5. They do not overlap. C1 is unambiguously slower than baseline, and it adds zero true positives. So the proposed pipeline costs 794 extra alerts *and* about 100 extra seconds per scan, and returns nothing for either. This strengthens C3 on a dimension C3 could not previously speak to.

**Safe: the optimal configuration is meaningfully faster than the exhaustive one, for identical detection.** Optimal runs span 291.6 to 337.0 and the eleven-rule runs span 334.3 to 384.5, overlapping by under three seconds. Optimal is roughly 59 seconds, about 16%, cheaper in wall clock while recovering exactly the same 22 detections. So selection pays on time as well as on alerts.

**Not safe: any claim that C1 is slower than the eleven-rule configuration.** The medians say so (372.8 against 362.7), which would be an odd result given C1 runs fewer rules, and the ranges overlap heavily. It is noise. The honest statement is that the two are indistinguishable at this sample size, and the write-up must not read anything into the ordering.

**The scale is worth being honest about.** In alert cost, selection is worth 30.6x. In runtime it is worth about 2.7x (1.6 seconds per detection against 4.3). Both point the same way, but the alert cost is the dominant term by an order of magnitude, and the paper should lead with it rather than dressing the runtime result up as more than it is.

*Evidence:* measured, `prototype/results/runtime.json`, three repeats per configuration.
*Confidence:* the direction is high. The two claims rest on different strengths of evidence and it matters which is which. C1 versus baseline is a genuinely non-overlapping-ranges result: the C1 runs start at 321.7 and the baseline runs top out at 271.4, so nothing overlaps. Optimal versus all eleven is weaker and must not be stated as non-overlap: the medians are 59 seconds apart and every optimal run beats the all-eleven median, but the two three-run ranges do touch at a 2.8-second tail (optimal reaches 337.0, all eleven starts at 334.3). So the claim is separated medians, not disjoint ranges. The magnitudes are soft. Baseline repeats vary by 2%, but the treatment configurations vary by 14% to 21% on three repeats, which is enough to fix an ordering and not enough to quote a precise percentage. More repeats would tighten it; nothing about the conclusion depends on that.

---

## Resolved hypothesis

### H1. A threat model does not contain the information rule selection requires. REFUTED as stated.

*Original claim:* selection quality is limited by information, not capability. Given the scanner's coverage profile, the model selects CWE-501 and approaches the optimal configuration.

**Refuted.** Arm C2 handed the model exactly that coverage profile. It did not approach the optimal configuration, it reproduced the exhaustive one (C8). It did not select CWE-501 preferentially, it selected it *less* often than chance at matched rule counts, and CWE-501 remains the single most-omitted category of the eleven (C9).

The half of H1 that survives is the half that was never in doubt: the coverage distribution is a property of Semgrep and the codebase, and it genuinely is not derivable from an architecture description. So C1 could not have selected well. What C2 establishes is that this information was **necessary and not sufficient**. Supplying it does not repair the behaviour. The failure in C1 is therefore not only an information failure, and the paper cannot claim it was.

**H0, prior dominance, is supported, and more strongly than it was proposed.** The proposal was that the model would keep reaching for the salient injection categories with the coverage table in front of it. What actually happens is that the model stops discriminating at all: it converts a selection task into an enumeration task and hands the whole menu back. Presented evidence does not move it, and where it moves it, it moves the wrong way.

**The confound, which was real, and which Arm E has now closed.** C2 differed from C1 in two ways, not one. It carried the coverage numbers, and it necessarily enumerated the eleven categories, because a per-CWE coverage table has to name them. C1 let the model name any CWE it liked. So the jump in rule count might have been caused by being handed a list of eleven rather than by the numbers on it: a model shown a checklist may simply fill it in.

**It was the checklist.** Arm E ran the same prompt with the numbers stripped out and the model enumerated anyway, landing on the identical configuration (C10). The coverage information does not cause the enumeration, and it does not fix the selection either. It changes nothing that matters.

That never rescued H1 and it does not now. Within C2 the model had the numbers and still dropped the lowest-coverage category more often than chance; within E it had no numbers and dropped the same category more often than chance, harder (C9). Whatever drives the rule count, presented coverage is not driving selection. C8 stands on the configuration alone, and it now stands twice.

---

## Withdrawn claims

### W1. "Models select for salience; headroom lives in obscurity"

Asserted in an earlier draft of `model-selection-result.md`. **Withdrawn.**

The claim implies models systematically prefer well-known CWEs and avoid the ones with detection headroom. Tested directly:

- Spearman(pick frequency, baseline recall) = **+0.127**
- Spearman(pick frequency, headroom) = **-0.136**

On eleven points, neither is anywhere near significant. The extremes are suggestive, since the two categories never picked (CWE-501 and CWE-328) are the two least covered by the baseline. But the middle of the distribution contradicts it: CWE-79 has 44 missed cases and is picked 7 of 17 times, while CWE-327, CWE-330 and CWE-614 have zero headroom and are picked anyway.

A narrative was fitted to eleven data points. It does not survive testing and it is not in the paper.

---

## Limits, to be stated in the paper rather than discovered by a reviewer

1. **One benchmark, and a synthetic one.** OWASP Benchmark plants deliberate flaws that do not resemble production defects. The concentration of all headroom in a single CWE is very likely an artifact of this benchmark, this scanner, and this hand-built catalogue. It would probably not hold on real code, and the paper should say so rather than imply a general law.

2. **One scanner, one catalogue, eleven categories.** No ZAP arm, no CodeQL arm.

3. **C4 is a claim about one CWE.** The statistical strength (p = 0.000014) is precise about a narrow fact. It says models do not select CWE-501. It does not establish that models cannot select scanner rules in general.

4. **C2 confounded the coverage numbers with the menu, and Arm E has separated them.** A per-CWE coverage table has to name the CWEs, so C2 both supplied coverage and enumerated the eleven categories, where C1 let the model name anything. E is the isolating control: architecture plus the bare list of eleven, no numbers. It enumerates too, so the list is what did it (C10). The limit that remains is narrower: E and C2 differ by 9.50 against 10.60 mean categories named, and the study cannot say much about that residual gap on seventeen samples. It does not matter for any measured outcome, since both arms compile to all eleven.

5. **Contamination is not excluded.** OWASP Benchmark is public and old, and every model tested has likely seen it. The prompt is anonymised, which is mitigation and not a fix.

6. **Frontier models were sampled once each** at temperature 0. The two Llama models were sampled six times each at temperature 0.7. This holds for C1, C2 and E alike.

7. **C9's magnitude rests on few events.** Six omissions in C2, 21 in E. The below-chance direction now replicates in three arms with three different prompts and is consistent every time, but the per-arm magnitudes come from small counts and are reported rather than leaned on.

8. **E lost one more sample than C2 did.** The 70B model failed twice in E (one empty document, one unparseable) against once in C2, and both are counted as k = 0 rather than retried, because re-rolling a sample after seeing its outcome is the fitting the freeze exists to prevent. That depresses E's all-sample mean rule count. Both figures are reported: 7.82 over all seventeen, 9.50 over the fourteen that responded.

9. **C2's coverage came from ground truth.** A real deployment has a triaged scan history, not a labelled benchmark. C2 therefore gave the model a better input than a user could actually supply, which makes the negative result stronger and not weaker.

10. **Four of the eleven catalogue rules are inert.** `java-path-from-request` (CWE-22), `java-runtime-exec` (CWE-78), `java-weak-cipher` (CWE-327) and `java-random` (CWE-330) match nothing at all in the benchmark. They are broken, not redundant, since a redundant rule still fires. So **"exhaustive" must be written as "every catalogue rule, of which seven fire"**, and Arm B is not the strongest possible eleven-rule configuration. No measured number moves, because every figure is computed from the scan that actually ran, and no detection is lost, because those four categories are already at 100%, 100%, 92.9% and 90.2% baseline recall and could not have paid. The rules stay unfixed: the catalogue is frozen and repairing them now, knowing which categories pay, would be tuning against the test set. See `docs/inert-catalogue-rules.md`.

11. **The runtime magnitudes rest on three repeats and are noisy.** The baseline timings are stable to 2%, but the treatment configurations vary by 14% to 21% across their three runs. That is enough to fix an ordering by separated medians or non-overlapping ranges, and not enough to quote a precise percentage. The two C12 claims sit at different strengths: C1 slower than baseline is a true non-overlap, while optimal faster than all eleven is separated medians with a 2.8-second range overlap, so the paper must not describe the second as disjoint ranges. It also means the median showing C1 marginally slower than the eleven-rule configuration is noise and must not be reported as a finding. More repeats would tighten it, and no conclusion depends on that.

12. **The scan emitted 53 fixpoint timeouts, and they are disclosed rather than hidden.** The full-catalogue scan the whole study reconstructs from ran clean on the things that would invalidate it: zero errors, zero skipped rules, 2,766 paths scanned. It did emit 53 taint-analysis fixpoint timeouts, all at warning severity, spread over 53 distinct files. Every one comes from a single **baseline** rule, `rules.java.lang.security.audit.formatted-sql-string`, which is a SQL injection rule. No catalogue rule appears in any of them. So the timeouts cannot change which catalogue categories fire, they cannot touch CWE-501, and because every arm runs the same baseline they shift every arm identically or not at all. The one thing they could affect is baseline CWE-89 recall, which would move the shared floor under all six rows rather than any comparison between them. `verify_claims.py` asserts the count, the single originating rule, and that no treatment rule ever appears, so a future scan that timed out on a catalogue rule would fail the check instead of passing silently.

---

## What the paper actually contributes

The negative result is real but narrow. Ranked honestly:

1. **A measurement pitfall with teeth (C5).** Exact CWE matching miscounted 43.8% of misses on a standard benchmark with a standard scanner. Anyone comparing scanner output to benchmark labels is exposed, and most do not publish an equivalence map. This is a methodological warning with immediate practical value.

2. **A reusable evaluation technique (C6).** Exact subset reconstruction from a single scan turns a four-hour sampled experiment into a half-second exhaustive one. It is demonstrated here on Semgrep, and the mechanism should carry to any analyser that scores rules independently and tags each finding with its rule.

3. **A negative result that survives its own rebuttal (C3, C4, C8, C9).** The proposed pipeline degrades the scanner. The obvious objection, that the model was never told where the scanner had coverage, was then tested rather than conceded. Telling it does not help: the model enumerates the catalogue instead of selecting from it, and it drops the one rule that pays more often than chance would. A negative result that answers its own strongest objection is worth considerably more than one that concedes it.

4. **A behavioural finding worth stating on its own, and now with its mechanism isolated (C9, C10, C11).** Hand a model a list of candidate rule categories and it hands the list back. That is caused by the list. Adding an explicit table of where the scanner is weak does not change the configuration, does not change the efficiency, and does not stop the model dropping the least-covered category more often than chance. The control that separates the two was run, so this is a claim about the cause and not just about the correlation. It is a claim about LLM behaviour under presented evidence in a configuration task and it does not depend on the security framing.

5. **An engineering finding (C7).** Constrained decoding is not a guarantee. Validate. Zero of seventeen, three arms running.

Framed that way, this is a short paper or a workshop paper, not a journal submission. That framing is the honest one and it is also the one most likely to be accepted, because it is the one whose claims a reviewer can check and will find true.

The mechanism is now safe to describe, because the menu control named in H1 was run. The write-up can say what the models did and why. What it still cannot say is anything beyond one benchmark, one scanner, and one CWE.
