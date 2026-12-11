# Research Question

This is the canonical statement. Where this page and any other page disagree, this page wins.

## Title

**What Does a Threat Model Need to Know to Configure a Scanner? Threat-Model-Only versus Scanner-Aware Rule Selection**

## The question in one sentence

> What information does an LLM need in order to select security scanner rules effectively, and does a STRIDE threat model derived from an architecture description contain it?

## Primary research question

> **RQ.** When an LLM selects Semgrep rule categories for a codebase, how does selection quality depend on what the model is told? Specifically, does a model given only an architecture-derived threat model select rules more efficiently than default and exhaustive baselines, and does a model additionally given the scanner's own coverage profile do better?

Measured as detection gain per unit of alert cost on a fixed labelled benchmark.

## Why the question is framed this way

The obvious question, "does compiling a threat model into scanner configuration improve detection", has already been answered on this benchmark, and the answer is no. Arm C1 adds zero true positives and 794 alerts, and both F1 and Youden's J fall below baseline. The pipeline degrades the scanner.

A paper whose entire content is that finding is thin, and it is also vulnerable to one obvious objection: the model was never given the information that determines the right answer. Which rule pays is decided by where the scanner already has coverage, and that is a property of Semgrep and the codebase, not of the architecture. Complaining that a model failed to infer a fact it was never given is not a result.

So the question is reframed from **capability** to **information requirement**. Not "can a model do this" but "what does a model need to know to do this, and does the artifact we proposed contain it". That question has a useful answer whichever way the second arm lands, and it makes the negative result evidence rather than the whole paper.

The second arm has now landed, and it landed on the harder side. The objection is answered rather than conceded: the model was given the missing information and it still did not select. It enumerated. So the answer to the reframed question is that the architecture-derived threat model does not contain what rule selection requires, **and supplying what it lacks is not enough either.**

## The measured ground the question stands on

All figures use the corrected CWE alignment (`docs/cwe-alignment-bug.md`). Anything quoting 79.01% baseline recall is pre-fix and stale.

**The ceiling.** Of eleven catalogue rules, exactly one contributes a true positive the baseline did not already have. Enabling all eleven adds 22 detections. Enabling CWE-501 alone adds the same 22.

**The prize.** The optimal selection reaches that detection for 29 extra alerts instead of 887. That is 1.3 alerts per detection against 40.3, a factor of **30.6**. Selection is worth a lot, which is what makes the question worth asking.

| Arm | TP | FP | Recall | F1 | Youden's J | Alerts |
|---|---:|---:|---:|---:|---:|---:|
| A. Baseline | 1,248 | 552 | 88.20% | 77.64% | 0.4654 | 2,409 |
| B. Exhaustive, all 11 | 1,270 | 562 | 89.75% | 78.23% | 0.4734 | 3,296 |
| C1. Threat-model-only | 1,248 | 555 | 88.20% | 77.56% | 0.4631 | 3,203 |
| E. Menu control | 1,270 | 562 | 89.75% | 78.23% | 0.4734 | 3,296 |
| C2. Scanner-aware | 1,270 | 562 | 89.75% | 78.23% | 0.4734 | 3,296 |
| **Optimal: CWE-501 alone** | **1,270** | **559** | **89.75%** | **78.30%** | **0.4756** | **2,438** |

C2 is Arm B, to the alert. Given the coverage profile the model enumerates the catalogue rather
than selecting from it. Detail in `docs/armC2-result.md`.

E is Arm B too, and it was given no coverage at all. Just the list of category names was enough.
Detail in `docs/armE-brief.md`.

## Sub-questions

**SQ1: Ceiling.** What detection gain is available from the catalogue, and how is it distributed?

*Answered.* +22 true positives, concentrated entirely in CWE-501. Seven of eleven rules fire; only one pays. Established by exhaustive subset reconstruction.

**SQ2: Threat-model-only selection (C1).** Given an anonymised architecture description and nothing else, does the model select the categories that carry detection gain?

*Answered, negatively.* Seventeen samples across seven models, 8B to 675B. CWE-501 selected zero times against 7.18 expected under random selection, p = 0.000014. The resulting configuration adds no detections and 794 alerts.

**SQ3: Scanner-aware selection (C2).** Given the same architecture description **plus the scanner's per-CWE baseline coverage**, does the model now select the categories that carry detection gain?

*Answered, negatively, and not in the way the null predicted.* The model stops selecting. It names 9.35 of eleven categories on average, against 4.65 in C1, and eleven of fifteen responding samples name all eleven. The resulting configuration is Arm B exactly. CWE-501 is selected in 12 of 17 samples but chance at the models' own rule counts would have included it 14.45 times, so it is selected *less* often than chance, P(chance <= 12) = 0.0069. Across fifteen responding samples there were six omissions and three of them were CWE-501, the least-covered category in the table the model was shown.

**SQ4: Selection efficiency.** Across all arms, what is the detection gain per additional raw alert, and does either LLM arm beat a rule-count-matched random control?

*Answered.* No LLM arm captures any of the available efficiency, and none beats the random control. A selector taking k of eleven categories at random gains 22k/11 detections for 887k/11 alerts, so random costs 40.3 per detection at every rule count. C2 and E both land exactly on that expectation: 22 detections for 887 alerts, 40.3, against the optimal 1.3. C1 lands below it, since it never pays at all: zero detections for 794 alerts, where random at C1's rule count of seven would have gained 14 for 564.5.

## The arms

| Arm | What the model sees | Status |
|---|---|---|
| A. Baseline | n/a, default Semgrep rules | Measured |
| B. Exhaustive | n/a, all 11 catalogue rules | Measured |
| **C1. Threat-model-only** | Architecture description only | **Measured. Fails.** |
| **C2. Scanner-aware** | Architecture description plus per-CWE baseline coverage | **Measured. Fails, by enumerating.** |
| D. Random control | n/a, all C(11,k) subsets exhaustively | Measured |
| **E. Menu control** | Architecture description plus the bare list of eleven categories, no numbers | **Measured. Enumerates, with no numbers at all.** |

C1 must survive into the paper. It is the method the project originally proposed and it is the negative result. C2 is the diagnostic that explains it, not a replacement for it. Reporting C2 alone, or renaming it C, would present the fix as though it were the original proposal and would erase the failure from the record. E is a control and replaces neither. All three stay in every table.

## The primary metric

Extra raw alerts per extra true positive, relative to baseline:

    cost = (alerts_arm - alerts_baseline) / (true_positives_arm - true_positives_baseline)

Exhaustive scores 40.3 on this. Optimal scores 1.3. C1 never pays, since its denominator is zero.

Reported alongside: recall, precision, F1, false-positive rate, Youden's J, alert volume. Recall alone is not the headline, because the exhaustive arm maximises recall and is still a bad configuration.

## Hypotheses for C2, now resolved

**H1 (coverage hypothesis).** Selection quality is limited by information, not capability. Given the scanner's coverage profile, the model selects CWE-501 and approaches the optimal configuration.

**Refuted.** The model was given the coverage profile. It reproduced the exhaustive configuration rather than approaching the optimal one, and it selected CWE-501 less often than chance at matched rule counts. The information was necessary and it was not sufficient.

**H0 (prior-dominance).** The model still reaches for the salient injection categories even with the coverage table in front of it.

**Supported, and more strongly than proposed.** The model does not merely prefer the salient categories. It stops discriminating: it turns a selection task into an enumeration task and hands the menu back. Where it does discriminate, it discriminates against the evidence, dropping the least-covered category more often than chance would.

Both outcomes were publishable, which is why it was worth running. This one is the stronger of the two, because the study now answers its own most obvious objection instead of conceding it.

## The control C2 needed, now run

C2 changed two things at once. It supplied coverage numbers, and it necessarily enumerated the eleven categories, because a per-CWE coverage table has to name them. C1 let the model name any CWE at all.

So the jump in rule count, 4.65 to 9.35, could not be attributed to the numbers rather than to the list. A model shown a checklist may just fill it in.

**Arm E, the menu control, settles it.** Architecture description plus the bare list of the eleven categories in numeric order, no coverage numbers, everything else identical and hash-verified so. The prompt was frozen and committed before the first sample.

**The model fills the checklist in.** E names 9.50 of eleven on average across its responding samples, against C1's 5.27, and compiles to the identical configuration C2 does: all eleven, Arm B, 40.3 alerts per detection. The coverage numbers were not what caused the collapse into enumeration.

They are not doing anything else either. E selects CWE-501 in 7 of 17 samples against 12.09 expected at its own rule counts, P(chance <= 7) = 0.00017, which is further below chance than C2 managed with the table in front of it. And every sample that named CWE-501 had already named at least ten of the eleven: among the seven samples that returned a real subset, it was chosen zero times against 5.18 expected, p = 0.000055.

So the ladder reads: naming the categories makes the model enumerate them, and adding the scanner's coverage on top of that changes the configuration not at all. Detail in `docs/armE-brief.md`.

## The integrity constraint on C2, which is the whole risk

C2 sits one short step from feeding the model the answer. The prompt must present per-CWE baseline coverage as **a neutral fact about the scanner**, never as a hint. Specifically:

- Give coverage for **all eleven** categories, in a fixed order (numeric CWE order, not sorted by coverage).
- Do not highlight, rank, annotate, or comment on any category.
- Do not say "look for gaps", "find what the scanner misses", or anything that names the strategy. Let the model work out what to do with the numbers.
- Do not mention CWE-501 anywhere in the prompt, the system message, or the schema.
- Freeze the prompt before running, record its hash, and do not iterate on it after seeing results.

If the prompt is tuned until the model names CWE-501, the result is fitted to the benchmark and worthless. The prompt has to be defensible without any reference to which category happens to pay. Write it, freeze it, run it, report what happens.

## Scope

**In:** one benchmark (OWASP Benchmark for Java v1.2, pinned), one scanner (Semgrep, pinned), eleven catalogue rule categories, five arms, multiple models.

**Out, and to be labelled as such wherever it appears:** cross-domain evaluation, additional scanners (ZAP, CodeQL, dependency and secret scanning), an expert-annotated benchmark with inter-rater agreement, LoRA fine-tuning, held-out CVE repositories.

## Threats to validity

**Contamination.** OWASP Benchmark is public and old and every model tested has likely seen it. The prompt is anonymised, which is mitigation and not a fix.

**Benchmark artifact.** All detection headroom sitting in one CWE is very likely a property of this synthetic benchmark, this scanner, and this hand-built catalogue. It would probably not hold on real code. The paper must say so rather than imply a general law.

**Single-CWE dependence.** The entire result turns on CWE-501. The statistical strength of the C1 finding is precise about a narrow fact and does not establish that models cannot select scanner rules in general.

**Tuning against the test set.** The catalogue was developed against the benchmark it is evaluated on. It is frozen. No further rule tuning, and no prompt tuning toward the paying category. The C2 prompt was frozen and its hash committed before the arm ran, and it has not been touched since.

**The C2 menu confound, closed.** C2 supplied coverage and enumerated the categories in the same change. Arm E separates them and the list is what did it. What remains is a smaller unknown: E and C2 differ by 9.50 against 10.60 mean categories named, and seventeen samples cannot say much about that residual. It changes no measured outcome, since both arms compile to all eleven.

**C2's coverage came from ground truth.** A deployment would derive coverage from a triaged scan history, not from benchmark labels. C2 therefore gave the model a cleaner input than a real user could supply, which strengthens the negative result rather than weakening it.

## Where the claims live

`docs/claims.md` is the register. Every claim, its evidence, its confidence, plus the withdrawn ones. Nothing enters a draft that cannot be traced to it.
