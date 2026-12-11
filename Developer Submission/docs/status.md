# Project Status and Handoff

Single page for picking the project back up. Read `docs/research-question.md` first, then this.

## Where the project stands

All three LLM arms are measured, including the control that explains the other two. The
experiment is answered, it answers its own strongest objection, and the mechanism behind the
answer is isolated rather than guessed. What remains is cleanup and writing.

## The question

What does a model need to know to select scanner rules well, and does an architecture-derived
threat model contain it?

## The answer

**Selection is worth 30.6x. No model does it. Telling the model where the scanner is weak does
not fix it, and it is not even what breaks it: hand the model a list of the categories and it
returns the list, numbers or no numbers.**

| Arm | TP | FP | Recall | F1 | Youden's J | Alerts | Alerts per detection |
|---|---:|---:|---:|---:|---:|---:|---:|
| A. Baseline | 1,248 | 552 | 88.20% | 77.64% | 0.4654 | 2,409 | n/a |
| B. Exhaustive, 11 rules | 1,270 | 562 | 89.75% | 78.23% | 0.4734 | 3,296 | 40.3 |
| C1. Threat-model-only | 1,248 | 555 | 88.20% | 77.56% | 0.4631 | 3,203 | never pays |
| **E. Menu control** | **1,270** | **562** | **89.75%** | **78.23%** | **0.4734** | **3,296** | **40.3** |
| **C2. Scanner-aware** | **1,270** | **562** | **89.75%** | **78.23%** | **0.4734** | **3,296** | **40.3** |
| D. Random, any rule count | | | | | | | 40.3 |
| **Optimal: CWE-501 alone** | **1,270** | **559** | **89.75%** | **78.30%** | **0.4756** | **2,438** | **1.3** |

Random selection costs 40.3 alerts per detection at every rule count, so that is the bar. E, C2
and B all sit exactly on it and C1 sits below it.

**C1** adds zero detections and 794 alerts, and both F1 and Youden's J fall below baseline. The
pipeline as proposed degrades the scanner rather than merely failing to help it.
**17 samples, 0 selections of CWE-501, 7.18 expected under random, p = 0.000014.**

**C2** gives the model the same spec plus the scanner's per-CWE baseline coverage, unranked and
in numeric CWE order. It lands on Arm B to the alert. Mean categories named goes from 4.65 of
eleven to 9.35, and eleven of the fifteen responding samples name all eleven.

CWE-501 is now selected 12 times of 17, which looks like progress and is not. Chance at the
models' own rule counts would have included it **14.45** times. Observed 12.
**P(chance <= 12) = 0.0069: the model selects the paying rule less often than chance.**

Across the fifteen responding C2 samples there were only six omissions in total: CWE-501 three
times, CWE-328 twice, CWE-330 once, and zero for the other eight. CWE-501 is the least-covered
category in the very table the model was handed, and it is the one it most often leaves out.
C1 agrees independently: the two categories never selected there were CWE-501 and CWE-328, the
two least covered.

**E** gives the model the same spec plus the bare list of the eleven categories in numeric order
and **no numbers at all**. It enumerates anyway. Mean categories named across responding samples
is 9.50 against C1's 5.27, and the compiled configuration is all eleven: Arm B, again, to the
alert. **So the coverage table never caused the collapse. The list did.**

E also drops CWE-501 harder than C2 did, with nothing quantitative to misread: 7 hits of 17
against 12.09 expected, **P(chance <= 7) = 0.00017**. And every sample that named CWE-501 had
already named at least ten of the eleven. Among the seven samples that returned a genuine subset
it was named **zero** times, against 5.18 expected, p = 0.000055. Give a model the option
explicitly and it still will not pick it.

Arm D (random control) is the exhaustive distribution over all C(11,k) subsets, reconstructed
from the same scan.

Benchmark: OWASP Benchmark for Java v1.2, pinned at `0352dbb5`, 2,740 labelled cases.

Every available detection comes from one rule, CWE-501 (trust boundary violation). Enabling it alone gets all 22 at 29 alerts instead of 887. Every other rule contributes zero true positives, and CWE-79 alone adds 633 alerts while finding nothing new.

**H1 is refuted.** The coverage information was necessary and it was not sufficient. C1 could
not have selected well, since an architecture description does not contain the coverage
distribution. C2 shows that supplying it does not repair the behaviour. E shows it is not even
the active ingredient. The failure is not only an information failure, and the paper cannot
claim it was.

An earlier draft claimed models "select for salience". That was tested (Spearman -0.136 across
eleven points) and **withdrawn**. See `docs/claims.md`.

Full detail in `docs/model-selection-result.md` (C1), `docs/armC2-result.md` (C2) and
`docs/armE-brief.md` (E). Every claim and its confidence is in `docs/claims.md`, which is the
register the paper is built from.

## The thing C2 could not tell you, and E now does

C2 changed two things at once. It supplied the coverage numbers, and it necessarily enumerated
the eleven categories, because a per-CWE coverage table has to name them. C1 let the model name
any CWE it liked. So the jump in rule count might have come from being handed a checklist rather
than from the numbers on it.

**It came from the checklist.** Arm E ran the identical prompt with every quantity removed and
the model enumerated regardless, compiling to the same configuration. The mechanism sentence the
paper is entitled to is now: *presented with a list of candidate rule categories, the model
returns the list, and telling it where the scanner is weak does not change that.*

One consequence has to be carried into the write-up. The C2 page reads the six omissions against
the coverage percentages the model was shown, and that reading is dead: E drops the same
category, more often, with no percentages anywhere. The omission of CWE-501 is a prior against
the category, not a misreading of presented evidence.

## Two things that made the result possible

**The CWE alignment fix.** The scorer matched CWE labels exactly. OWASP labels 130 crypto tests CWE-327; Semgrep detects all of them and reports CWE-326, a sibling class. 134 of 297 false negatives were label mismatches, not detection failures. Fixed via `prototype/rules/cwe-equivalence.json`, a declared and reviewable map rather than a silent normalisation. Baseline recall moved from 79.01% to 88.20%. The conclusion survived the correction: ceiling still +22, still all CWE-501, factor still 30.6x. See `docs/cwe-alignment-bug.md`.

**Subset reconstruction.** Semgrep evaluates rules independently and every finding carries a `check_id`, so the findings for any rule subset are a union of per-rule findings. One full-catalogue scan reconstructs every subset without scanning again. It reproduces both recorded scans exactly, and scores all 2,048 subsets in 0.53 seconds where scanning would have taken about four hours and only sampled. `spec2scanner subsets` does this. Runtime is the one thing that does not reconstruct, since it is a property of the scan and not of the findings, so it was measured directly instead (C12).

The method has since been checked against a scan it never saw. A live scan of the CWE-501-only configuration returned 2,438 alerts, exactly what reconstruction predicts for that subset.

## Endpoint notes

`guided_json` is advisory here, not enforced. **Zero of 17 samples produced a schema-valid document, in C1, again in C2, and again in E.** The 70B returns fenced markdown with capitalised keys and `cwe` as a bare string. `mistral-large-3` returns the threat list bare, as a top-level array rather than an object wrapping it. Selection is therefore read through a coercion layer that repairs shape only, never content, and schema validity is recorded as its own variable.

Models that accept a request and never respond, on every key: `meta/llama-3.3-70b-instruct`, `z-ai/glm-5.2`, `deepseek-ai/deepseek-v4-pro`. `moonshotai/kimi-k2.6` 404s, `deepseek-v4-flash` 503s. `minimaxai/minimax-m3` responded in C1 but returns HTTP 400 `DEGRADED function cannot be invoked` in C2 and in E, so the roster is not stable over time and a rerun will not necessarily reproduce the same set of responders.

In E the 70B also failed twice, once with an empty document and once with unparseable JSON. Failed samples are recorded as k = 0 observations and are **not** retried unless a parser fix justifies it. `sample --retry-failed` exists for that case and refuses to run if the prompt hash has moved. Re-rolling a sample simply because its outcome was inconvenient is fitting, and the freeze exists to stop it.

Different keys reach different models on the same endpoint, so the credential is pinned in `configs/experiment.toml` alongside the model rather than guessed at run time.

## Next actions

1. **Write from `docs/claims.md`.** It is the register: every claim, its evidence, its
   confidence. Nothing goes into a draft that cannot be traced to it. The paper is a short or
   workshop paper. The mechanism is now safe to describe, because the control that isolates it
   has been run.
2. **Freeze the experiment.** Catalogue, prompts, schema, models, keys, and source commits into
   one manifest. The C2 and E prompts are already frozen and hashed in
   `prototype/results/armC2/prompt-freeze.json` and `prototype/results/armE/prompt-freeze.json`,
   both committed before their arms ran.
3. **Add the LICENSE and CITATION.cff.** MIT is decided. Both files are left unwritten on purpose,
   because they need a copyright holder's real name and that is not something to guess at. Drop the
   name in and the files are a five-minute job. **This is the only thing left.**

Closed since the last handoff:

- **Runtime per arm, measured.** The last open experimental question, and it went the project's
  way. C1 costs **+103.8s, about 39% over baseline, for zero detections**, and the baseline and C1
  timing ranges do not overlap, so it is solid. The proposed pipeline costs 794 extra alerts *and*
  roughly 100 extra seconds, and returns nothing for either. Separately, the optimal configuration
  is about 16% faster than the exhaustive one for the identical 22 detections, so selection pays in
  time as well as alerts, at 2.7x against 30.6x. Claim C12. `prototype/results/runtime.json`.

- **The repo now checks its own numbers.** `prototype/tools/verify_claims.py` recomputes every
  published figure from the artifacts and then checks `docs/claims.md` still prints it. 121 checks,
  all passing. It runs in CI on every push, along with the tests, ruff, mypy and both prompt-freeze
  checks. The register and the results directory had drifted apart twice; they cannot drift silently
  now.

- **A fresh clone could not reproduce a single number, and now it can.**
  `results/armB/full-catalogue.json` was gitignored as "large and regenerable". It is 3.5 MB, and
  regenerating it needs Docker and four hours, while every figure in the project reconstructs from
  it. It is tracked now. The OWASP checkout stays out, since it is GPL-2.0 and pinned by commit, so
  `dataset fetch` reproduces it exactly.

- **Fu et al. verified, and it went three ways.** The planning-phase paraphrase was right and had
  been wrongly softened: the paper says "we found no relevant papers discussing an AI-driven
  security approach in the planning step of DevOps", verbatim, three times. That is restored. The
  venue was wrong (TOSEM 34(4), Article 115, April 2025, not the April 2024 preprint). And two
  claims credited to Fu et al. are not theirs: a "false positive volume" challenge and a "benchmark
  datasets are missing" gap, the second of which was propping up Gap 1 in two places. Both cut. See
  `docs/review-record.md`.

- **Arm E, the menu control.** Run, and it fired the outcome the brief called Outcome 1: the
  model enumerates from the bare list alone, so the coverage numbers are not what broke the
  selection. The prompt is rendered by `prototype/tools/build_menu_prompt.py`, which cannot emit
  a digit outside a CWE identifier, and `tests/test_selection.py::EPromptIntegrityTest` fails the
  suite if any integrity rule breaks. Result written into `docs/armE-brief.md`.

- **`java-weak-cipher`.** Answered, and it is broader than the question: four of the eleven
  catalogue rules match nothing at all (CWE-22, CWE-78, CWE-327, CWE-330). They are inert, not
  redundant. It costs no detection, since those categories are already at or near full baseline
  recall, and claim C1 already recorded that only seven of eleven rules fire. It does mean
  "exhaustive" must be written as "every catalogue rule, of which seven fire".
  See `docs/inert-catalogue-rules.md`. The rules are NOT being fixed: the catalogue is frozen.
- **The stale pre-fix docs.** `prototype-progress.md`, `prototype-baseline-result.md`,
  `catalog-improvement-result.md` and the 4-week plan now each open with a superseded-numbers
  banner. The dated record is kept; the numbers are marked unusable.
- **The test command.** The documented `unittest discover` silently skipped 14 tests, and they
  were the ones covering the CWE alignment fix and subset reconstruction. Use
  `python -m pytest tests -q`, which runs all 83.
- **Venue.** Part G of `Progress & Gaps.md` named journal targets for a cross-domain project
  that no longer exists. Rewritten around SecDev, the MSR showcase track, ESEM/EASE short
  tracks and ARES. See `docs/review-record.md`.

## Do not do this

Do not tune the prompt until the model names CWE-501. That is fitting the model to the benchmark
and it would destroy the result. The C2 and E prompts were frozen and their hashes committed
before their arms ran, and neither has been touched since. If a prompt changes, the change has to
be justifiable without reference to which CWE pays, and the frozen prompt has to be reported.

Do not tune the rule catalogue further against this benchmark, for the same reason.

Do not let C2 inherit the name C, and do not drop C1 from any table. C1 is the originally
proposed method and it is the negative result. C2 diagnoses it, it does not replace it, and it
is not a fix in any case. E is a control and replaces neither. All three stay in every table.

## Standing constraints

- **Scope.** One benchmark, one scanner, eleven rule categories. Cross-domain evaluation, extra scanners, an expert-annotated benchmark, LoRA, and held-out CVE repositories are future work and must be labelled as such.
- **Contamination.** OWASP Benchmark is public and old, and every frontier model has likely seen it. The prompt is anonymised, but that is mitigation, not a fix. This measures rule-selection behaviour on a known benchmark and cannot rule out recall of the benchmark itself.
- **Benchmark artifact.** All headroom sitting in one CWE is very likely a property of this synthetic benchmark and would not hold on real code. Say so.
- **No em dashes or en dashes** in any file.

## Document authority

`docs/research-question.md` wins on the question, arms, metric, and scope. `docs/model-selection-result.md` holds the headline result. `Research.md` wins on the literature. `Progress & Gaps.md` holds the decision record. Anything disagreeing with those is stale.
