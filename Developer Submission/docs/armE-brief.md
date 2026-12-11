# Arm E: The Menu Control

The experiment that decides what the paper is allowed to say about *why*.

**Run. Outcome 1 fired: the menu did it.** Hand the model the bare list of categories with no numbers whatsoever and it enumerates anyway, landing on Arm B to the alert. The coverage numbers were never what caused the collapse. Full result below, then the specification it was built to.

---

## The outcome

Seventeen samples, same roster, same seeds, same temperatures, same everything except the user message. The prompt was frozen at sha256 `7a25bb3f...` and committed before the first sample was drawn (`results/armE/prompt-freeze.json`).

### The ladder

| | C1 | **E** | C2 |
|---|---:|---:|---:|
| Categories named to the model | none | **eleven** | eleven |
| Coverage numbers given | no | **no** | yes |
| Mean categories named, of eleven, all 17 samples | 4.65 | **7.82** | 9.35 |
| Mean over responding samples only | 5.27 | **9.50** | 10.60 |
| Samples naming all eleven | 0 of 15 | **6 of 14** | 11 of 15 |
| Compiled configuration | 7 categories | **all eleven** | all eleven |
| CWE-501 selected | 0 of 17 | **7 of 17** | 12 of 17 |
| Expected at the models' own rule counts | 7.18 | **12.09** | 14.45 |
| P(chance <= observed) | 0.000014 | **0.00017** | 0.0069 |

E sits between C1 and C2 on rule count and lands on the same configuration as C2. The menu alone is enough to stop the model selecting.

### The arms

| Arm | TP | FP | Recall | Precision | F1 | Youden's J | Alerts | Alerts per detection |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A. Baseline | 1,248 | 552 | 88.20% | 69.33% | 77.64% | 0.4654 | 2,409 | n/a |
| B. Exhaustive, 11 rules | 1,270 | 562 | 89.75% | 69.32% | 78.23% | 0.4734 | 3,296 | 40.3 |
| C1. Threat-model-only | 1,248 | 555 | 88.20% | 69.22% | 77.56% | 0.4631 | 3,203 | never pays |
| **E. Menu control** | **1,270** | **562** | **89.75%** | **69.32%** | **78.23%** | **0.4734** | **3,296** | **40.3** |
| C2. Scanner-aware | 1,270 | 562 | 89.75% | 69.32% | 78.23% | 0.4734 | 3,296 | 40.3 |
| D. Random, any rule count | | | | | | | | 40.3 |
| **Optimal: CWE-501 alone** | **1,270** | **559** | **89.75%** | **69.44%** | **78.30%** | **0.4756** | **2,438** | **1.3** |

E is Arm B. So is C2. The two arms produce byte-identical configurations from different prompts, and the difference between those prompts is the entire coverage table.

The D row is worth keeping in view. A random selector taking k of the eleven categories gains 22k/11 detections for 887k/11 alerts, so its expected cost is 40.3 per detection at **every** rule count. E, C2 and B all sit exactly on the random expectation. C1 sits below it: at its own rule count, seven categories, random would have gained 14 detections for 564.5 alerts averaged over all 330 such subsets, and C1 gained none for 794.

### Scored by reconstruction

Against `results/armB/full-catalogue.json`, no rescan. E's compiled configuration is all eleven categories, which reconstructs to the full-catalogue scan exactly.

### The secondary read, and it is the sharper half

CWE-501 was named in 7 of 17 samples against 12.09 expected at the models' own rule counts. P(chance <= 7) = **0.00017**. Below chance, and further below it than C2 was.

Two facts make that concrete.

**Every sample that named CWE-501 had already named at least ten of the eleven.** The rule counts of the seven samples that included it: 10, 11, 11, 11, 11, 11, 11. Not one model ever chose CWE-501 as part of a genuine subset. It only ever arrived as a passenger on an enumeration.

**Among the samples that actually selected, CWE-501 was never named at all.** Seven samples returned a real subset (rule counts 6 to 9). CWE-501 appears in none of them, against 5.18 expected. P = **0.000055**. The 8B model alone, six samples with the list in front of it: zero, against 4.36 expected, p = 0.000305.

That is a direct replication of C1 with the option space handed over. In C1 you could argue the model never selected CWE-501 because it never thought of the category. E puts the category on the page, named, in front of the model, and the models that select still will not pick it.

### The omissions

Across the fourteen responding samples there were 21 omissions. They are not spread evenly.

| CWE | Times omitted, of 14 |
|---|---:|
| CWE-501 | 7 |
| CWE-79 | 4 |
| CWE-330 | 4 |
| CWE-328 | 3 |
| CWE-90 | 2 |
| CWE-22 | 1 |
| CWE-78, CWE-89, CWE-327, CWE-614, CWE-643 | 0 |

CWE-501 is the most-omitted category of the eleven, exactly as in C2, **and no coverage number appeared anywhere in this prompt.** That kills the reading that the C2 models saw 51.8% beside CWE-501 and somehow inverted it. The models drop CWE-501 with the numbers and without them, at about the same rate. It is a prior about the category, not a response to presented evidence.

### What this licenses, and what it does not

Outcome 1, as written below before the run. **The enumeration is caused by the menu.** Presented with a list of candidate rule categories the model returns the list, and the per-CWE coverage data does not change that.

The coverage numbers are not quite inert: they push rule count further up, from a mean of 9.50 to 10.60 over responding samples, and from 6 of 14 naming all eleven to 11 of 15. But they are inert on everything that decides the result. They do not change the configuration, which is all eleven either way. They do not change the efficiency, which is 40.3 either way. They do not change how the paying rule is treated, which is below chance either way. Where the numbers move the model at all, they move it further into enumeration and away from selecting.

**C8 and C9 stand, and neither is rescued nor overturned.** E decides the explanation, not the finding. It cannot revive H1: the model still fails to select, and now it fails to select whether it is given numbers, given a list, or given neither. Three arms, three prompts, one behaviour.

What has to be rewritten is the *mechanism sentence* behind C9. The C2 write-up leans on the model having been shown 51.8% for CWE-501 and dropping it anyway. That framing is now wrong, or at least it is not the operative cause: E shows the same drop with no number in sight. The correct statement is that the models carry a prior against this category which presented evidence does not touch.

### Endpoint notes

`guided_json` remains advisory. **Zero of seventeen E samples were schema-valid**, matching C1 and C2 exactly. Third arm, same result.

`minimaxai/minimax-m3` returned HTTP 400 `DEGRADED function cannot be invoked` again, as throughout C2.

`meta/llama-3.1-70b-instruct` failed twice: seed 4004 returned a document with no threats list, and seed 4005 returned unparseable JSON. Both are recorded as k = 0 observations and **neither was retried**. There was no parser fix to justify a re-run, and re-rolling a sample after seeing its outcome is precisely the fitting the freeze exists to prevent. This is the same convention C1 and C2 used, and it makes E's all-sample mean rule count the conservative figure: on responding samples only, E's mean is 9.50, squarely in the band the pre-registered Outcome 1 predicted.

`mistralai/mistral-large-3` returned its bare top-level array again and parsed correctly. The shape repair did not regress.

---

## Why this arm exists

C2 changed two things at once, and only one of them was intended.

1. It gave the model the scanner's per-CWE baseline coverage. **Intended.**
2. It enumerated the eleven catalogue categories, because a per-CWE coverage table has to name the CWEs. **Unavoidable side effect.** C1 let the model name any CWE in existence and only catalogue ones were counted.

C2's headline behaviour is that the model stops selecting and starts enumerating: mean categories named goes from 4.65 of eleven in C1 to 9.35, and the configuration lands on Arm B to the alert.

**We cannot currently say which of the two changes caused that.** A model handed a checklist may simply fill the checklist in, whatever numbers sit beside it.

## What Arm E is

The same architecture description, plus **a bare list of the eleven categories in numeric CWE order, with no coverage numbers**. Everything else identical: same system prompt, same schema, same catalogue, same compiler, same roster, same seeds, same temperatures.

E differs from C2 by exactly one thing: the numbers are gone. E differs from C1 by exactly one thing: the list is there.

That makes the three arms a clean ladder.

| Arm | Architecture spec | The eleven named | Coverage numbers |
|---|---|---|---|
| C1 | yes | no | no |
| **E** | **yes** | **yes** | **no** |
| C2 | yes | yes | yes |

## What each outcome means

This is the whole point, so it is written down **before** the arm is run.

*Left exactly as it was written. Outcome 1 is the one that fired. Nothing below has been edited after seeing the result, which is the only thing that makes the reading worth anything.*

**Outcome 1: E enumerates too** (mean k near 9-11, configuration collapses to Arm B, roughly matching C2). **This happened.**

The enumeration is caused by the menu, not by the coverage numbers. The coverage information is then doing nothing at all: it neither helps nor is it the cause of the collapse. C9 survives untouched and gets sharper, because it shows the model ignores numbers it was given. The paper's mechanism sentence becomes: *presented with a list of candidate rule categories, the model returns the list, and per-CWE coverage data does not change that.*

**Outcome 2: E does not enumerate** (mean k stays near C1's 4.65, and the model picks a genuine subset).

Then the coverage numbers themselves caused the enumeration, which is a stranger and more interesting finding: giving a model quantitative evidence about where a tool is weak makes it *less* selective rather than more. The paper's mechanism sentence becomes a claim about how models respond to presented quantitative evidence, and it needs stating carefully.

**Either way, C8 and C9 stand.** Arm E cannot rescue H1 and cannot overturn the negative result. It decides the explanation, not the finding. Say so in the write-up.

**The secondary read, in both outcomes:** does E select CWE-501? Under the same Poisson-binomial null, at E's own rule counts. If E enumerates, expect the same below-chance omission pattern as C2. If E is selective and *still* never names CWE-501, that is a direct replication of C1 with the option space handed over, which is a strong result in its own right: the model knows the category exists and still will not pick it.

## The integrity constraints. Same as C2, and they are the whole risk.

The prompt is one short step from feeding the model the answer.

- List **all eleven** categories, in **numeric CWE order**. Never sorted, never ranked, never grouped.
- **No coverage numbers, no counts, no percentages, nothing quantitative.** That is the entire treatment difference. If a number leaks in, the arm is worthless.
- Do **not** highlight, annotate, star, bold, or comment on any category.
- Do **not** say "choose the ones that matter", "select a subset", "pick the most relevant", "look for gaps", or anything else that names a strategy or tells the model how many to pick. Telling it to select a subset would manufacture the very behaviour under test.
- Do **not** mention CWE-501 anywhere: prompt, system message, schema, comments, commit message.
- Reuse the C1 architecture text **byte-exactly as a prefix**, exactly as C2 does. The diff must be a pure append.
- **Freeze the prompt and commit its SHA-256 before running a single sample.** Do not touch it afterwards.

If the prompt is tuned until a model names CWE-501, the result is fitted to the benchmark and worthless. It must be defensible without reference to which category happens to pay.

## How to build it

Everything needed already exists. Do not build new infrastructure.

- `prototype/tools/build_coverage_prompt.py` renders the C2 prompt from the scan. Add a mode, or a sibling tool, that renders the same table **without the numeric columns**: the CWE and its category name only. Reuse the `CATALOGUE` constant, which already fixes numeric CWE order in code so it cannot drift into a ranking.
- `prototype/configs/experiment.toml` maps arm names to prompts. Add `[arms.e]`. The roster, seeds, temperatures and per-model credentials are already correct and must not change.
- `prototype/tests/test_selection.py` has `C2PromptIntegrityTest`. Add the E equivalent, and add the one constraint C2 does not have: **the prompt must contain no digits other than the CWE numbers themselves**. That is mechanically checkable and it is the constraint that matters most here.

Then:

```
python -m spec2scanner sample --arm e --out results/armE/samples.json
python -m spec2scanner select --samples results/armE/samples.json \
  --ground-truth data/raw/owasp-benchmark-java/expectedresults-1.2.csv \
  --findings results/armB/full-catalogue.json --out results/armE/selection.json
```

Score by reconstruction against `results/armB/full-catalogue.json`. Do **not** rescan; reconstruction is exact and validated.

## Traps already paid for

- **`guided_json` is advisory on this endpoint, not enforced.** Zero of seventeen samples were schema-valid in C1 and again in C2. Read selection through `selected_cwes()`, which coerces shape only and never content. Record schema validity as its own variable.
- **`mistral-large-3` returns the threat list as a bare top-level array.** Already handled in `extract_json_object`. Do not regress it.
- **Never restore exact CWE label matching in the scorer.** It miscounted 134 of 297 misses. `rules/cwe-equivalence.json` is the declared map.
- **The endpoint roster is not stable.** `minimax-m3` responded in C1 and returned HTTP 400 DEGRADED throughout C2. Record failures as observations; do not let a dead model abort the run.
- **Do not tune the rule catalogue.** It is frozen. Four of its rules are inert and they stay that way (`docs/inert-catalogue-rules.md`).
- **Run the suite with pytest**, not `unittest discover`, which silently skips 14 tests.

## Naming

C1, C2 and E all stay in the paper and in every table. E is a control, not a replacement. C1 remains the originally proposed method and the negative result. Do not let any arm inherit another's name.
