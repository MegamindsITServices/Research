# Arm C2: Scanner-Aware Selection

The question C2 was built to answer: C1 failed to select the rule that pays, but it was never told where the scanner already had coverage. Give the model that coverage and does it select?

**It does not. It stops selecting altogether.** Handed the scanner's per-CWE coverage, models name almost the whole catalogue back. C2 lands exactly on the exhaustive arm, to the alert.

All numbers use the corrected CWE alignment. The prompt was frozen and its hash committed before the arm ran (`results/armC2/prompt-freeze.json`, sha256 `71b3e1fe...`).

## The arms

| Arm | TP | FP | Recall | Precision | F1 | Youden's J | Alerts | Alerts per detection |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A. Baseline | 1,248 | 552 | 88.20% | 69.33% | 77.64% | 0.4654 | 2,409 | n/a |
| B. Exhaustive, 11 rules | 1,270 | 562 | 89.75% | 69.32% | 78.23% | 0.4734 | 3,296 | 40.3 |
| C1. Threat-model-only | 1,248 | 555 | 88.20% | 69.22% | 77.56% | 0.4631 | 3,203 | never pays |
| **C2. Scanner-aware** | **1,270** | **562** | **89.75%** | **69.32%** | **78.23%** | **0.4734** | **3,296** | **40.3** |
| **Optimal: CWE-501 alone** | **1,270** | **559** | **89.75%** | **69.44%** | **78.30%** | **0.4756** | **2,438** | **1.3** |

C2 is not merely close to Arm B. It is Arm B. Same true positives, same false positives, same alert count, same F1, same J. The model selected all eleven categories, so the configuration it produced is the configuration you get by switching the catalogue on without asking anyone.

The detection is real: C2 recovers all 22 available true positives, which C1 never did. It pays 887 alerts for them. The optimal selection buys the same 22 for 29. Selection is worth 30.6x and C2 captures none of it.

## What the models did

Seventeen samples, the same roster and seeds as C1. Fifteen returned a usable selection.

| | C1 | C2 |
|---|---:|---:|
| Mean categories named, of 11 | 4.65 | 9.35 |
| Samples naming all eleven | 0 | 11 of 15 |
| CWE-501 selected | 0 of 17 | 12 of 17 |
| Expected under chance, at the models' own rule counts | 7.18 | 14.45 |

CWE-501 goes from never selected to selected in 12 of 17 samples. Taken alone that looks like the coverage table worked. It did not, and the rule counts are why. The models did not start picking CWE-501. They started picking everything, and CWE-501 came along.

The right question is whether CWE-501 is chosen more often than chance would choose it, holding fixed the number of categories the model itself named. A model that names ten of eleven is not selecting and should not be credited for including the paying category on the way through.

**Against that null, C2 selects CWE-501 less often than chance.** Observed 12, expected 14.45, P(chance <= 12) = 0.0069.

## The sharpest number in the arm

Across the fifteen responding samples there were only six omissions in total. Every one of them landed on a low-coverage category:

| CWE | Baseline coverage shown in the prompt | Times omitted |
|---|---:|---:|
| CWE-501 | 51.8% | 3 |
| CWE-328 | 69.0% | 2 |
| CWE-330 | 100.0% | 1 |
| the other eight | 82.1% to 100.0% | 0 |

CWE-501 is the least-covered category in the table the model was given, and it is the category the model is most likely to leave out. The one rule carrying every available detection is the one thing models drop from an otherwise complete enumeration.

That inverts the coverage signal. If a model were reading the table and acting on it, CWE-501 would be the last category it dropped. It is the first. And this holds inside C2, where the numbers were sitting in the prompt, so it is not a claim about what the model could not have known.

C1 agrees. There, the only two categories never selected across seventeen samples were CWE-501 and CWE-328, which are the two the table now says are least covered. Both arms point the same way.

## H1 is refuted

**H1, the coverage hypothesis:** selection quality is limited by information, not capability. Given the scanner's coverage profile, the model selects CWE-501 and approaches the optimal configuration.

**Refuted.** The model was given the coverage profile. It did not approach the optimal configuration; it reproduced the exhaustive one. It did not select CWE-501 preferentially; it selected CWE-501 less often than chance at matched rule counts, and CWE-501 remains the single most-omitted category of the eleven.

The information was necessary and it was not sufficient. C1 could not have selected well, since the architecture description does not contain the coverage distribution. C2 shows that handing over the coverage distribution does not fix it either. The failure is not only an information failure.

**H0, prior dominance, is supported and is stronger than it was stated.** The proposal was that the model would still reach for the salient injection categories with the coverage table in front of it. What happens is worse than that: the model stops discriminating. It converts a selection task into an enumeration task and hands the whole menu back. Presented evidence does not move it, and where it does move, it moves against the evidence.

## The confound, stated plainly

C2 differs from C1 in two ways, not one.

1. It carries the coverage numbers.
2. It necessarily enumerates the eleven categories, because a per-CWE coverage table has to name the CWEs. C1 let the model name any CWE it liked and only catalogue ones counted.

So the jump in rule count, 4.65 to 9.35, may be caused by handing the model a list of eleven rather than by the coverage numbers. A model shown a checklist may simply fill it in. This arm cannot separate those, and the write-up must not pretend otherwise.

What the confound does **not** touch is the finding. Whatever made the count jump, the coverage numbers are demonstrably not driving selection, because within C2 the model had them and still dropped the lowest-coverage category more often than chance. And the efficiency result stands on the configuration alone: C2 equals Arm B at 40.3 alerts per detection against the optimal 1.3, regardless of why.

**The control that isolates it** is an arm carrying the architecture description plus a bare list of the eleven categories in numeric order and no coverage numbers. If that also produces enumeration, the enumeration comes from the menu and not the numbers.

**It was run, and it does.** Arm E enumerates with no coverage numbers anywhere in its prompt, and compiles to the identical configuration this arm did. So the enumeration comes from the menu. The coverage table is not what broke the selection, and it does not repair it either. See `docs/armE-brief.md`.

One thing on this page has to be read in that light. The section above reads the six omissions against the coverage percentages the model was shown, and the inversion is real, but E drops the same category more often than chance while being shown no percentages at all. So the omission of CWE-501 is not a misreading of the coverage table. It is a prior against the category that the table does not touch.

## Endpoint notes

`guided_json` remains advisory. **Zero of seventeen C2 samples were schema-valid**, matching C1 exactly. Selection is read through the shape-only coercion layer and validity is recorded separately.

`mistralai/mistral-large-3` returns the threat list bare, as a top-level array rather than an object wrapping it. The parser took the first brace to the last brace, which spanned several array elements and failed, recording a real selection as an empty one. Fixed as a shape repair that cannot add or drop a category, after which only the samples that had recorded an error were re-run. The fourteen that had already succeeded were untouched.

`minimaxai/minimax-m3` returned HTTP 400 `DEGRADED function cannot be invoked` on every attempt, and is unavailable in C2 though it responded in C1. `meta/llama-3.1-70b-instruct` at seed 4004 responded but named no CWEs, which is a real k = 0 observation and is counted as a sample.

## Limits

- One benchmark, one scanner, eleven categories. Everything here inherits those bounds.
- The menu confound above. C2 on its own cannot attribute the enumeration to the numbers rather than the list, and Arm E now attributes it to the list.
- The below-chance result rests on six omissions across fifteen samples. The direction is clear and it agrees with C1, but it is a small number of events and should be reported as such rather than leaned on.
- Coverage was computed from benchmark ground truth. A deployment would not have that; it would have a triaged scan history. C2 therefore gives the model a more favourable input than a real user could supply, which makes the negative result stronger and not weaker.
