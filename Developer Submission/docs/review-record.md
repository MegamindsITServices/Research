# Review Record

An editorial read of the whole repo, done after both LLM arms were measured, with what was accepted and what was done about it. Kept so the decisions have a trail rather than living in someone's memory.

## The verdict

The shape is publishable. The project found a negative result, anticipated the obvious rebuttal that the model was never told where the scanner was weak, ran the harder experiment to test that rebuttal, and the result got more interesting rather than more convenient.

The claims register was singled out as the strongest artifact, specifically because a withdrawn claim (W1, "models select for salience") sits next to the supported ones with the correlation that killed it. Keep that. It is the reason the rest of the register is trusted.

Not disputed and not to be touched: the CWE alignment pitfall (C5), subset reconstruction (C6), and the threats-to-validity section.

## Findings and what was done

### 1. Arm E is not run, and the mechanism claim depends on it. ACCEPTED. CLOSED, and it ran.

The single biggest gap between "measured" and "ready to write". C9 stood regardless, but *why* the model enumerated instead of selecting, the coverage numbers or the checklist, was confounded.

**Arm E has been run and the confound is closed.** The prompt carries the architecture description plus the bare list of the eleven categories in numeric CWE order and no quantity of any kind, machine-checked so: `tests/test_selection.py::EPromptIntegrityTest` fails the suite if a digit appears anywhere outside a CWE identifier. It was frozen and its hash committed before the first sample.

The model enumerates anyway. Mean categories named goes from 5.27 of eleven in C1 to 9.50 in E across responding samples, and E compiles to all eleven, which is Arm B to the alert. **So the list caused the collapse into enumeration, not the numbers on it.** E also drops CWE-501 harder than C2 did with nothing quantitative to misread: 7 hits of 17 against 12.09 expected, P(chance <= 7) = 0.00017.

That closure cost this review one of its own arguments, which is recorded rather than quietly dropped: `armC2-result.md` had read the six omissions against the coverage percentages the model was shown, and that reading is dead, because E drops the same category more often with no percentages anywhere. See C10 and C11 in `docs/claims.md` and the outcome section of `docs/armE-brief.md`.

**Status: closed. This entry said "open, the next thing to run" for longer than it was true, which is the exact defect the closing line of this page complains about. Fixed.**

### 2. model-selection-result.md was stale and contradicted armC2-result.md. ACCEPTED. Fixed.

It still called the arm "Arm C", still said the scanner-aware arm "was not run and is named as the next experiment", and `status.md` pointed at it as "the headline result". The canonical doc set disagreed with itself about what stage the project was at.

Retitled to *Arm C1: Threat-Model-Only Selection*, scoped explicitly to C1, and its closing section now records that the arm was run and refuted the hypothesis the page proposes. Its codemap entry was also stale: it still asserted the withdrawn salience claim as its Gotcha, which is now a do-not-restore warning instead.

### 3. Part G named journal venues for a project that no longer exists. ACCEPTED. Fixed.

Part G named JISA, PeerJ and Journal of Cybersecurity, and its paper angles cited cross-domain benchmark construction, inter-rater agreement, and fine-tuning. All three are explicitly out of scope in the canonical RQ. It was not aiming high, it was describing a different paper.

Rewritten around what exists: IEEE SecDev, the MSR data and tool showcase track, ESEM or EASE short tracks, ARES. Part F of the same document already named exactly those, so the two halves now agree. A journal becomes the right target only if the scope actually grows to a second scanner and a second codebase.

### 4. Loose ends. Two closed, two open.

**`java-weak-cipher` fires zero alerts. CLOSED, and it is broader than the question.** Four of the eleven catalogue rules match nothing at all: CWE-22, CWE-78, CWE-327, CWE-330. They are inert, not redundant, since a redundant rule still fires. It costs no detection, because baseline recall is already 100% on CWE-327 and CWE-330 and above 90% on CWE-22 and CWE-78, so a working rule there could not have added a true positive. Claim C1 already said seven of eleven fire, measured; this only explains why. It does mean "exhaustive" must be stated as "every catalogue rule, of which seven fire". Written up in `docs/inert-catalogue-rules.md`. The rules are **not** being fixed: the catalogue is frozen and repairing them now, knowing which categories pay, is tuning against the test set.

**The documented test command silently under-ran the suite. CLOSED, and this one was load-bearing.** At the time of that review pytest reported 63 passing and the documented `python -m unittest discover -s tests` reported 49. The 14 it drops are bare pytest-style functions in `test_cwe_alignment.py`, `test_response_coercion.py` and `test_subsets.py`, and `unittest discover` skips them without saying so. Those are precisely the tests guarding C5 and C6, the two contributions the review called strongest. The documented command is now `python -m pytest tests -q`.

Arm E and the CLI tests have since added twenty, so the current counts are **83 under pytest and 69 under `unittest discover`**. The 14-test gap is unchanged, and so is the reason for it. Any figure in this repo quoting 49, 56, 63 or 70 is stale.

**Fu et al. unverified. CLOSED, and it found three errors, one of them in our favour.** Read directly from the PDF.

The paraphrase everyone was worried about was correct. The paper states, in these words, that "we found no relevant papers discussing an AI-driven security approach in the planning step of DevOps", and says the same thing twice more, once specifically about threat modeling. An earlier pass had lost its nerve and softened this to "sparse relative to other phases", which was *weaker* than the source supports. Reverted. The planning-phase zero is quotable.

What actually constrains the citation is what it always was, and it has nothing to do with the wording: the search window closes at 2023. It licenses "no AI planning-phase work up to 2023". It cannot speak to the LLM threat-modeling work from late 2024 onward, and that work is real, so the novelty framing has to be built on both.

Two errors against us. The venue was wrong: cited as TOSEM April 2024, which is the arXiv preprint date. It ran in **TOSEM 34(4), Article 115, April 2025, DOI 10.1145/3712190**. And two claims attributed to Fu et al. are not theirs at all. "False positive volume" and "insufficient evaluation benchmarks" were both listed as among their fifteen challenges; neither is on the list. Worse, Gap 1 was propped up twice by "Fu et al.'s missing benchmark datasets gap holds", and they never make that claim. The paper catalogues 65 benchmarks and says nothing about them being absent. Both citations are cut. Gap 1 still stands, on the two datasets that were always its real evidence.

**Runtime per arm unmeasured. CLOSED, and it strengthens the negative result.** Measured directly, since it is the one quantity subset reconstruction cannot give. Four configurations cover all six arms, three repeats each, 65 minutes of scanning. `prototype/results/runtime.json`.

C1 costs **+103.8 seconds, about 39%** over baseline, and adds zero detections. The baseline and C1 timing ranges do not overlap at all, so this one is solid: the proposed pipeline costs 794 extra alerts *and* roughly 100 extra seconds per scan, and returns nothing for either. C3 now has a cost dimension it could not previously speak to.

The optimal configuration is about **16% faster** than the exhaustive one while recovering the identical 22 detections, and those ranges are separated too. So selection pays in wall clock as well as in alerts, though the scale is honest: 2.7x on runtime against 30.6x on alerts, so the alert cost remains the dominant term by an order of magnitude and the paper should lead with it.

One thing deliberately not claimed. C1's median is marginally above the eleven-rule configuration's, which would be strange given C1 runs fewer rules, and the ranges overlap heavily. It is noise. `verify_claims.py` asserts the overlap, so if a future run ever separated them somebody would have to look at it rather than inherit the "indistinguishable" wording by accident.

### 5. Pre-fix numbers in four docs. ACCEPTED. Fixed.

`prototype-progress.md`, `prototype-baseline-result.md`, `catalog-improvement-result.md` and `prototype-4-week-plan.md` all carried pre-alignment-fix figures. Each now opens with a superseded-numbers banner pointing at `docs/cwe-alignment-bug.md` and `docs/claims.md`. The dated record is kept as history; the numbers are marked unusable.

### 6. Test coverage is uneven, and deliberately so. ACCEPTED. Stated rather than fixed.

Coverage is 73% overall across 86 tests. It is not uniform, and the shape of it is the point:

| Module | Coverage | Does a claim rest on it? |
|---|---:|---|
| `scoring.py` | 94% | Yes. Every metric in the paper. |
| `subsets.py` | 92% | Yes. Reconstruction, C6, and every arm row. |
| `models.py` | 91% | Yes. Parses what the models return. |
| `config.py` | 89% | Yes. Arm and roster resolution. |
| `compiler.py` | 96% | Indirectly. |
| `runner.py` | 88% | No. Docker argument order. |
| `catalog.py` | 85% | Yes. Rule selection. |
| `renderers.py` | 80% | No. |
| `selection.py` | 76% | Yes. The Poisson-binomial statistic. |
| `nvidia.py` | 61% | Partly. The coercion layer is covered; the HTTP path is not. |
| `dataset.py` | 51% | No. Git clone and CSV validation. |
| `cli.py` | 35% | No. Argument wiring. |

Everything a published number depends on sits at 85% or above. Everything below 80% is I/O: the HTTP path in `nvidia.py`, the git clone in `dataset.py`, and the dispatch body of `cli.py`. Those need a live endpoint, a network, or a Docker daemon, so they cannot be unit-tested without mocking the very thing under test, and mocking an endpoint whose defining property is that it behaves unpredictably would test the mock.

The parts of those files that *can* fail silently are covered. `nvidia.py`'s response coercion is tested hard, including the bare-top-level-array case, because that is where a parsing bug silently converts a real selection into an empty one and corrupts a result. `cli.py` gained `tests/test_cli.py` for the argument wiring, which pins two things that matter: `--arm` must stay required, and `--retry-failed` must stay off by default.

This is the right priority order for a research prototype and it is now a stated position rather than an accident. What would change it: if `cli.py` grew logic rather than dispatch, or if a claim ever came to depend on `dataset.py`.

The end-to-end path is covered by something better than a unit test anyway. `tools/verify_claims.py` recomputes every published figure from the artifacts, and CI's `reproduce` job runs it against a freshly fetched benchmark. A break anywhere in scoring, selection or reconstruction fails that, whatever the line coverage says.

## Standing rule this reinforces

The document set is the paper's evidence chain. A stale page is not cosmetic debt, it is a defect: it makes a reader who checks one claim distrust the rest. Every page must state what stage the project is at, or say plainly which page wins over it.
