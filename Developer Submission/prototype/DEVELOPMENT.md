# Prototype Development Notes

Implementation notes for the compiler and the experiment harness. `docs/research-question.md` is canonical on the question and the arms; `docs/claims.md` is canonical on what the numbers are. This page is about the code.

## Where this actually is

The experiment is finished. All three LLM arms (C1, C2, E) are sampled and scored, plus the baseline, the exhaustive arm, an exact random control and the optimal configuration. The result is negative and it survives its own strongest rebuttal.

The one-line version: selection is worth 30.6x, no model captures any of it, and handing the model a list of the candidate categories makes it hand the list straight back. Numbers in `docs/claims.md`, and `tools/verify_claims.py` recomputes every one of them from the artifacts on demand.

## Current Claim

The prototype supports this claim:

> A structured STRIDE threat model can be deterministically compiled into scanner-oriented artifacts without a human manually reading the model and configuring tools.

It does compile, deterministically and inspectably. What the measurement then showed is that the resulting configuration does not help: Arm C1 adds zero detections and 794 alerts, so the compilation step works and the thing it compiles is not worth compiling. Both halves are the result.

## Architecture

- `examples/threat_model.sample.json` is the hand-written input contract that later LLM outputs must satisfy.
- `src/spec2scanner/models.py` parses and validates the threat model into typed dataclasses.
- `src/spec2scanner/renderers.py` converts supported threat hints and CWEs into scanner artifacts.
- `src/spec2scanner/compiler.py` coordinates parsing, rendering, output writing, warnings, and manifest generation.
- `src/spec2scanner/cli.py` exposes the compiler as a command-line tool.
- `src/spec2scanner/subsets.py` reconstructs any rule subset from one full-catalogue scan.
- `src/spec2scanner/selection.py` scores an arm: what the models picked, and what that configuration buys.
- `tests/test_compiler.py` protects the parser and end-to-end sample compilation.

`jsonschema` is the only runtime dependency. Everything else is standard library, so the prototype stays easy to run on a student machine and in CI. `requirements-lock.txt` pins the exact versions the published numbers were produced under; install that rather than the permissive range in `pyproject.toml` when the point is to reproduce a result.

## Experiment Foundation

- `configs/experiment.toml` fixes the OWASP source commit, NVIDIA model, scanner image, baseline rule source, the three arms and the sampling roster.
- `schemas/threat-model.schema.json` is the live generation contract. It does not allow scanner hints.
- `prompts/` holds the anonymised application description, the system instruction, and the two generated arm prompts.
- `src/spec2scanner/config.py` loads the experiment contract without external packages.
- `src/spec2scanner/dataset.py` clones the configured source and checks the expected-results file.
- `src/spec2scanner/nvidia.py` sends the structured request and writes a plain threat-model JSON file with a provenance sidecar.
- `schemas/compiler-input.schema.json` validates hand-authored compiler files before typed parsing.
- `rules/cwe-equivalence.json` is the declared map aligning scanner CWE classes onto benchmark labels. Never restore exact label matching: it counted 134 real detections as misses.

`runs/` and the OWASP checkout in `data/raw/` are ignored. The checkout is GPL-2.0 and pinned by commit, so `dataset fetch` reproduces it exactly rather than vendoring it. API keys are read only from `NVIDIA_API_KEY`.

`results/armB/full-catalogue.json` **is** tracked, and it is the one file that must be. Every published figure, all six arms and all 2,048 subsets, is reconstructed from it. It used to be ignored as "regenerable", which was only true if you had Docker and four hours.

## Checking the Work

    python -m pytest tests -q          # 86 tests. Not `unittest discover`, which silently skips 17.
    python -m ruff check src tools tests
    python -m mypy
    python tools/build_coverage_prompt.py --check    # the C2 prompt is still the frozen one
    python tools/build_menu_prompt.py --check        # so is E's
    python tools/verify_claims.py                    # recompute every published number

`tools/verify_claims.py` is the important one. It recomputes each arm's configuration from its own samples, rescores it by reconstruction, compares the result against the published record, and then checks `docs/claims.md` still prints those figures. If the code moves the recompute fails; if the prose drifts the document check fails. All of it runs in CI on every push.

## Artifact Contract

The compiler writes four files:

- `semgrep.yml`: threat-informed Semgrep rules.
- `zap_context.json`: escaped ZAP scan scope and CWE-derived policy hints where supported.
- `abuse_cases.md`: readable abuse cases for later conversion into executable tests.
- `manifest.json`: provenance, generated files, warnings, and unsupported threats.

The manifest matters for the paper. It gives the experiment a traceable link from each threat model to the scanner artifacts used in evaluation.

## Next Engineering Steps

The experiment is done, so what is left is packaging rather than measurement.

1. **LICENSE and CITATION.cff.** MIT is decided. Both need a copyright holder's name before they can be written. This is the only thing left.

Runtime per arm is now measured (`tools/measure_runtime.py`, `results/runtime.json`). It was the one quantity subset reconstruction cannot give, since runtime is a property of the scan and not of the findings. C1 costs about 39% more scan time than baseline for zero detections; the optimal configuration is about 16% faster than the exhaustive one for the same 22 detections. See claim C12.
3. Replace `zap_context.json` hints with an executable ZAP Automation Framework plan. Out of scope for the current paper.
4. CodeQL, Trivy, gitleaks, more models, more datasets. All explicitly future work and all must be labelled as such.

Everything above the line is done: the live generation path, the Docker scans, the freeze manifests for both non-default prompts, and the full metric set. Do not re-open them.

## The Selection Arms

Selection is carried entirely by the user message. `configs/experiment.toml` maps an arm name to a prompt file, so `--arm c1`, `--arm e` and `--arm c2` send the same system prompt, the same schema and the same catalogue, and differ only in what the model is told about the application. The prompt-freeze files hash all four of those inputs and they match across arms, so this is checkable rather than asserted.

The three form a ladder, and the rungs are what make the result interpretable:

- **C1** sends the architecture description alone. It names no categories, so the model may name any CWE it likes.
- **E** sends the same description plus the bare list of the eleven categories in numeric CWE order, with **no numbers of any kind**. It is the menu control.
- **C2** sends the same description plus the scanner's per-CWE baseline coverage, so it names the eleven categories *and* puts a number beside each.

Each prompt is a byte-exact append to the C1 text, so every diff is a pure suffix. E minus its list is C1. E plus coverage numbers is C2. That is the whole design, and it is what let the project attribute the collapse into enumeration to the list rather than to the numbers.

Both non-default prompts are generated, never hand-written. `tools/build_coverage_prompt.py` derives the C2 coverage table from the recorded scan. `tools/build_menu_prompt.py` renders E from the same `CATALOGUE` constant and deliberately never opens the scan or the ground truth, so it has no quantity available to leak. Both were frozen and their hashes committed before their arms ran, and `tests/test_selection.py` fails the suite if an integrity constraint breaks: all eleven categories, numeric CWE order, never ranked, no category named twice, no wording that names a selection strategy, and for E the decisive one, no digit anywhere outside the CWE identifiers themselves.

Tuning either prompt until a model names the category that happens to pay would fit the result to the benchmark and destroy it. CI runs `--check` on both on every push for exactly this reason.

The roster lives in the same file: which models, at which temperature, over which seeds, under which credential. The credential is pinned per model because different keys reach different models on this endpoint. Sampling records failures instead of raising on them, since a model that never responds is an observation about the endpoint rather than a reason to lose the samples that landed. Failed samples are counted as k = 0 and are **not** retried unless a parser fix justifies it; re-rolling a sample after seeing its outcome is the fitting the freeze exists to prevent.

`sample` runs an arm, `select` scores it. Scoring reconstructs the arm's configuration from one recorded full-catalogue scan rather than rescanning, and the reconstruction path is validated by reproducing the published C1 row exactly before it is pointed at anything new.

## Experiment Boundary

Do not hand-tune generated rules against the evaluation set. That would collapse the experiment into benchmark overfitting.

The right workflow is:

1. Freeze the threat-model schema.
2. Freeze the mapping table.
3. Generate scanner configs from threat models.
4. Run default and generated configs on the same targets.
5. Compare detection against ground truth.
6. Report failures and unsupported threat classes explicitly.

## Known Limitations

- The comparison is Semgrep-only, and the treatment arm is always the fixed baseline plus generated rules, never a generated-rules-only configuration.
- Four of the eleven catalogue rules are inert: they match nothing at all (CWE-22, CWE-78, CWE-327, CWE-330). So "exhaustive" means "every catalogue rule, of which seven fire". They stay unfixed, because the catalogue is frozen and repairing a rule now that we know which categories pay is tuning against the test set. See `docs/inert-catalogue-rules.md`.
- ZAP output maps CWE-79 and CWE-89 but is still a context description rather than an executable Automation Framework plan. Abuse cases are Markdown, not executable tests. Neither is used in the evaluation.
- `guided_json` is advisory on this endpoint, not enforced. Zero of seventeen samples were schema-valid, in all three arms. Responses are read through a coercion layer that repairs shape only and never content, and validity is recorded as its own variable.
- The endpoint roster is not stable over time. Several models accept a request and never answer, and `minimaxai/minimax-m3` responded in C1 and returned HTTP 400 DEGRADED in C2 and E. A rerun will not necessarily reach the same set of models.
- Two provenance classes, and they are not equally reproducible. Scan-derived numbers rebuild from `results/armB/full-catalogue.json`, which ships, so anyone can recompute them. Selection numbers are replayed from the frozen sample captures: the raw model responses were not retained and the endpoint roster is not stable, so those are reproducible as recorded observations, not as a repeatable experiment. Do not describe the whole artifact as reproducible from source without that split.
- The full-catalogue scan emitted 53 taint-analysis fixpoint timeouts, all warnings, every one from a single baseline SQL injection rule and none from a catalogue rule. They cannot change which catalogue categories fire, and every arm runs the same baseline, so they move the shared floor or nothing. `tools/verify_claims.py` asserts this and fails if a timeout ever names a treatment rule.
- Runtime is the only quantity that does not reconstruct from the scan, so it was measured directly (C12), three repeats each of four configurations. B, E and C2 share one configuration and so share a measurement. The magnitudes are soft at three repeats and the claims are stated at honest strength: C1 slower than baseline is a true non-overlap, optimal faster than all eleven is separated medians with a 2.8-second range overlap.

These bound the paper's claims and are stated in `docs/claims.md` rather than left for a reviewer to find.

`examples/threat_model.catalog-validation.json` selects every catalogue CWE by hand. It is a rule-development fixture and it is **not** an LLM treatment result. That distinction was the point of Arm B existing separately.
