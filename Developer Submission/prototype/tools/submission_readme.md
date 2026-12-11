# DevSecOps rule selection: developer submission

This is the code and the results behind the study. A reviewer needs Python 3.11
or 3.12 and Docker, nothing else.

Two different kinds of number live here and they reproduce differently. Every
scan-derived figure, which is every detection count, alert count and subset
score, recomputes from the raw full-catalogue scan that ships in this folder:
run the verifier and it rebuilds them. The model-selection figures are replayed
from frozen captures instead. The sampling itself cannot be rerun to the same
result, because the raw responses were not retained and the hosted endpoint's
roster is not stable, so those numbers are reproducible as recorded observations
rather than as a repeatable experiment. That boundary is stated plainly here
rather than left for a reviewer to discover.

## What the study asks

Can an LLM threat model pick the scanner rules that pay? I run Semgrep against
the OWASP Benchmark for Java, hand a model a STRIDE threat model of the target,
compile whatever it selects into a scanner configuration, and score it.

The answer is no, and the miss is systematic. Across seventeen samples and seven
models, from 8B up to 675B, the one rule category that carries every available
detection gets picked less often than random chance would pick it. Telling the
model where the scanner already has coverage does not fix it. Handing it a bare
checklist of the categories does not fix it either.

The result the paper leads with is not that negative finding. It is two things
that came out of building the harness:

- Exact CWE matching miscounts detections. Scoring scanner output against
  benchmark labels character-for-character counted 130 real detections as misses,
  43.8% of all recorded misses, because a scanner and a benchmark routinely label
  the same weakness with neighbouring CWE classes. The fix is an explicit,
  reviewable equivalence map, not a silent normalisation.
- Subset reconstruction. Semgrep scores rules independently and every finding
  carries its rule id, so one full-catalogue scan reconstructs every rule subset
  by set union. That turns a four-hour scanning job into half a second, exact,
  and it is what makes the random control possible at all.

## Layout

```
README.md            this file
requirements.txt     exact pinned versions the numbers were produced under
figures/             the four figures, PNG at 300 dpi and PDF vector
results/             the artifacts every figure is computed from
docs/claims.md       the register: every published figure, one file
prototype/           the code, tests, prompts, catalogue and full result set
```

## Running it

```
cd prototype
python -m pip install -r ../requirements.txt
python -m pip install -e .
python -m pytest tests -q
python tools/verify_claims.py
```

The editable install matters: without it `python -m spec2scanner` cannot find
the package, since the source lives under `src/`. `pytest` finds it through the
project config, but the dataset-fetch command below does not.

`pytest` runs 86 tests. `verify_claims.py` recomputes every recorded numeric
result from the artifacts and checks the register still prints it: 121 checks.
It does not inspect the rendered figure files or the enumeration timing. If a
number ever moves, that check fails on purpose, and the thing to do is find out
whether the code changed or the data did, not to edit the expected value.

The full recompute needs the OWASP ground truth, which does not ship here. The
full-catalogue scan every number reconstructs from is included, at
`prototype/results/armB/full-catalogue.json`. The ground truth is GPL-2.0 and
pinned by commit, so it is fetched rather than vendored:

```
python -m spec2scanner dataset fetch
```

Without those, `python tools/verify_claims.py --docs-only` still checks the
register against the recorded numbers.

## Regenerating the figures

```
cd prototype
python tools/make_figures.py --out figures/
```

Every figure is computed from the artifacts in `results/`. No number in any
figure is typed in by hand, so a figure cannot drift from the data without the
verification failing first.

## A few things worth knowing before reading the code

- The catalogue and both non-default prompts are frozen. Their hashes were
  committed before the arms that use them ran, and a test fails if either prompt's
  integrity constraints break. They were developed against the same benchmark they
  are evaluated on, so tuning them further would be fitting to the test set.
- The scanner responses were not schema-valid. `guided_json` is advisory on the
  endpoint used, so zero of fifty-one samples conformed. Responses are coerced for
  shape only, never content, and schema validity is recorded separately as its own
  observation about the endpoint.
- Four of the eleven catalogue rules fire on nothing in this benchmark. They are
  still enumerated, as zero-yield rows, which is why the subset count is 2,048 and
  not 128.
