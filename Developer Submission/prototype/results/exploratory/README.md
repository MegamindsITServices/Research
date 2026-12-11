# Exploratory runs

**Nothing in this folder is used by any paper result.** No figure, no table, no
number in `docs/claims.md` reads from these files, and `tools/verify_claims.py`
never opens them. They sit here so the record of how the experiment was built
survives, not because anything depends on them.

They were moved out of `results/` because mixing them with the authoritative
artifacts invited exactly one mistake: a reader picking up a superseded number
and thinking it was published. The authoritative set is the four arm folders and
`runtime.json`, one level up.

| File | What it was |
|---|---|
| `70b-run.log`, `70b-samples.json` | The first sampling run, one model only, before the roster existed. |
| `frontier.json`, `frontier.log` | A probe of which large models the endpoint would actually answer with. |
| `model-comparison.json`, `model-comparison.log` | An early side-by-side of model outputs, before the arms were defined. |
| `roster-probe.log` | Endpoint availability check across the candidate roster. |
| `model-survey.json` | Empty. It is `{}`, a stub that was never filled in. |
| `selection-summary.json` | A superseded C1 summary. Its `pick_freq` lists nine categories, not eleven, and omits CWE-501 entirely. **Do not read a number from it.** The current C1 result is `results/armC1/selection.json`. |

The last row is the reason this folder is labelled rather than deleted. That
file looks authoritative and is not.

## Why they are kept at all

They record the endpoint's behaviour at the time, which is the one thing a rerun
cannot recover: several models accept a request and never answer, and the roster
is not stable over time. If someone later asks why a given model is or is not in
the roster, the answer is in these logs.
