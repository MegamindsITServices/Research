# Results

The artifacts every figure and table is computed from. These are copies. The full set, including per-sample records and the raw scan, lives in `../prototype/results/`, and those are the authority.

| File | What it holds |
|---|---|
| `all-2048-subsets.json` | Every one of the 2,048 catalogue subsets, scored by reconstruction from a single scan. The optimal configuration and the random control come from here. |
| `armC1-selection.json` | Arm C1, threat model only. What each of the 17 samples selected, per model and seed, and what the resulting configuration scores. |
| `armC2-selection.json` | Arm C2, scanner aware. Same shape. |
| `armE-selection.json` | Arm E, the menu control. Same shape. |
| `runtime.json` | Scan times. Four configurations, three repeats each. The only measured quantity in the study; everything else reconstructs. |

To check any figure against these, run `python tools/verify_claims.py` in the prototype folder. It recomputes every published number and fails if the register no longer matches. 121 checks.
