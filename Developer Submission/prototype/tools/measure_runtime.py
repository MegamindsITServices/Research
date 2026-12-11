"""Measure wall-clock scan time per arm.

The one quantity subset reconstruction cannot give. Detection metrics reconstruct from
a single scan because Semgrep evaluates rules independently and findings carry a
check_id, so any subset is a union of per-rule findings. Runtime is not a property of
the findings, it is a property of the scan, so it has to be measured by actually running
each configuration.

Four distinct configurations cover all six arms, because three of them compile to the
same rule set:

    baseline    no catalogue rules              Arm A
    c1           7 categories                   Arm C1
    all11       11 categories                   Arms B, E and C2, which are identical
    optimal      CWE-501 alone                  the optimal selection

Each is run `scanner.repeats` times and the median is reported, because a single timing
on a laptop is noise. Every run writes its own JSON report, which is thrown away: only
the elapsed time is wanted here, and the detection numbers already come from the
recorded full-catalogue scan.

Needs Docker running and the pinned Semgrep image.

    python tools/measure_runtime.py --out results/runtime.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.catalog import render_catalog_semgrep, select_catalog_rules  # noqa: E402
from spec2scanner.config import load_experiment_config  # noqa: E402
from spec2scanner.models import Application, Threat, ThreatModel  # noqa: E402
from spec2scanner.runner import run_semgrep  # noqa: E402
from spec2scanner.selection import arm_selection, load_catalogue_cwes  # noqa: E402

PRIMARY_MODEL = "meta/llama-3.1-70b-instruct"


def rules_for(cwes: list[str], catalog_path: Path, out_dir: Path) -> Path:
    """Compile one rule set through the same catalogue path the arms used.

    Built here rather than assumed on disk, because `build/` is gitignored and a
    tool that only runs on the machine that already ran it is not a tool.
    """
    model = ThreatModel(
        application=Application(name="runtime", domain="benchmark", base_url="http://localhost"),
        threats=[
            Threat(
                id="T001",
                title="runtime measurement",
                stride=["Tampering"],
                asset="benchmark",
                entry_point="n/a",
                description="Selects the categories under measurement.",
                cwe=list(cwes),
            )
        ],
    )
    selection = select_catalog_rules(model, catalog_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "semgrep.yml"
    path.write_text(render_catalog_semgrep(selection), encoding="utf-8", newline="\n")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("configs/experiment.toml"))
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--target", type=Path, default=Path("data/raw/owasp-benchmark-java/src/main/java"))
    args = parser.parse_args()

    config = load_experiment_config(args.config)
    target = config.root / args.target
    repeats = config.scanner.repeats
    scratch = config.root / "build" / "runtime" / "scans"
    scratch.mkdir(parents=True, exist_ok=True)

    catalog_path = config.root / "rules" / "catalog.json"
    catalogue = load_catalogue_cwes(catalog_path)

    # C1's configuration is derived from its own samples, exactly as the scorer derives
    # it, rather than typed in. It is seven categories, not eleven and not eight.
    c1_samples = json.loads((config.root / "results" / "armC1" / "samples.json").read_text("utf-8"))
    c1_samples = c1_samples["samples"] if isinstance(c1_samples, dict) else c1_samples
    c1_cwes = arm_selection(c1_samples, catalogue, PRIMARY_MODEL)

    build = config.root / "build" / "runtime"
    # Four configurations cover all six arms, because three of them compile to the same
    # eleven rules. That is itself the headline finding, so it is worth stating here.
    configurations = {
        "baseline": {"arms": ["A. Baseline"], "cwes": None},
        "c1": {"arms": ["C1. Threat-model-only"], "cwes": c1_cwes},
        "all11": {
            "arms": ["B. Exhaustive", "E. Menu control", "C2. Scanner-aware"],
            "cwes": catalogue,
        },
        "optimal": {"arms": ["Optimal: CWE-501 alone"], "cwes": ["CWE-501"]},
    }

    print(f"Scanning {target}")
    print(f"{config.scanner.image}, {repeats} repeats per configuration, {len(configurations)} configurations")
    for name, spec in configurations.items():
        cwes = spec["cwes"]
        print(f"  {name:9} {len(cwes) if cwes else 0:2} categories  {', '.join(cwes) if cwes else 'default rules only'}")
    print()

    results = {}
    started = time.time()
    for name, spec in configurations.items():
        treatment = rules_for(spec["cwes"], catalog_path, build / name) if spec["cwes"] else None
        timings = []
        for run in range(1, repeats + 1):
            output = scratch / f"{name}-{run}.json"
            scan = run_semgrep(config.scanner, config.baseline, target, output, treatment_config=treatment)
            timings.append(scan.elapsed_seconds)
            print(f"  {name:9} run {run}/{repeats}  {scan.elapsed_seconds:7.1f}s")
        results[name] = {
            "arms": spec["arms"],
            "cwes": spec["cwes"] or [],
            "runs": timings,
            "median_seconds": round(statistics.median(timings), 1),
            "mean_seconds": round(statistics.fmean(timings), 1),
            "min_seconds": round(min(timings), 1),
            "max_seconds": round(max(timings), 1),
        }
        print(f"  {name:9} median {results[name]['median_seconds']}s\n")

    baseline_median = results["baseline"]["median_seconds"]
    for name, row in results.items():
        row["overhead_seconds"] = round(row["median_seconds"] - baseline_median, 1)
        row["overhead_percent"] = (
            round(100 * row["overhead_seconds"] / baseline_median, 1) if baseline_median else None
        )

    report = {
        "scanner_image": config.scanner.image,
        "target": str(args.target),
        "repeats": repeats,
        "note": (
            "Median of the repeats. Arms B, E and C2 compile to the same eleven rules, "
            "so they share one measurement. Detection metrics come from subset "
            "reconstruction; only runtime needs a real scan."
        ),
        "configurations": results,
    }
    out = config.root / args.out if not args.out.is_absolute() else args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    print(f"Total wall clock: {(time.time() - started) / 60:.1f} min")
    print(f"Wrote {args.out}\n")
    print(f"{'configuration':11} {'arms':40} {'median':>9} {'overhead':>10}")
    for name, row in results.items():
        arms = ", ".join(row["arms"])
        over = "n/a" if name == "baseline" else f"+{row['overhead_seconds']}s"
        print(f"{name:11} {arms:40} {row['median_seconds']:8.1f}s {over:>10}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
