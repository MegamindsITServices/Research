from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .compiler import compile_threat_model
from .config import ExperimentConfig, load_experiment_config
from .dataset import fetch_dataset
from .nvidia import GenerationError, file_sha256, generate_threat_model, sample_selection, write_generation
from .runner import fetch_baseline, run_semgrep
from .scoring import load_ground_truth, score_semgrep_report, write_score_report
from .selection import (
    arm_selection,
    in_catalogue,
    load_catalogue_cwes,
    paying_cwes,
    pick_frequency,
    random_control,
    score_row,
    summarise_target,
    write_json,
)
from .subsets import enumerate_subsets, partition_report, write_subset_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spec2scanner",
        description="Compile a structured STRIDE threat model into scanner artifacts.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    compile_parser = subparsers.add_parser("compile", help="Compile a threat model JSON file.")
    compile_parser.add_argument("input", type=Path, help="Path to the threat model JSON file.")
    compile_parser.add_argument("--out", type=Path, required=True, help="Output directory.")
    compile_parser.add_argument(
        "--catalog",
        type=Path,
        help="Path to an audited JSON Semgrep rule catalogue.",
    )

    dataset_parser = subparsers.add_parser("dataset", help="Fetch a pinned external dataset.")
    dataset_subparsers = dataset_parser.add_subparsers(dest="dataset_command", required=True)
    dataset_fetch = dataset_subparsers.add_parser("fetch", help="Fetch the configured OWASP dataset.")
    dataset_fetch.add_argument(
        "--config",
        type=Path,
        default=Path("configs/experiment.toml"),
        help="Path to the experiment TOML file.",
    )

    baseline_parser = subparsers.add_parser("baseline", help="Fetch the pinned Semgrep baseline rules.")
    baseline_subparsers = baseline_parser.add_subparsers(dest="baseline_command", required=True)
    baseline_fetch = baseline_subparsers.add_parser("fetch", help="Fetch the configured baseline rules.")
    baseline_fetch.add_argument(
        "--config",
        type=Path,
        default=Path("configs/experiment.toml"),
        help="Path to the experiment TOML file.",
    )

    scan_parser = subparsers.add_parser("scan", help="Run the fixed Semgrep comparison command once.")
    scan_parser.add_argument("--config", type=Path, default=Path("configs/experiment.toml"))
    scan_parser.add_argument("--target", type=Path, required=True, help="Directory to scan.")
    scan_parser.add_argument("--out", type=Path, required=True, help="JSON output path.")
    scan_parser.add_argument(
        "--treatment-config",
        type=Path,
        help="Optional generated Semgrep configuration for the treatment arm.",
    )

    compare_parser = subparsers.add_parser("compare", help="Run all configured baseline and treatment scans.")
    compare_parser.add_argument("--config", type=Path, default=Path("configs/experiment.toml"))
    compare_parser.add_argument("--target", type=Path, required=True, help="Directory to scan.")
    compare_parser.add_argument(
        "--treatment-config",
        type=Path,
        required=True,
        help="Generated Semgrep configuration for the treatment arm.",
    )
    compare_parser.add_argument("--out-dir", type=Path, required=True, help="Directory for scan JSON outputs.")

    score_parser = subparsers.add_parser("score", help="Score one Semgrep JSON report against OWASP labels.")
    score_parser.add_argument("--ground-truth", type=Path, required=True, help="OWASP expected-results CSV.")
    score_parser.add_argument("--findings", type=Path, required=True, help="Semgrep JSON report.")
    score_parser.add_argument("--out", type=Path, required=True, help="Score JSON output path.")

    subsets_parser = subparsers.add_parser(
        "subsets",
        help="Score every catalogue subset by reconstructing them from one full-catalogue scan.",
    )
    subsets_parser.add_argument("--ground-truth", type=Path, required=True, help="OWASP expected-results CSV.")
    subsets_parser.add_argument(
        "--findings",
        type=Path,
        required=True,
        help="Semgrep JSON report from a scan with the full catalogue enabled.",
    )
    subsets_parser.add_argument("--out", type=Path, required=True, help="Subset score JSON output path.")
    subsets_parser.add_argument(
        "--catalog",
        type=Path,
        default=None,
        help="Rule catalogue. Defaults to rules/catalog.json. Sets the enumeration domain, "
        "so inert rules are enumerated as zero-yield rather than dropped.",
    )
    subsets_parser.add_argument(
        "--size",
        type=int,
        help="Only score subsets of this size. Omit to score every subset.",
    )

    generate_parser = subparsers.add_parser("generate", help="Generate a structured threat model through NVIDIA.")
    generate_parser.add_argument(
        "--config",
        type=Path,
        default=Path("configs/experiment.toml"),
        help="Path to the experiment TOML file.",
    )
    generate_parser.add_argument(
        "--arm",
        help="Which arm's prompt to send: c1 (threat model only) or c2 (scanner aware).",
    )
    generate_parser.add_argument(
        "--out",
        type=Path,
        default=Path("results/primary-threat-model.json"),
        help="Path for the generated threat model.",
    )

    sample_parser = subparsers.add_parser(
        "sample",
        help="Sample the configured model roster for one arm and record every selection.",
    )
    sample_parser.add_argument("--config", type=Path, default=Path("configs/experiment.toml"))
    sample_parser.add_argument(
        "--arm",
        required=True,
        help="Which arm's prompt to send: c1 (threat model only) or c2 (scanner aware).",
    )
    sample_parser.add_argument("--out", type=Path, required=True, help="Sample record JSON output path.")
    sample_parser.add_argument(
        "--model",
        action="append",
        help="Only sample this roster model. Repeatable. Omit to sample the whole roster.",
    )
    sample_parser.add_argument(
        "--retry-failed",
        action="store_true",
        help="Re-run only the samples in --out that recorded an error, and merge them back in place.",
    )

    select_parser = subparsers.add_parser(
        "select",
        help="Score a sampled arm: what was selected, and what that configuration buys.",
    )
    select_parser.add_argument("--config", type=Path, default=Path("configs/experiment.toml"))
    select_parser.add_argument("--samples", type=Path, required=True, help="Sample record JSON from `sample`.")
    select_parser.add_argument("--ground-truth", type=Path, required=True, help="OWASP expected-results CSV.")
    select_parser.add_argument(
        "--findings",
        type=Path,
        required=True,
        help="Semgrep JSON report from a scan with the full catalogue enabled.",
    )
    select_parser.add_argument("--out", type=Path, required=True, help="Selection report JSON output path.")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "compile":
        manifest = compile_threat_model(args.input, args.out, catalog_path=args.catalog)
        print(f"Generated {len(manifest['files'])} files in {args.out}")
        if manifest["warnings"]:
            print(f"Warnings: {len(manifest['warnings'])}")
    elif args.command == "dataset" and args.dataset_command == "fetch":
        config = load_experiment_config(args.config)
        summary = fetch_dataset(config.dataset)
        print(f"Fetched {summary.test_case_count} labelled test cases in {summary.checkout_dir}")
    elif args.command == "baseline" and args.baseline_command == "fetch":
        config = load_experiment_config(args.config)
        checkout_dir = fetch_baseline(config.baseline)
        print(f"Fetched baseline rules in {checkout_dir}")
    elif args.command == "generate":
        config = load_experiment_config(args.config)
        try:
            model, provenance = generate_threat_model(config, arm=args.arm)
        except (GenerationError, ValueError) as error:
            parser.error(str(error))
            return
        output_path = args.out if args.out.is_absolute() else config.root / args.out
        write_generation(model, provenance, output_path)
        print(f"Generated {len(model.threats)} threats in {output_path}")
    elif args.command == "sample":
        config = load_experiment_config(args.config)
        try:
            spec_path = config.spec_for_arm(args.arm)
        except ValueError as error:
            parser.error(str(error))
            return
        run_sampling(config, args.arm, spec_path, args.out, only=args.model, retry_failed=args.retry_failed)
    elif args.command == "select":
        config = load_experiment_config(args.config)
        report_selection(config, args.samples, args.ground_truth, args.findings, args.out)
    elif args.command == "scan":
        config = load_experiment_config(args.config)
        target = resolve_project_path(config.root, args.target)
        output = resolve_project_path(config.root, args.out)
        treatment = (
            resolve_project_path(config.root, args.treatment_config)
            if args.treatment_config is not None
            else None
        )
        scan = run_semgrep(config.scanner, config.baseline, target, output, treatment_config=treatment)
        print(f"Completed {scan.mode} scan in {scan.elapsed_seconds:.2f}s: {scan.output_path}")
    elif args.command == "compare":
        config = load_experiment_config(args.config)
        target = resolve_project_path(config.root, args.target)
        treatment = resolve_project_path(config.root, args.treatment_config)
        output_dir = resolve_project_path(config.root, args.out_dir)
        for mode, treatment_config in (("baseline", None), ("treatment", treatment)):
            for run_number in range(1, config.scanner.repeats + 1):
                output = output_dir / f"{mode}-{run_number}.json"
                scan = run_semgrep(
                    config.scanner,
                    config.baseline,
                    target,
                    output,
                    treatment_config=treatment_config,
                )
                print(f"Completed {scan.mode} scan {run_number} in {scan.elapsed_seconds:.2f}s: {scan.output_path}")
    elif args.command == "score":
        ground_truth = load_ground_truth(args.ground_truth)
        report = score_semgrep_report(ground_truth, args.findings)
        write_score_report(report, args.out)
        print(f"Scored {len(ground_truth)} labelled cases in {args.out}")
    elif args.command == "subsets":
        ground_truth = load_ground_truth(args.ground_truth)
        partition = partition_report(args.findings)
        catalogue = load_catalogue_cwes(args.catalog)
        rows = enumerate_subsets(partition, ground_truth, size=args.size, catalogue=catalogue)
        write_subset_report(rows, args.out)
        gaining = [row for row in rows if row["extra_true_positives"] > 0]
        inert = len(catalogue) - len(partition.catalogue_cwes)
        print(
            f"Scored {len(rows)} subsets over {len(catalogue)} catalogue categories "
            f"({inert} inert) in {args.out}"
        )
        if gaining:
            best = min(gaining, key=lambda row: row["alert_cost_per_detection"])
            print(
                f"Cheapest gain: {best['cwes']} at +{best['extra_true_positives']} true positives "
                f"for +{best['extra_alerts']} alerts"
            )


def run_sampling(
    config: ExperimentConfig,
    arm: str,
    spec_path: Path,
    out: Path,
    only: list[str] | None = None,
    retry_failed: bool = False,
) -> None:
    """Sample every roster model at every seed, and record what comes back.

    Nothing here is allowed to fail the run. A model that times out, 404s, or
    returns unusable text is recorded as such and the sampling continues, because
    an unavailable model is an observation about the endpoint and not a reason to
    lose the samples that did land.

    retry_failed re-runs only the samples that recorded an error and merges them
    back in place, leaving every sample that already succeeded untouched. It
    exists so that a parser fix can recover a selection the model really made
    without resampling the whole arm, which would let a stochastic re-run quietly
    replace results that had already been seen.
    """
    schema = json.loads(config.schema_path.read_text(encoding="utf-8"))
    output_path = resolve_project_path(config.root, out)

    roster = [entry for entry in config.roster if not only or entry.model in set(only)]
    if not roster:
        raise SystemExit("no roster models matched")

    existing: list[dict] = []
    wanted: set[tuple[str, int]] | None = None
    if retry_failed:
        record = json.loads(output_path.read_text(encoding="utf-8"))
        if record["application_spec_sha256"] != file_sha256(spec_path):
            raise SystemExit("refusing to retry: the prompt has changed since these samples were taken")
        existing = record["samples"]
        wanted = {(item["model"], item["seed"]) for item in existing if item["error"]}
        if not wanted:
            print("No failed samples to retry.")
            return
        print(f"Retrying {len(wanted)} failed samples, keeping {len(existing) - len(wanted)} untouched.\n")

    fresh: dict[tuple[str, int], dict] = {}
    for entry in roster:
        for seed in entry.seeds:
            if wanted is not None and (entry.model, seed) not in wanted:
                continue
            started = time.monotonic()
            record = sample_selection(
                config,
                schema,
                spec_path,
                entry.model,
                entry.api_key_name,
                entry.temperature,
                seed,
            )
            record["seconds"] = round(time.monotonic() - started, 1)
            fresh[(entry.model, seed)] = record

            status = "ok" if record["ok"] else "FAIL"
            detail = record["error"] or f"{len(record['cwes'])} cwes, schema_valid={record['schema_valid']}"
            print(f"{entry.model:46} seed={seed} {record['seconds']:6.1f}s {status:4} {detail}")

    if wanted is not None:
        samples = [fresh.get((item["model"], item["seed"]), item) for item in existing]
    else:
        samples = list(fresh.values())

    write_json(
        {
            "arm": arm,
            "application_spec": str(spec_path.relative_to(config.root)),
            "application_spec_sha256": file_sha256(spec_path),
            "system_prompt_sha256": file_sha256(config.system_prompt_path),
            "schema_sha256": file_sha256(config.schema_path),
            "samples": samples,
        },
        output_path,
    )
    print(f"\nRecorded {len(samples)} samples in {display_path(config.root, output_path)}")


def report_selection(
    config: ExperimentConfig,
    samples_path: Path,
    ground_truth_path: Path,
    findings_path: Path,
    out: Path,
) -> None:
    record = json.loads(resolve_project_path(config.root, samples_path).read_text(encoding="utf-8"))
    samples = record["samples"]

    ground_truth = load_ground_truth(resolve_project_path(config.root, ground_truth_path))
    partition = partition_report(resolve_project_path(config.root, findings_path))
    catalogue = load_catalogue_cwes(config.root / "rules" / "catalog.json")

    paying = paying_cwes(partition, ground_truth)
    if len(paying) != 1:
        print(f"Note: {len(paying)} categories carry detection value: {paying}")
    target = paying[0] if paying else None

    summary = summarise_target(samples, catalogue, target) if target else None
    selection = arm_selection(samples, catalogue, config.primary_model)

    report = {
        "arm": record["arm"],
        "application_spec_sha256": record["application_spec_sha256"],
        "catalogue": catalogue,
        "paying_cwes": paying,
        "samples": len(samples),
        "schema_valid": sum(1 for sample in samples if sample["schema_valid"]),
        # Two different denominators, and conflating them moves published means.
        # `responded` is an endpoint fact: the call came back without erroring.
        # `with_selection` is the experimental fact: the response named at least one
        # catalogue category. A call can succeed and still select nothing, so the
        # per-sample rule-count means are over `with_selection`, never `responded`.
        "responded": sum(1 for sample in samples if sample["ok"]),
        "with_selection": sum(1 for sample in samples if in_catalogue(sample, catalogue)),
        "pick_frequency": pick_frequency(samples, catalogue),
        "per_sample": [
            {
                "model": sample["model"],
                "seed": sample["seed"],
                "schema_valid": sample["schema_valid"],
                "in_catalogue": in_catalogue(sample, catalogue),
                "hit": bool(target and target in in_catalogue(sample, catalogue)),
                "error": sample["error"],
            }
            for sample in samples
        ],
        "arm_configuration": {
            "primary_model": config.primary_model,
            "rule": "union of catalogue categories selected by the primary model across its seeds",
            "selected": selection,
            "score": score_row(partition, ground_truth, selection),
        },
        "reference_rows": {
            "baseline": score_row(partition, ground_truth, []),
            "exhaustive": score_row(partition, ground_truth, partition.catalogue_cwes),
            "optimal": score_row(partition, ground_truth, paying),
        },
    }
    if summary:
        report["target"] = {
            "cwe": target,
            "hits": summary.hits,
            "samples": summary.samples,
            "expected_random": round(summary.expected_random, 2),
            "p_all_missed": summary.p_all_missed,
            "p_at_least_observed": summary.p_at_least_observed,
            "p_at_most_observed": summary.p_at_most_observed,
            "ks": summary.ks,
            "mean_k": round(sum(summary.ks) / len(summary.ks), 2) if summary.ks else 0.0,
        }
        k = len(selection)
        report["random_control_at_arm_k"] = random_control(partition, ground_truth, k, catalogue=catalogue)

    write_json(report, resolve_project_path(config.root, out))

    if summary and target:
        print(
            f"{target}: {summary.hits} hits in {summary.samples} samples, "
            f"{summary.expected_random:.2f} expected under random at the models' own rule counts"
        )
        print(
            f"  P(chance >= {summary.hits}) = {summary.p_at_least_observed:.6f}   "
            f"P(chance <= {summary.hits}) = {summary.p_at_most_observed:.6f}   "
            f"P(chance misses every sample) = {summary.p_all_missed:.6f}"
        )
        print(f"  mean categories selected per sample: {report['target']['mean_k']} of {len(catalogue)}")

    score = report["arm_configuration"]["score"]
    cost = score["alert_cost_per_detection"]
    print(
        f"Arm {record['arm']}: {len(selection)} categories -> "
        f"+{score['extra_true_positives']} TP for +{score['extra_alerts']} alerts"
        + (f", {cost:.1f} alerts per detection" if cost else "")
    )


def resolve_project_path(root: Path, path: Path) -> Path:
    return path if path.is_absolute() else root / path


def display_path(root: Path, path: Path) -> str:
    """Print paths relative to the project root.

    Run logs get committed, and an absolute path bakes whoever ran it and where
    into the record. Everything written into the sample and selection files is
    already relative; this makes the console output match.
    """
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


if __name__ == "__main__":
    main()
