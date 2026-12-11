from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from time import perf_counter

from .config import BaselineConfig, ScannerConfig
from .dataset import fetch_repository


@dataclass(frozen=True)
class ScanRun:
    mode: str
    output_path: Path
    elapsed_seconds: float
    exit_code: int


def fetch_baseline(config: BaselineConfig) -> Path:
    return fetch_repository(config.repository, config.commit, config.checkout_dir)


def run_semgrep(
    scanner: ScannerConfig,
    baseline: BaselineConfig,
    target_path: Path,
    output_path: Path,
    *,
    treatment_config: Path | None = None,
) -> ScanRun:
    target = target_path.resolve()
    output = output_path.resolve()
    baseline_checkout = baseline.checkout_dir.resolve()
    if not target.exists():
        raise FileNotFoundError(f"scan target not found: {target}")
    if not baseline_checkout.exists():
        raise FileNotFoundError(f"baseline checkout not found: {baseline_checkout}")
    treatment = treatment_config.resolve() if treatment_config is not None else None
    if treatment is not None and not treatment.exists():
        raise FileNotFoundError(f"treatment configuration not found: {treatment}")

    output.parent.mkdir(parents=True, exist_ok=True)
    command = build_semgrep_command(
        scanner,
        baseline,
        target,
        output,
        treatment_config=treatment,
    )

    started = perf_counter()
    completed = subprocess.run(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed = perf_counter() - started
    if completed.returncode not in {0, 1}:
        raise RuntimeError(
            f"Semgrep scan failed with exit code {completed.returncode}: {completed.stderr.strip()}"
        )
    if not output.exists():
        raise RuntimeError("Semgrep completed without writing JSON output")
    json.loads(output.read_text(encoding="utf-8"))
    return ScanRun(
        mode="treatment" if treatment is not None else "baseline",
        output_path=output,
        elapsed_seconds=elapsed,
        exit_code=completed.returncode,
    )


def build_semgrep_command(
    scanner: ScannerConfig,
    baseline: BaselineConfig,
    target: Path,
    output: Path,
    *,
    treatment_config: Path | None = None,
) -> list[str]:
    baseline_checkout = baseline.checkout_dir.resolve()
    command = [
        "docker",
        "run",
        "--rm",
        "--volume",
        f"{target}:/src:ro",
        "--volume",
        f"{baseline_checkout}:/rules:ro",
        "--volume",
        f"{output.parent}:/out",
    ]
    if treatment_config is not None:
        command.extend(["--volume", f"{treatment_config.parent}:/treatment:ro"])
    command.extend([scanner.image, "semgrep", "scan"])
    # Treatment augments the fixed baseline; it does not replace baseline rules.
    for rule_path in baseline.paths:
        command.extend(["--config", f"/rules/{rule_path}"])
    if treatment_config is not None:
        command.extend(["--config", f"/treatment/{treatment_config.name}"])
    command.extend(["--json", "--output", f"/out/{output.name}", "/src"])
    return command
