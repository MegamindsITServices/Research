from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path
import subprocess

from .config import DatasetConfig


@dataclass(frozen=True)
class DatasetSummary:
    checkout_dir: Path
    ground_truth_path: Path
    test_case_count: int


def fetch_dataset(config: DatasetConfig) -> DatasetSummary:
    checkout_dir = fetch_repository(config.repository, config.commit, config.checkout_dir)

    ground_truth_path = checkout_dir / config.expected_results
    count = count_expected_results(ground_truth_path)
    return DatasetSummary(checkout_dir, ground_truth_path, count)


def fetch_repository(repository: str, commit: str, checkout_dir: Path) -> Path:
    if not checkout_dir.exists():
        checkout_dir.parent.mkdir(parents=True, exist_ok=True)
        run_git(["clone", repository, str(checkout_dir)])

    current_commit = run_git(["-C", str(checkout_dir), "rev-parse", "HEAD"]).strip()
    if current_commit != commit:
        run_git(["-C", str(checkout_dir), "fetch", "--tags", "origin"])
        run_git(["-C", str(checkout_dir), "checkout", "--detach", commit])
        current_commit = run_git(["-C", str(checkout_dir), "rev-parse", "HEAD"]).strip()
    if current_commit != commit:
        raise RuntimeError(f"repository commit mismatch: expected {commit}, got {current_commit}")
    return checkout_dir


def count_expected_results(path: Path) -> int:
    if not path.exists():
        raise FileNotFoundError(f"ground-truth file not found: {path}")

    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        try:
            headers = [header.strip() for header in next(reader)]
        except StopIteration as error:
            raise ValueError("ground-truth file has no test cases") from error
        rows = [row for row in reader if row]

    if not rows:
        raise ValueError("ground-truth file has no test cases")
    required = {"# test name", "category", "real vulnerability", "cwe"}
    missing = required - set(headers)
    if missing:
        raise ValueError(f"ground-truth file is missing columns: {', '.join(sorted(missing))}")
    return len(rows)


def run_git(arguments: list[str]) -> str:
    command = ["git", *arguments]
    if len(arguments) >= 2 and arguments[0] == "-C":
        command = ["git", "-c", f"safe.directory={arguments[1]}", *arguments]
    completed = subprocess.run(
        command,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout
