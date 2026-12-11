from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
from typing import Any


TEST_NAME_PATTERN = re.compile(r"BenchmarkTest[0-9]+")
CWE_PATTERN = re.compile(r"CWE-([1-9][0-9]*)")
EQUIVALENCE_PATH = Path(__file__).resolve().parents[2] / "rules" / "cwe-equivalence.json"


def load_cwe_aliases(path: Path | None = None) -> dict[str, str]:
    """Map scanner CWE classes onto the class the benchmark labels them with.

    CWE is a taxonomy, so a scanner and a benchmark can name the same weakness
    with different neighbouring classes. Without this, real detections score as
    misses. The map lives in rules/cwe-equivalence.json so that the choice of
    which classes are equivalent stays reviewable.
    """
    source = path or EQUIVALENCE_PATH
    if not source.exists():
        return {}
    data = json.loads(source.read_text(encoding="utf-8"))
    aliases = data.get("aliases", {})
    return {alias: entry["canonical"] for alias, entry in aliases.items()}


def normalise_cwe(cwe: str, aliases: dict[str, str]) -> str:
    return aliases.get(cwe, cwe)


@dataclass(frozen=True)
class GroundTruthCase:
    test_name: str
    cwe: str
    vulnerable: bool


@dataclass(frozen=True)
class Score:
    true_positive: int
    false_positive: int
    true_negative: int
    false_negative: int
    precision: float
    recall: float
    f1: float
    false_positive_rate: float
    youdens_j: float
    alert_count: int
    unmapped_alert_count: int


@dataclass(frozen=True)
class ScoreReport:
    overall: Score
    per_cwe: dict[str, Score]


def load_ground_truth(path: Path, aliases: dict[str, str] | None = None) -> list[GroundTruthCase]:
    if aliases is None:
        aliases = load_cwe_aliases()
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        headers = [header.strip() for header in next(reader)]
        positions = {header: index for index, header in enumerate(headers)}
        required = {"# test name", "real vulnerability", "cwe"}
        missing = required - set(positions)
        if missing:
            raise ValueError(f"ground truth is missing columns: {', '.join(sorted(missing))}")

        cases: list[GroundTruthCase] = []
        for row in reader:
            if not row:
                continue
            # Both sides go through the same map, so a benchmark label and a
            # scanner label for the same weakness land on the same class.
            cwe = normalise_cwe(f"CWE-{row[positions['cwe']].strip()}", aliases)
            cases.append(
                GroundTruthCase(
                    test_name=row[positions["# test name"]].strip(),
                    cwe=cwe,
                    vulnerable=row[positions["real vulnerability"]].strip().lower() == "true",
                )
            )
    return cases


def predictions_from_semgrep(
    path: Path,
    aliases: dict[str, str] | None = None,
) -> tuple[set[tuple[str, str]], int, int]:
    report = json.loads(path.read_text(encoding="utf-8"))
    findings = report.get("results")
    if not isinstance(findings, list):
        raise ValueError("Semgrep report does not contain results")
    if aliases is None:
        aliases = load_cwe_aliases()

    predictions: set[tuple[str, str]] = set()
    unmapped = 0
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        path_value = finding.get("path")
        extra = finding.get("extra")
        metadata = extra.get("metadata") if isinstance(extra, dict) else {}
        test_name = extract_test_name(path_value)
        cwes = extract_cwes(metadata)
        if test_name is None or not cwes:
            unmapped += 1
            continue
        predictions.update((test_name, normalise_cwe(cwe, aliases)) for cwe in cwes)
    return predictions, len(findings), unmapped


def score_semgrep(ground_truth: list[GroundTruthCase], report_path: Path) -> Score:
    predictions, alert_count, unmapped = predictions_from_semgrep(report_path)
    return score_cases(ground_truth, predictions, alert_count, unmapped)


def score_semgrep_report(ground_truth: list[GroundTruthCase], report_path: Path) -> ScoreReport:
    predictions, alert_count, unmapped = predictions_from_semgrep(report_path)
    overall = score_cases(ground_truth, predictions, alert_count, unmapped)
    per_cwe = {}
    for cwe in sorted({case.cwe for case in ground_truth}):
        cases = [case for case in ground_truth if case.cwe == cwe]
        category_alert_count = sum(1 for _, predicted_cwe in predictions if predicted_cwe == cwe)
        per_cwe[cwe] = score_cases(cases, predictions, category_alert_count, 0)
    return ScoreReport(overall=overall, per_cwe=per_cwe)


def score_cases(
    ground_truth: list[GroundTruthCase],
    predictions: set[tuple[str, str]],
    alert_count: int,
    unmapped: int,
) -> Score:
    true_positive = false_positive = true_negative = false_negative = 0
    for case in ground_truth:
        predicted = (case.test_name, case.cwe) in predictions
        if case.vulnerable and predicted:
            true_positive += 1
        elif case.vulnerable:
            false_negative += 1
        elif predicted:
            false_positive += 1
        else:
            true_negative += 1

    precision = ratio(true_positive, true_positive + false_positive)
    recall = ratio(true_positive, true_positive + false_negative)
    f1 = ratio(2 * precision * recall, precision + recall)
    false_positive_rate = ratio(false_positive, false_positive + true_negative)
    return Score(
        true_positive=true_positive,
        false_positive=false_positive,
        true_negative=true_negative,
        false_negative=false_negative,
        precision=precision,
        recall=recall,
        f1=f1,
        false_positive_rate=false_positive_rate,
        youdens_j=recall - false_positive_rate,
        alert_count=alert_count,
        unmapped_alert_count=unmapped,
    )


def write_score(score: Score, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(asdict(score), indent=2) + "\n", encoding="utf-8", newline="\n")


def write_score_report(report: ScoreReport, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(asdict(report), indent=2) + "\n", encoding="utf-8", newline="\n")


def extract_test_name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = TEST_NAME_PATTERN.search(value)
    return match.group(0) if match else None


def extract_cwes(value: Any) -> set[str]:
    if isinstance(value, str):
        return {f"CWE-{match}" for match in CWE_PATTERN.findall(value)}
    if isinstance(value, list):
        return set().union(*(extract_cwes(item) for item in value))
    if isinstance(value, dict):
        return set().union(*(extract_cwes(item) for item in value.values()))
    return set()


def ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0
