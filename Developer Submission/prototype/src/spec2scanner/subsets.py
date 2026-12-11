"""Reconstruct any catalogue-rule subset from one full-catalogue scan.

Semgrep evaluates rules independently, so the findings produced by a set of
rules are the union of the findings each rule produces alone:

    findings(baseline + S) == findings(baseline) | union(findings(r) for r in S)

Every finding carries a check_id, so a single full-catalogue scan can be
partitioned by rule and any subset re-scored without scanning again. That turns
the random-control arm from hours of scanning into seconds of set arithmetic,
and it makes exhaustive enumeration possible where sampling seeds would
otherwise be necessary.

Detection metrics reconstruct exactly. Runtime does not, because runtime is a
property of the scan and not of the findings. Runtime must be measured, or
modelled from the per-rule marginal cost.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
import json
from pathlib import Path
from typing import Any, Iterable

from .scoring import (
    GroundTruthCase,
    Score,
    extract_cwes,
    extract_test_name,
    load_cwe_aliases,
    normalise_cwe,
    score_cases,
)


TREATMENT_PREFIX = "treatment."


@dataclass(frozen=True)
class Partition:
    """Findings from one full-catalogue scan, split by originating rule."""

    baseline: set[tuple[str, str]]
    baseline_alerts: int
    by_rule: dict[str, set[tuple[str, str]]]
    rule_alerts: dict[str, int]
    rule_cwe: dict[str, str]
    unmapped: int

    @property
    def catalogue_cwes(self) -> list[str]:
        return sorted(set(self.rule_cwe.values()))

    def rules_for(self, cwes: Iterable[str]) -> list[str]:
        wanted = set(cwes)
        return [rule for rule, cwe in self.rule_cwe.items() if cwe in wanted]


def partition_report(report_path: Path, aliases: dict[str, str] | None = None) -> Partition:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = report.get("results")
    if not isinstance(findings, list):
        raise ValueError("Semgrep report does not contain results")
    if aliases is None:
        aliases = load_cwe_aliases()

    baseline: set[tuple[str, str]] = set()
    by_rule: dict[str, set[tuple[str, str]]] = {}
    rule_alerts: dict[str, int] = {}
    rule_cwe: dict[str, str] = {}
    baseline_alerts = 0
    unmapped = 0

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        check_id = finding.get("check_id")
        extra = finding.get("extra")
        metadata = extra.get("metadata") if isinstance(extra, dict) else {}
        test_name = extract_test_name(finding.get("path"))
        cwes = extract_cwes(metadata)

        treatment_id: str | None = None
        if isinstance(check_id, str) and check_id.startswith(TREATMENT_PREFIX):
            treatment_id = check_id

        if treatment_id is not None:
            rule_alerts[treatment_id] = rule_alerts.get(treatment_id, 0) + 1
            rule_cwe.setdefault(treatment_id, normalise_cwe(sole_cwe(metadata), aliases))
        else:
            baseline_alerts += 1

        if test_name is None or not cwes:
            unmapped += 1
            continue

        pairs = {(test_name, normalise_cwe(cwe, aliases)) for cwe in cwes}
        if treatment_id is not None:
            by_rule.setdefault(treatment_id, set()).update(pairs)
        else:
            baseline.update(pairs)

    return Partition(
        baseline=baseline,
        baseline_alerts=baseline_alerts,
        by_rule=by_rule,
        rule_alerts=rule_alerts,
        rule_cwe=rule_cwe,
        unmapped=unmapped,
    )


def sole_cwe(metadata: Any) -> str:
    """A catalogue rule declares exactly one CWE in its metadata."""
    cwes = sorted(extract_cwes(metadata.get("cwe") if isinstance(metadata, dict) else None))
    if len(cwes) != 1:
        raise ValueError(f"catalogue rule must declare exactly one CWE, found {cwes}")
    return cwes[0]


def score_subset(
    partition: Partition,
    ground_truth: list[GroundTruthCase],
    cwes: Iterable[str],
) -> Score:
    rules = partition.rules_for(cwes)
    predictions = set(partition.baseline)
    alerts = partition.baseline_alerts
    for rule in rules:
        predictions |= partition.by_rule.get(rule, set())
        alerts += partition.rule_alerts.get(rule, 0)
    return score_cases(ground_truth, predictions, alerts, partition.unmapped)


def enumerate_subsets(
    partition: Partition,
    ground_truth: list[GroundTruthCase],
    catalogue: Iterable[str],
    size: int | None = None,
) -> list[dict[str, Any]]:
    """Score every catalogue subset, or every subset of a fixed size.

    ``catalogue`` is the full list of categories the catalogue offers, and it is
    required. It was once optional and defaulted to the rules that fired in the
    scan, which silently dropped every inert rule and turned 2^11 subsets into
    2^7. That default was a footgun for a central research figure, so it is gone:
    the caller must state the domain. To enumerate only the firing rules, pass
    ``partition.catalogue_cwes`` explicitly. An inert category contributes no
    findings and no alerts, so ``rules_for`` returns nothing for it and it scores
    as a no-op, but it still has to be enumerated to make the row count honest.
    """
    cwes = sorted(set(catalogue))
    sizes = range(len(cwes) + 1) if size is None else [size]
    baseline = score_subset(partition, ground_truth, [])

    rows: list[dict[str, Any]] = []
    for k in sizes:
        for combo in combinations(cwes, k):
            score = score_subset(partition, ground_truth, combo)
            extra_tp = score.true_positive - baseline.true_positive
            extra_alerts = score.alert_count - baseline.alert_count
            rows.append(
                {
                    "k": k,
                    "cwes": list(combo),
                    "true_positive": score.true_positive,
                    "false_positive": score.false_positive,
                    "recall": score.recall,
                    "precision": score.precision,
                    "f1": score.f1,
                    "youdens_j": score.youdens_j,
                    "alert_count": score.alert_count,
                    "extra_true_positives": extra_tp,
                    "extra_alerts": extra_alerts,
                    "alert_cost_per_detection": (extra_alerts / extra_tp) if extra_tp > 0 else None,
                }
            )
    return rows


def write_subset_report(rows: list[dict[str, Any]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8", newline="\n")
