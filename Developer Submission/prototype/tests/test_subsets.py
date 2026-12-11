from __future__ import annotations

from collections import Counter
import json
import math
from pathlib import Path

import pytest

from spec2scanner.scoring import GroundTruthCase, score_cases
from spec2scanner.selection import load_catalogue_cwes
from spec2scanner.subsets import enumerate_subsets, partition_report, score_subset


def finding(check_id: str, test_name: str, cwe: str) -> dict:
    return {
        "check_id": check_id,
        "path": f"src/main/java/org/owasp/benchmark/testcode/{test_name}.java",
        "extra": {"metadata": {"cwe": cwe}},
    }


def write_report(path: Path, findings: list[dict]) -> Path:
    path.write_text(json.dumps({"results": findings}), encoding="utf-8")
    return path


def test_partition_splits_baseline_from_catalogue_rules(tmp_path: Path) -> None:
    report = write_report(
        tmp_path / "scan.json",
        [
            finding("rules.java.lang.security.sqli", "BenchmarkTest00001", "CWE-89"),
            finding("treatment.spec2scanner.catalog.java-session-trust-boundary", "BenchmarkTest00002", "CWE-501"),
            finding("treatment.spec2scanner.catalog.java-weak-message-digest", "BenchmarkTest00003", "CWE-328"),
        ],
    )
    partition = partition_report(report)

    assert partition.baseline == {("BenchmarkTest00001", "CWE-89")}
    assert partition.baseline_alerts == 1
    assert partition.catalogue_cwes == ["CWE-328", "CWE-501"]
    assert sum(partition.rule_alerts.values()) == 2


def test_subset_union_reconstructs_full_scan(tmp_path: Path) -> None:
    """The union identity is what makes reconstruction valid at all."""
    findings = [
        finding("rules.baseline.a", "BenchmarkTest00001", "CWE-89"),
        finding("treatment.spec2scanner.catalog.java-session-trust-boundary", "BenchmarkTest00002", "CWE-501"),
        finding("treatment.spec2scanner.catalog.java-xpath-evaluate", "BenchmarkTest00003", "CWE-643"),
    ]
    partition = partition_report(write_report(tmp_path / "scan.json", findings))
    ground_truth = [
        GroundTruthCase("BenchmarkTest00001", "CWE-89", True),
        GroundTruthCase("BenchmarkTest00002", "CWE-501", True),
        GroundTruthCase("BenchmarkTest00003", "CWE-643", True),
    ]

    everything = score_subset(partition, ground_truth, partition.catalogue_cwes)
    direct = score_cases(
        ground_truth,
        {
            ("BenchmarkTest00001", "CWE-89"),
            ("BenchmarkTest00002", "CWE-501"),
            ("BenchmarkTest00003", "CWE-643"),
        },
        3,
        0,
    )
    assert everything.true_positive == direct.true_positive == 3
    assert everything.alert_count == direct.alert_count == 3

    baseline_only = score_subset(partition, ground_truth, [])
    assert baseline_only.true_positive == 1
    assert baseline_only.alert_count == 1


def test_enumerate_covers_the_whole_power_set(tmp_path: Path) -> None:
    findings = [
        finding("rules.baseline.a", "BenchmarkTest00001", "CWE-89"),
        finding("treatment.spec2scanner.catalog.java-session-trust-boundary", "BenchmarkTest00002", "CWE-501"),
        finding("treatment.spec2scanner.catalog.java-xpath-evaluate", "BenchmarkTest00003", "CWE-643"),
    ]
    partition = partition_report(write_report(tmp_path / "scan.json", findings))
    ground_truth = [
        GroundTruthCase("BenchmarkTest00002", "CWE-501", True),
        GroundTruthCase("BenchmarkTest00003", "CWE-643", True),
    ]

    rows = enumerate_subsets(partition, ground_truth, catalogue=partition.catalogue_cwes)
    assert len(rows) == 4  # 2 firing rules, so 2^2 subsets

    only_501 = next(row for row in rows if row["cwes"] == ["CWE-501"])
    assert only_501["extra_true_positives"] == 1
    assert only_501["alert_cost_per_detection"] == 1.0

    empty = next(row for row in rows if row["k"] == 0)
    assert empty["extra_true_positives"] == 0
    assert empty["alert_cost_per_detection"] is None


def test_inert_rules_are_enumerated_not_dropped(tmp_path: Path) -> None:
    """The enumeration domain is the catalogue, not the rules that happened to fire.

    Without an explicit catalogue the domain collapses to the firing rules and
    2^11 silently becomes 2^7. The inert categories score as no-ops, but they
    still have to appear, otherwise the published row count is wrong.
    """
    findings = [
        finding("rules.baseline.a", "BenchmarkTest00001", "CWE-89"),
        finding("treatment.spec2scanner.catalog.java-session-trust-boundary", "BenchmarkTest00002", "CWE-501"),
    ]
    partition = partition_report(write_report(tmp_path / "scan.json", findings))
    ground_truth = [GroundTruthCase("BenchmarkTest00002", "CWE-501", True)]

    assert partition.catalogue_cwes == ["CWE-501"]
    catalogue = ["CWE-501", "CWE-643", "CWE-614"]

    rows = enumerate_subsets(partition, ground_truth, catalogue=catalogue)
    assert len(rows) == 8  # 2^3 over the catalogue, not 2^1 over the firing rule

    counts = Counter(row["k"] for row in rows)
    assert counts == {0: 1, 1: 3, 2: 3, 3: 1}

    inert_alone = next(row for row in rows if row["cwes"] == ["CWE-643"])
    assert inert_alone["extra_true_positives"] == 0
    assert inert_alone["extra_alerts"] == 0
    assert inert_alone["alert_cost_per_detection"] is None


def test_full_catalogue_enumerates_two_thousand_and_forty_eight(tmp_path: Path) -> None:
    """Eleven catalogue categories, so 2,048 rows and binomial counts per k."""
    findings = [finding("rules.baseline.a", "BenchmarkTest00001", "CWE-89")]
    partition = partition_report(write_report(tmp_path / "scan.json", findings))

    catalogue = load_catalogue_cwes()
    assert len(catalogue) == 11

    rows = enumerate_subsets(partition, [], catalogue=catalogue)
    assert len(rows) == 2048

    counts = Counter(row["k"] for row in rows)
    assert counts == {k: math.comb(11, k) for k in range(12)}


def test_enumerate_requires_an_explicit_catalogue(tmp_path: Path) -> None:
    """The domain has to be stated. No optional default that silently uses firing rules."""
    partition = partition_report(
        write_report(tmp_path / "scan.json", [finding("rules.baseline.a", "BenchmarkTest00001", "CWE-89")])
    )
    with pytest.raises(TypeError):
        enumerate_subsets(partition, [])  # type: ignore[call-arg]
