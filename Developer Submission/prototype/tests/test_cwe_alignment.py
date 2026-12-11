from __future__ import annotations

import json
from pathlib import Path

from spec2scanner.scoring import (
    GroundTruthCase,
    load_cwe_aliases,
    load_ground_truth,
    normalise_cwe,
    predictions_from_semgrep,
    score_cases,
)


def test_shipped_map_merges_crypto_classes_and_nothing_else() -> None:
    """CWE-326 and CWE-327 are the same weakness. CWE-501 and CWE-79 are not."""
    aliases = load_cwe_aliases()

    assert aliases["CWE-326"] == "CWE-327"
    assert "CWE-501" not in aliases
    assert "CWE-79" not in aliases


def test_map_is_documented_not_just_declared() -> None:
    """A merge changes the results, so each one has to carry its reasoning."""
    data = json.loads(
        (Path(__file__).resolve().parents[1] / "rules" / "cwe-equivalence.json").read_text(encoding="utf-8")
    )
    for alias, entry in data["aliases"].items():
        assert entry["canonical"], alias
        assert len(entry["reason"]) > 40, f"{alias} needs a reason, not a placeholder"


def test_scanner_label_aligns_to_the_benchmark_label(tmp_path: Path) -> None:
    """Semgrep reports CWE-326 on tests OWASP labels CWE-327. Without the map
    that scores as a miss on a vulnerability the scanner actually found."""
    report = tmp_path / "scan.json"
    report.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "check_id": "rules.java.lang.security.audit.crypto.des-is-deprecated",
                        "path": "src/org/owasp/benchmark/testcode/BenchmarkTest00001.java",
                        "extra": {"metadata": {"cwe": "CWE-326: Inadequate Encryption Strength"}},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    ground_truth = [GroundTruthCase("BenchmarkTest00001", "CWE-327", True)]

    with_map, _, _ = predictions_from_semgrep(report)
    assert ("BenchmarkTest00001", "CWE-327") in with_map
    assert score_cases(ground_truth, with_map, 1, 0).true_positive == 1

    without_map, _, _ = predictions_from_semgrep(report, aliases={})
    assert ("BenchmarkTest00001", "CWE-326") in without_map
    assert score_cases(ground_truth, without_map, 1, 0).false_negative == 1


def test_ground_truth_is_normalised_through_the_same_map(tmp_path: Path) -> None:
    """Both sides must go through the map, or they land on different classes."""
    csv_path = tmp_path / "expected.csv"
    csv_path.write_text(
        "# test name,category,real vulnerability,cwe\n"
        "BenchmarkTest00001,crypto,true,326\n",
        encoding="utf-8",
    )
    cases = load_ground_truth(csv_path)
    assert cases[0].cwe == "CWE-327"


def test_normalise_leaves_unmapped_classes_alone() -> None:
    aliases = load_cwe_aliases()
    assert normalise_cwe("CWE-89", aliases) == "CWE-89"
    assert normalise_cwe("CWE-501", aliases) == "CWE-501"
