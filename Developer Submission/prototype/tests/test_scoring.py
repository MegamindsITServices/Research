from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.scoring import (
    GroundTruthCase,
    predictions_from_semgrep,
    score_semgrep,
    score_semgrep_report,
    write_score,
    write_score_report,
)


class ScoringTests(unittest.TestCase):
    def test_scores_test_case_and_cwe_pairs(self) -> None:
        ground_truth = [
            GroundTruthCase("BenchmarkTest00001", "CWE-89", True),
            GroundTruthCase("BenchmarkTest00002", "CWE-89", False),
            GroundTruthCase("BenchmarkTest00003", "CWE-79", True),
        ]
        report = {
            "results": [
                finding("src/BenchmarkTest00001.java", "CWE-89"),
                finding("src/BenchmarkTest00002.java", "CWE-89"),
                finding("src/BenchmarkTest00003.java", "CWE-643"),
                finding("src/Other.java", "CWE-89"),
            ]
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            score = score_semgrep(ground_truth, path)

        self.assertEqual(score.true_positive, 1)
        self.assertEqual(score.false_positive, 1)
        self.assertEqual(score.true_negative, 0)
        self.assertEqual(score.false_negative, 1)
        self.assertEqual(score.unmapped_alert_count, 1)

    def test_deduplicates_findings_for_the_same_case(self) -> None:
        report = {"results": [finding("BenchmarkTest00001.java", ["CWE-89", "CWE-89"])]}
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            predictions, alerts, unmapped = predictions_from_semgrep(path)

        self.assertEqual(predictions, {("BenchmarkTest00001", "CWE-89")})
        self.assertEqual(alerts, 1)
        self.assertEqual(unmapped, 0)

    def test_writes_machine_readable_score(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = Path(temp_dir) / "report.json"
            output_path = Path(temp_dir) / "score.json"
            report_path.write_text(json.dumps({"results": []}), encoding="utf-8")
            score = score_semgrep([GroundTruthCase("BenchmarkTest00001", "CWE-89", True)], report_path)
            write_score(score, output_path)

            saved = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(saved["false_negative"], 1)
        self.assertEqual(saved["recall"], 0.0)

    def test_treats_null_semgrep_extra_as_unmapped(self) -> None:
        report = {"results": [{"path": "BenchmarkTest00001.java", "extra": None}]}
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")

            predictions, alerts, unmapped = predictions_from_semgrep(path)

        self.assertEqual(predictions, set())
        self.assertEqual(alerts, 1)
        self.assertEqual(unmapped, 1)

    def test_reports_metrics_per_cwe(self) -> None:
        ground_truth = [
            GroundTruthCase("BenchmarkTest00001", "CWE-89", True),
            GroundTruthCase("BenchmarkTest00002", "CWE-89", False),
            GroundTruthCase("BenchmarkTest00003", "CWE-79", True),
        ]
        report = {
            "results": [
                finding("BenchmarkTest00001.java", "CWE-89"),
                finding("BenchmarkTest00002.java", "CWE-89"),
            ]
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            report_path = Path(temp_dir) / "report.json"
            output_path = Path(temp_dir) / "scores.json"
            report_path.write_text(json.dumps(report), encoding="utf-8")

            scores = score_semgrep_report(ground_truth, report_path)
            write_score_report(scores, output_path)
            saved = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(scores.overall.true_positive, 1)
        self.assertEqual(scores.per_cwe["CWE-89"].false_positive, 1)
        self.assertEqual(scores.per_cwe["CWE-79"].false_negative, 1)
        self.assertIn("overall", saved)
        self.assertIn("CWE-89", saved["per_cwe"])


def finding(path: str, cwe: str | list[str]) -> dict[str, object]:
    return {"path": path, "extra": {"metadata": {"cwe": cwe}}}
