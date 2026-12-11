from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.config import BaselineConfig, ScannerConfig
from spec2scanner.runner import build_semgrep_command, run_semgrep


class RunnerTests(unittest.TestCase):
    def test_treatment_mount_is_a_docker_argument(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "target"
            baseline_dir = root / "baseline"
            output = root / "runs" / "treatment.json"
            treatment = root / "treatment" / "semgrep.yml"
            target.mkdir()
            baseline_dir.mkdir()
            treatment.parent.mkdir()
            treatment.write_text("rules: []\n", encoding="utf-8")

            command = build_semgrep_command(
                ScannerConfig("semgrep/semgrep:1.168.0", 3),
                BaselineConfig("repo", "commit", baseline_dir, ["java/lang/security"]),
                target,
                output,
                treatment_config=treatment,
            )

        image_index = command.index("semgrep/semgrep:1.168.0")
        treatment_mount_index = command.index(f"{treatment.parent}:/treatment:ro")
        self.assertLess(treatment_mount_index, image_index)
        self.assertIn("/treatment/semgrep.yml", command)
        self.assertIn("/rules/java/lang/security", command)

    def test_accepts_semgrep_findings_exit_code_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "target"
            baseline_dir = root / "baseline"
            output = root / "runs" / "baseline.json"
            target.mkdir()
            baseline_dir.mkdir()
            scanner = ScannerConfig("semgrep/semgrep:1.168.0", 3)
            baseline = BaselineConfig("repo", "commit", baseline_dir, ["java/lang/security"])

            def fake_run(command: list[str], **_: object) -> object:
                output.parent.mkdir(exist_ok=True)
                output.write_text('{"results": []}', encoding="utf-8")
                return type("Completed", (), {"returncode": 1, "stderr": "", "args": command})()

            with patch("spec2scanner.runner.subprocess.run", side_effect=fake_run):
                scan = run_semgrep(scanner, baseline, target, output)

        self.assertEqual(scan.mode, "baseline")
        self.assertEqual(scan.exit_code, 1)
        self.assertEqual(scan.output_path, output)
