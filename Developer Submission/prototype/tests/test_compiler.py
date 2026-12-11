from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.compiler import compile_threat_model
from spec2scanner.models import load_threat_model, parse_threat_model
from spec2scanner.renderers import render_zap_context


class ThreatModelParsingTests(unittest.TestCase):
    def test_parse_sample(self) -> None:
        data = json.loads((ROOT / "examples" / "threat_model.sample.json").read_text(encoding="utf-8"))
        model = parse_threat_model(data)

        self.assertEqual(model.application.name, "Demo Shop")
        self.assertEqual(len(model.threats), 3)
        self.assertIn("Tampering", model.threats[0].stride)

    def test_rejects_missing_threats(self) -> None:
        with self.assertRaises(ValueError):
            parse_threat_model({"application": {"name": "App", "domain": "demo"}, "threats": []})

    def test_rejects_missing_application_base_url(self) -> None:
        with self.assertRaises(ValueError):
            parse_threat_model(
                {
                    "application": {"name": "App", "domain": "demo"},
                    "threats": [
                        {
                            "id": "T001",
                            "title": "Threat",
                            "stride": ["Tampering"],
                            "asset": "API",
                            "entry_point": "GET /",
                            "description": "Input reaches the API.",
                            "cwe": ["CWE-89"],
                        }
                    ],
                }
            )

    def test_file_loader_rejects_unknown_fields_against_compiler_schema(self) -> None:
        document = {
            "application": {"name": "App", "domain": "demo", "base_url": "https://app.example"},
            "threats": [
                {
                    "id": "T001",
                    "title": "Threat",
                    "stride": ["Tampering"],
                    "asset": "API",
                    "entry_point": "GET /",
                    "description": "Input reaches the API.",
                    "cwe": ["CWE-89"],
                    "unexpected": True,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "model.json"
            path.write_text(json.dumps(document), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "schema validation failed"):
                load_threat_model(path)


class CompilerTests(unittest.TestCase):
    def test_compile_sample_outputs_expected_files(self) -> None:
        source = ROOT / "examples" / "threat_model.sample.json"
        with tempfile.TemporaryDirectory() as tmp:
            output_dir = Path(tmp)
            manifest = compile_threat_model(source, output_dir)

            self.assertTrue((output_dir / "semgrep.yml").exists())
            self.assertTrue((output_dir / "zap_context.json").exists())
            self.assertTrue((output_dir / "abuse_cases.md").exists())
            self.assertTrue((output_dir / "manifest.json").exists())
            self.assertEqual(manifest["threat_count"], 3)

            semgrep = (output_dir / "semgrep.yml").read_text(encoding="utf-8")
            semgrep_config = json.loads(semgrep)
            self.assertEqual(semgrep_config["rules"][0]["id"], "spec2scanner.t001.python.sqlalchemy.text")
            self.assertIn("CWE-89", semgrep_config["rules"][0]["metadata"]["cwe"])

            zap_context = json.loads((output_dir / "zap_context.json").read_text(encoding="utf-8"))
            self.assertEqual(zap_context["application"]["name"], "Demo Shop")
            self.assertEqual(len(zap_context["active_scan_policy_hints"]), 2)

    def test_cwe_fallback_generates_zap_policy_and_escapes_scope(self) -> None:
        model = parse_threat_model(
            {
                "application": {"name": "App", "domain": "web", "base_url": "https://app.example.com"},
                "threats": [
                    {
                        "id": "T001",
                        "title": "SQL injection",
                        "stride": ["Tampering"],
                        "asset": "Search",
                        "entry_point": "GET /search",
                        "description": "Input reaches a query.",
                        "cwe": ["CWE-89"],
                    }
                ],
            }
        )

        context = json.loads(render_zap_context(model))

        self.assertEqual(context["include"], [r"https://app\.example\.com.*"])
        self.assertEqual(context["active_scan_policy_hints"][0]["policy"], "SQL Injection")


if __name__ == "__main__":
    unittest.main()
