from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.catalog import render_catalog_semgrep, select_catalog_rules
from spec2scanner.compiler import compile_threat_model
from spec2scanner.models import parse_threat_model


class CatalogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.catalog_path = ROOT / "rules" / "catalog.json"
        self.model = parse_threat_model(
            {
                "application": {"name": "App", "domain": "web", "base_url": "http://localhost"},
                "threats": [
                    {
                        "id": "T001",
                        "title": "SQL injection",
                        "stride": ["Tampering"],
                        "asset": "Search",
                        "entry_point": "GET /search",
                        "description": "Input reaches a query.",
                        "cwe": ["CWE-89"],
                    },
                    {
                        "id": "T002",
                        "title": "Unsupported secret",
                        "stride": ["Information Disclosure"],
                        "asset": "Config",
                        "entry_point": "Source code",
                        "description": "A secret is stored in configuration.",
                        "cwe": ["CWE-798"],
                    },
                ],
            }
        )

    def test_selects_only_matching_catalog_rules(self) -> None:
        selection = select_catalog_rules(self.model, self.catalog_path)

        self.assertEqual(len(selection.rules), 1)
        self.assertEqual(selection.unsupported_cwes, ["CWE-798"])
        self.assertEqual(selection.rules[0]["metadata"]["threat_ids"], ["T001"])
        self.assertEqual(selection.rules[0]["mode"], "taint")
        self.assertTrue(selection.rules[0]["pattern-sources"])
        self.assertTrue(selection.rules[0]["pattern-sinks"])

    def test_rendered_catalog_output_is_json_semgrep_configuration(self) -> None:
        selection = select_catalog_rules(self.model, self.catalog_path)
        rendered = json.loads(render_catalog_semgrep(selection))

        self.assertEqual(rendered["rules"][0]["id"], "spec2scanner.catalog.java-statement-query")
        self.assertEqual(rendered["rules"][0]["metadata"]["cwe"], "CWE-89")

    def test_compile_records_catalog_coverage(self) -> None:
        source = ROOT / "examples" / "threat_model.sample.json"
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest = compile_threat_model(source, Path(temp_dir), catalog_path=self.catalog_path)

            self.assertEqual(manifest["catalog"]["version"], "2")
            self.assertIn("CWE-798", manifest["catalog"]["unsupported_cwes"])
            self.assertEqual(manifest["zap_coverage"]["mapped_cwes"], ["CWE-79", "CWE-89"])
            self.assertIn("CWE-798", manifest["zap_coverage"]["unsupported_cwes"])
            self.assertIn("manifest.json", manifest["files"])

    def test_catalog_covers_trust_boundary_and_secure_cookie(self) -> None:
        model = parse_threat_model(
            {
                "application": {"name": "App", "domain": "web", "base_url": "https://app.example"},
                "threats": [
                    {
                        "id": "T001",
                        "title": "Untrusted session key",
                        "stride": ["Tampering"],
                        "asset": "Session",
                        "entry_point": "POST /session",
                        "description": "Input controls a session key.",
                        "cwe": ["CWE-501"],
                    },
                    {
                        "id": "T002",
                        "title": "Insecure cookie",
                        "stride": ["Information Disclosure"],
                        "asset": "Cookie",
                        "entry_point": "POST /cookie",
                        "description": "A cookie disables its secure flag.",
                        "cwe": ["CWE-614"],
                    },
                ],
            }
        )

        selection = select_catalog_rules(model, self.catalog_path)

        self.assertEqual(selection.unsupported_cwes, [])
        self.assertEqual(
            {rule["metadata"]["cwe"] for rule in selection.rules},
            {"CWE-501", "CWE-614"},
        )
