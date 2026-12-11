from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.config import find_project_root, load_experiment_config
from spec2scanner.dataset import count_expected_results
from spec2scanner.models import parse_threat_model
from spec2scanner.nvidia import GenerationError, build_request_body, dotenv_value, post_json, threat_model_as_dict


class ExperimentFoundationTests(unittest.TestCase):
    def test_loads_pinned_experiment_config(self) -> None:
        config = load_experiment_config(ROOT / "configs" / "experiment.toml")

        self.assertEqual(config.dataset.commit, "0352dbb5a4f1e9c29edb2d648bd869bd9f431dcd")
        self.assertEqual(config.model.name, "meta/llama-3.1-70b-instruct")
        self.assertEqual(config.model.api_key_name, "api_key_70b")
        self.assertTrue(config.schema_path.exists())

    def test_finds_project_root_from_nested_config(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "pyproject.toml").write_text("[project]\nname='test'\n", encoding="utf-8")
            config_path = root / "nested" / "configs" / "experiment.toml"
            config_path.parent.mkdir(parents=True)
            config_path.touch()

            discovered = find_project_root(config_path)

        self.assertEqual(discovered, root)

    def test_rejects_config_without_project_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            config_path = Path(temp_dir) / "experiment.toml"
            config_path.touch()

            with self.assertRaises(ValueError):
                find_project_root(config_path)

    def test_request_uses_guided_json_and_anonymised_spec(self) -> None:
        config = load_experiment_config(ROOT / "configs" / "experiment.toml")
        schema = json.loads(config.schema_path.read_text(encoding="utf-8"))
        body = build_request_body(config, schema)

        # The hosted grammar cannot compile uniqueItems, so the request schema
        # drops it. Uniqueness is still enforced when the response is validated
        # against the unmodified schema.
        guided = body["guided_json"]
        self.assertNotIn("$schema", guided)
        self.assertEqual(guided["required"], schema["required"])
        self.assertEqual(
            guided["properties"]["threats"]["items"]["required"],
            schema["properties"]["threats"]["items"]["required"],
        )
        self.assertNotIn("uniqueItems", json.dumps(guided))
        self.assertIn("uniqueItems", json.dumps(schema))

        self.assertEqual(body["temperature"], 0.0)
        self.assertNotIn("expectedresults", body["messages"][1]["content"])

    def test_counts_expected_result_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "expected.csv"
            with path.open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(
                    handle,
                    fieldnames=["# test name", " category", " real vulnerability", " cwe"],
                )
                writer.writeheader()
                writer.writerow({"# test name": "BenchmarkTest00001", " category": "sqli", " real vulnerability": "true", " cwe": "89"})
                writer.writerow({"# test name": "BenchmarkTest00002", " category": "sqli", " real vulnerability": "false", " cwe": "89"})

            self.assertEqual(count_expected_results(path), 2)

    def test_rejects_noncanonical_stride_and_cwe(self) -> None:
        data = {
            "application": {"name": "App", "domain": "web", "base_url": "http://localhost"},
            "threats": [
                {
                    "id": "T001",
                    "title": "Bad threat",
                    "stride": ["Unknown"],
                    "asset": "API",
                    "entry_point": "GET /",
                    "description": "Input reaches a sink.",
                    "cwe": ["89"],
                }
            ],
        }

        with self.assertRaises(ValueError):
            parse_threat_model(data)

    def test_rejects_a_threat_identifier_outside_the_schema_format(self) -> None:
        data = {
            "application": {"name": "App", "domain": "web", "base_url": "http://localhost"},
            "threats": [
                {
                    "id": "threat-one",
                    "title": "SQL injection",
                    "stride": ["Tampering"],
                    "asset": "API",
                    "entry_point": "GET /",
                    "description": "Input reaches a query.",
                    "cwe": ["CWE-89"],
                }
            ],
        }

        with self.assertRaises(ValueError):
            parse_threat_model(data)

    def test_reads_nvidia_key_from_dotenv_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / ".env"
            path.write_text("OTHER=value\nNVIDIA_API_KEY='test-key'\n", encoding="utf-8")

            key = dotenv_value(path, "NVIDIA_API_KEY")

        self.assertEqual(key, "test-key")

    def test_reads_exported_dotenv_key_with_comment(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / ".env"
            path.write_text("# local key\nexport NVIDIA_API_KEY=test-key # note\n", encoding="utf-8")

            key = dotenv_value(path, "NVIDIA_API_KEY")

        self.assertEqual(key, "test-key")

    def test_reports_network_timeouts_as_generation_errors(self) -> None:
        with patch("spec2scanner.nvidia.urlopen", side_effect=TimeoutError("timed out")):
            with self.assertRaises(GenerationError):
                post_json("https://example.test", {}, "test-key", 1)

    def test_generation_serializer_preserves_explicit_scanner_hints(self) -> None:
        model = parse_threat_model(
            {
                "application": {"name": "App", "domain": "web", "base_url": "https://app.example"},
                "threats": [
                    {
                        "id": "T001",
                        "title": "SQL injection",
                        "stride": ["Tampering"],
                        "asset": "Search",
                        "entry_point": "GET /search",
                        "description": "Input reaches a query.",
                        "cwe": ["CWE-89"],
                        "scanner_hints": {"semgrep": ["java.jdbc.statement"], "zap": ["sql_injection"]},
                    }
                ],
            }
        )

        saved = threat_model_as_dict(model)

        self.assertEqual(saved["threats"][0]["scanner_hints"]["zap"], ["sql_injection"])
